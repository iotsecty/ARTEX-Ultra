package db

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/release"
	"github.com/Autumn-27/artex/security/validation"
)

// SecurityFinding is one security defect or gap worth fixing.
type SecurityFinding struct {
	ID         int64           `json:"id"`
	SourceType string          `json:"source_type"`
	SourceRef  string          `json:"source_ref"`
	DedupeKey  string          `json:"dedupe_key"`
	Severity   string          `json:"severity"`
	Confidence float64         `json:"confidence"`
	Status     string          `json:"status"`
	Title      string          `json:"title"`
	Detail     string          `json:"detail"`
	Evidence   json.RawMessage `json:"evidence"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

const securityFindingCols = `id, source_type, source_ref, dedupe_key, severity, confidence,
       status, title, detail, evidence, created_at, updated_at`

func scanSecurityFinding(row interface{ Scan(...any) error }) (SecurityFinding, error) {
	var f SecurityFinding
	var evidence []byte
	err := row.Scan(&f.ID, &f.SourceType, &f.SourceRef, &f.DedupeKey, &f.Severity, &f.Confidence,
		&f.Status, &f.Title, &f.Detail, &evidence, &f.CreatedAt, &f.UpdatedAt)
	f.Evidence = json.RawMessage(evidence)
	return f, err
}

// UpsertSecurityFinding deduplicates by key: re-reporting the same gap refreshes
// its evidence instead of creating a second finding.
func (d *DB) UpsertSecurityFinding(f SecurityFinding) (*SecurityFinding, bool, error) {
	if strings.TrimSpace(f.Title) == "" {
		return nil, false, fmt.Errorf("finding title is required")
	}
	if strings.TrimSpace(f.DedupeKey) == "" {
		return nil, false, fmt.Errorf("finding dedupe_key is required")
	}
	switch f.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return nil, false, fmt.Errorf("unknown severity %q", f.Severity)
	}
	if len(f.Evidence) == 0 {
		f.Evidence = json.RawMessage("{}")
	}
	saved, err := scanSecurityFinding(d.QueryRow(`
INSERT INTO sec_findings(tenant_id, source_type, source_ref, dedupe_key, severity, confidence,
                         status, title, detail, evidence)
VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8,$9)
ON CONFLICT (tenant_id, dedupe_key) DO UPDATE
   SET severity=EXCLUDED.severity, confidence=EXCLUDED.confidence,
       title=EXCLUDED.title, detail=EXCLUDED.detail, evidence=EXCLUDED.evidence
RETURNING `+securityFindingCols,
		DefaultTenant, f.SourceType, f.SourceRef, f.DedupeKey, f.Severity, f.Confidence,
		f.Title, f.Detail, []byte(f.Evidence)))
	if err != nil {
		return nil, false, err
	}
	created := saved.CreatedAt.Equal(saved.UpdatedAt)
	return &saved, created, nil
}

func (d *DB) ListSecurityFindings(status string, limit int) ([]*SecurityFinding, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + securityFindingCols + ` FROM sec_findings WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityFinding{}
	for rows.Next() {
		f, err := scanSecurityFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

func (d *DB) GetSecurityFinding(id int64) (*SecurityFinding, error) {
	f, err := scanSecurityFinding(d.QueryRow(`SELECT `+securityFindingCols+`
FROM sec_findings WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// FindingsFromValidationRun turns missed positives and false positives into
// findings. Dedupe is keyed by run+case so re-importing the same run does not
// multiply the findings.
func (d *DB) FindingsFromValidationRun(runID int64) ([]*SecurityFinding, error) {
	report, err := d.ValidationReportForRun(runID)
	if err != nil {
		return nil, err
	}
	out := []*SecurityFinding{}
	for _, c := range report.Cases {
		var (
			title    string
			severity string
		)
		switch {
		case c.Expected && !c.Observed:
			title = "Detection gap: " + c.Name
			severity = "high"
		case !c.Expected && c.Observed:
			title = "False positive: " + c.Name
			severity = "medium"
		default:
			continue
		}
		key := fmt.Sprintf("validation:%d:%d", runID, c.CaseID)
		evidence, _ := json.Marshal(map[string]any{
			"run_id": runID, "case_id": c.CaseID, "case": c.Name,
			"expected_alert": c.Expected, "observed": c.Observed,
			"alert_ref": c.AlertRef, "latency_ms": c.LatencyMs,
			"technique": c.Technique,
		})
		f, _, err := d.UpsertSecurityFinding(SecurityFinding{
			SourceType: "validation", SourceRef: fmt.Sprint(runID), DedupeKey: key,
			Severity: severity, Confidence: 0.8, Title: title,
			Detail:   fmt.Sprintf("case %q: expected alert=%v, observed=%v", c.Name, c.Expected, c.Observed),
			Evidence: evidence,
		})
		if err != nil {
			return out, err
		}
		out = append(out, f)
	}
	return out, nil
}

// UpgradeProposal is one reviewed change proposal.
type UpgradeProposal struct {
	ID            int64      `json:"id"`
	FindingID     int64      `json:"finding_id"`
	Problem       string     `json:"problem"`
	RootCause     string     `json:"root_cause"`
	ChangeSummary string     `json:"change_summary"`
	Risk          string     `json:"risk"`
	TestPlan      string     `json:"test_plan"`
	RollbackPlan  string     `json:"rollback_plan"`
	Status        string     `json:"status"`
	CreatedBy     string     `json:"created_by"`
	ApprovedBy    string     `json:"approved_by"`
	ApprovedAt    *time.Time `json:"approved_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

const upgradeProposalCols = `id, finding_id, problem, root_cause, change_summary, risk,
       test_plan, rollback_plan, status, created_by, approved_by, approved_at, created_at`

func scanUpgradeProposal(row interface{ Scan(...any) error }) (UpgradeProposal, error) {
	var p UpgradeProposal
	err := row.Scan(&p.ID, &p.FindingID, &p.Problem, &p.RootCause, &p.ChangeSummary, &p.Risk,
		&p.TestPlan, &p.RollbackPlan, &p.Status, &p.CreatedBy, &p.ApprovedBy, &p.ApprovedAt, &p.CreatedAt)
	return p, err
}

// CreateUpgradeProposal requires the evidence a reviewer needs: a change, a test
// plan and a rollback plan. Without those, "approve" would be a rubber stamp.
func (d *DB) CreateUpgradeProposal(p UpgradeProposal) (*UpgradeProposal, error) {
	finding, err := d.GetSecurityFinding(p.FindingID)
	if err != nil {
		return nil, err
	}
	if finding == nil {
		return nil, fmt.Errorf("finding not found")
	}
	if strings.TrimSpace(p.ChangeSummary) == "" {
		return nil, fmt.Errorf("change_summary is required")
	}
	if strings.TrimSpace(p.TestPlan) == "" {
		return nil, fmt.Errorf("test_plan is required")
	}
	if strings.TrimSpace(p.RollbackPlan) == "" {
		return nil, fmt.Errorf("rollback_plan is required")
	}
	if strings.TrimSpace(p.Problem) == "" {
		p.Problem = finding.Title
	}
	saved, err := scanUpgradeProposal(d.QueryRow(`
INSERT INTO sec_upgrade_proposals(tenant_id, finding_id, problem, root_cause, change_summary,
                                  risk, test_plan, rollback_plan, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING `+upgradeProposalCols,
		DefaultTenant, p.FindingID, p.Problem, p.RootCause, p.ChangeSummary, p.Risk,
		p.TestPlan, p.RollbackPlan, p.CreatedBy))
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

func (d *DB) ListUpgradeProposals(status string, limit int) ([]*UpgradeProposal, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + upgradeProposalCols + ` FROM sec_upgrade_proposals WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*UpgradeProposal{}
	for rows.Next() {
		p, err := scanUpgradeProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (d *DB) GetUpgradeProposal(id int64) (*UpgradeProposal, error) {
	p, err := scanUpgradeProposal(d.QueryRow(`SELECT `+upgradeProposalCols+`
FROM sec_upgrade_proposals WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// DecideUpgradeProposal approves or rejects a proposal. Approval is two-person
// once a second approver-capable account exists: the first distinct vote moves
// the proposal to pending_approval and the second approves it. The proposal
// author cannot supply either vote. A single-admin install stays on
// single-approver mode, which is recorded as such rather than silently
// pretending separation of duties exists.
func (d *DB) DecideUpgradeProposal(id int64, approve bool, actor string) (*UpgradeProposal, error) {
	p, err := d.GetUpgradeProposal(id)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	if p.Status != "draft" && p.Status != "pending_approval" {
		return nil, fmt.Errorf("proposal is %s, not awaiting approval", p.Status)
	}
	if !approve {
		if _, err := d.RecordApproval("proposal", id, actor, false, ""); err != nil {
			return nil, err
		}
		return d.setProposalStatus(id, "rejected", actor)
	}
	dual, err := d.DualApprovalRequired()
	if err != nil {
		return nil, err
	}
	if dual {
		if p.CreatedBy != "" && strings.EqualFold(p.CreatedBy, actor) {
			return nil, fmt.Errorf("the author cannot approve their own proposal; a second approver is required")
		}
		if p.Status == "pending_approval" && strings.EqualFold(p.ApprovedBy, actor) {
			return nil, fmt.Errorf("a second, different approver is required")
		}
		votes, err := d.RecordApproval("proposal", id, actor, true, "")
		if err != nil {
			return nil, err
		}
		if votes < 2 {
			return d.setProposalStatus(id, "pending_approval", actor)
		}
		return d.setProposalStatus(id, "approved", actor)
	}
	if _, err := d.RecordApproval("proposal", id, actor, true, ""); err != nil {
		return nil, err
	}
	return d.setProposalStatus(id, "approved", actor)
}

func (d *DB) setProposalStatus(id int64, status, actor string) (*UpgradeProposal, error) {
	saved, err := scanUpgradeProposal(d.QueryRow(`
UPDATE sec_upgrade_proposals
SET status=$3,
    approved_by=CASE WHEN $3 IN ('approved','pending_approval') THEN $4 ELSE approved_by END,
    approved_at=CASE WHEN $3 IN ('approved','pending_approval') THEN now() ELSE approved_at END
WHERE tenant_id=$1 AND id=$2
RETURNING `+upgradeProposalCols, DefaultTenant, id, status, actor))
	if err != nil {
		return nil, err
	}
	if status == "approved" {
		if _, err := d.Exec(`UPDATE sec_findings SET status='accepted' WHERE tenant_id=$1 AND id=$2`,
			DefaultTenant, saved.FindingID); err != nil {
			return nil, err
		}
	}
	return &saved, nil
}

// ReleasePackage is a signed release.
type ReleasePackage struct {
	ID           int64           `json:"id"`
	ProposalID   int64           `json:"proposal_id"`
	Version      int             `json:"version"`
	Hash         string          `json:"package_hash"`
	Signature    string          `json:"signature"`
	PublicKey    string          `json:"public_key"`
	Status       string          `json:"status"`
	Payload      json.RawMessage `json:"payload"`
	ReleasedAt   time.Time       `json:"released_at"`
	RolledBackAt *time.Time      `json:"rolled_back_at"`
}

// ReleaseKeyRotation records one promotion of the announced next key.
type ReleaseKeyRotation struct {
	ID                int64     `json:"id"`
	PreviousPublicKey string    `json:"previous_public_key"`
	CurrentPublicKey  string    `json:"current_public_key"`
	NextPublicKey     string    `json:"next_public_key"`
	RotatedBy         string    `json:"rotated_by"`
	CreatedAt         time.Time `json:"created_at"`
}

func (d *DB) RecordReleaseKeyRotation(previous, current, next, actor string) (*ReleaseKeyRotation, error) {
	var rec ReleaseKeyRotation
	err := d.QueryRow(`
INSERT INTO sec_release_key_rotations(tenant_id, previous_public_key, current_public_key,
                                      next_public_key, rotated_by)
VALUES ($1,$2,$3,$4,$5)
RETURNING id, previous_public_key, current_public_key, next_public_key, rotated_by, created_at`,
		DefaultTenant, previous, current, next, actor).
		Scan(&rec.ID, &rec.PreviousPublicKey, &rec.CurrentPublicKey, &rec.NextPublicKey,
			&rec.RotatedBy, &rec.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (d *DB) ListReleaseKeyRotations(limit int) ([]*ReleaseKeyRotation, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT id, previous_public_key, current_public_key, next_public_key, rotated_by, created_at
FROM sec_release_key_rotations WHERE tenant_id=$1 ORDER BY id DESC LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReleaseKeyRotation{}
	for rows.Next() {
		var rec ReleaseKeyRotation
		if err := rows.Scan(&rec.ID, &rec.PreviousPublicKey, &rec.CurrentPublicKey,
			&rec.NextPublicKey, &rec.RotatedBy, &rec.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &rec)
	}
	return out, rows.Err()
}

// RegressionGate is one evaluation of the lab suite for a proposal.
type RegressionGate struct {
	ID         int64           `json:"id"`
	ProposalID int64           `json:"proposal_id"`
	Status     string          `json:"status"`
	Total      int             `json:"total"`
	Failed     int             `json:"failed"`
	Failures   json.RawMessage `json:"failures"`
	CreatedAt  time.Time       `json:"created_at"`
}

// GateFailure explains one refused check. Source distinguishes a safety-lab
// regression from a validation case that has not been re-tested, so an operator
// knows which evidence is missing.
type GateFailure struct {
	Source   string `json:"source"`
	Scenario string `json:"scenario,omitempty"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
}

// EvaluateRegressionGate runs every enabled lab scenario and records the result.
// It runs the suite fresh: a cached "last run" would let a scenario that passed
// weeks ago vouch for a change made today.
func (d *DB) EvaluateRegressionGate(proposalID int64) (*RegressionGate, error) {
	proposal, err := d.GetUpgradeProposal(proposalID)
	if err != nil {
		return nil, err
	}
	if proposal == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	runs, err := d.RunAllLabScenarios()
	if err != nil {
		return nil, err
	}
	failures := []GateFailure{}
	for _, run := range runs {
		if run.Status == "pass" {
			continue
		}
		failures = append(failures, GateFailure{
			Source: "lab", Scenario: run.ScenarioName, Status: run.Status, Detail: run.Detail,
		})
	}
	validationFailures, validationChecks, err := d.validationGateFailures(proposal)
	if err != nil {
		return nil, err
	}
	failures = append(failures, validationFailures...)
	status := "pass"
	if len(failures) > 0 {
		status = "fail"
	}
	total := len(runs) + validationChecks
	raw, err := json.Marshal(failures)
	if err != nil {
		return nil, err
	}
	var gate RegressionGate
	err = d.QueryRow(`
INSERT INTO sec_regression_gates(tenant_id, proposal_id, status, total, failed, failures)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, proposal_id, status, total, failed, failures, created_at`,
		DefaultTenant, proposalID, status, total, len(failures), raw).
		Scan(&gate.ID, &gate.ProposalID, &gate.Status, &gate.Total, &gate.Failed, &gate.Failures, &gate.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &gate, nil
}

// validationGateFailures requires a completed re-run of the plan that produced a
// validation finding, and that the same case now behaves as expected. A release
// that fixes a missed detection is not shippable on the strength of the run that
// found the miss; the operator has to show the case passes afterwards.
func (d *DB) validationGateFailures(p *UpgradeProposal) ([]GateFailure, int, error) {
	finding, err := d.GetSecurityFinding(p.FindingID)
	if err != nil {
		return nil, 0, err
	}
	if finding == nil || finding.SourceType != "validation" {
		return nil, 0, nil
	}
	var evidence struct {
		RunID  int64 `json:"run_id"`
		CaseID int64 `json:"case_id"`
	}
	if len(finding.Evidence) > 0 {
		if err := json.Unmarshal(finding.Evidence, &evidence); err != nil {
			return nil, 1, fmt.Errorf("validation finding %d has unreadable evidence: %w", finding.ID, err)
		}
	}
	if evidence.RunID <= 0 || evidence.CaseID <= 0 {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "error",
			Detail: "validation finding has no run_id/case_id, so no re-run can be verified",
		}}, 1, nil
	}
	sourceRun, err := d.GetValidationRun(evidence.RunID)
	if err != nil {
		return nil, 1, err
	}
	if sourceRun == nil {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "error",
			Detail: fmt.Sprintf("source validation run %d no longer exists", evidence.RunID),
		}}, 1, nil
	}
	var rerun ValidationRun
	err = d.QueryRow(`
SELECT id, plan_id, status, started_at, finished_at, notes
FROM sec_validation_runs
WHERE tenant_id=$1 AND plan_id=$2 AND id>$3 AND status='completed'
ORDER BY id DESC LIMIT 1`, DefaultTenant, sourceRun.PlanID, sourceRun.ID).
		Scan(&rerun.ID, &rerun.PlanID, &rerun.Status, &rerun.StartedAt, &rerun.FinishedAt, &rerun.Notes)
	if err == sql.ErrNoRows {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "fail",
			Detail: fmt.Sprintf("plan %d has no completed re-run after run %d", sourceRun.PlanID, sourceRun.ID),
		}}, 1, nil
	}
	if err != nil {
		return nil, 1, err
	}
	var (
		expected  bool
		observed  bool
		hasResult bool
	)
	err = d.QueryRow(`
SELECT c.expected_alert, COALESCE(r.observed,false), (r.id IS NOT NULL)
FROM sec_validation_cases c
LEFT JOIN sec_validation_results r ON r.case_id=c.id AND r.run_id=$4
WHERE c.tenant_id=$1 AND c.id=$2 AND c.plan_id=$3`,
		DefaultTenant, evidence.CaseID, sourceRun.PlanID, rerun.ID).
		Scan(&expected, &observed, &hasResult)
	if err == sql.ErrNoRows {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "error",
			Detail: fmt.Sprintf("case %d is not part of plan %d", evidence.CaseID, sourceRun.PlanID),
		}}, 1, nil
	}
	if err != nil {
		return nil, 1, err
	}
	if !hasResult {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "fail",
			Detail: fmt.Sprintf("re-run %d has no result for case %d", rerun.ID, evidence.CaseID),
		}}, 1, nil
	}
	if expected != observed {
		return []GateFailure{{
			Source: "validation", Scenario: finding.Title, Status: "fail",
			Detail: fmt.Sprintf("re-run %d still shows expected_alert=%v observed=%v", rerun.ID, expected, observed),
		}}, 1, nil
	}
	return nil, 1, nil
}

func (d *DB) LastRegressionGate(proposalID int64) (*RegressionGate, error) {
	var gate RegressionGate
	err := d.QueryRow(`
SELECT id, proposal_id, status, total, failed, failures, created_at
FROM sec_regression_gates WHERE tenant_id=$1 AND proposal_id=$2 ORDER BY id DESC LIMIT 1`,
		DefaultTenant, proposalID).
		Scan(&gate.ID, &gate.ProposalID, &gate.Status, &gate.Total, &gate.Failed, &gate.Failures, &gate.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &gate, nil
}

// CreateReleasePackage signs an approved proposal. Refusing drafts is deliberate:
// a release is the point where a change becomes loadable by a node.
func (d *DB) CreateReleasePackage(proposalID int64, key ed25519.PrivateKey, nextPublicKey string, createdAt time.Time) (*ReleasePackage, error) {
	p, err := d.GetUpgradeProposal(proposalID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	if p.Status != "approved" {
		return nil, fmt.Errorf("proposal is %s; approve it before releasing", p.Status)
	}
	var version int
	if err := d.QueryRow(`SELECT COALESCE(max(version),0)+1 FROM sec_release_packages WHERE tenant_id=$1`,
		DefaultTenant).Scan(&version); err != nil {
		return nil, err
	}
	revoked, err := d.revokedReleaseVersions()
	if err != nil {
		return nil, err
	}
	payload := release.Payload{
		ProposalID: p.ID, FindingID: p.FindingID, Version: version,
		ChangeSummary: p.ChangeSummary, TestPlan: p.TestPlan, RollbackPlan: p.RollbackPlan,
		CreatedAt: createdAt.UTC().Format(time.RFC3339), NextPublicKey: nextPublicKey,
		// A package is loadable for a bounded window. The expiry and the
		// revocation list are part of the signed payload, so neither can be
		// altered after signing; refreshing either means issuing a new package.
		NotAfter:   createdAt.Add(release.DefaultValidity).UTC().Format(time.RFC3339),
		MinVersion: 1,
		// The sequence number tracks the package version, which is already
		// monotonic, so a replayed older package always carries a lower list
		// version and is refused by the node.
		Revocation: &release.Revocation{Version: version, Revoked: revoked},
	}
	// Freeze the active rule bodies into the signed payload. Without this the
	// package names a version but carries nothing a node could install.
	if payload.Rules, err = d.activeRuleSnapshots(); err != nil {
		return nil, err
	}
	if payload.Policies, err = d.activePolicySnapshots(); err != nil {
		return nil, err
	}
	if payload.AssetPolicies, err = d.activeAssetPolicySnapshots(); err != nil {
		return nil, err
	}
	// Regression gate: a change that breaks a safety scenario is not shippable.
	gate, err := d.EvaluateRegressionGate(proposalID)
	if err != nil {
		return nil, err
	}
	if gate.Status != "pass" {
		return nil, fmt.Errorf("regression gate failed: %d/%d scenarios failing (%s)",
			gate.Failed, gate.Total, string(gate.Failures))
	}
	hash, err := release.Hash(payload)
	if err != nil {
		return nil, err
	}
	sig, err := release.Sign(key, payload)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := release.Canonical(payload)
	if err != nil {
		return nil, err
	}
	// The node refuses anything above release.MaxPackageBytes. Refusing here,
	// at signing time, keeps the two sides from disagreeing about what is
	// installable and tells the operator which rule set is too large.
	if len(payloadRaw) > release.MaxPackageBytes {
		return nil, fmt.Errorf("release payload is %d bytes, above the %d-byte node limit",
			len(payloadRaw), release.MaxPackageBytes)
	}
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	var pkg ReleasePackage
	err = d.QueryRow(`
INSERT INTO sec_release_packages(tenant_id, proposal_id, version, package_hash, signature, public_key, payload, released_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at`,
		DefaultTenant, proposalID, version, hash, sig, pub, payloadRaw, createdAt.UTC()).
		Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature, &pkg.PublicKey,
			&pkg.Payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt)
	if err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_upgrade_proposals SET status='released' WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, proposalID); err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_findings SET status='fixed'
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, p.FindingID); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// revokedReleaseVersions lists every release that was rolled back. A rollback
// is a revocation: the node must never accept that package again, even if a
// stale copy is replayed. The list is cumulative, which is what lets a node
// enforce that a newer revocation list is a superset of the previous one.
func (d *DB) revokedReleaseVersions() ([]int, error) {
	rows, err := d.Query(`
SELECT version FROM sec_release_packages
WHERE tenant_id=$1 AND status='rolled_back'
ORDER BY version`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int{}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}
		out = append(out, version)
	}
	return out, rows.Err()
}

// activePolicySnapshots copies every enabled intercept rule. The release is a
// point-in-time bundle: a later edit to a rule must not change what a node
// enforces from this package.
func (d *DB) activePolicySnapshots() ([]release.PolicySnapshot, error) {
	rows, err := d.Query(`
SELECT id, name, priority, match_target, match_type, pattern, action, message,
       timeout_enabled, timeout_seconds, timeout_action
FROM intercept_rules WHERE enabled=true
ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []release.PolicySnapshot{}
	for rows.Next() {
		var s release.PolicySnapshot
		if err := rows.Scan(&s.RuleID, &s.Name, &s.Priority, &s.MatchTarget, &s.MatchType,
			&s.Pattern, &s.Action, &s.Message, &s.TimeoutEnabled, &s.TimeoutSeconds,
			&s.TimeoutAction); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// activeAssetPolicySnapshots copies every enabled target allow/block rule.
func (d *DB) activeAssetPolicySnapshots() ([]release.AssetPolicySnapshot, error) {
	rows, err := d.Query(`
SELECT id, kind, pattern, note, builtin
FROM asset_intercept_rules WHERE enabled=true
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []release.AssetPolicySnapshot{}
	for rows.Next() {
		var s release.AssetPolicySnapshot
		if err := rows.Scan(&s.RuleID, &s.Kind, &s.Pattern, &s.Note, &s.Builtin); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// activeRuleSnapshots copies the body of every active rule. The release is a
// point-in-time image: a later edit to a rule must not change what this
// package installs, which is why the content is inlined rather than referenced.
func (d *DB) activeRuleSnapshots() ([]release.RuleSnapshot, error) {
	rows, err := d.Query(`
SELECT r.id, r.external_id, r.format, r.name, r.severity, r.current_version, v.content_hash, v.content
FROM sec_detection_rules r
JOIN sec_rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
WHERE r.tenant_id=$1 AND r.status='active'
ORDER BY r.id`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []release.RuleSnapshot{}
	for rows.Next() {
		var s release.RuleSnapshot
		if err := rows.Scan(&s.RuleID, &s.ExternalID, &s.Format, &s.Name, &s.Severity,
			&s.Version, &s.ContentHash, &s.Content); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) ListReleasePackages(limit int) ([]*ReleasePackage, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 ORDER BY version DESC LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReleasePackage{}
	for rows.Next() {
		var pkg ReleasePackage
		var payload []byte
		if err := rows.Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature,
			&pkg.PublicKey, &payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt); err != nil {
			return nil, err
		}
		pkg.Payload = json.RawMessage(payload)
		out = append(out, &pkg)
	}
	return out, rows.Err()
}

func (d *DB) GetReleasePackage(id int64) (*ReleasePackage, error) {
	var pkg ReleasePackage
	var payload []byte
	err := d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id).
		Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature,
			&pkg.PublicKey, &payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pkg.Payload = json.RawMessage(payload)
	return &pkg, nil
}

// RollbackRelease marks a package rolled_back and returns the newest remaining
// released package, which is the version a node should load next.
func (d *DB) RollbackRelease(id int64) (*ReleasePackage, *ReleasePackage, error) {
	pkg, err := d.GetReleasePackage(id)
	if err != nil {
		return nil, nil, err
	}
	if pkg == nil {
		return nil, nil, fmt.Errorf("release not found")
	}
	if pkg.Status != "released" {
		return nil, nil, fmt.Errorf("release is already %s", pkg.Status)
	}
	if _, err := d.Exec(`UPDATE sec_release_packages SET status='rolled_back', rolled_back_at=now()
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id); err != nil {
		return nil, nil, err
	}
	var previous ReleasePackage
	var prevPayload []byte
	err = d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages
WHERE tenant_id=$1 AND status='released' AND version < $2
ORDER BY version DESC LIMIT 1`, DefaultTenant, pkg.Version).
		Scan(&previous.ID, &previous.ProposalID, &previous.Version, &previous.Hash, &previous.Signature,
			&previous.PublicKey, &prevPayload, &previous.Status, &previous.ReleasedAt, &previous.RolledBackAt)
	if err == sql.ErrNoRows {
		return pkg, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	previous.Payload = json.RawMessage(prevPayload)
	rolled, err := d.GetReleasePackage(id)
	return rolled, &previous, err
}

// ValidationReportForRun is declared in security_validation.go; this alias keeps
// the evolution code readable without importing the validation package's types.
var _ = validation.CaseResult{}

// ReleaseChange is one field that differs between two releases.
type ReleaseChange struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// ReleaseDiff compares a release with the immediately previous version. It
// compares the *signed* payloads, so the diff reflects exactly what each node
// would verify — not the proposal's current, editable text.
type ReleaseDiff struct {
	From *ReleasePackage `json:"from"`
	To   *ReleasePackage `json:"to"`
	// FromAvailable is false for a release created before payloads were stored;
	// the diff then compares nothing rather than inventing a baseline.
	FromAvailable bool            `json:"from_available"`
	Changes       []ReleaseChange `json:"changes"`
}

func (d *DB) ReleaseDiff(id int64) (*ReleaseDiff, error) {
	to, err := d.GetReleasePackage(id)
	if err != nil {
		return nil, err
	}
	if to == nil {
		return nil, fmt.Errorf("release not found")
	}
	var from ReleasePackage
	var prevPayload []byte
	err = d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 AND version < $2
ORDER BY version DESC LIMIT 1`, DefaultTenant, to.Version).
		Scan(&from.ID, &from.ProposalID, &from.Version, &from.Hash, &from.Signature,
			&from.PublicKey, &prevPayload, &from.Status, &from.ReleasedAt, &from.RolledBackAt)
	if err == sql.ErrNoRows {
		from = ReleasePackage{}
	} else if err != nil {
		return nil, err
	} else {
		from.Payload = json.RawMessage(prevPayload)
	}

	diff := &ReleaseDiff{To: to, Changes: []ReleaseChange{}}
	if from.ID == 0 {
		return diff, nil
	}
	diff.From = &from
	if len(from.Payload) == 0 || string(from.Payload) == "{}" {
		return diff, nil
	}
	diff.FromAvailable = true
	var a, b release.Payload
	if err := json.Unmarshal(from.Payload, &a); err != nil {
		return nil, fmt.Errorf("previous release payload is corrupt: %w", err)
	}
	if err := json.Unmarshal(to.Payload, &b); err != nil {
		return nil, fmt.Errorf("release payload is corrupt: %w", err)
	}
	add := func(field, x, y string) {
		if x != y {
			diff.Changes = append(diff.Changes, ReleaseChange{Field: field, From: x, To: y})
		}
	}
	add("change_summary", a.ChangeSummary, b.ChangeSummary)
	add("test_plan", a.TestPlan, b.TestPlan)
	add("rollback_plan", a.RollbackPlan, b.RollbackPlan)
	add("finding_id", fmt.Sprint(a.FindingID), fmt.Sprint(b.FindingID))
	return diff, nil
}
