package release

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/audit"
)

func modernPayload(version int, notAfter time.Time, revVersion int, revoked []int) Payload {
	return Payload{
		ProposalID: 1, FindingID: 2, Version: version,
		ChangeSummary: "change", TestPlan: "test", RollbackPlan: "rollback",
		CreatedAt:  "2026-01-02T03:04:05Z",
		NotAfter:   notAfter.UTC().Format(time.RFC3339),
		MinVersion: 1,
		Revocation: &Revocation{Version: revVersion, Revoked: revoked},
	}
}

func rule(name string) []RuleSnapshot {
	return []RuleSnapshot{{
		RuleID: 1, ExternalID: name, Format: "sigma", Name: name, Severity: "high",
		Version: 1, ContentHash: "abc", Content: "title: " + name + "\n",
	}}
}

func TestLoadAcceptsValidPackageAndPersistsState(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	payload := modernPayload(3, now.Add(time.Hour), 3, nil)
	payload.Rules = rule("valid-rule")
	raw, key := signedPayloadPackage(t, payload)
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	res, err := VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, StatePath: statePath, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Accepted || res.Decision.Reason != ReasonOK {
		t.Fatalf("decision=%+v", res.Decision)
	}
	if res.NotAfter != payload.NotAfter || res.RevocationVersion != 3 {
		t.Fatalf("result=%+v", res)
	}
	if len(res.Rules) != 1 {
		t.Fatalf("rules=%d", len(res.Rules))
	}
	if _, err := os.Stat(res.Rules[0].Path); err != nil {
		t.Fatalf("rule was not written: %v", err)
	}
	state, err := LoadNodeState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.PackageVersion != 3 || state.RevocationVersion != 3 || state.PackageHash == "" {
		t.Fatalf("state=%+v", state)
	}

	// Re-installing the identical package is idempotent: same version, same hash.
	if _, err := VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, StatePath: statePath, Now: now,
	}); err != nil {
		t.Fatalf("idempotent reinstall was rejected: %v", err)
	}
}

func TestLoadRejectsTamperedPackage(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	raw, key := signedPayloadPackage(t, modernPayload(3, now.Add(time.Hour), 3, nil))
	var pkg Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	var payload Payload
	if err := json.Unmarshal(pkg.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	payload.ChangeSummary = "tampered"
	tampered, err := Canonical(payload)
	if err != nil {
		t.Fatal(err)
	}
	pkg.Payload = tampered
	raw, err = json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")
	_, err = VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, StatePath: statePath, Now: now,
	})
	var verifyErr *VerificationError
	if !errors.As(err, &verifyErr) {
		t.Fatalf("expected a verification error, got %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("tampered package advanced the node state: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("tampered package wrote %d files", len(entries))
	}
}

func TestLoadRejectsExpiredPackage(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	raw, key := signedPayloadPackage(t, modernPayload(3, now.Add(-time.Minute), 3, nil))
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	_, err := VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, StatePath: statePath, Now: now,
	})
	assertRejected(t, err, ReasonExpired)
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("expired package advanced the node state")
	}
}

func TestLoadRejectsRevokedPackage(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	raw, key := signedPayloadPackage(t, modernPayload(4, now.Add(time.Hour), 7, []int{2, 4}))
	_, err := VerifyAndLoadWithOptions(raw, t.TempDir(), LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, Now: now,
	})
	st := assertRejected(t, err, ReasonRevoked)
	if !st.Revoked || st.RevocationVersion != 7 {
		t.Fatalf("status=%+v", st)
	}
}

func TestLoadRejectsBelowMinVersion(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	payload := modernPayload(2, now.Add(time.Hour), 2, nil)
	payload.MinVersion = 5
	raw, key := signedPayloadPackage(t, payload)
	_, err := VerifyAndLoadWithOptions(raw, t.TempDir(), LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, Now: now,
	})
	assertRejected(t, err, ReasonBelowMinVersion)
}

func TestLoadRejectsPackageRollback(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	newer, _ := signedPayloadPackage(t, modernPayload(5, now.Add(time.Hour), 5, nil))
	if _, err := VerifyAndLoadWithOptions(newer, dir, LoadOptions{StatePath: statePath, Now: now}); err != nil {
		t.Fatal(err)
	}
	older, _ := signedPayloadPackage(t, modernPayload(4, now.Add(time.Hour), 4, nil))
	_, err := VerifyAndLoadWithOptions(older, dir, LoadOptions{StatePath: statePath, Now: now})
	assertRejected(t, err, ReasonPackageRollback)
	if state, _ := LoadNodeState(statePath); state.PackageVersion != 5 {
		t.Fatalf("state regressed to %d", state.PackageVersion)
	}
}

func TestLoadRejectsRevocationListRollback(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	newer, _ := signedPayloadPackage(t, modernPayload(5, now.Add(time.Hour), 5, []int{3}))
	if _, err := VerifyAndLoadWithOptions(newer, dir, LoadOptions{StatePath: statePath, Now: now}); err != nil {
		t.Fatal(err)
	}
	// Higher package version, lower revocation sequence: a replay of an old
	// package whose revocation list predates the one the node already trusts.
	replayed, _ := signedPayloadPackage(t, modernPayload(6, now.Add(time.Hour), 4, []int{3}))
	_, err := VerifyAndLoadWithOptions(replayed, dir, LoadOptions{StatePath: statePath, Now: now})
	assertRejected(t, err, ReasonRevocationRollback)
	state, _ := LoadNodeState(statePath)
	if state.PackageVersion != 5 || state.RevocationVersion != 5 {
		t.Fatalf("state advanced past a refused package: %+v", state)
	}
}

func TestLoadRejectsRevocationSetShrink(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	first, _ := signedPayloadPackage(t, modernPayload(5, now.Add(time.Hour), 5, []int{1, 2}))
	if _, err := VerifyAndLoadWithOptions(first, dir, LoadOptions{StatePath: statePath, Now: now}); err != nil {
		t.Fatal(err)
	}
	shrunk, _ := signedPayloadPackage(t, modernPayload(6, now.Add(time.Hour), 6, []int{1}))
	_, err := VerifyAndLoadWithOptions(shrunk, dir, LoadOptions{StatePath: statePath, Now: now})
	assertRejected(t, err, ReasonRevocationShrunk)
}

func TestLoadRejectsRevocationListMissingAfterState(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statePath := filepath.Join(dir, ".release-state.json")

	first, _ := signedPayloadPackage(t, modernPayload(5, now.Add(time.Hour), 5, []int{3}))
	if _, err := VerifyAndLoadWithOptions(first, dir, LoadOptions{StatePath: statePath, Now: now}); err != nil {
		t.Fatal(err)
	}
	payload := modernPayload(6, now.Add(time.Hour), 0, nil)
	payload.Revocation = nil
	noList, _ := signedPayloadPackage(t, payload)
	// Legacy is explicitly allowed here so the refusal is attributable to the
	// revocation rollback, not to the missing-field default.
	_, err := VerifyAndLoadWithOptions(noList, dir, LoadOptions{
		StatePath: statePath, Now: now, AllowLegacy: true,
	})
	assertRejected(t, err, ReasonRevocationRollback)
}

func TestLoadLegacyPackageRequiresOptIn(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	// A package signed before the new fields existed: no not_after, no list.
	raw, key := signedPayloadPackage(t, Payload{ProposalID: 1, FindingID: 2, Version: 1})
	dir := t.TempDir()

	_, err := VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, Now: now,
	})
	st := assertRejected(t, err, ReasonLegacyPackage)
	if !st.Legacy {
		t.Fatalf("legacy flag missing: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, ".release-state.json")); !os.IsNotExist(err) {
		t.Fatal("legacy package advanced the node state")
	}

	// The old library entry point and an explicit opt-in keep it loadable, which
	// is what preserves the existing Ed25519 signing chain.
	if _, err := VerifyAndLoadWithOptions(raw, dir, LoadOptions{
		Trusted: []string{PublicKeyHex(key)}, Now: now, AllowLegacy: true,
	}); err != nil {
		t.Fatalf("legacy package was rejected even with AllowLegacy: %v", err)
	}
}

func TestEvaluateRejectsInvalidNotAfter(t *testing.T) {
	payload := modernPayload(3, time.Now().Add(time.Hour), 3, nil)
	payload.NotAfter = "not-a-time"
	st := Evaluate(payload, NodeState{}, EvaluateOptions{Now: time.Now()})
	if st.Accepted || st.Reason != ReasonInvalidNotAfter {
		t.Fatalf("status=%+v", st)
	}
}

func TestEvaluateRejectsSameVersionWithoutStoredHash(t *testing.T) {
	payload := modernPayload(3, time.Now().Add(time.Hour), 3, nil)
	// A state file that records a version but no hash cannot prove the bytes are
	// the same, so the safe answer is to refuse the package.
	st := Evaluate(payload, NodeState{PackageVersion: 3}, EvaluateOptions{Now: time.Now()})
	if st.Accepted || st.Reason != ReasonVersionConflict {
		t.Fatalf("status=%+v", st)
	}
}

func TestNodeStateMissingFileIsFresh(t *testing.T) {
	state, err := LoadNodeState(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.PackageVersion != 0 || state.RevocationVersion != 0 {
		t.Fatalf("state=%+v", state)
	}
}

func TestAuditEventRecordsDecision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release-audit.jsonl")
	st := Status{
		Accepted: false, Reason: ReasonRevoked, Version: 4,
		RevocationVersion: 7, RevokedVersions: []int{4}, Revoked: true,
	}
	ev := AuditEvent(AuditActionLoad, "/tmp/package.json", "deadbeef", st)
	if ev.Type != audit.TypePolicyVerdict || ev.Severity != audit.SeverityHigh {
		t.Fatalf("event=%+v", ev)
	}
	if ev.Attributes["accepted"] != false || ev.Attributes["reason"] != ReasonRevoked {
		t.Fatalf("attributes=%+v", ev.Attributes)
	}
	if err := AppendAuditEvent(path, ev); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d", len(lines))
	}
	var got audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != audit.TypePolicyVerdict || got.Attributes["reason"] != ReasonRevoked {
		t.Fatalf("persisted event=%+v", got)
	}
	if got.TraceID == "" || got.SpanID == "" {
		t.Fatalf("audit event was not normalized: %+v", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode=%o", info.Mode().Perm())
	}
}

func assertRejected(t *testing.T, err error, reason string) Status {
	t.Helper()
	var rejected *RejectedError
	if !errors.As(err, &rejected) {
		t.Fatalf("expected rejection %q, got %v", reason, err)
	}
	if rejected.Status.Accepted || rejected.Status.Reason != reason {
		t.Fatalf("status=%+v want reason=%s", rejected.Status, reason)
	}
	return rejected.Status
}
