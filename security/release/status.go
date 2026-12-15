package release

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Autumn-27/artex/security/audit"
)

// DefaultValidity bounds how long a freshly signed package stays loadable. An
// expiry is part of the signed payload, so an operator cannot shorten or extend
// it after the fact; issuing a new package is the only way to refresh it.
const DefaultValidity = 90 * 24 * time.Hour

// Rejection reasons. They are stable machine-readable codes so an operator (or
// the audit trail) can tell an expired package from a replayed one.
const (
	ReasonOK                 = "ok"
	ReasonLegacyPackage      = "legacy-package"
	ReasonInvalidNotAfter    = "invalid-not-after"
	ReasonExpired            = "expired"
	ReasonBelowMinVersion    = "below-min-version"
	ReasonRevoked            = "revoked"
	ReasonPackageRollback    = "package-rollback"
	ReasonVersionConflict    = "version-conflict"
	ReasonRevocationRollback = "revocation-rollback"
	ReasonRevocationConflict = "revocation-list-conflict"
	ReasonRevocationShrunk   = "revocation-set-shrunk"
	ReasonVerificationFailed = "verification-failed"
	ReasonLoadFailed         = "load-failed"
)

// EvaluateOptions controls one acceptance decision. Now is injectable so tests
// can pin expiry without sleeping; AllowLegacy decides whether a package that
// predates NotAfter/Revocation may still be loaded.
type EvaluateOptions struct {
	Now         time.Time
	AllowLegacy bool
}

// Status is the full acceptance decision for one package. It is returned by
// Evaluate, embedded in LoadResult, and written to the audit log on every load
// or status check.
type Status struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
	Version  int    `json:"version"`

	PackageHash       string `json:"package_hash,omitempty"`
	MinVersion        int    `json:"min_version,omitempty"`
	NotAfter          string `json:"not_after,omitempty"`
	RevocationVersion int    `json:"revocation_version"`
	RevokedVersions   []int  `json:"revoked_versions,omitempty"`

	Legacy  bool `json:"legacy"`
	Expired bool `json:"expired"`
	Revoked bool `json:"revoked"`

	PreviousPackageVersion    int `json:"previous_package_version,omitempty"`
	PreviousRevocationVersion int `json:"previous_revocation_version,omitempty"`

	CheckedAt string `json:"checked_at"`
}

// NodeState is the durable anti-rollback memory of one node. It records the
// newest package and revocation list the node has accepted. A package that
// would move either backwards is refused, which is what turns "signature is
// valid" into "this is the newest thing the operator signed".
type NodeState struct {
	PackageVersion    int    `json:"package_version"`
	PackageHash       string `json:"package_hash,omitempty"`
	RevocationVersion int    `json:"revocation_version"`
	RevokedVersions   []int  `json:"revoked_versions,omitempty"`
	UpdatedAt         string `json:"updated_at,omitempty"`
}

// RejectedError carries the decision that refused a package. Callers that want
// to print a reason (or audit it) can errors.As this instead of parsing text.
type RejectedError struct {
	Status Status
}

func (e *RejectedError) Error() string {
	if e == nil {
		return "release package rejected"
	}
	return fmt.Sprintf("release package v%d rejected: %s", e.Status.Version, e.Status.Reason)
}

// VerificationError marks a failure that happened while checking the signature
// or package hash, before any policy decision was made.
type VerificationError struct {
	Err error
}

func (e *VerificationError) Error() string { return e.Err.Error() }
func (e *VerificationError) Unwrap() error { return e.Err }

// Evaluate decides whether payload may be installed on a node whose last
// accepted state is state. The checks run in a fixed order so the reported
// reason is deterministic when several apply.
func Evaluate(p Payload, state NodeState, opts EvaluateOptions) Status {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	st := Status{
		Accepted:                  true,
		Reason:                    ReasonOK,
		Version:                   p.Version,
		MinVersion:                p.MinVersion,
		NotAfter:                  p.NotAfter,
		Legacy:                    p.NotAfter == "" || p.Revocation == nil,
		PreviousPackageVersion:    state.PackageVersion,
		PreviousRevocationVersion: state.RevocationVersion,
		CheckedAt:                 now.Format(time.RFC3339),
	}
	if p.Revocation != nil {
		st.RevocationVersion = p.Revocation.Version
		st.RevokedVersions = sortedCopy(p.Revocation.Revoked)
	}

	reject := func(reason string) Status {
		st.Accepted = false
		st.Reason = reason
		return st
	}

	// A legacy package is missing at least one of the two controls introduced
	// with trusted delivery (an expiry or a revocation list). It is refused by
	// default: a node that has opted into trusted delivery must not silently
	// accept a package that cannot participate in both.
	if st.Legacy && !opts.AllowLegacy {
		return reject(ReasonLegacyPackage)
	}
	if p.NotAfter != "" {
		notAfter, err := time.Parse(time.RFC3339, p.NotAfter)
		if err != nil {
			return reject(ReasonInvalidNotAfter)
		}
		st.Expired = !now.Before(notAfter.UTC())
		if st.Expired {
			return reject(ReasonExpired)
		}
	}
	if p.MinVersion > 0 && p.Version < p.MinVersion {
		return reject(ReasonBelowMinVersion)
	}
	if p.Revocation != nil && containsInt(p.Revocation.Revoked, p.Version) {
		st.Revoked = true
		return reject(ReasonRevoked)
	}

	// Anti-rollback for the package itself. Re-installing the exact same version
	// and bytes is idempotent; reusing the same version for different content is
	// refused so a signed package cannot be swapped under a fixed version.
	if state.PackageVersion > 0 {
		if p.Version < state.PackageVersion {
			return reject(ReasonPackageRollback)
		}
		if p.Version == state.PackageVersion {
			// Without a stored hash we cannot prove the bytes are identical, so a
			// same-version package is refused rather than assumed idempotent.
			if state.PackageHash == "" {
				return reject(ReasonVersionConflict)
			}
			hash, err := Hash(p)
			if err != nil {
				return reject(ReasonVersionConflict)
			}
			if hash != state.PackageHash {
				return reject(ReasonVersionConflict)
			}
		}
	}

	// Anti-rollback for the revocation list. A package with no list at all is
	// only acceptable before the node has seen one; afterwards it would be a way
	// to forget a revocation. A list is append-only: a higher sequence may add
	// entries but never drop one.
	if p.Revocation == nil {
		if state.RevocationVersion > 0 {
			return reject(ReasonRevocationRollback)
		}
	} else {
		if p.Revocation.Version < state.RevocationVersion {
			return reject(ReasonRevocationRollback)
		}
		if p.Revocation.Version == state.RevocationVersion {
			if !sameIntSet(p.Revocation.Revoked, state.RevokedVersions) {
				return reject(ReasonRevocationConflict)
			}
		} else if !intSuperset(p.Revocation.Revoked, state.RevokedVersions) {
			return reject(ReasonRevocationShrunk)
		}
	}
	return st
}

// LoadNodeState reads a node's anti-rollback memory. A missing file is a fresh
// node, not an error: the first package is accepted on its own merits.
func LoadNodeState(path string) (NodeState, error) {
	var state NodeState
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return NodeState{}, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return NodeState{}, fmt.Errorf("release state %s is corrupt: %w", path, err)
	}
	return state, nil
}

// SaveNodeState writes the state atomically with owner-only permissions, so an
// interrupted save cannot leave a half-written file that disables rollback
// protection.
func SaveNodeState(path string, state NodeState) error {
	body, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomicMode(path, body, 0o600)
}

// AdvanceState returns the state to persist after accepting p. Callers should
// only use it after Evaluate returned Accepted.
func AdvanceState(p Payload, packageHash string, now time.Time) NodeState {
	if now.IsZero() {
		now = time.Now()
	}
	state := NodeState{
		PackageVersion: p.Version,
		PackageHash:    packageHash,
		UpdatedAt:      now.UTC().Format(time.RFC3339),
	}
	if p.Revocation != nil {
		state.RevocationVersion = p.Revocation.Version
		state.RevokedVersions = sortedCopy(p.Revocation.Revoked)
	}
	return state
}

// AuditAction names the operation an audit record describes.
const (
	AuditActionLoad   = "release.load"
	AuditActionStatus = "release.status"
)

// AuditEvent builds a platform-compatible policy.decision event for a load or
// status check. Refusals that weaken the security posture are recorded at high
// severity so they surface in the existing security timeline.
func AuditEvent(action, packagePath, packageHash string, st Status) *audit.Event {
	ev := &audit.Event{
		Type:     audit.TypePolicyVerdict,
		Agent:    "artex-release",
		Severity: audit.SeverityInfo,
		Attributes: map[string]any{
			"action":             action,
			"accepted":           st.Accepted,
			"reason":             st.Reason,
			"version":            st.Version,
			"min_version":        st.MinVersion,
			"not_after":          st.NotAfter,
			"revocation_version": st.RevocationVersion,
			"revoked_versions":   st.RevokedVersions,
			"legacy":             st.Legacy,
			"expired":            st.Expired,
			"revoked":            st.Revoked,
			"package_hash":       packageHash,
			"package":            packagePath,
		},
	}
	if !st.Accepted {
		ev.Severity = audit.SeverityMedium
		switch st.Reason {
		case ReasonExpired, ReasonRevoked, ReasonPackageRollback, ReasonRevocationRollback,
			ReasonRevocationConflict, ReasonRevocationShrunk, ReasonVerificationFailed:
			ev.Severity = audit.SeverityHigh
		}
	}
	audit.Normalize(ev)
	return ev
}

// AppendAuditEvent appends one JSON line to path. The file is created 0600 and
// every write is synced, because losing the record of a refused package is
// exactly the evidence gap the audit trail exists to prevent.
func AppendAuditEvent(path string, ev *audit.Event) error {
	if path == "" || ev == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func containsInt(values []int, target int) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

func sortedCopy(values []int) []int {
	if len(values) == 0 {
		return nil
	}
	out := append([]int(nil), values...)
	sort.Ints(out)
	// Drop duplicates so equality and superset checks compare sets, not the
	// incidental order or repetition in a hand-written payload.
	deduped := out[:1]
	for _, v := range out[1:] {
		if v != deduped[len(deduped)-1] {
			deduped = append(deduped, v)
		}
	}
	return deduped
}

func sameIntSet(a, b []int) bool {
	x, y := sortedCopy(a), sortedCopy(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func intSuperset(superset, subset []int) bool {
	have := make(map[int]struct{}, len(superset))
	for _, v := range superset {
		have[v] = struct{}{}
	}
	for _, v := range subset {
		if _, ok := have[v]; !ok {
			return false
		}
	}
	return true
}
