package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/audit"
	"github.com/Autumn-27/artex/security/release"
)

func signedFile(t *testing.T, payload release.Payload) (string, string) {
	t.Helper()
	_, key, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := release.Sign(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := release.Hash(payload)
	if err != nil {
		t.Fatal(err)
	}
	body, err := release.Canonical(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(release.Package{
		Payload: body, Signature: sig, PublicKey: release.PublicKeyHex(key), PackageHash: hash,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path, release.PublicKeyHex(key)
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func modern(version int, notAfter time.Time, revVersion int, revoked []int) release.Payload {
	return release.Payload{
		ProposalID: 1, FindingID: 2, Version: version,
		ChangeSummary: "change", TestPlan: "test", RollbackPlan: "rollback",
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		NotAfter:   notAfter.UTC().Format(time.RFC3339),
		MinVersion: 1,
		Revocation: &release.Revocation{Version: revVersion, Revoked: revoked},
	}
}

func TestRunStatusAcceptsValidAndRefusesExpiredOrRevoked(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")

	validPath, validKey := signedFile(t, modern(3, now.Add(time.Hour), 3, nil))
	code, stdout, stderr := runCLI("-package", validPath, "-status",
		"-state", statePath, "-audit-log", auditPath, "-trust", validKey)
	if code != 0 {
		t.Fatalf("status code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `"accepted": true`) {
		t.Fatalf("stdout=%s", stdout)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("-status must not create node state")
	}

	expiredPath, expiredKey := signedFile(t, modern(4, now.Add(-time.Minute), 4, nil))
	code, stdout, _ = runCLI("-package", expiredPath, "-status",
		"-state", statePath, "-audit-log", auditPath, "-trust", expiredKey)
	if code != 1 || !strings.Contains(stdout, `"reason": "expired"`) {
		t.Fatalf("expired code=%d stdout=%s", code, stdout)
	}

	revokedPath, revokedKey := signedFile(t, modern(5, now.Add(time.Hour), 5, []int{5}))
	code, stdout, _ = runCLI("-package", revokedPath, "-status",
		"-state", statePath, "-audit-log", auditPath, "-trust", revokedKey)
	if code != 1 || !strings.Contains(stdout, `"reason": "revoked"`) {
		t.Fatalf("revoked code=%d stdout=%s", code, stdout)
	}

	events := readAudit(t, auditPath)
	if len(events) != 3 {
		t.Fatalf("audit events=%d", len(events))
	}
	if events[0].Attributes["accepted"] != true {
		t.Fatalf("first event=%+v", events[0].Attributes)
	}
	if events[2].Severity != audit.SeverityHigh || events[2].Attributes["reason"] != release.ReasonRevoked {
		t.Fatalf("revoked event=%+v", events[2])
	}
}

func TestRunLoadWritesRulesAndRollbackState(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	payload := modern(2, now.Add(time.Hour), 2, nil)
	payload.Rules = []release.RuleSnapshot{{
		RuleID: 1, ExternalID: "rule-one", Format: "sigma", Name: "One", Severity: "high",
		Version: 1, ContentHash: "abc", Content: "title: One\n",
	}}
	path, pub := signedFile(t, payload)

	code, stdout, stderr := runCLI("-package", path, "-dir", dir, "-trust", pub)
	if code != 0 {
		t.Fatalf("load code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "installed release v2") {
		t.Fatalf("stdout=%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "rule-one.v1")); err != nil {
		t.Fatalf("rule not written: %v", err)
	}
	state, err := release.LoadNodeState(filepath.Join(dir, ".release-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.PackageVersion != 2 || state.RevocationVersion != 2 {
		t.Fatalf("state=%+v", state)
	}
	events := readAudit(t, filepath.Join(dir, "release-audit.jsonl"))
	if len(events) != 1 || events[0].Attributes["action"] != release.AuditActionLoad {
		t.Fatalf("audit=%+v", events)
	}

	// A second package at a lower version is a replay/rollback and is refused.
	olderPath, olderKey := signedFile(t, modern(1, now.Add(time.Hour), 1, nil))
	code, _, stderr = runCLI("-package", olderPath, "-dir", dir, "-trust", olderKey)
	if code != 1 || !strings.Contains(stderr, release.ReasonPackageRollback) {
		t.Fatalf("rollback code=%d stderr=%s", code, stderr)
	}
}

func TestRunLoadRefusesLegacyPackageByDefault(t *testing.T) {
	dir := t.TempDir()
	path, pub := signedFile(t, release.Payload{ProposalID: 1, FindingID: 2, Version: 1})

	code, _, stderr := runCLI("-package", path, "-dir", dir, "-trust", pub)
	if code != 1 || !strings.Contains(stderr, release.ReasonLegacyPackage) {
		t.Fatalf("legacy code=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "release-audit.jsonl")); err != nil {
		t.Fatalf("refusal was not audited: %v", err)
	}

	code, _, stderr = runCLI("-package", path, "-dir", dir, "-trust", pub, "-allow-legacy")
	if code != 0 {
		t.Fatalf("legacy opt-in code=%d stderr=%s", code, stderr)
	}
}

func TestRunStatusRefusesTamperedPackage(t *testing.T) {
	now := time.Now().UTC()
	path, pub := signedFile(t, modern(3, now.Add(time.Hour), 3, nil))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pkg release.Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	var payload release.Payload
	if err := json.Unmarshal(pkg.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	payload.ChangeSummary = "tampered"
	pkg.Payload, err = release.Canonical(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	code, stdout, _ := runCLI("-package", path, "-status", "-audit-log", auditPath, "-trust", pub)
	if code != 1 || !strings.Contains(stdout, release.ReasonVerificationFailed) {
		t.Fatalf("tampered code=%d stdout=%s", code, stdout)
	}
	events := readAudit(t, auditPath)
	if len(events) != 1 || events[0].Attributes["reason"] != release.ReasonVerificationFailed {
		t.Fatalf("audit=%+v", events)
	}
}

func readAudit(t *testing.T, path string) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := []audit.Event{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}
