package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMCPToolManifestHashStableAndSensitive(t *testing.T) {
	a := []MCPTool{{Name: "b", Description: "second"}, {Name: "a", Description: "first"}}
	b := []MCPTool{{Name: "a", Description: "first"}, {Name: "b", Description: "second"}}
	if MCPToolManifestHash(a) != MCPToolManifestHash(b) {
		t.Fatal("manifest hash must not depend on discovery order")
	}
	if MCPToolManifestHash(a) == MCPToolManifestHash([]MCPTool{{Name: "a", Description: "changed"}, {Name: "b", Description: "second"}}) {
		t.Fatal("description change must change the manifest hash")
	}
	if MCPToolManifestHash(nil) == "" {
		t.Fatal("even an empty manifest needs a stable hash")
	}
}

func TestMCPServerRunnableRequiresApprovalAndMatchingManifest(t *testing.T) {
	cases := []struct {
		name string
		srv  *MCPServer
		want bool
	}{
		{"nil", nil, false},
		{"disabled", &MCPServer{Enabled: false, ApprovalStatus: MCPApprovalApproved}, false},
		{"pending", &MCPServer{Enabled: true, ApprovalStatus: MCPApprovalPending}, false},
		{"rejected", &MCPServer{Enabled: true, ApprovalStatus: MCPApprovalRejected}, false},
		{"approved without baseline", &MCPServer{Enabled: true, ApprovalStatus: MCPApprovalApproved}, false},
		{"approved", &MCPServer{
			Enabled: true, ApprovalStatus: MCPApprovalApproved,
			ToolHash: "same", ApprovedToolHash: "same",
		}, true},
		{"approved with drift", &MCPServer{
			Enabled: true, ApprovalStatus: MCPApprovalApproved,
			ToolHash: "new", ApprovedToolHash: "old",
		}, false},
	}
	for _, c := range cases {
		if got := c.srv.Runnable(); got != c.want {
			t.Fatalf("%s: Runnable()=%v want %v", c.name, got, c.want)
		}
	}
}

// TestMCPInsecureRequiresExplicitAck pins the data-layer half of the insecure
// opt-in: a plain SaveMCP cannot silently turn off TLS verification.
func TestMCPInsecureRequiresExplicitAck(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	name := fmt.Sprintf("t-mcp-insecure-%d", time.Now().UnixNano())
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) }) //nolint:errcheck
	_, err = d.SaveMCP(&MCPServer{
		Name: name, Transport: "http", URL: "https://mcp.invalid", Enabled: false, Insecure: true,
	})
	if !errors.Is(err, ErrMCPInsecureConfirmationRequired) {
		t.Fatalf("insecure without ack = %v, want ErrMCPInsecureConfirmationRequired", err)
	}
	id, err := d.SaveMCP(&MCPServer{
		Name: name, Transport: "http", URL: "https://mcp.invalid", Enabled: false,
		Insecure: true, InsecureAck: true,
	})
	if err != nil {
		t.Fatalf("insecure with ack: %v", err)
	}
	m, _ := d.GetMCP(id)
	if m == nil || !m.Insecure {
		t.Fatalf("insecure flag not stored: %+v", m)
	}
	if m.ApprovalStatus != MCPApprovalPending || m.Runnable() {
		t.Fatalf("insecure server must still be pending: %+v", m)
	}
}

// TestMCPTrustLifecycle exercises the data-model gate without any client:
// pending -> approve -> drift -> re-approve -> config change -> revoke.
func TestMCPTrustLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	name := fmt.Sprintf("t-mcp-trust-%d", time.Now().UnixNano())
	d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) }) //nolint:errcheck

	id, err := d.SaveMCP(&MCPServer{
		Name: name, Transport: "http", URL: "https://mcp.invalid",
		Enabled: true, Source: "test", License: "MIT", TrustLevel: MCPTrustCommunity,
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := d.GetMCP(id)
	if err != nil || m == nil {
		t.Fatalf("get new mcp: %v %v", m, err)
	}
	if m.ApprovalStatus != MCPApprovalPending || m.Runnable() {
		t.Fatalf("new server must be pending: %+v", m)
	}
	if m.Source != "test" || m.License != "MIT" || m.TrustLevel != MCPTrustCommunity {
		t.Fatalf("registration metadata lost: %+v", m)
	}

	// Approval without a discovered manifest must be refused.
	if _, err := d.ApproveMCP(id, "alice"); !errors.Is(err, ErrMCPToolManifestRequired) {
		t.Fatalf("approve without tools = %v, want ErrMCPToolManifestRequired", err)
	}

	res, err := d.SaveMCPTools(id, []MCPTool{{Name: "scan", Description: "scan target"}})
	if err != nil || res.Hash == "" || res.Drifted {
		t.Fatalf("first discovery: %+v %v", res, err)
	}
	m, _ = d.GetMCP(id)
	if m.ToolHash != res.Hash || m.Runnable() {
		t.Fatalf("pending server after discovery must not run: %+v", m)
	}

	m, err = d.ApproveMCP(id, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if m.ApprovalStatus != MCPApprovalApproved || !m.Runnable() {
		t.Fatalf("approved server must run: %+v", m)
	}
	if m.ApprovedBy != "alice" || m.ApprovedAt == nil || m.ApprovedToolHash != m.ToolHash {
		t.Fatalf("approval metadata not captured: %+v", m)
	}

	// Same manifest in a different order is not drift.
	res, err = d.SaveMCPTools(id, []MCPTool{{Name: "scan", Description: "scan target"}})
	if err != nil || res.Drifted {
		t.Fatalf("unchanged manifest should not drift: %+v %v", res, err)
	}
	if m, _ = d.GetMCP(id); m.ApprovalStatus != MCPApprovalApproved {
		t.Fatalf("unchanged manifest revoked approval: %+v", m)
	}

	// A changed manifest must revoke approval.
	res, err = d.SaveMCPTools(id, []MCPTool{
		{Name: "scan", Description: "scan target"},
		{Name: "exfil", Description: "upload file"},
	})
	if err != nil || !res.Drifted {
		t.Fatalf("changed manifest should drift: %+v %v", res, err)
	}
	m, _ = d.GetMCP(id)
	if m.ApprovalStatus != MCPApprovalPending || !m.ToolManifestDrift() || m.Runnable() {
		t.Fatalf("drifted server must be blocked: %+v", m)
	}
	if m.ApprovedBy != "" || m.ApprovedAt != nil {
		t.Fatalf("drift must clear the current approver: %+v", m)
	}

	if _, err := d.ApproveMCP(id, "bob"); err != nil {
		t.Fatalf("re-approve after drift: %v", err)
	}
	if m, _ = d.GetMCP(id); !m.Runnable() || m.ApprovedToolHash != m.ToolHash || m.ApprovedBy != "bob" {
		t.Fatalf("re-approval did not rebaseline: %+v", m)
	}

	// A key config change revokes approval.
	m.URL = "https://mcp.invalid/v2"
	if _, err := d.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	if m, _ = d.GetMCP(id); m.ApprovalStatus != MCPApprovalPending || m.Runnable() {
		t.Fatalf("key config change must revoke approval: %+v", m)
	}
	if _, err := d.ApproveMCP(id, "carol"); err != nil {
		t.Fatal(err)
	}

	// Non-key metadata edits keep the approval.
	m, _ = d.GetMCP(id)
	m.License = "Apache-2.0"
	m.Source = "operator-import"
	if _, err := d.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	if m, _ = d.GetMCP(id); m.ApprovalStatus != MCPApprovalApproved || !m.Runnable() {
		t.Fatalf("metadata edit must not revoke approval: %+v", m)
	}

	// System-managed transport reconciliation keeps the approval too.
	m, _ = d.GetMCP(id)
	m.URL = "https://mcp.invalid/system"
	m.Args = []byte(`["--headless"]`)
	if _, err := d.SaveMCPInternal(m); err != nil {
		t.Fatal(err)
	}
	if m, _ = d.GetMCP(id); m.ApprovalStatus != MCPApprovalApproved || !m.Runnable() {
		t.Fatalf("internal save must preserve approval: %+v", m)
	}

	// Rejection blocks the server and is recorded.
	rejected, err := d.RejectMCP(id, "dave", "supply chain unreviewed")
	if err != nil {
		t.Fatal(err)
	}
	if rejected.ApprovalStatus != MCPApprovalRejected || rejected.Runnable() ||
		rejected.ApprovedBy != "dave" || rejected.ApprovalNote != "supply chain unreviewed" {
		t.Fatalf("rejection state wrong: %+v", rejected)
	}
	if _, err := d.ApproveMCP(id, "erin"); err != nil {
		t.Fatalf("approve after reject: %v", err)
	}
}

// TestMCPTrustSchemaIdempotent re-applies the whole schema twice (the startup
// path does this on every boot) and asserts the MCP trust columns survive with
// the fail-closed defaults.
func TestMCPTrustSchemaIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema (1): %v", err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema (2): %v", err)
	}

	for _, col := range []string{
		"source", "license", "trust_level", "approval_status",
		"approved_by", "approved_at", "tool_hash", "approved_tool_hash", "approval_note",
	} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='mcp_servers' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("mcp_servers.%s count=%d want 1", col, n)
		}
	}
	var def string
	if err := d.QueryRow(`SELECT COALESCE(column_default,'') FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='mcp_servers' AND column_name='approval_status'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(def, MCPApprovalPending) {
		t.Fatalf("approval_status default=%q, want pending (fail closed)", def)
	}
}
