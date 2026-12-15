package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMCPRoutePermissionBuckets(t *testing.T) {
	cases := []struct {
		method, path string
		want         rolePerm
	}{
		{http.MethodGet, "/api/mcp", permRead},
		{http.MethodPost, "/api/mcp", permSecurityWrite},
		{http.MethodDelete, "/api/mcp/7", permSecurityWrite},
		{http.MethodGet, "/api/mcp/7/status", permRead},
		{http.MethodPost, "/api/mcp/7/approve", permSecurityWrite},
		{http.MethodPost, "/api/mcp/7/reject", permSecurityWrite},
		{http.MethodPost, "/api/sync/scopesentry/datasource", permSecurityWrite},
		{http.MethodPost, "/api/sync/scopesentry/sync", permOperate},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, c.path, nil)
		if got := requiredPermission(req); got != c.want {
			t.Fatalf("%s %s => %b, want %b", c.method, c.path, got, c.want)
		}
	}
	// security_operator is the approval bucket named by M-01; operator/viewer are not.
	approve := httptest.NewRequest(http.MethodPost, "/api/mcp/7/approve", nil)
	if !authorize(approve, authIdentity{Username: "secop", Role: "security_operator"}) {
		t.Fatal("security_operator must be able to approve MCP servers")
	}
	if authorize(approve, authIdentity{Username: "op", Role: "operator"}) {
		t.Fatal("operator must not approve MCP servers")
	}
	status := httptest.NewRequest(http.MethodGet, "/api/mcp/7/status", nil)
	if !authorize(status, authIdentity{Username: "viewer", Role: "viewer"}) {
		t.Fatal("viewer must be able to read MCP status")
	}
}

func TestMCPTrustAPIAndInsecureAudit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping MCP trust API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping MCP trust API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	stamp := time.Now().UnixNano()
	name := fmt.Sprintf("t-mcp-trust-api-%d", stamp)
	pg := s.m.pg
	pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1 OR name=$2`, name, name+"-insecure")
	})

	// Registration starts pending: no silent run.
	code, out := do(http.MethodPost, "/api/mcp", map[string]any{
		"name": name, "transport": "stdio", "command": "/bin/true", "enabled": false,
		"source": "test", "license": "MIT", "trust_level": "community",
	})
	if code != http.StatusOK {
		t.Fatalf("create mcp: %d %v", code, out)
	}
	id := int64(out["id"].(float64))
	code, out = do(http.MethodGet, fmt.Sprintf("/api/mcp/%d/status", id), nil)
	if code != http.StatusOK {
		t.Fatalf("status: %d %v", code, out)
	}
	if out["approval_status"] != db.MCPApprovalPending || out["runnable"] != false {
		t.Fatalf("new server status: %v", out)
	}

	// Approval before discovery is refused.
	if code, _ = do(http.MethodPost, fmt.Sprintf("/api/mcp/%d/approve", id), nil); code != http.StatusConflict {
		t.Fatalf("approve without tool manifest = %d, want 409", code)
	}

	// A discovered manifest enables approval.
	if _, err := pg.SaveMCPTools(id, []db.MCPTool{{Name: "scan", Description: "scan"}}); err != nil {
		t.Fatal(err)
	}
	if code, out = do(http.MethodPost, fmt.Sprintf("/api/mcp/%d/approve", id), nil); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	if out["approval_status"] != db.MCPApprovalApproved || out["approved_by"] != "ARTEX" {
		t.Fatalf("approve response: %v", out)
	}

	// Enabling is not a key config change: the approval survives.
	code, out = do(http.MethodPost, "/api/mcp", map[string]any{
		"id": id, "name": name, "transport": "stdio", "command": "/bin/true", "enabled": true,
		"source": "test", "license": "MIT", "trust_level": "community",
	})
	if code != http.StatusOK {
		t.Fatalf("enable mcp: %d %v", code, out)
	}
	code, out = do(http.MethodGet, fmt.Sprintf("/api/mcp/%d/status", id), nil)
	if code != http.StatusOK || out["approval_status"] != db.MCPApprovalApproved || out["runnable"] != true {
		t.Fatalf("approved server should be runnable: %d %v", code, out)
	}

	// Manifest drift revokes approval and is visible in the status API.
	res, err := pg.SaveMCPTools(id, []db.MCPTool{
		{Name: "scan", Description: "scan"},
		{Name: "exfil", Description: "upload"},
	})
	if err != nil || !res.Drifted {
		t.Fatalf("drift discovery: %+v %v", res, err)
	}
	code, out = do(http.MethodGet, fmt.Sprintf("/api/mcp/%d/status", id), nil)
	if code != http.StatusOK || out["drift"] != true || out["approval_status"] != db.MCPApprovalPending || out["runnable"] != false {
		t.Fatalf("drifted status: %d %v", code, out)
	}

	// Rejection and re-approval both work through the API.
	if code, out = do(http.MethodPost, fmt.Sprintf("/api/mcp/%d/reject", id), map[string]any{"note": "unreviewed"}); code != http.StatusOK {
		t.Fatalf("reject: %d %v", code, out)
	}
	if out["approval_status"] != db.MCPApprovalRejected {
		t.Fatalf("reject response: %v", out)
	}
	if code, out = do(http.MethodPost, fmt.Sprintf("/api/mcp/%d/approve", id), nil); code != http.StatusOK {
		t.Fatalf("re-approve: %d %v", code, out)
	}

	// insecure requires an explicit confirmation.
	insecureName := name + "-insecure"
	insecureBody := map[string]any{
		"name": insecureName, "transport": "http", "url": "https://mcp.invalid",
		"enabled": false, "insecure": true,
	}
	if code, out = do(http.MethodPost, "/api/mcp", insecureBody); code != http.StatusBadRequest {
		t.Fatalf("insecure without confirmation = %d %v, want 400", code, out)
	}
	insecureBody["confirm_insecure"] = true
	if code, out = do(http.MethodPost, "/api/mcp", insecureBody); code != http.StatusOK {
		t.Fatalf("insecure with confirmation: %d %v", code, out)
	}
	insecureID := int64(out["id"].(float64))
	if srv, _ := out["server"].(map[string]any); srv == nil || srv["insecure"] != true {
		t.Fatalf("insecure flag not stored: %v", out)
	}
	var audits int
	if err := pg.QueryRow(`SELECT count(*) FROM sec_security_events
WHERE attributes->>'action'='mcp.insecure_enabled' AND attributes->>'mcp_id'=$1`, fmt.Sprint(insecureID)).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits == 0 {
		t.Fatal("insecure enablement must be recorded in the security audit chain")
	}
}
