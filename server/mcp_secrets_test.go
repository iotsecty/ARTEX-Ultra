package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestMCPAPIMasksCredentials pins the trust boundary: GET /api/mcp never returns
// a usable env/header credential, and POST /api/mcp maps the masked hint the UI
// echoed back onto the stored secret instead of overwriting it with the hint.
func TestMCPAPIMasksCredentials(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() }) // registered first so row cleanup below runs before Close
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	const (
		name  = "t-api-secret-mcp"
		token = "ghp_api_secret_4321"
	)
	_, _ = m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	id, err := m.pg.SaveMCP(&db.MCPServer{
		Name: name, Transport: "stdio", Command: "npx", Enabled: false,
		Env: json.RawMessage(`{"GITHUB_TOKEN":"` + token + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })

	// The list decrypts every server with this test's temporary key. A dev DB
	// configured by the real app has rows sealed with a different key, which is a
	// legitimate explicit error — use a dedicated test database for this one.
	if _, err := m.pg.ListMCP(); err != nil {
		t.Skipf("shared database has MCP rows sealed with another key (%v) — skipping; use a dedicated test database", err)
	}

	do := func(method, path string, body any) (int, []byte) {
		var payload []byte
		if body != nil {
			payload, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(payload))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	code, raw := do("GET", "/api/mcp", nil)
	if code != 200 {
		t.Fatalf("GET /api/mcp = %d: %s", code, raw)
	}
	if strings.Contains(string(raw), token) {
		t.Fatalf("GET /api/mcp leaked the credential: %s", raw)
	}
	var list struct {
		Servers []struct {
			ID  int64             `json:"id"`
			Env map[string]string `json:"env"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	masked := ""
	for _, srv := range list.Servers {
		if srv.ID == id {
			masked = srv.Env["GITHUB_TOKEN"]
		}
	}
	if masked != "…4321" {
		t.Fatalf("masked hint = %q, want …4321", masked)
	}

	// Save the masked value back while toggling an unrelated field.
	code, raw = do("POST", "/api/mcp", map[string]any{
		"id": id, "name": name, "transport": "stdio", "command": "npx",
		"args": []string{}, "enabled": true,
		"env": map[string]string{"GITHUB_TOKEN": masked},
	})
	if code != 200 {
		t.Fatalf("POST /api/mcp = %d: %s", code, raw)
	}
	all, err := m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range all {
		if srv.ID != id {
			continue
		}
		env := map[string]string{}
		if err := json.Unmarshal(srv.Env, &env); err != nil {
			t.Fatal(err)
		}
		if env["GITHUB_TOKEN"] != token {
			t.Fatalf("masked write clobbered the credential: %v", env)
		}
		if !srv.Enabled {
			t.Fatal("unrelated field was not saved")
		}
	}
	var stored string
	if err := m.pg.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "…4321") {
		t.Fatalf("a masked hint was stored as a credential: %s", stored)
	}
}
