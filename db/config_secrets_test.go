package db

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/security/secretbox"
)

// encryptedTestDB opens the shared dev PG with a per-test secret key, so the
// assertions can inspect raw columns for ciphertext without touching the real
// secrets/secret.key. Skips when no database is configured.
func encryptedTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatalf("create secret key: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d.WithSecrets(box)
}

func tamperSealed(value string) string {
	b := []byte(value)
	if b[len(b)-1] == 'A' {
		b[len(b)-1] = 'B'
	} else {
		b[len(b)-1] = 'A'
	}
	return string(b)
}

// readMCPEnv applies the same decrypt step ListMCP uses to exactly one row, so
// these integration tests do not depend on every other row in the shared dev DB
// being sealed with this test's temporary key.
func readMCPEnv(t *testing.T, d *DB, id int64) map[string]string {
	t.Helper()
	var raw []byte
	if err := d.QueryRow(`SELECT env FROM mcp_servers WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	opened, err := d.openMCPEnv(raw, id)
	if err != nil {
		t.Fatal(err)
	}
	env, err := decodeEnvMap(opened)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestMaskSecret(t *testing.T) {
	cases := map[string]string{
		"":                       "",
		"short":                  "…",
		"12345678":               "…",
		"123456789":              "…6789",
		"ghp_abcdefghijklmnopqr": "…opqr",
		"…already-a-hint":        "…hint",
	}
	for in, want := range cases {
		if got := MaskSecret(in); got != want {
			t.Errorf("MaskSecret(%q) = %q, want %q", in, got, want)
		}
		if in != "" && MaskSecret(in) == in {
			t.Errorf("MaskSecret(%q) echoed the input", in)
		}
	}
}

func TestSealMCPEnvEncryptsEveryValueAndIsIdempotent(t *testing.T) {
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &DB{secrets: box}

	sealed, err := d.sealMCPEnv(0, json.RawMessage(`{"TOKEN":"super-secret-value","EMPTY":"","LOG":"debug"}`))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(string(sealed), "super-secret-value") || strings.Contains(string(sealed), `"debug"`) {
		t.Fatalf("sealed env leaked plaintext: %s", sealed)
	}
	env, err := decodeEnvMap(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(env["TOKEN"]) || !secretbox.IsSealed(env["LOG"]) {
		t.Fatalf("non-empty values must be sealed: %v", env)
	}
	if env["EMPTY"] != "" {
		t.Fatalf("empty value must stay empty, got %q", env["EMPTY"])
	}

	// Re-sealing an already-sealed map must not double-encrypt.
	again, err := d.sealMCPEnv(0, sealed)
	if err != nil {
		t.Fatalf("re-seal: %v", err)
	}
	if string(again) != string(sealed) {
		t.Fatalf("re-seal changed ciphertext:\n%s\n%s", sealed, again)
	}
}

func TestSealMCPEnvRejectsNonObjectValues(t *testing.T) {
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &DB{secrets: box}
	if _, err := d.sealMCPEnv(0, json.RawMessage(`["not","an","object"]`)); err == nil {
		t.Fatal("an array env must be rejected instead of silently stored")
	}
	if _, err := d.sealMCPEnv(0, json.RawMessage(`{"N":1}`)); err == nil {
		t.Fatal("a non-string env value must be rejected")
	}
}

func TestOpenProfileKeyExplicitFailures(t *testing.T) {
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &DB{secrets: box}

	sealed, err := box.Seal("sk-live-abc")
	if err != nil {
		t.Fatal(err)
	}
	p := &LLMProfile{ID: 7, Name: "p", APIKey: sealed}
	if err := d.openProfileKey(p); err != nil || p.APIKey != "sk-live-abc" {
		t.Fatalf("open valid key = %q err=%v", p.APIKey, err)
	}

	// Legacy plaintext stays readable.
	legacy := &LLMProfile{ID: 8, Name: "legacy", APIKey: "plain-key"}
	if err := d.openProfileKey(legacy); err != nil || legacy.APIKey != "plain-key" {
		t.Fatalf("legacy passthrough = %q err=%v", legacy.APIKey, err)
	}

	// A tampered ciphertext and a key from another secret box must both fail loudly.
	tampered := &LLMProfile{ID: 9, Name: "tampered", APIKey: tamperSealed(sealed)}
	if err := d.openProfileKey(tampered); err == nil {
		t.Fatal("tampered ciphertext opened without error")
	}
	other, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wrong := &LLMProfile{ID: 10, Name: "wrong-key", APIKey: sealed}
	if err := (&DB{secrets: other}).openProfileKey(wrong); err == nil {
		t.Fatal("a different key opened the ciphertext")
	}

	// Sealed data with no key loaded must not pass through as a credential.
	var noKey DB
	missing := &LLMProfile{ID: 11, Name: "no-key", APIKey: sealed}
	if err := noKey.openProfileKey(missing); err == nil {
		t.Fatal("sealed value passed through without a key")
	}
}

func TestLLMProfileAPIKeySealedAtRest(t *testing.T) {
	d := encryptedTestDB(t)
	const plaintext = "sk-live-9f8e7d6c5b4a"
	const name = "t-secret-profile"
	if _, err := d.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	id, err := d.SaveProfile(&LLMProfile{Name: name, Format: "openai", Model: "m", APIKey: plaintext})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	var stored, hint string
	if err := d.QueryRow(`SELECT COALESCE(api_key,''),COALESCE(api_key_hint,'') FROM llm_profiles WHERE id=$1`, id).
		Scan(&stored, &hint); err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(stored) {
		t.Fatalf("api_key is not sealed at rest: %q", stored)
	}
	if strings.Contains(stored, plaintext) {
		t.Fatal("sealed api_key contains the plaintext credential")
	}
	if hint != "…5b4a" {
		t.Fatalf("hint = %q, want …5b4a", hint)
	}

	// Decrypted reads return the credential; the list exposes only the hint.
	p, err := d.ProfileByID(id)
	if err != nil || p == nil || p.APIKey != plaintext {
		t.Fatalf("ProfileByID = %+v err=%v", p, err)
	}
	list, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID != id {
			continue
		}
		if p.APIKey != "" {
			t.Fatalf("list must not carry the api key: %q", p.APIKey)
		}
		raw, _ := json.Marshal(p)
		if strings.Contains(string(raw), plaintext) {
			t.Fatalf("list JSON leaked the api key: %s", raw)
		}
	}
}

func TestLLMProfileLegacyPlaintextKeyResealsOnNextWrite(t *testing.T) {
	d := encryptedTestDB(t)
	const name = "t-secret-legacy-profile"
	const plaintext = "legacy-plain-key-7777"
	if _, err := d.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	// Simulate a row written before encryption existed.
	var id int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key) VALUES ($1,'openai','m',$2) RETURNING id`,
		name, plaintext).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	// Readable while still plaintext.
	p, err := d.ProfileByID(id)
	if err != nil || p == nil || p.APIKey != plaintext {
		t.Fatalf("legacy read = %+v err=%v", p, err)
	}

	// A write that does not carry a new key still upgrades the stored value.
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "openai", Model: "m2"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(stored) || strings.Contains(stored, plaintext) {
		t.Fatalf("legacy key was not re-sealed: %q", stored)
	}
	p, err = d.ProfileByID(id)
	if err != nil || p.APIKey != plaintext {
		t.Fatalf("post-migration read = %+v err=%v", p, err)
	}

	// A second write is a no-op: an already-sealed value is never re-encrypted.
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "openai", Model: "m3"}); err != nil {
		t.Fatalf("second save: %v", err)
	}
	var again string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&again); err != nil {
		t.Fatal(err)
	}
	if again != stored {
		t.Fatalf("re-seal changed ciphertext:\n%s\n%s", stored, again)
	}
}

func TestMCPEnvSealedAtRestAndMaskedRoundTrip(t *testing.T) {
	d := encryptedTestDB(t)
	const name = "t-secret-mcp"
	const token = "ghp_live_secret_1234"
	if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	id, err := d.SaveMCP(&MCPServer{
		Name: name, Transport: "stdio", Command: "npx", Enabled: true,
		Env: json.RawMessage(`{"GITHUB_TOKEN":"` + token + `","LOG_LEVEL":"debug"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })

	var rawStored string
	if err := d.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&rawStored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawStored, token) || strings.Contains(rawStored, "debug") {
		t.Fatalf("env leaked plaintext at rest: %s", rawStored)
	}
	stored, err := decodeEnvMap(json.RawMessage(rawStored))
	if err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(stored["GITHUB_TOKEN"]) || !secretbox.IsSealed(stored["LOG_LEVEL"]) {
		t.Fatalf("env values are not sealed: %v", stored)
	}

	// Runtime reads decrypt; the API projection masks every value.
	env := readMCPEnv(t, d, id)
	if env["GITHUB_TOKEN"] != token || env["LOG_LEVEL"] != "debug" {
		t.Fatalf("runtime env = %v, want plaintext", env)
	}
	plainRaw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	srv := &MCPServer{ID: id, Name: name, Transport: "stdio", Command: "npx", Enabled: true, Env: plainRaw}
	masked := MaskedMCPServers([]*MCPServer{srv})[0]
	maskedEnv, _ := decodeEnvMap(masked.Env)
	if maskedEnv["GITHUB_TOKEN"] != "…1234" || maskedEnv["LOG_LEVEL"] != "…" {
		t.Fatalf("masked env = %v, want hints", maskedEnv)
	}
	if strings.Contains(string(masked.Env), token) {
		t.Fatalf("masked env leaked plaintext: %s", masked.Env)
	}

	// The UI saves the masked form back on an unrelated edit (here: disable).
	masked.Enabled = false
	if _, err := d.SaveMCP(masked); err != nil {
		t.Fatalf("save masked form: %v", err)
	}
	env = readMCPEnv(t, d, id)
	if env["GITHUB_TOKEN"] != token || env["LOG_LEVEL"] != "debug" {
		t.Fatalf("masked write clobbered the credential: %v", env)
	}
	var rawAfter string
	if err := d.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&rawAfter); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawAfter, "…1234") {
		t.Fatalf("a masked hint was stored as a credential: %s", rawAfter)
	}
}

func TestMCPLegacyPlaintextEnvResealsOnNextWrite(t *testing.T) {
	d := encryptedTestDB(t)
	const name = "t-secret-legacy-mcp"
	const secret = "legacy-env-secret-9876"
	if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`INSERT INTO mcp_servers(name,transport,command,env,enabled)
VALUES ($1,'stdio','npx',$2,true) RETURNING id`, name, `{"X-API-Key":"`+secret+`"}`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })

	// Legacy plaintext is usable by the runtime before any write.
	if env := readMCPEnv(t, d, id); env["X-API-Key"] != secret {
		t.Fatalf("legacy plaintext env was not readable: %v", env)
	}

	// Writing the row (even unchanged) seals the legacy value.
	if _, err := d.SaveMCP(&MCPServer{
		ID: id, Name: name, Transport: "stdio", Command: "npx", Enabled: true,
		Env: json.RawMessage(`{"X-API-Key":"` + secret + `"}`),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, secret) || !strings.Contains(stored, "enc:v1:") {
		t.Fatalf("legacy env was not re-sealed: %s", stored)
	}
}

func TestSealedCredentialsSurviveSchemaReapply(t *testing.T) {
	d := encryptedTestDB(t)
	const (
		profileName = "t-schema-secret-profile"
		mcpName     = "t-schema-secret-mcp"
		apiKey      = "sk-schema-reapply-5555"
		token       = "mcp-schema-reapply-6666"
	)
	_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name=$1`, profileName)
	_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mcpName)
	pid, err := d.SaveProfile(&LLMProfile{Name: profileName, Format: "openai", Model: "m", APIKey: apiKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })
	mid, err := d.SaveMCP(&MCPServer{
		Name: mcpName, Transport: "stdio", Command: "npx", Enabled: false,
		Env: json.RawMessage(`{"TOKEN":"` + token + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mid) })

	// schema.sql runs on every startup and must stay a no-op for sealed data.
	for i := 0; i < 2; i++ {
		if _, err := d.Exec(schemaSQL); err != nil {
			t.Fatalf("schema re-apply %d: %v", i+1, err)
		}
	}

	p, err := d.ProfileByID(pid)
	if err != nil || p == nil || p.APIKey != apiKey {
		t.Fatalf("profile after schema re-apply = %+v err=%v", p, err)
	}
	if env := readMCPEnv(t, d, mid); env["TOKEN"] != token {
		t.Fatalf("MCP env after schema re-apply did not decrypt: %v", env)
	}
}

func TestOpenMCPEnvExplicitFailures(t *testing.T) {
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &DB{secrets: box}
	sealed, err := box.Seal("mcp-secret")
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{"TOKEN":"` + sealed + `"}`)

	if _, err := d.openMCPEnv(raw, 1); err != nil {
		t.Fatalf("valid env: %v", err)
	}
	tampered := json.RawMessage(`{"TOKEN":"` + tamperSealed(sealed) + `"}`)
	if _, err := d.openMCPEnv(tampered, 2); err == nil {
		t.Fatal("tampered env opened without error")
	}
	other, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&DB{secrets: other}).openMCPEnv(raw, 3); err == nil {
		t.Fatal("a different key opened the env ciphertext")
	}
	var noKey DB
	if _, err := noKey.openMCPEnv(raw, 4); err == nil {
		t.Fatal("sealed env passed through without a key")
	}
	// Legacy plaintext remains readable through the same path.
	if out, err := d.openMCPEnv(json.RawMessage(`{"TOKEN":"legacy"}`), 5); err != nil || !strings.Contains(string(out), `"legacy"`) {
		t.Fatalf("legacy env passthrough = %s err=%v", out, err)
	}
}
