package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/security/secretbox"
)

// Credentials that live in their own columns (llm_profiles.api_key,
// mcp_servers.env) go through the same secretbox used for settings and
// intelligence-feed tokens. The stored form is self-describing
// ("enc:v1:<base64>"), so legacy plaintext rows stay readable and are re-sealed
// on the next write. The key file lives outside PostgreSQL: a database dump
// alone must not reveal a usable model or MCP credential.

// maskTailRunes is how many trailing characters a masked hint keeps. Values no
// longer than twice this reveal nothing.
const maskTailRunes = 4

// MaskSecret renders a non-reversible hint for a credential: an ellipsis plus
// the last few characters. Empty input stays empty. The exact same rendering is
// used by SaveMCP to recognise a hint the UI echoed back unchanged.
func MaskSecret(value string) string {
	if value == "" {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= maskTailRunes*2 {
		return "…"
	}
	return "…" + string(runes[len(runes)-maskTailRunes:])
}

// looksMasked reports whether a value has the masked-hint shape. It is only a
// heuristic used to decide whether an unreadable stored credential must abort a
// write: a hint cannot be stored as a credential.
func looksMasked(value string) bool { return strings.HasPrefix(value, "…") }

// decodeEnvMap parses mcp_servers.env. Env/header values are strings; anything
// else is rejected instead of being silently dropped or written back raw.
func decodeEnvMap(raw json.RawMessage) (map[string]string, error) {
	if len(raw) == 0 {
		return map[string]string{}, nil
	}
	var env map[string]string
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("env must be a JSON object of string values: %w", err)
	}
	if env == nil {
		env = map[string]string{}
	}
	return env, nil
}

// openMCPEnv decrypts every env value for runtime use. Legacy plaintext values
// pass through; a value that looks sealed but fails authentication is an error,
// never a credential.
func (d *DB) openMCPEnv(raw json.RawMessage, serverID int64) (json.RawMessage, error) {
	env, err := decodeEnvMap(raw)
	if err != nil {
		return nil, fmt.Errorf("MCP server %d: %w", serverID, err)
	}
	for key, value := range env {
		plain, err := d.OpenSecret(value)
		if err != nil {
			return nil, fmt.Errorf("decrypt env %q for MCP server %d: %w", key, serverID, err)
		}
		env[key] = plain
	}
	out, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// storedMCPEnv returns one server's env with every value decrypted.
func (d *DB) storedMCPEnv(id int64) (map[string]string, error) {
	var raw []byte
	err := d.QueryRow(`SELECT env FROM mcp_servers WHERE id=$1`, id).Scan(&raw)
	if err == sql.ErrNoRows {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	env, err := decodeEnvMap(raw)
	if err != nil {
		return nil, fmt.Errorf("MCP server %d: %w", id, err)
	}
	for key, value := range env {
		plain, err := d.OpenSecret(value)
		if err != nil {
			return nil, fmt.Errorf("decrypt env %q for MCP server %d: %w", key, id, err)
		}
		env[key] = plain
	}
	return env, nil
}

// sealMCPEnv encrypts every env value for storage. A value the UI echoed back
// as MaskSecret(existing) is restored to the stored plaintext before sealing, so
// a masked read-modify-write (rename, enable toggle) never overwrites a real
// credential with its hint.
//
// Existing values are only needed to resolve those hints. If they cannot be
// read (wrong key or tampering) but every incoming value is new plaintext, the
// write is still allowed so an operator can rotate a credential; a masked value
// instead fails loudly, because storing the hint would destroy the credential.
func (d *DB) sealMCPEnv(id int64, raw json.RawMessage) (json.RawMessage, error) {
	env, err := decodeEnvMap(raw)
	if err != nil {
		return nil, err
	}
	var (
		existing    map[string]string
		existingErr error
	)
	if id != 0 {
		existing, existingErr = d.storedMCPEnv(id)
	}
	for key, value := range env {
		if existingErr == nil {
			if old, ok := existing[key]; ok && old != "" && value == MaskSecret(old) {
				value = old
			}
		} else if looksMasked(value) {
			return nil, existingErr
		}
		if value == "" {
			continue
		}
		sealed, err := d.SealSecret(value)
		if err != nil {
			return nil, fmt.Errorf("encrypt env %q: %w", key, err)
		}
		env[key] = sealed
	}
	return json.Marshal(env)
}

// MaskedMCPServers returns copies whose env values are masked hints, for API
// responses. A malformed env is reported as empty rather than echoed raw, so a
// listing can never leak a value it failed to parse.
func MaskedMCPServers(in []*MCPServer) []*MCPServer {
	out := make([]*MCPServer, 0, len(in))
	for _, m := range in {
		cp := *m
		masked := json.RawMessage(`{}`)
		if env, err := decodeEnvMap(m.Env); err == nil {
			hints := make(map[string]string, len(env))
			for key, value := range env {
				hints[key] = MaskSecret(value)
			}
			if b, err := json.Marshal(hints); err == nil {
				masked = b
			}
		}
		cp.Env = masked
		out = append(out, &cp)
	}
	return out
}

// openProfileKey decrypts a profile's stored api_key. Legacy plaintext passes
// through; a value that looks sealed but fails authentication is returned as an
// explicit error rather than as a credential.
func (d *DB) openProfileKey(p *LLMProfile) error {
	if p.APIKey == "" {
		return nil
	}
	plain, err := d.OpenSecret(p.APIKey)
	if err != nil {
		return fmt.Errorf("decrypt api key for LLM profile %q (id %d): %w", p.Name, p.ID, err)
	}
	p.APIKey = plain
	return nil
}

// resealProfileKey upgrades a legacy plaintext api_key in place. It runs on a
// profile update that carries no new key, so the next write of a row seals it
// even when the user only edited an unrelated field. An already-sealed value is
// left untouched; a nil box passes values through.
func (d *DB) resealProfileKey(id int64) error {
	var stored string
	err := d.QueryRow(`SELECT COALESCE(api_key,'') FROM llm_profiles WHERE id=$1`, id).Scan(&stored)
	if err == sql.ErrNoRows {
		return nil // keep SaveProfile's previous no-op semantics for a missing id
	}
	if err != nil {
		return err
	}
	if stored == "" || secretbox.IsSealed(stored) {
		return nil
	}
	sealed, err := d.SealSecret(stored)
	if err != nil {
		return fmt.Errorf("encrypt api key for LLM profile %d: %w", id, err)
	}
	if sealed == stored {
		return nil
	}
	_, err = d.Exec(`UPDATE llm_profiles SET api_key=$2 WHERE id=$1`, id, sealed)
	return err
}
