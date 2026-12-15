package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// MCP server trust lifecycle (M-01).
//
// A server is only runnable after a security_operator approved it AND the tool
// manifest it exposes still matches the manifest captured at approval time.
// Registration and any key configuration change reset the row to pending, so a
// modified server can never keep running on an old approval.

const (
	MCPTrustUnverified = "unverified"
	MCPTrustCommunity  = "community"
	MCPTrustVerified   = "verified"
	MCPTrustInternal   = "internal"
)

const (
	MCPApprovalPending  = "pending"
	MCPApprovalApproved = "approved"
	MCPApprovalRejected = "rejected"
)

var (
	// ErrMCPNotFound means the server id does not exist.
	ErrMCPNotFound = errors.New("mcp server not found")
	// ErrMCPToolManifestRequired is returned when approval is attempted before a
	// successful tool discovery established the baseline manifest.
	ErrMCPToolManifestRequired = errors.New("mcp tool discovery is required before approval")
	// ErrMCPInsecureConfirmationRequired blocks a silent false→true insecure
	// transition; the caller must pass InsecureAck explicitly.
	ErrMCPInsecureConfirmationRequired = errors.New("insecure mcp transport requires explicit confirmation")
)

func ValidMCPTrustLevel(v string) bool {
	switch v {
	case MCPTrustUnverified, MCPTrustCommunity, MCPTrustVerified, MCPTrustInternal:
		return true
	}
	return false
}

func ValidMCPApprovalStatus(v string) bool {
	switch v {
	case MCPApprovalPending, MCPApprovalApproved, MCPApprovalRejected:
		return true
	}
	return false
}

// MCPToolManifestHash hashes the discovered tool manifest. Sorting makes the
// hash independent of discovery order; names and descriptions are both covered
// so a description swap is drift, not just a list change.
func MCPToolManifestHash(tools []MCPTool) string {
	entries := make([]string, 0, len(tools))
	for _, t := range tools {
		entries = append(entries, strings.TrimSpace(t.Name)+"\x00"+strings.TrimSpace(t.Description))
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:])
}

// Runnable reports whether the server may be exposed to agents. It is the single
// gate used by agent assembly and by built-in MCP consumers (ScopeSentry sync).
func (m *MCPServer) Runnable() bool {
	if m == nil || !m.Enabled || m.ApprovalStatus != MCPApprovalApproved {
		return false
	}
	// No approved manifest baseline means nobody reviewed this server's tools
	// (legacy row or approval race). Fail closed until discovery records one.
	if m.ApprovedToolHash == "" {
		return false
	}
	// Defence in depth: an approved row whose manifest changed without going
	// through SaveMCPTools must still not run.
	return !m.ToolManifestDrift()
}

// ToolManifestDrift reports whether the latest discovery differs from the
// manifest approved by the operator. A discovered manifest with no approval
// baseline counts as drift: there is nothing to prove it was reviewed.
func (m *MCPServer) ToolManifestDrift() bool {
	if m == nil {
		return false
	}
	if m.ApprovedToolHash == "" {
		return m.ToolHash != ""
	}
	return m.ToolHash != m.ApprovedToolHash
}

const mcpServerCols = `id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure,
	source,license,trust_level,approval_status,COALESCE(approved_by,''),approved_at,
	COALESCE(tool_hash,''),COALESCE(approved_tool_hash,''),COALESCE(approval_note,'')`

func scanMCPServer(scanner interface{ Scan(...any) error }) (*MCPServer, error) {
	var m MCPServer
	var args, env []byte
	var approvedAt sql.NullTime
	if err := scanner.Scan(
		&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure,
		&m.Source, &m.License, &m.TrustLevel, &m.ApprovalStatus, &m.ApprovedBy, &approvedAt,
		&m.ToolHash, &m.ApprovedToolHash, &m.ApprovalNote,
	); err != nil {
		return nil, err
	}
	m.Args, m.Env = json.RawMessage(args), json.RawMessage(env)
	if approvedAt.Valid {
		t := approvedAt.Time
		m.ApprovedAt = &t
	}
	if m.TrustLevel == "" {
		m.TrustLevel = MCPTrustUnverified
	}
	if m.ApprovalStatus == "" {
		m.ApprovalStatus = MCPApprovalPending
	}
	return &m, nil
}

// GetMCP returns one server or (nil, nil) when it does not exist.
func (d *DB) GetMCP(id int64) (*MCPServer, error) {
	m, err := scanMCPServer(d.QueryRow(`SELECT `+mcpServerCols+` FROM mcp_servers WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Tools, _ = d.MCPToolNames(m.ID)
	return m, nil
}

// ApproveMCP records an operator decision and captures the currently discovered
// tool manifest as the approval baseline. Approval without a discovered manifest
// is refused: otherwise a server could be approved before anyone reviewed its
// tools and silently gain them later.
func (d *DB) ApproveMCP(id int64, actor string) (*MCPServer, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, errors.New("approver identity is required")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var status, toolHash string
	err = tx.QueryRow(`SELECT approval_status, tool_hash FROM mcp_servers WHERE id=$1 FOR UPDATE`, id).
		Scan(&status, &toolHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPNotFound
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(toolHash) == "" {
		return nil, ErrMCPToolManifestRequired
	}
	if _, err := tx.Exec(`UPDATE mcp_servers
SET approval_status=$1, approved_by=$2, approved_at=now(),
    approved_tool_hash=$3, approval_note=''
WHERE id=$4`, MCPApprovalApproved, actor, toolHash, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetMCP(id)
}

// RejectMCP records a rejection with an optional note. A rejected server stays
// blocked until an operator approves it again.
func (d *DB) RejectMCP(id int64, actor, note string) (*MCPServer, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, errors.New("approver identity is required")
	}
	note = strings.TrimSpace(note)
	if len(note) > 512 {
		note = note[:512]
	}
	res, err := d.Exec(`UPDATE mcp_servers
SET approval_status=$1, approved_by=$2, approved_at=now(), approval_note=$3
WHERE id=$4`, MCPApprovalRejected, actor, note, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrMCPNotFound
	}
	return d.GetMCP(id)
}

// MCPToolManifestResult reports what a discovery did to the trust state.
type MCPToolManifestResult struct {
	Hash    string `json:"tool_hash"`
	Drifted bool   `json:"drifted"`
}

// SaveMCPTools replaces the cached tool list and updates the trust state:
//   - an approved server whose manifest changed is reset to pending (drift);
//   - a legacy approved row with no baseline adopts the first discovered
//     manifest as its baseline (explicit migration path only);
//   - pending/rejected servers just record the current hash for review.
func (d *DB) SaveMCPTools(serverID int64, tools []MCPTool) (MCPToolManifestResult, error) {
	hash := MCPToolManifestHash(tools)
	res := MCPToolManifestResult{Hash: hash}

	tx, err := d.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	var status, approvedHash string
	err = tx.QueryRow(`SELECT approval_status, approved_tool_hash FROM mcp_servers WHERE id=$1 FOR UPDATE`, serverID).
		Scan(&status, &approvedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return res, ErrMCPNotFound
	}
	if err != nil {
		return res, err
	}

	if _, err := tx.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1`, serverID); err != nil {
		return res, err
	}
	for _, t := range tools {
		if _, err := tx.Exec(`INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES ($1,$2,$3)
ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description`,
			serverID, t.Name, t.Description); err != nil {
			return res, err
		}
	}

	switch {
	case status == MCPApprovalApproved && approvedHash == "":
		// Legacy migration baseline: the row was grandfathered without a manifest.
		if _, err := tx.Exec(`UPDATE mcp_servers
SET tool_hash=$1, approved_tool_hash=$1, approval_note=''
WHERE id=$2`, hash, serverID); err != nil {
			return res, err
		}
	case status == MCPApprovalApproved && approvedHash != hash:
		res.Drifted = true
		if _, err := tx.Exec(`UPDATE mcp_servers
SET tool_hash=$1, approval_status=$2, approved_by=NULL, approved_at=NULL,
    approval_note='tool manifest changed; re-approval required'
WHERE id=$3`, hash, MCPApprovalPending, serverID); err != nil {
			return res, err
		}
	default:
		if _, err := tx.Exec(`UPDATE mcp_servers SET tool_hash=$1 WHERE id=$2`, hash, serverID); err != nil {
			return res, err
		}
	}
	return res, tx.Commit()
}

// normalizeMCPTrustFields applies safe defaults and rejects unknown trust levels.
func normalizeMCPTrustFields(m *MCPServer) error {
	m.Name = strings.TrimSpace(m.Name)
	m.Transport = strings.TrimSpace(m.Transport)
	m.Command = strings.TrimSpace(m.Command)
	m.URL = strings.TrimSpace(m.URL)
	m.Source = strings.TrimSpace(m.Source)
	m.License = strings.TrimSpace(m.License)
	m.TrustLevel = strings.TrimSpace(m.TrustLevel)
	if m.Source == "" {
		m.Source = "user"
	}
	if m.TrustLevel == "" {
		m.TrustLevel = MCPTrustUnverified
	}
	if !ValidMCPTrustLevel(m.TrustLevel) {
		return fmt.Errorf("unknown trust_level %q", m.TrustLevel)
	}
	switch m.Transport {
	case "stdio", "http", "sse":
	default:
		return fmt.Errorf("unknown mcp transport %q", m.Transport)
	}
	return nil
}

// mcpKeyConfigChanged reports whether next changes anything that can change the
// behaviour or reachability of the server. Metadata (source/license) does not
// invalidate an approval.
func (d *DB) mcpKeyConfigChanged(old, next *MCPServer) bool {
	if old == nil {
		return true
	}
	if strings.TrimSpace(old.Name) != next.Name ||
		strings.TrimSpace(old.Transport) != next.Transport ||
		strings.TrimSpace(old.Command) != next.Command ||
		strings.TrimSpace(old.URL) != next.URL ||
		old.Insecure != next.Insecure ||
		old.TrustLevel != next.TrustLevel {
		return true
	}
	if !mcpJSONEqual(old.Args, next.Args) {
		return true
	}
	return !d.mcpEnvEqual(old.Env, next.Env)
}

// mcpEnvEqual compares env/header maps. C-01 stores credentials sealed at rest,
// so an incoming plaintext value is compared against its opened form rather than
// its ciphertext; a blind byte compare would reset approval on every save.
func (d *DB) mcpEnvEqual(a, b json.RawMessage) bool {
	if mcpJSONEqual(a, b) {
		return true
	}
	ma, okA := d.openMCPEnv(a)
	mb, okB := d.openMCPEnv(b)
	if !okA || !okB {
		return false
	}
	if len(ma) != len(mb) {
		return false
	}
	for k, va := range ma {
		if vb, ok := mb[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// openMCPEnv decodes env/headers and opens any sealed values. A nil secret box
// passes plaintext through, matching the rest of the credential path.
func (d *DB) openMCPEnv(raw json.RawMessage) (map[string]string, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return map[string]string{}, true
	}
	if plain, err := d.OpenSecret(text); err == nil && plain != text {
		text = plain
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return nil, false
	}
	for k, v := range m {
		if plain, err := d.OpenSecret(v); err == nil {
			m[k] = plain
		}
	}
	return m, true
}

func mcpJSONEqual(a, b json.RawMessage) bool {
	return canonicalMCPJSON(a) == canonicalMCPJSON(b)
}

func canonicalMCPJSON(raw json.RawMessage) string {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return text
	}
	out, err := json.Marshal(v)
	if err != nil {
		return text
	}
	return string(out)
}
