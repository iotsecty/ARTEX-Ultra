package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/audit"
)

// M-01 MCP server trust lifecycle API.
//
// The trust state is deliberately not writable through POST /api/mcp: only the
// explicit approve/reject endpoints below can move a server out of pending.
// Every decision and every insecure enablement is a security audit event.

const (
	errMCPNotFoundAPI       = "mcp server not found"
	errMCPApproveNeedsTools = "tool discovery is required before approval (run refresh first)"
	errMCPInsecureConfirm   = "insecure=true requires explicit confirm_insecure=true"
)

// emitMCPAudit records an MCP trust decision. Approval, rejection, drift and
// insecure TLS are policy decisions, so they share the existing policy.decision
// event type and carry an action discriminator.
func (s *Server) emitMCPAudit(ctx context.Context, sync bool, action, actor string, m *db.MCPServer, sev audit.Severity, extra map[string]any) {
	r := s.auditFor()
	if r == nil || m == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "unknown"
	}
	attrs := map[string]any{
		"action":          action,
		"actor":           actor,
		"mcp_id":          m.ID,
		"mcp_name":        m.Name,
		"trust_level":     m.TrustLevel,
		"approval_status": m.ApprovalStatus,
		"insecure":        m.Insecure,
	}
	for k, v := range extra {
		attrs[k] = v
	}
	ev := &audit.Event{
		Agent:      "console",
		Type:       audit.TypePolicyVerdict,
		Severity:   sev,
		Attributes: attrs,
	}
	if sync {
		if err := r.EmitSync(ctx, ev); err != nil {
			log.Printf("[mcp] %s audit event for %s failed: %v", action, m.Name, err)
		}
		return
	}
	r.Emit(ctx, ev)
}

// POST /api/mcp/{id}/approve
func (s *Server) pgApproveMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad mcp id")
		return
	}
	m, err := pg.ApproveMCP(id, securityActor(r))
	switch {
	case errors.Is(err, db.ErrMCPNotFound):
		writeErr(w, 404, errMCPNotFoundAPI)
		return
	case errors.Is(err, db.ErrMCPToolManifestRequired):
		writeErr(w, 409, errMCPApproveNeedsTools)
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	s.emitMCPAudit(r.Context(), true, "mcp.approved", securityActor(r), m, audit.SeverityMedium,
		map[string]any{"approved_tool_hash": m.ApprovedToolHash})
	writeJSON(w, 200, m)
}

// POST /api/mcp/{id}/reject  {"note":"..."}
func (s *Server) pgRejectMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad mcp id")
		return
	}
	var body struct {
		Note   string `json:"note"`
		Reason string `json:"reason"`
	}
	_ = decode(r, &body) // an empty body is a valid rejection
	note := body.Note
	if strings.TrimSpace(note) == "" {
		note = body.Reason
	}
	m, err := pg.RejectMCP(id, securityActor(r), note)
	switch {
	case errors.Is(err, db.ErrMCPNotFound):
		writeErr(w, 404, errMCPNotFoundAPI)
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	s.emitMCPAudit(r.Context(), true, "mcp.rejected", securityActor(r), m, audit.SeverityMedium,
		map[string]any{"note": m.ApprovalNote})
	writeJSON(w, 200, m)
}

// GET /api/mcp/{id}/status — approval state plus tool-manifest drift detail.
func (s *Server) pgMCPStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad mcp id")
		return
	}
	m, err := pg.GetMCP(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		writeErr(w, 404, errMCPNotFoundAPI)
		return
	}
	tools, err := pg.MCPToolsDetailed(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":                 m.ID,
		"name":               m.Name,
		"enabled":            m.Enabled,
		"insecure":           m.Insecure,
		"source":             m.Source,
		"license":            m.License,
		"trust_level":        m.TrustLevel,
		"approval_status":    m.ApprovalStatus,
		"approved_by":        m.ApprovedBy,
		"approved_at":        m.ApprovedAt,
		"approval_note":      m.ApprovalNote,
		"tool_hash":          m.ToolHash,
		"approved_tool_hash": m.ApprovedToolHash,
		"tool_count":         len(tools),
		"drift":              m.ToolManifestDrift(),
		"runnable":           m.Runnable(),
	})
}
