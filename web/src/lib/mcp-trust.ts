// MCP 信任生命周期（M-01）的前端判定：权限、审批状态配色与工具哈希漂移。
// 权限划分与 server/rbac.go 一致：登记/刷新需要 security_operator 能力，审批/拒绝需要 approver 能力。

import type { Tone } from "@/lib/status";
import type { MCPServer } from "@/lib/types";

const MCP_WRITE_ROLES = new Set(["admin", "security_admin", "security_operator"]);
const MCP_APPROVE_ROLES = new Set(["admin", "security_admin", "approver"]);

export function canWriteMcp(role?: string | null): boolean {
  return role ? MCP_WRITE_ROLES.has(role) : false;
}

export function canApproveMcp(role?: string | null): boolean {
  return role ? MCP_APPROVE_ROLES.has(role) : false;
}

export function approvalTone(status?: string | null): Tone {
  switch (status) {
    case "approved":
      return "green";
    case "rejected":
      return "red";
    case "pending":
      return "amber";
    default:
      return "neutral";
  }
}

export function trustTone(level?: string | null): Tone {
  switch (level) {
    case "internal":
      return "blue";
    case "verified":
      return "green";
    case "community":
      return "amber";
    case "unverified":
      return "red";
    default:
      return "slate";
  }
}

// 后端未返回 approval_status 的旧数据按 pending 处理：审批通过前一律不可运行。
export function approvalOf(server: Pick<MCPServer, "approval_status">): string {
  return server.approval_status ?? "pending";
}

export function hasToolDrift(server: Pick<MCPServer, "tool_hash" | "approved_tool_hash">): boolean {
  const current = server.tool_hash?.trim() ?? "";
  const approved = server.approved_tool_hash?.trim() ?? "";
  return Boolean(current && approved && current !== approved);
}

export function isMcpRunnable(
  server: Pick<MCPServer, "approval_status" | "tool_hash" | "approved_tool_hash">,
): boolean {
  return approvalOf(server) === "approved" && !hasToolDrift(server);
}

// 哈希在界面只显示前缀，完整值放在 title 属性里。
export function shortHash(hash?: string | null, length = 12): string {
  const value = hash?.trim() ?? "";
  return value.length <= length ? value : `${value.slice(0, length)}…`;
}
