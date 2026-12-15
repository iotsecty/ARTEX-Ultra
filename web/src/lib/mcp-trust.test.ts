import { describe, expect, it } from "vitest";

import {
  approvalOf,
  approvalTone,
  canApproveMcp,
  canWriteMcp,
  hasToolDrift,
  isMcpRunnable,
  shortHash,
  trustTone,
} from "./mcp-trust";

describe("MCP role capabilities", () => {
  it("lets security operators register, update and refresh servers", () => {
    for (const role of ["admin", "security_admin", "security_operator"]) {
      expect(canWriteMcp(role), role).toBe(true);
    }
    for (const role of ["approver", "operator", "auditor", "viewer", "unknown"]) {
      expect(canWriteMcp(role), role).toBe(false);
    }
    expect(canWriteMcp(null)).toBe(false);
    expect(canWriteMcp(undefined)).toBe(false);
  });

  it("lets only approvers, security admins and admins decide approvals", () => {
    for (const role of ["admin", "security_admin", "approver"]) {
      expect(canApproveMcp(role), role).toBe(true);
    }
    for (const role of ["security_operator", "operator", "auditor", "viewer"]) {
      expect(canApproveMcp(role), role).toBe(false);
    }
    expect(canApproveMcp(null)).toBe(false);
    expect(canApproveMcp(undefined)).toBe(false);
  });
});

describe("MCP approval state", () => {
  it("treats a missing approval_status as pending", () => {
    expect(approvalOf({})).toBe("pending");
    expect(approvalOf({ approval_status: "approved" })).toBe("approved");
    expect(approvalOf({ approval_status: "rejected" })).toBe("rejected");
  });

  it("flags a tool hash mismatch as drift", () => {
    expect(hasToolDrift({ tool_hash: "aaa", approved_tool_hash: "bbb" })).toBe(true);
    expect(hasToolDrift({ tool_hash: "aaa", approved_tool_hash: "aaa" })).toBe(false);
    // 首次登记尚未审批时只有当前哈希，不能算作漂移。
    expect(hasToolDrift({ tool_hash: "aaa", approved_tool_hash: "" })).toBe(false);
    expect(hasToolDrift({})).toBe(false);
  });

  it("is runnable only after approval without hash drift", () => {
    expect(isMcpRunnable({ approval_status: "approved", tool_hash: "aaa", approved_tool_hash: "aaa" })).toBe(true);
    expect(isMcpRunnable({ approval_status: "approved", tool_hash: "aaa", approved_tool_hash: "bbb" })).toBe(false);
    expect(isMcpRunnable({ approval_status: "pending", tool_hash: "aaa", approved_tool_hash: "aaa" })).toBe(false);
    expect(isMcpRunnable({ approval_status: "rejected" })).toBe(false);
  });
});

describe("MCP hash formatting", () => {
  it("keeps short hashes intact", () => {
    expect(shortHash("abcd1234")).toBe("abcd1234");
    expect(shortHash("")).toBe("");
    expect(shortHash(undefined)).toBe("");
  });

  it("shows only a prefix for long hashes", () => {
    expect(shortHash("abcdefghijklmnop", 4)).toBe("abcd…");
    expect(shortHash("abcdefghijklmnop")).toBe("abcdefghijkl…");
  });
});

describe("MCP tones", () => {
  it("maps approval status to the shared tone palette", () => {
    expect(approvalTone("pending")).toBe("amber");
    expect(approvalTone("approved")).toBe("green");
    expect(approvalTone("rejected")).toBe("red");
    expect(approvalTone("unknown")).toBe("neutral");
  });

  it("maps trust levels from least to most trusted", () => {
    expect(trustTone("unverified")).toBe("red");
    expect(trustTone("community")).toBe("amber");
    expect(trustTone("verified")).toBe("green");
    expect(trustTone("internal")).toBe("blue");
    expect(trustTone(undefined)).toBe("slate");
  });
});
