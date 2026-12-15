import "@testing-library/jest-dom/vitest";

import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, it } from "vitest";

import type { MCPServer, MCPStatus } from "@/lib/types";

import messages from "../../messages/en.json";
import { MCPTrustSummary } from "./mcp-trust-summary";

// vitest 未开启 globals，Testing Library 不会自动清理；不清理会让上一个用例的 DOM 残留。
afterEach(cleanup);

const baseServer: MCPServer = {
  id: 1,
  name: "filesystem",
  transport: "stdio",
  command: "npx",
  args: ["-y", "@modelcontextprotocol/server-filesystem", "/data"],
  env: {},
  enabled: true,
  source: "npm:@modelcontextprotocol/server-filesystem",
  license: "MIT",
  trust_level: "community",
};

function renderSummary(server: MCPServer, status?: MCPStatus) {
  return render(
    <NextIntlClientProvider locale="en" messages={messages}>
      <MCPTrustSummary server={server} status={status} />
    </NextIntlClientProvider>,
  );
}

describe("MCPTrustSummary", () => {
  it("calls out that a pending server cannot run", () => {
    renderSummary({ ...baseServer, approval_status: "pending" });

    expect(screen.getByText(messages.mcpPage.pendingNotice)).toBeInTheDocument();
    expect(screen.getByText(messages.mcpPage.runnableLabel)).toBeInTheDocument();
    expect(screen.getByText(messages.mcpPage.runnableNo)).toBeInTheDocument();
    expect(screen.getByText(messages.mcpPage.notReviewed)).toBeInTheDocument();
  });

  it("shows source, license, approver and the tool hash drift", () => {
    const currentHash = "9f2c4a7d1e8b5c60a3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234";
    const approvedHash = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";
    renderSummary({
      ...baseServer,
      approval_status: "approved",
      trust_level: "verified",
      approved_by: "ARTEX",
      approved_at: "2026-08-18T10:24:00Z",
      tool_hash: currentHash,
      approved_tool_hash: approvedHash,
    });

    expect(screen.getByText(messages.mcpPage.driftNotice)).toBeInTheDocument();
    expect(screen.getByText("ARTEX")).toBeInTheDocument();
    expect(screen.getByText("MIT")).toBeInTheDocument();
    expect(screen.getByText("npm:@modelcontextprotocol/server-filesystem")).toBeInTheDocument();
    expect(screen.getByTitle(currentHash)).toBeInTheDocument();
    expect(screen.getByTitle(approvedHash)).toBeInTheDocument();
    // 同时确认漂移状态的服务器不会被标为可运行。
    expect(screen.getByText(messages.mcpPage.runnableNo)).toBeInTheDocument();
  });

  it("prefers the status endpoint over the list snapshot", () => {
    renderSummary(
      {
        ...baseServer,
        approval_status: "approved",
        tool_hash: "aaa",
        approved_tool_hash: "bbb",
      },
      {
        approval_status: "approved",
        tool_hash: "ccc",
        approved_tool_hash: "ccc",
        drift: false,
        runnable: true,
        tool_count: 3,
      },
    );

    expect(screen.queryByText(messages.mcpPage.driftNotice)).toBeNull();
    expect(screen.getByText(messages.mcpPage.runnableYes)).toBeInTheDocument();
    expect(screen.getByTitle("ccc")).toBeInTheDocument();
  });

  it("warns about disabled TLS verification", () => {
    renderSummary({ ...baseServer, approval_status: "approved", insecure: true });

    expect(screen.getByText(messages.mcpPage.insecureRisk)).toBeInTheDocument();
  });

  it("explains why a rejected server cannot run", () => {
    renderSummary({ ...baseServer, approval_status: "rejected" });

    expect(screen.getByText(messages.mcpPage.rejectedNotice)).toBeInTheDocument();
    expect(screen.getByText(messages.mcpPage.runnableNo)).toBeInTheDocument();
  });
});
