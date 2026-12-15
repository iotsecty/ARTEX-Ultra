"use client";

import { AlertTriangleIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { getDateLocale } from "@/i18n/datetime";
import { approvalOf, approvalTone, hasToolDrift, isMcpRunnable, shortHash, trustTone } from "@/lib/mcp-trust";
import { toneClasses } from "@/lib/status";
import type { MCPServer, MCPStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type Translator = ReturnType<typeof useTranslations>;

const APPROVAL_KEYS: Record<string, string> = {
  pending: "approvalPending",
  approved: "approvalApproved",
  rejected: "approvalRejected",
};

const TRUST_KEYS: Record<string, string> = {
  unverified: "trustUnverified",
  community: "trustCommunity",
  verified: "trustVerified",
  internal: "trustInternal",
};

function fmtTime(value?: string | null): string {
  if (!value) return "—";
  return new Date(value).toLocaleString(getDateLocale(), {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function labelOf(t: Translator, keys: Record<string, string>, value: string): string {
  const key = keys[value];
  return key && t.has(key) ? t(key) : value;
}

export function MCPApprovalBadge({ status }: { status?: string | null }) {
  const t = useTranslations("mcpPage");
  const value = status ?? "pending";
  return (
    <Badge variant="outline" className={cn(toneClasses[approvalTone(value)])}>
      {labelOf(t, APPROVAL_KEYS, value)}
    </Badge>
  );
}

export function MCPTrustBadge({ level }: { level?: string | null }) {
  const t = useTranslations("mcpPage");
  if (!level) return null;
  return (
    <Badge variant="outline" className={cn(toneClasses[trustTone(level)])}>
      {labelOf(t, TRUST_KEYS, level)}
    </Badge>
  );
}

/**
 * 信任生命周期摘要：审批状态提示 + 来源/许可证/信任等级/审批人/工具哈希。
 * 卡片与编辑面板共用；传入 status（详情接口）时以其为准。
 */
export function MCPTrustSummary({ server, status }: { server: MCPServer; status?: MCPStatus | null }) {
  const t = useTranslations("mcpPage");
  const approval = status?.approval_status ?? approvalOf(server);
  const drift = status ? status.drift : hasToolDrift(server);
  const runnable = status ? status.runnable : isMcpRunnable(server);
  const toolHash = status?.tool_hash ?? server.tool_hash;
  const approvedHash = status?.approved_tool_hash ?? server.approved_tool_hash;
  const source = server.source?.trim();
  const license = server.license?.trim();
  const approvedBy = server.approved_by?.trim();
  let approvedByText = approvedBy ? server.approved_by : "—";
  if (!approvedBy && approval === "pending") approvedByText = t("notReviewed");

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {approval === "pending" ? (
        <Alert>
          <AlertTriangleIcon />
          <AlertDescription>{t("pendingNotice")}</AlertDescription>
        </Alert>
      ) : null}
      {approval === "rejected" ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertDescription>{t("rejectedNotice")}</AlertDescription>
        </Alert>
      ) : null}
      {approval !== "pending" && drift ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertDescription>{t("driftNotice")}</AlertDescription>
        </Alert>
      ) : null}
      {server.insecure ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertDescription>{t("insecureRisk")}</AlertDescription>
        </Alert>
      ) : null}

      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs">
        <dt className="text-muted-foreground">{t("sourceLabel")}</dt>
        <dd className="min-w-0 break-words">{source ? source : "—"}</dd>
        <dt className="text-muted-foreground">{t("licenseLabel")}</dt>
        <dd className="min-w-0 break-words">{license ? license : "—"}</dd>
        <dt className="text-muted-foreground">{t("trustLabel")}</dt>
        <dd>{server.trust_level ? labelOf(t, TRUST_KEYS, server.trust_level) : "—"}</dd>
        <dt className="text-muted-foreground">{t("approvedByLabel")}</dt>
        <dd className="min-w-0 break-words">{approvedByText}</dd>
        <dt className="text-muted-foreground">{t("approvedAtLabel")}</dt>
        <dd>{fmtTime(server.approved_at)}</dd>
        {server.approval_note ? (
          <>
            <dt className="text-muted-foreground">{t("approvalNoteLabel")}</dt>
            <dd className="min-w-0 break-words">{server.approval_note}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">{t("toolHashLabel")}</dt>
        <dd className="min-w-0 break-all">
          {toolHash ? (
            <code className="font-mono" title={toolHash}>
              {shortHash(toolHash)}
            </code>
          ) : (
            t("hashMissing")
          )}
        </dd>
        {drift ? (
          <>
            <dt className="text-muted-foreground">{t("approvedHashLabel")}</dt>
            <dd className="min-w-0 break-all">
              <code className="font-mono" title={approvedHash}>
                {shortHash(approvedHash)}
              </code>
            </dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">{t("runnableLabel")}</dt>
        <dd className={runnable ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}>
          {t(runnable ? "runnableYes" : "runnableNo")}
        </dd>
      </dl>
    </div>
  );
}
