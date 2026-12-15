# 02 — Gap Analysis（差距分析）

- 对照：`Artex-Global-Security-Evolution-开发任务书-v1.1.md` C01–C06 与 §2.4（反诱捕 P0）。
- 图例：`existing` 已有且基本满足 / `partial` 有部分基础 / `missing` 无实现 / `unknown` 未能从代码确认。
- 每条结论附真实文件路径（基于提交 `06b36d7`）。

> **状态说明**：本文件是 Phase 0 的差距快照，表中的 `missing` / `partial` 只代表提交 `06b36d7` 时点。此后多项能力已交付（含 TAXII 拉取、MISP 导入、运行时风险护栏、行为审计、安全实验室、检测验证与签名发布），当前“已交付 / 已知限制”清单以 README 的 “What Ultra adds” 和根目录 CHANGELOG 为准；仍明确未交付的是厂商 SOC 连接器、多租户放开、联网的每任务沙箱与节点侧吊销（vendor SOC connectors、multi-tenant rollout、networked per-task sandboxing、node-side revocation）。

---

## 1. C01 — Security Intelligence Hub（情报中心）

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| 情报源登记（名称/URL/许可证/可信等级） | missing | `db/schema.sql` 无 source 类表 |
| STIX 2.1 导入 | partial | `security/intel/stix.go` 解析 bundle 并抽取 ipv4/ipv6/domain/url/file hash 五类 IOC；关系、观测等对象只隔离存证，不参与判定 |
| Sigma 解析/校验 | missing（产品内）；existing（仓库自带规则文件） | `detections/sigma/*.yml` 是给防守方的成品规则，产品不解析 Sigma |
| YARA / Suricata 适配 | missing | `detections/suricata/artex.rules` 同上，仅静态文件 |
| IOC 规范化/哈希去重/有效期 | missing | 无 `threat_indicators` 表 |
| 规则版本管理/回滚 | missing | 无 `rule_versions` 表；`intercept_rules` 无版本概念（仅 updated_at trigger） |
| 生命周期状态机（draft→approved→active…） | missing | `intercept_rules` 只有 `enabled` 布尔（`db/schema.sql:1033`） |
| 许可证检查 | missing | 无 license 字段与校验逻辑 |
| 审批发布（导入≠启用） | partial | `intercept` 有 ask 审批原语，但只针对工具调用，不针对规则发布 |
| 增量同步/同步审计 | missing | 无同步运行记录表 |

## 2. C02 — Local Security Runtime / Execution Guard

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| 工具调用前策略检查 | existing | `guard/guard.go:57 preToolUse`、`intercept/intercept.go:531 Match` |
| 最小权限（按任务授予/回收） | partial | 工具可按 agent 绑定启停（`agent/toolcatalog.go:108 ToolResolve`、DB `tools` 表）；无任务级权限回收 |
| 沙箱执行 | missing | Bash 直接宿主机执行（`agent/worker.go:453`、norma `tool/bash.go`）；无容器/VM 隔离层 |
| 网络出口控制（白名单阻断） | missing | `traffic/traffic.go` 只记录不阻断；无出站 ACL |
| 文件系统隔离（敏感目录限制） | missing | 无路径白/黑名单机制（仅有 `[内置]` deny 规则拦删除类命令，`db/db.go:349`） |
| 凭据保护（托管/短期凭据/脱敏） | partial | bcrypt 口令（`server/auth.go`）；但 LLM/MCP 凭据明文入库（`db/config.go:83`）；流量明文记录（`traffic/traffic.go` 头部注释） |
| 依赖审查（来源/哈希/许可证/漏洞） | missing | 无运行时依赖检查；Dockerfile 预装第三方工具链 |
| 高风险审批 | existing | `intercept` ask 动作 + `/api/intercept/pending/{id}/decide`（`intercept/intercept.go:613`） |
| 不可信内容标记（结果视为数据） | partial | 仅 LLM judge 提示词声明（`intercept/prompt.go:75`）与通知渲染转义（`notify/html.go:126`）；工具结果无包裹 |
| Kill Switch（停止任务/撤销凭据/隔离节点） | partial | 任务级 Pause/Cancel 已有（`server/engine.go:192`）；无凭据撤销与节点隔离 |
| 风险分级 + 处置矩阵 | missing | 无 risk_level/confidence 数据结构 |
| fail-closed 降级 | partial | LLM judge 有 `llm_judge_fail_action`（`intercept/intercept.go:324`）；无策略包签名校验与离线降级 |

## 3. C03 — Behavior Monitor & Audit

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| 统一事件 Schema（OTel 兼容） | missing | 各表分散（`activity`、`conversation_activities`、`llm_usage`、`tool_usage`） |
| trace_id / span_id 关联 | missing | 无 trace 概念；`intercept_pending.task_id` 是字符串任务 id，非 OTel trace |
| UTC 时间 | existing | schema 全量 `TIMESTAMPTZ ... DEFAULT now()` |
| 敏感字段脱敏/哈希化 | partial | `config.Redact`（仅 DSN）、`notify/mask.go`；流量明文（`traffic/`） |
| 追加写入/防篡改校验 | missing | 无哈希链；`audit_logs` 表不存在 |
| 事件关联/时间线/导出/保留策略 | partial | `server_logs`、`activity` 可查询；无导出与保留策略 |
| 采集失败可观测 | unknown | 未见显式的采集失败告警路径 |

## 4. C04 — Honeypot & Adversarial Safety Lab

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| 隔离实验室生命周期 | missing | 无 lab 表与运行器 |
| 版本化测试场景 | missing | 无 `lab_scenarios` |
| ArtexPot 概念映射用例 | missing | 未接触外部仓库（待许可证核实） |
| Beelzebub 日志导入适配 | missing | 无 |
| 无害 canary / 合成事件 | missing | 无 |

## 5. C05 — Detection Validation Engine

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| 授权测试计划（范围/窗口/停止条件） | missing | 无 `validation_plans` 表 |
| 无害测试事件生成 | missing | 无 |
| Syslog / 文件 / HTTP 连接器 | missing | `notify/` 是出站通知，非告警采集 |
| 结果采集与 ATT&CK 映射 | missing | `detections/attack/artex_navigator_layer.json` 是静态 ATT&CK 图层文件，非运行映射 |
| 覆盖率/误报/漏报/延迟指标 | missing | 无计算逻辑 |
| 复测与报告 | missing | `finding_retests` 表（`db/schema.sql:1112`）是漏洞复测，语义不同 |

## 6. C06 — Security Evolution Engine

| 能力 | 状态 | 证据 / 说明 |
|---|---|---|
| Findings 聚类/去重 | missing | `findings` 表无聚类字段 |
| 严重性/可信度/影响评估 | partial | `findings` 有 severity；无 confidence/复现条件结构化 |
| Upgrade Proposal 工作流 | missing | 无 `upgrade_proposals` 表 |
| 审批工作流（含双人审批） | partial | 单管理员 approve 原语存在于 intercept；无角色与双人规则 |
| 签名发布包/节点校验/回滚 | missing | `selfupdate/` 是二进制自更新，无策略包签名机制 |
| 版本差异报告 | missing | 无 |

## 7. §2.4 — 反诱捕与欺骗环境防护（P0）

| 检测维度 | 状态 | 证据 / 说明 |
|---|---|---|
| 目标身份一致性（域名/证书/DNS/资产比对） | missing | 无；`enrich/enrich.go:96` 甚至 `InsecureSkipVerify: true` |
| 服务行为一致性 | missing | 无协议指纹/基线比对 |
| 内容可信度（Agent 定向指令识别） | partial | 仅 judge 提示词层面的声明性防护（`intercept/prompt.go:75`），无检测器 |
| 资源与供应链可信度 | missing | 无仓库/依赖可信度评估 |
| 工具权限一致性（MCP 声明 vs 实际） | missing | MCP 注册无审批（`db/schema.sql:833 mcp_servers`）；客户端可显式跳过 TLS 验证（`insecure`，默认 `false`；`mcphttp/client.go:105`） |
| 交互异常性（突然索要环境信息/凭据） | missing | 无行为序列分析 |
| 情报关联（已知蜜罐/投毒包匹配） | missing | 依赖 C01，全部缺失 |
| 任务语义一致性 | partial | `task_constraints` 表 + planner/worker 约束注入（`agent/constraints.go`、`db/schema.sql:287`）提供了"任务边界"的声明通道，可复用 |
| 风险结论结构（risk_level/confidence/signals/evidence_refs/recommended_action/policy_version） | missing | 无对应数据结构 |
| 只读侦察模式 | missing | 无模式概念；worker 默认全能 |
| 诱捕触发暂停 | partial | 通用 ask 审批可人工兜底；无自动触发 |
| 凭据隔离（目标不可读宿主机环境） | missing | Bash 继承进程环境（含 `ANTHROPIC_API_KEY` 等，`agent/worker.go:453` 只追加代理变量，无 env 清洗） |
| 网络隔离（默认拒绝未授权目标） | missing | 记录代理不阻断 |
| 工作区隔离（独立临时目录/最小权限容器） | missing | 共享 workDir；无 per-task 容器 |
| 证据保全 | partial | `traffic/` 明文全量记录是最接近的证据机制；无摘要/哈希登记 |
| 人工复核与例外有效期 | partial | intercept decide 无有效期与范围 |
| 安全降级（检测失效 fail-closed） | partial | 见 C02 fail-closed 行 |

## 8. 权限与审批模型（任务书 §8）

| 能力 | 状态 | 说明 |
|---|---|---|
| RBAC 多角色（SecurityAdmin 等 7 角色） | missing | 单管理员 + 会话认证（`server/auth.go`） |
| 双人审批 | missing | 无 |
| 紧急停止独立权限 | partial | Pause/Cancel 存在但与普通任务权限同源 |

## 9. 可观测性与可靠性（任务书 §9）

| 能力 | 状态 | 说明 |
|---|---|---|
| 结构化日志/指标/分布式追踪 | partial | `server_logs` 表 + stdout log；无 metrics/OTel exporter |
| 任务状态机（queued…cancelled） | existing | `tasks` 表状态字段（`db/schema.sql:505`） |
| 超时/重试/幂等键/取消 | partial | 引擎有重试与取消（`server/engine.go`、`agent/cancelcause.go`）；幂等键未见 |
| 策略包签名校验失败拒绝加载 | missing | 无策略包 |
| 断网降级（最后有效策略 + 高风险 fail-closed） | missing | 无策略分发概念 |
| 租户隔离 | missing | 无 tenant 模型 |

---

## 10. 差距矩阵（一页版）

| 任务书模块 | existing | partial | missing | unknown |
|---|---|---|---|---|
| C01 情报中心 | 0 | 1 | 9 | 0 |
| C02 运行时防护 | 2 | 4 | 6 | 0 |
| C03 行为审计 | 1 | 3 | 3 | 1 |
| C04 实验室 | 0 | 0 | 5 | 0 |
| C05 检测验证 | 0 | 0 | 6 | 0 |
| C06 持续改进 | 0 | 2 | 4 | 0 |
| §2.4 反诱捕 | 0 | 4 | 13 | 0 |

## 11. 可复用锚点（Phase 1+ 优先复用）

1. **PDP 挂点**：`guard.preToolUse` + `intercept.Match` 是唯一工具调用收敛点，反诱捕风险评估应作为一个新 Decision 来源插入，而非另建钩子。
2. **审批原语**：`intercept_pending` + decide endpoint + 超时策略，可直接承载"High 风险暂停待审"。
3. **任务边界声明**：`task_constraints` + 约束注入机制，可扩展承载"只读初始接触模式"等模式标记。
4. **流量证据**：`traffic/` 的记录代理可作 evidence_refs 的来源，但需补摘要/哈希与脱敏。
5. **LLM judge**：`intercept.Reviewer` 接口（`intercept/intercept.go:137`）是现成的"模型辅助判定"扩展点，内容可信度检测可作为其一个判定维度，但不可作为唯一判定（任务书 §2.4.2 禁止单一信号）。
6. **工具目录 DB 化**：`tools` 表 + `ToolResolve` 提供了按 agent 收敛工具面的现成通道，可扩展为任务级工具收敛（只读模式的技术实现）。
