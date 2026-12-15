# Phase 1 — C01 Intelligence Hub（实现记录）

## 实现摘要

完成 C01 的最小垂直切片：**登记源 → 隔离导入 → 规范化校验 → 版本 → 审批 → 启用 → 回滚**，外加 IOC 规范化与去重导入。

## 文件变更清单

| 文件 | 内容 |
|---|---|
| `security/intel/sigma.go` | Sigma YAML 解析与校验（唯一处理不可信内容的边界） |
| `security/intel/sigma_test.go` | 解析器单元测试（合法/缺字段/空选择器/超大输入） |
| `security/intel/stix.go` | STIX 2.1 bundle 解析与 IOC 抽取（对象级校验） |
| `security/intel/stix_test.go` | STIX 解析单元测试（IOC 抽取/对象拒绝/超大输入） |
| `db/security_intel.go` | 源、同步运行、隔离区、规则、版本、状态机、IOC 的存储层 |
| `db/security_intel_test.go` | 存储层集成测试（PG） |
| `db/schema.sql` | 新增第 N 章 `sec_*` 表（幂等 DDL） |
| `server/security_intel.go` | 16 个 REST handler |
| `server/security_intel_test.go` | HTTP 端到端测试（真实路由 + JWT） |
| `server/server.go` | 路由注册（`/api/v1/security/*`） |
| `web/src/app/(main)/system/threat-intel/page.tsx` | 情报中心页面（源/导入/规则/IOC 四个页签） |
| `web/src/lib/types.ts`、`web/src/lib/api.ts` | 前端类型与客户端方法 |
| `web/src/navigation/sidebar/sidebar-items.ts` | 侧栏"情报中心"入口 |
| `web/messages/{en,ko,zh,es,ja}.json` | 五语文案（`nav.item.threat-intel` + `threatIntel.*`） |

## 测试命令与结果

```
$ go build ./...                                  # ok
$ go vet ./security/... ./db ./server             # ok
$ go test ./security/intel -count=1               # ok
$ ARTEX_PG_DSN=... go test ./db -run 'TestSecurity|TestSigmaImport|TestRuleState|TestIndicator'
ok  github.com/Autumn-27/artex/db
$ ARTEX_PG_DSN=... go test ./server -run TestSecurityIntelAPI
ok  github.com/Autumn-27/artex/server
$ cd web && npx tsc --noEmit                      # ok
$ cd web && npm run check:i18n                    # 全部 locale 键集合一致
$ cd web && npm run build:static                  # 生成 /system/threat-intel
```

> 注：本机容器化 PostgreSQL 中途停止，为完成验证临时从源码编译并启动了一个本地 PostgreSQL 16（`/tmp/pg16`，5433 端口，仅测试用）。DB/HTTP 集成测试在其上全部通过。`go test ./server` 全量运行时仍会偶发 `TempDir RemoveAll cleanup: directory not empty` 失败——已在未改动的 `task-cq2grstw` 工作树复现同类失败（3 次中 2 次），确认是既有测试竞态，与本次改动无关。

## 已知限制

> 以下为 Phase 1 完成时点的限制记录；“规则发布包签名”“运行时消费规则”等后续阶段已交付，当前“已交付 / 已知限制”清单以 README 与根目录 CHANGELOG 为准。

1. **拉取范围**：`/sources/{id}/sync` 既接受操作者提供的文档批次，也能主动拉取 `http`、`taxii`、`file`、`misp` 源；`git` 源仍只接受上传，不做仓库克隆。TAXII 需要填 collection 的 `objects` 端点（可用 `POST /api/v1/security/taxii/discover` 从 `api_roots` → `collections` 自动取得），按 `more`/`next` 分页；每次成功/部分成功后把本次 run 的开始时间写为 `cursor_at`，下一次作为 `added_after`，因此常规同步只拉增量（空页=成功、导入 0）。MISP 走 `attributes/restSearch` 分页导出，`timestamp` 用同一游标；API key 只写不读，接口仅返回 `auth_token_set`。任务书"不得自动执行导入仓库中的脚本"仍然成立：拉回来的内容只进隔离区，不会被执行。
2. **规则格式**：Sigma、YARA、Suricata 的解析与隔离导入已支持（`security/intel/yara.go`、
   `security/intel/suricata.go`）。YARA/Suricata 仅作为规则资产登记，**没有执行引擎**；
   STIX 中的 `indicator` 只抽取
   ipv4/ipv6/domain/url/file hash 五类 IOC；关系、观测等对象仅隔离存证，不参与判定。
3. **无签名发布包**：规则发布包签名与节点分发属 Phase 5。
4. **无租户 UI**：`tenant_id` 已在 schema 预留，接口固定单租户。
5. **规则未接入运行时**：`active` 规则目前只是登记状态，尚未被 `guard/intercept` 消费（Phase 2 联动）。

## 安全影响分析

- 外部内容只在 `security/intel.ParseSigma` 处转为类型化值；DB 只存解析后的字段与原文哈希。
- 解析失败的内容留在隔离区并附原因，不进入规则表。
- 规则状态机禁止跳过审批直达 `active`；内容变更强制回落 `validated`。
- 所有写操作记录 `created_by` / `reviewed_by` / `approved_by` 与时间。
- 无新增出站网络调用，无新增密钥存储。

## 回滚说明

- 代码回滚：移除 `server/server.go` 中的 16 行路由注册即可下线全部接口；页面与侧栏入口为独立文件，可单独移除。
- 数据回滚：`sec_*` 表无既有表外键依赖，可直接 `DROP TABLE`；不影响现有业务数据。
- schema 为纯增量，旧版本二进制可继续运行在含 `sec_*` 表的库上。

## 下一阶段建议

Phase 2（C02 运行时防护）复用点：
- 把 `security/intel` 的 IOC 查询接入 `intercept` 判定，作为一条新 Decision 来源。
- 反诱捕风险评估插入 `guard.preToolUse`，产出任务书 §2.4.2 的 `risk_level/confidence/signals/evidence_refs/recommended_action/policy_version` 结构。
