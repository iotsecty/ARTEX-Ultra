# Phase 6 — C06 回归门禁与版本差异（实现记录）

## 实现摘要

补上 C06 发布链路缺失的两项：

1. **回归门禁**：发布前**现场重跑**全部启用的实验室场景。任一场景未通过，发布被拒绝，
   并把这次门禁结果（总数 / 失败数 / 失败明细）落库，形成证据。
2. **版本差异**：比较相邻两个发布包**被签名的原始载荷**，而不是建议当前的（可编辑）文本。

同时修正了一个真实缺陷：此前验签是用建议的**当前内容**重建载荷，
一旦审阅者事后编辑建议，历史发布就会验签失败。现在发布时把签名载荷原样存库
（`sec_release_packages.payload`），验签与差异都基于这份存证。

## 关键设计

| 点 | 理由 |
|---|---|
| 门禁**每次重新运行**场景 | 用"上次运行结果"等于让几周前的通过为今天的改动背书 |
| 门禁失败也落库 | 被拒绝的发布同样需要可审计的证据 |
| 门禁同时校验 action 与 risk | 防止"因为错误原因被拦截"也算通过（沿用 Phase 4 语义） |
| 差异比较存证载荷 | 节点校验的就是这份字节；比较建议文本会与真实发布不一致 |
| 历史发布无载荷时显式提示 | 不回填、不猜基线，避免伪造差异 |

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/security/proposals/{id}/gate` | 主动评估门禁（不发布） |
| GET | `/api/v1/security/proposals/{id}/gate` | 最近一次门禁结果 |
| GET | `/api/v1/security/releases/{id}/diff` | 与上一版本的差异（含 `from_available`） |
| GET | `/api/v1/security/releases/{id}/package` | 节点可下载的签名包（payload + 签名 + 公钥 + 哈希） |
| GET | `/api/v1/security/release-key` | 当前签名公钥、下一把公钥、轮换历史 |
| POST | `/api/v1/security/release-key/rotate` | 启用已公告的下一把密钥并生成新的后继密钥 |

## C05 验证计划回归

实验室场景之外，门禁还会检查由验证运行产生的发现：

1. 从发现证据中取 `run_id` / `case_id`，找到对应计划和用例。
2. 要求该计划在**源运行之后**至少有一次状态为 `completed` 的重跑。
3. 重跑中同一用例必须 `expected_alert == observed`。

因此，修一个"漏报"不能只靠当初发现漏报的那次运行就发布；必须补一次重跑证明该用例已经通过。
已完成（`completed`）的计划允许再次启动运行，否则这条证据永远无法产生。门禁失败项会带
`source: "validation"`，与实验室失败项区分。

## 策略包与签名密钥轮换

签名载荷除规则正文外，还冻结当时**启用的工具调用策略**（`intercept_rules`）和
**目标允许/阻止规则**（`asset_intercept_rules`）。节点加载时把两者分别写成
`intercept-policies.json` 与 `asset-policies.json`，因此一个发布包描述的是完整的执行姿态，
而不只是检测内容。

签名私钥落在数据目录（`release-signing.key` / `release-signing.next.key`，权限 0600），
重启后仍能验证历史发布。每个新包在载荷里公告 `next_public_key`；节点可用
`artex-release -keyring` 提前固定后继密钥。轮换时把公告密钥提升为当前密钥并生成新的后继密钥，
同时向 `sec_release_key_rotations` 追加一条记录。已退役密钥签发的历史包仍可用包内公钥独立验签。

## 节点侧验签后加载

发布包现在携带**启用规则快照**（`payload.rules`），不再只是建议元数据。
节点拿到 `/package` 的输出后，用 `artex-release` 校验并落盘：

```
artex-release -package release-v3.json -dir /etc/artex/rules \
  -keyring /etc/artex/trusted-keys                             # 验签 → 策略校验 → 原子写入，并记录后继密钥
artex-release -package release-v3.json -verify \
  -trust <hex-public-key>                                      # 只验签，并固定签发者
artex-release -package release-v3.json -status \
  -state /etc/artex/.release-state.json                        # 只做撤销/有效期/最低版本检查，不写规则
```

验签与哈希校验在**任何写入之前**完成；签名或哈希不匹配时目录保持原样、退出码非零。
文件名由 `external_id` 白名单化，路径穿越（`../`）无法逃出目标目录。

## V-01 节点侧撤销与有效期

签名载荷新增三个字段，全部在既有 Ed25519 签名覆盖范围内，因此撤销列表天然被签名，
不需要第二种签名格式：

| 字段 | 含义 |
|---|---|
| `not_after` | RFC3339 失效时间；节点在该时刻之后拒绝加载 |
| `min_version` | 允许加载的最低发布版本；低于它的包被拒绝 |
| `revocation` | `{version, revoked}`：单调递增的序列号 + 累积撤销版本列表 |

节点把已经接受过的最高包版本、包哈希、撤销列表序列号与集合写入
`<dir>/.release-state.json`（可用 `-state` 覆盖，0600，原子写入）。加载时按固定顺序校验：

1. 签名、包哈希（篡改即拒绝，且不写任何文件）；
2. 缺少 `not_after` 或 `revocation` 的旧包默认拒绝（`-allow-legacy` 显式放行）；
3. 过期、低于 `min_version`、自身版本在撤销列表中；
4. 包版本低于已安装版本，或同版本但内容哈希不同（防重放/回滚）；
5. 撤销列表序列号低于已记录值，或新列表不是旧列表的超集（防撤销列表回滚）。

拒绝原因使用稳定代码（`expired` / `revoked` / `below-min-version` / `package-rollback` /
`revocation-rollback` / `revocation-set-shrunk` / `legacy-package` / `verification-failed`）。
每次 `-status` 与加载都会追加一条 JSONL 审计事件到 `<dir>/release-audit.jsonl`
（可用 `-audit-log` 覆盖）；事件类型为 `policy.decision`，与平台安全时间线同构。
发布端把回滚过的发布版本写进撤销列表，撤销列表序列号跟随发布版本单调递增，
因此重放旧包会同时触发包版本与撤销列表两项回滚检查。

旧包的兼容策略是明确的：`-verify` 仍只做密码学校验，旧包继续可验签；
`-status` 与加载默认要求新字段，缺失时按 `legacy-package` 拒绝，操作者需显式
`-allow-legacy` 才可按旧行为加载。库入口 `VerifyAndLoad` / `VerifyAndLoadWithTrust`
保留旧的宽松行为，`VerifyAndLoadWithOptions` 是节点的严格路径。

## 测试

```
$ go test ./server -run 'TestRegressionGate|TestReleaseDiff|TestSecurityEvolution'
--- PASS: TestSecurityEvolutionLifecycle
--- PASS: TestRegressionGateBlocksReleaseWhenScenarioRegresses
--- PASS: TestReleaseDiffComparesSignedPayloads
--- PASS: TestRegressionGateRequiresValidationRerun
--- PASS: TestReleaseSigningKeyRotatesAndAnnouncesSuccessor
```

`TestRegressionGateBlocksReleaseWhenScenarioRegresses` 会先注入一个必然失败的场景，
断言发布返回 409 且门禁记录为 `fail`；移除该场景后同一建议可正常发布。

## 端到端验证（真实实例）

一次完整链路：验证计划 → 导入结果（检出率 66.7%、误报 100%）→ 自动生成 2 条发现 →
对「Detection gap」与「False positive」各建建议 → 审批 → 门禁 `pass` → 发布 v1、v2 →
`v1 → v2` 差异正确列出 `change_summary / test_plan / rollback_plan / finding_id`。

## 已知限制

- 门禁是同步执行，场景很多时会拉长发布请求耗时；尚未做异步任务化。
- 验证回归要求"源运行之后有 completed 重跑"；它不判断重跑是否发生在补丁实际部署之后，
  这需要与外部变更系统对接。
- 密钥轮换是**单密钥链**：节点必须事先固定公告的下一把密钥；没有多签或离线根密钥。
- 撤销列表随发布包分发，没有独立的撤销公告通道：撤销某个已发布版本后，节点要在下一次
  拉取到更高版本包时才会看到；撤销的及时性取决于发布节奏。
- 发布包默认有效期为 90 天（`release.DefaultValidity`），目前是代码常量，尚未做成可配置项。
- 节点防回滚状态与 JSONL 审计日志保存在本机文件，未接入数据库审计哈希链；两者需要
  通过文件权限与备份策略保护。
- 服务端 `rollback` 只是标记并返回上一个发布包；节点侧防回滚会拒绝更低的版本号。
  因此真正的"回退到旧内容"必须重新签发一个版本号更高、内容为旧姿态的新包，
  不能直接重放旧包。
