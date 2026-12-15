# ADR-0009：每任务网络命名空间 + 唯一出口代理（X-01 受控执行）

- 编号：ADR-0009（承接 [01-architecture-decision-records.md](../01-architecture-decision-records.md) 的 ADR-0001～ADR-0008）
- 状态：**提议（待批准）**；可行性 spike 已完成，产品代码未改动
- 日期：2026-12-15
- 关联：任务书 M2「受控执行」X-01；[07-sandbox-and-egress.md](../07-sandbox-and-egress.md)；[phase-2-runtime-guard.md](../phases/phase-2-runtime-guard.md)
- 验证记录：[X-01-netns-spike-record.md](X-01-netns-spike-record.md)

---

## 1. 背景

### 1.1 当前隔离边界（代码事实）

| 层 | 现状 | 证据 |
|---|---|---|
| 命令执行 | 默认 `ARTEX_TOOL_SANDBOX=host`，Bash 直接在宿主/容器内以平台权限执行 | `security/sandbox/sandbox.go:22-34`、`agent/worker.go` |
| 严格模式 | 显式 `sandbox` 时用 bubblewrap：`--unshare-all`（含 network namespace）、`--clearenv`、tmpfs 根 + 系统目录只读挂载、仅工作区可写 | `security/sandbox/run_linux.go:59-103` |
| 联网能力 | 严格模式 network namespace 内没有路由，**所有联网命令失败**，因此联网扫描只能回退 `host` | `docs/security-evolution/07-sandbox-and-egress.md:26-29` |
| 出口白名单 | 只在 MITM 代理的 HTTP 请求钩子里强制：命中 `traffic/egress.go` 的匹配器才放行，未命中在建立连接前返回 403 | `traffic/traffic.go:431-456`、`traffic/egress.go:58-94` |
| 出口代理监听 | `127.0.0.1:8788`（仅 TCP，容器内 loopback），代理地址由 `cmd/artex/main.go:64` 决定 | `traffic/traffic.go:243-247` |
| 代理故障行为 | MITM 失败会按错误文本把主机标记为“透明直通”，该路径不记录、也不经过 HTTP 白名单钩子 | `traffic/traffic.go:164-167, 474-485` |
| 凭据 | 启动时把敏感环境变量移出进程环境 | `security/policy/isolate.go`、`07-sandbox-and-egress.md` |
| 宿主逃逸信号 | `docker.sock`、`nsenter`、`mount --bind`、`chroot /` 等仅做**文本层**检测并隔离任务 | `security/policy/assess.go:154-156` |

结论：文件系统隔离已有实现，**网络隔离是“全有或全无”**。`host` 模式没有任务边界；`sandbox` 模式没有受控联网。二者之间缺少本题要求的第三种形态。

### 1.2 本次要解决的问题

为“必须联网、但目标不可信”的任务提供**每任务网络命名空间 + 唯一出口代理 + 主机/端口允许列表**，并且：

1. 直接 socket（含非 80/443 端口、非 HTTP 协议）无法绕过代理；
2. DNS 不能成为旁路；
3. 宿主文件系统、宿主 loopback 服务（管理 API、PostgreSQL、录制代理本身）不可达；
4. 任何隔离组件缺失、探测失败、策略未启用都 **fail-closed**，绝不静默回退宿主执行。

### 1.3 spike 已确认的前提

在本沙箱（Linux 6.18.5，uid 1000，`CapEff=0`，`Seccomp=0`）中实测：

- `unshare(CLONE_NEWUSER|CLONE_NEWNET)` 可用且不需要任何 capability；每个任务得到独立 netns（inode 不同）；
- 新 netns 内只有 `lo` 且默认 DOWN，路由表为空；从 netns 连接宿主 `127.0.0.1` 返回 `ENETUNREACH`；
- 路径名 AF_UNIX socket 可跨 netns 访问，mount namespace 内 bind mount 该 socket 后仍可连接；
- 在 netns 内拉起 `lo` 后，用“本地 shim（TCP 127.0.0.1 随机端口 → 宿主 AF_UNIX socket）”可以完成 HTTP 代理往返，同时外部 TCP 仍是 `ENETUNREACH`；
- `bwrap` 在本沙箱缺失，现有严格模式按预期 fail-closed；`Landlock` 系统调用返回 `ENOSYS`。

详见验证记录。

### 1.4 可复用组件

| 组件 | 复用方式 |
|---|---|
| `security/sandbox.Mode/Run/Tools` | 新增 broker 模式分支；保留路径约束、超时、进程组 kill、秘密变量拒绝 |
| `security/sandbox/run_linux.go` 的 bwrap 参数构造 | 保留 tmpfs 根、只读系统挂载、`--clearenv`；把 `--unshare-all` 拆成显式隔离项 |
| `traffic/egress.go` 的匹配器 | 复用 host/`.suffix`/CIDR/IP 语义，扩展 `host:port` 与保留地址规则 |
| `traffic/traffic.go` 的 403 文案 | 复用“平台管控·非目标防御”提示，避免模型误判为 WAF 并尝试绕过 |
| `server/manager.go` 的 `OnEgressBlock` | 复用判定落库与审计事件链路 |
| `security/policy/isolate.go` + `SecretEnvNamesIn` | 继续作为凭据剥离与执行边界二次拒绝 |
| `agent/worker.go` 的 `proxyEnv` | 改为由 bootstrap 生成 loopback 代理变量；沙箱内不再继承宿主值 |
| `docker-compose.hardened.yml` | 作为部署基线（`cap_drop: ALL`、`no-new-privileges`、只读根），无需新增 capability |

---

## 2. 目标与非目标

### 2.1 目标

- G1：每个任务一个 network namespace，除 loopback 外无任何接口与路由；
- G2：任务内唯一可达的“网络”是本任务专属出口代理，代理只接受 HTTP 代理协议；
- G3：代理在**建立连接之前**按允许列表判定，覆盖 `CONNECT` 与普通 HTTP 请求；
- G4：DNS 只在代理侧解析，并被允许列表与保留地址规则约束；
- G5：文件系统仍由现有 bwrap 边界保护；沙箱内无宿主凭据、无 `docker.sock`、无宿主 `/proc`；
- G6：所有前置条件不满足时返回明确错误，不执行命令、不回退宿主；
- G7：每次允许/拒绝可审计（任务、主机、端口、判定、策略版本）。

### 2.2 非目标（X-01 不做）

- 不实现 gVisor / Firecracker / 每任务容器；
- 不实现多租户跨主机隔离；
- 不把 `host` 模式改造成“看起来像沙箱”；
- 不在本期解决 WebFetch、远程 MCP、LLM 调用等**进程内**出口（见 §4 信任边界）；
- 不引入 Docker socket 或 `CAP_SYS_ADMIN`；
- 不改许可证、上游署名与使用限制。

---

## 3. 威胁模型

### 3.1 信任边界

```
可信：平台进程、策略库、出口代理、审计写入、宿主内核
不可信：目标的 HTTP 响应/证书/重定向、目标诱导产生的命令、模型生成的命令、
        技能/MCP 返回内容、任务工作区内的文件
```

沙箱内进程的能力假设：任意代码执行、可读写本任务工作区、可读系统只读目录、无 capability、无宿主凭据、网络仅 loopback + shim。

### 3.2 资产

- 宿主文件系统与平台数据目录（`data/`、JWT key、PostgreSQL DSN、LLM 密钥）；
- 宿主 loopback 服务（管理 API 8787、录制代理 8788、PostgreSQL）；
- 其他任务的工作区与流量证据；
- 平台审计与策略判定的完整性；
- 外部网络位置（源 IP）与授权范围。

### 3.3 攻击路径与处置

| # | 攻击路径 | 处置 | 状态 |
|---|---|---|---|
| T1 | 直接 `connect()` 到任意公网 IP/端口 | netns 无接口/无路由，`ENETUNREACH` | spike 已验证 |
| T2 | DNS 旁路（UDP/TCP 53、DoT、DoH） | 沙箱内无路由；`/etc/resolv.conf` 指向的地址不可达；解析只在代理侧发生 | spike 已验证 |
| T3 | 绕过代理直连目标（`nc`、`ssh`、自定义 socket） | 除 `127.0.0.1:<shim>` 外无可达地址；shim 只转发到 HTTP 代理，不提供原始 TCP 中继 | spike 已验证（外部 TCP 失败） |
| T4 | 通过代理 `CONNECT` 打非允许列表主机/端口 | 代理必须在 `CONNECT` 阶段判定；**现有实现未覆盖 `CONNECT`** | **缺口，见 §3.4** |
| T5 | 利用代理的“透明直通”将主机变为不记录、不判定的隧道 | 强制模式下禁用透明直通；直通路径也必须判定 | **缺口，见 §3.4** |
| T6 | 访问宿主 loopback 服务（API/DB/录制代理） | netns 的 loopback 与宿主隔离；shim 端口随机且只转发到代理 | spike 已验证宿主 loopback 不可达 |
| T7 | 读取宿主文件/凭据（`/root`、`/app/data`、`/proc/1/environ`） | bwrap tmpfs 根 + 只读系统挂载 + `--clearenv` + 启动期凭据剥离 | 已有实现；本沙箱缺 bwrap 未能复验 |
| T8 | `nsenter`/`setns`/嵌套 `unshare`/`mount` 逃逸 | 沙箱内无 capability；建议 seccomp 拒绝 `setns`、`unshare`、带 `CLONE_NEW*` 的 `clone`；文本检测仅作告警 | 待实现（纵深防御） |
| T9 | 把代理当开放中继（含 `*` 允许列表） | 沙箱模式拒绝 `*`；空允许列表即拒绝；`CONNECT` 只允许显式 host/CIDR/IP（可带端口） | 设计约束 |
| T10 | DNS rebinding：允许列表是域名，解析结果落到内部/元数据地址 | 代理解析并固定 IP；域名条目禁止命中保留地址（`127/8`、`169.254/16`、`::1`、`fe80::/10`、`fc00::/7`、组播/未指定），除非条目本身是显式 IP/CIDR | 设计约束 |
| T11 | 目标诱导命令耗尽资源（fork 炸弹、写满磁盘） | cgroup v2 pids/memory/io、命令超时、输出上限、工作区配额 | 部分已有，需补 |
| T12 | 同一宿主 uid 下进程互相读取其他任务工作区 | 挂载层只绑定本任务工作区；进程内被攻破仍可读其他目录（单租户已知边界） | 已知限制 |
| T13 | 内核漏洞 / userns 提权（0day） | 保持内核补丁、最小镜像、seccomp；中期评估 gVisor | 残余风险 |
| T14 | 代理/策略组件故障时静默放行 | 启动与每次执行前置探测；失败即拒绝；不提供 host 回退 | 设计要求 |
| T15 | 任务内容污染审计或伪造判定 | 判定与审计只由宿主侧代理/服务写入，沙箱不可写 DB | 设计要求 |

### 3.4 已确认的现有出口策略缺口（X-01 必须先修）

1. **`CONNECT` 不经过允许列表。** go-mitmproxy 在 `proxy/entry.go:220-253` 处理 `CONNECT` 时只触发 `Requestheaders` 钩子，然后直接进入 MITM/隧道；`traffic/traffic.go` 的 `sink` 只实现了 `Request`（`traffic/traffic.go:431-456`）。实测：允许列表只有 `allowed.example` 时，普通 HTTP 请求返回 403，但 `CONNECT 127.0.0.1:<port>` 返回 `200 Connection Established`。当前是否有数据通过取决于后续 TLS 握手与内层请求判定，属于**偶然阻断而非策略阻断**。
2. **透明直通是 fail-open。** `traffic/traffic.go:474-485` 依据上游错误文本（`http2`、`protocol error`、`malformed` 等）把主机加入 `pass` 集合，之后 `SetShouldInterceptRule` 返回 false（`traffic/traffic.go:264-267`），走 `directTransfer`：不判定、不记录，且保留源 IP。目标方可通过构造畸形响应诱导该状态。

因此，X-01 的“唯一出口代理”在实现上必须包含：`CONNECT` 阶段判定、非 HTTP 协议拒绝、强制模式下关闭透明直通、以及上述行为的回归测试。这属于**独立的安全修复**，不应等到沙箱落地才做。

---

## 4. 信任边界说明（重要）

netns 只约束**子进程**。以下路径不在 X-01 范围内，必须由各自机制负责，不能宣称被沙箱保护：

| 路径 | 是否受 netns 保护 | 现有控制 |
|---|---|---|
| Bash / 自定义 command / Python script | 是（X-01 后） | 本 ADR |
| WebFetch、资产探测、enrich | 否（进程内） | 现有代理白名单（HTTP 层）+ 需补 CONNECT |
| 远程 HTTP MCP | 否 | 显式信任配置，需单独评审 |
| LLM 调用 | 否 | 平台凭据，目标内容不可指定端点 |
| stdio MCP / PTY / 后台任务 | 沙箱模式已禁用 | `server/mcpdiscover.go:47-48`、`server/assembly.go:313` |

---

## 5. 方案对比

| 方案 | 隔离强度 | 需要权限 | 允许列表表达力 | 部署复杂度 | 结论 |
|---|---|---|---|---|---|
| A. 维持现状：`host` 或全断网 `--unshare-all` | 低 / 无联网 | 无 | — | 低 | 不满足 X-01 |
| B. **每任务 userns+netns + 进程内 shim + 宿主 AF_UNIX 出口代理** | 高（仅 loopback 可达） | **无 capability** | 强（HTTP 代理层可做 host/port/CIDR + 审计） | 中 | **选定** |
| C. 每任务 veth + nftables/CNI | 最高（内核 ACL） | `CAP_NET_ADMIN`/特权助手 | 强 | 高 | 与 `cap_drop ALL`、无特权部署冲突；留作未来 |
| D. slirp4netns / pasta 用户态网络 | 中 | 无（rootless） | 弱（本身不做按主机 ACL，仍需代理） | 中（多一个外部二进制） | 作为 B 的备选传输层，不选 |
| E. seccomp user-notif 拦截 `connect()` | 中 | 无 | 中（可看 sockaddr） | 中高（每次 connect 通知、仅 TCP） | 不能覆盖 DNS/UDP，复杂度高；可作纵深防御 |
| F. Landlock 网络规则（ABI≥4） | 低-中（仅 TCP 端口） | 无 | 弱（只按端口，不按主机） | 低 | 本沙箱 `ENOSYS`，不可依赖 |
| G. 每任务容器 / gVisor / Firecracker | 高 | Docker/VM | 强 | 很高 | 超出 X-01；中期演进方向 |

### 5.1 为什么选 B

- 不需要 `CAP_SYS_ADMIN`，与现有 `docker-compose.hardened.yml` 的 `cap_drop: ALL`、`no-new-privileges` 兼容；
- 内核 netns 提供“除 loopback 外全断”的硬边界，不依赖环境变量或工具自觉遵守 `HTTP_PROXY`；
- 允许列表与审计继续收敛在宿主侧代理，策略只有一份实现；
- spike 已验证完整数据通路（netns 内 shim → 宿主 AF_UNIX → 代理），且外部 TCP、DNS、宿主 loopback 均不可达。

### 5.2 为什么不选 C

veth + nftables 能给出最强的按 IP/端口内核级 ACL，但需要 `CAP_NET_ADMIN`（或在宿主 netns 创建 veth 的特权助手）。这与当前“容器内零 capability、无 docker.sock”的部署基线冲突，且引入 netlink 编排、地址分配、清理与故障恢复。若未来需要“代理之外的内核级兜底”，可在 B 之上叠加 C，而不是替换 B。

### 5.3 为什么不选 slirp4netns / pasta

二者解决的是“无特权进程如何出网”，不解决“只允许到代理”。使用它们后仍需阻止直连，否则 slirp 会成为新的旁路；而且把出口变成用户态 NAT 后，审计点被前移到 NAT 之外，反而更难保证“唯一出口”。

---

## 6. 选定方案

**决策：采用方案 B**——在现有 bubblewrap 文件系统隔离之上，为每个任务增加一个零特权的 user+network namespace，任务内只保留 loopback 与一个仅转发到宿主 AF_UNIX 出口代理的 shim；允许列表、DNS 解析与审计全部收敛在宿主侧代理，任何前置条件不满足即拒绝执行。

### 6.1 架构

```
agent (任务进程)
  │ Bash / command / script
  ▼
security/sandbox.Run
  │
  ├─ bootstrap 进程（每任务一次，re-exec 自身）
  │    ├─ clone(CLONE_NEWUSER | CLONE_NEWNET)      ← 零 capability
  │    ├─ 写 uid_map/gid_map，loopback up
  │    ├─ shim：127.0.0.1:<rand> ──AF_UNIX──▶ $DATA/egress/<task>.sock
  │    │        （shim 在 bwrap 的 PID ns 之外，沙箱不可见、不可杀）
  │    └─ 启动 bwrap 子进程并等待回收（mount/pid/ipc/uts/cgroup；**不再 unshare user/net**）
  │
  ▼
bwrap 沙箱（tmpfs 根、系统目录只读、仅工作区可写、--clearenv、--cap-drop ALL）
  └─ /bin/bash -c <命令>     HTTP_PROXY=HTTPS_PROXY=ALL_PROXY=http://127.0.0.1:<rand>
                              （无 NO_PROXY）
  │
  ▼
宿主出口代理（AF_UNIX listener，每任务一个 socket，0600）
  ├─ CONNECT / 绝对形式 HTTP 判定（允许列表、端口、方法）
  ├─ DNS 解析 + 保留地址校验 + IP 固定
  ├─ 拨号、限速、超时、字节统计
  └─ 判定写入 sec_policy_decisions + 审计事件
```

### 6.2 组件与职责

1. **bootstrap（新，`security/sandbox` 内）**
   - 通过 `exec` 自身 + `SysProcAttr.Cloneflags` 创建 user+net namespace，避免 Go runtime fork 限制；
   - `uid_map` 只映射 `0 → 宿主 uid`；不授予 capability；
   - loopback up（仅 `127.0.0.1/8`、`::1`）；
   - 启动 shim（同一二进制隐藏子命令，或静态小助手）；
   - 启动 bwrap 子进程并等待其退出，然后终止 shim；shim 同时设 `PDEATHSIG` 兜底，bootstrap 异常退出也不会留下孤儿；
   - 把随机端口通过受控环境变量传入 bwrap。
2. **shim（新）**
   - 只监听 `127.0.0.1:<rand>`，只实现“字节转发到固定 AF_UNIX 路径”；
   - 不解析 HTTP、不做任何策略判断，避免第二套策略；
   - 运行在沙箱 PID ns 之外，沙箱不能修改其参数或替换其 socket 路径。
3. **出口代理（新，建议 `egress/` 包或 `traffic/` 新文件）**
   - AF_UNIX listener，路径 `$DATA/egress/<task-id>.sock`，目录 0700、socket 0600；
   - 支持 `CONNECT host:port` 与绝对形式 HTTP；
   - **先判定后拨号**；未命中返回平台管控 403（复用现有提示语，避免模型误判为 WAF）；
   - `CONNECT` 默认只允许 80/443；其他端口必须在允许列表中显式写 `host:port` 或 CIDR+端口规则；
   - 拒绝非 HTTP 方法、拒绝 `Upgrade`、拒绝代理链式请求；
   - 不做 MITM（v1）：不向沙箱注入 CA，避免为非 HTTP 客户端制造 TLS 假象；只记录元数据与判定；
   - 允许列表为空或为 `*` 时拒绝启动（沙箱模式）。
4. **`security/sandbox`**
   - 新增 `ModeBroker`（`ARTEX_SANDBOX_EGRESS=broker`）；
   - bwrap 参数由 `--unshare-all` 改为显式 `--unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try` + `--cap-drop ALL`，保留 mount 隔离；
   - 代理环境变量由 bootstrap 生成，覆盖宿主传入值；继续拒绝敏感环境变量。
   - 待 Gate B 验证的细节：bootstrap 已处于 userns 时 bwrap 是否接受“不再创建 user ns、仅做 mount/pid 隔离”的调用方式；若不接受，回退为 bwrap 内嵌 userns（不 unshare net），并相应调整 `user.max_user_namespaces` 容量评估。该差异只影响启动方式，不影响 netns/代理边界。
5. **server**
   - 任务创建时分配 `<task-id>.sock` 与代理实例（或共享代理 + 每任务 listener）；
   - 任务结束/取消/异常时关闭 listener、shim、netns（netns 随最后一个进程退出自动销毁，无需 `/run/netns` 持久项）；
   - 拒绝在 `egress=off` 时启用 broker（启动期检查）。

### 6.3 允许列表语义（在现有基础上扩展）

| 形式 | 含义 | 沙箱模式 |
|---|---|---|
| `example.com` | 精确主机，端口限 80/443 | 允许 |
| `.example.com` | 主机及其子域，端口限 80/443 | 允许 |
| `example.com:8443` | 精确主机 + 端口 | 允许（端口显式） |
| `10.20.0.0/16` | CIDR；端口仍需显式或默认 80/443 | 允许 |
| `203.0.113.7` | 精确 IP | 允许 |
| `*` | 任意主机 | **拒绝**（沙箱模式不允许开放中继） |
| 空列表 | 无出口 | 拒绝启动 |

补充规则：

- 只匹配 `CONNECT` 的 authority 与 HTTP 的 `Host`/URL host，不信任 `Proxy-Authorization` 或请求头中的其他主机提示；
- 域名必须由代理解析；解析失败即拒绝；
- 域名解析结果命中 `0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`::1`、`fe80::/10`、`fc00::/7`、组播/未指定地址时拒绝，除非允许列表条目本身是显式 IP/CIDR；
- 拨号使用解析后的 IP（固定），不二次解析；
- IPv4/IPv6 双栈按同一规则处理；不因为 `getaddrinfo` 返回多个地址而放宽。

### 6.4 fail-closed 前置与运行期断言

启动期（broker 模式显式配置时）与每次执行前检查，任一失败即返回错误、不执行命令：

| 编号 | 断言 | 失败行为 |
|---|---|---|
| I1 | `ARTEX_SANDBOX_EGRESS=broker` 且出口策略为 `enforce` | 拒绝启动/拒绝执行 |
| I2 | 允许列表非空且不含 `*` | 拒绝启动 |
| I3 | 子进程 `/proc/self/ns/net` inode ≠ 父进程 inode | 拒绝执行 |
| I4 | 沙箱内路由表无默认路由，接口只有 `lo` | 拒绝执行 |
| I5 | 连接父进程持有的哨兵 loopback 端口返回 `ENETUNREACH`（而非成功/`ECONNREFUSED`） | 拒绝执行 |
| I6 | shim 端口可连，且对“哨兵拒绝主机”探测返回 403 | 拒绝执行 |
| I7 | 沙箱环境不含敏感变量，`NoNewPrivs=1`，无有效 capability | 拒绝执行 |
| I8 | bwrap、userns、socket 路径、权限均满足 | 拒绝执行 |

> I5 需要一个确定在宿主 loopback 监听的哨兵端口（例如由管理器启动的短期 listener），否则 `ECONNREFUSED` 与 `ENETUNREACH` 难以区分，探测会失真。

运行期：代理不可达、shim 退出、策略热更新失败、审计写入失败时，当前工具调用失败；不切换到 host，也不切换到“直连”。

### 6.5 资源与生命周期

- 每任务一个 netns、一个 shim、一个 socket；任务结束即释放；
- shim 进程设 `PDEATHSIG`，bootstrap 退出时一并清理；
- 并发任务数受 `user.max_user_namespaces` 与 cgroup pids 限制；启动期读取并记录余量，低于阈值拒绝新任务（明确的运维错误，而非静默降级）；
- 命令级超时沿用现有 `security/sandbox/run_linux.go` 逻辑；代理侧再加连接/读写超时与最大并发。

---

## 7. 失败模式与处置

| 失败 | 检测 | 行为 | 运维动作 |
|---|---|---|---|
| 内核未启用 userns / `max_user_namespaces=0` | 启动探测 | broker 模式拒绝启动；`none` 模式仍可全断网 | 调整内核/容器安全配置 |
| AppArmor/SELinux/seccomp 阻止 `unshare`/`clone(CLONE_NEWUSER)` | 启动探测 | 拒绝启动 | 加载允许 userns 的策略 |
| `bwrap` 缺失 | 现有 `exec.LookPath` | 拒绝执行（已有行为） | 安装 bubblewrap |
| 代理未启动/崩溃 | shim 连接失败 | 命令失败，给出明确错误 | 检查代理与数据目录权限 |
| 出口策略被切到 `off` | 启动/热更新检查 | 拒绝 broker 任务；不自动降级 | 恢复 `enforce` |
| 允许列表为空/含 `*` | 启动检查 | 拒绝启动 | 配置具体主机 |
| 域名解析失败 | 代理 | 该请求 403，记录判定 | 检查 DNS 与允许列表 |
| 解析到保留地址 | 代理 | 拒绝，记录 | 改用显式 IP/CIDR 条目（如确需） |
| shim 被沙箱内进程攻击 | PID ns 隔离 | 不可见；最多导致本任务网络中断 | 任务级报错，不扩大影响 |
| 命名空间数量耗尽 | 创建失败 | 新任务拒绝 | 扩容/清理泄漏任务 |
| 代理判定写入 DB 失败 | 代理 | 请求失败（fail-closed） | 检查 PostgreSQL |
| 任务取消/崩溃 | 进程退出 | netns/socket/shim 随进程回收 | 巡检残留 socket |

---

## 8. 部署要求

### 8.1 宿主 / 内核

- Linux；内核需支持 unprivileged user namespaces 与 network namespaces（spike 在 6.18.5 验证）；
- `user.max_user_namespaces` 充足（spike 环境为 7504）；建议每任务预留 ≥ 2（bootstrap + 可能的嵌套）；
- 不要求 `CAP_SYS_ADMIN`，不要求 `CAP_NET_ADMIN`，不挂载 `docker.sock`；
- 建议 cgroup v2 可用，用于 pids/memory/io 限制。

### 8.2 容器 / Docker Compose

- 保持 `docker-compose.hardened.yml` 的 `cap_drop: ALL`、`no-new-privileges`、`read_only` + tmpfs；
- **默认 seccomp 配置必须验证允许** `unshare` 与带 `CLONE_NEWUSER|CLONE_NEWNET` 的 `clone`；若被拒绝，需要提供最小自定义 seccomp profile（仅放行这两项），而不是 `seccomp=unconfined`；
- 若宿主启用了 `kernel.apparmor_restrict_unprivileged_userns=1`（部分发行版默认），需为容器加载允许 userns 的 AppArmor 配置，或在部署文档中明确该组合不受支持；
- 容器内不需要新增端口；出口代理只监听 AF_UNIX。

### 8.3 Kubernetes

- 需要 CRI/运行时支持容器内创建 userns；`hostUsers: false`（user namespace）可用时优先启用；
- Pod Security `restricted` 与 userns 的组合需实测；若集群禁止 userns，broker 模式不可用，必须在 UI/日志中显式显示“不可用”，而不是退回 host。

### 8.4 构建与发布

- 镜像已安装 `bubblewrap`（`Dockerfile:17-21`）；无需新增系统包（shim 复用主二进制或静态编译）；
- CI 增加两类 canary：现有 `TestBubblewrapCanary` + 新增 netns/代理 canary；缺少 userns 或 bwrap 时 CI **失败**，不得 skip（沿用现有策略）；
- 启动日志打印：`tool_sandbox=host|sandbox`、`sandbox_egress=none|broker`、前置探测结果、代理 socket 路径（不含密钥）。

### 8.5 已知部署不兼容

- 禁止 unprivileged userns 的加固内核 / 强制 AppArmor 限制；
- 只读根文件系统不影响（socket 在 `data/` 卷内）；
- NFS/网络文件系统上的 AF_UNIX socket 不可靠，`data/` 必须在本地文件系统。

---

## 9. 降级与回滚

| 场景 | 动作 | 结果 |
|---|---|---|
| broker 不可用（内核/安全模块/代理故障） | 保持 `ARTEX_SANDBOX_EGRESS=none` | 仍为严格断网沙箱；联网任务失败，不回退 host |
| 需要临时恢复旧行为 | 显式设 `ARTEX_TOOL_SANDBOX=host` 并重启 | 回到现状；启动日志与审计记录该选择 |
| 新版本引入回归 | 配置回退到 `none`，无需数据迁移 | 无 schema 变更；仅新增审计/判定行 |
| 策略误配置（`*`/空列表） | 启动期拒绝 | 不产生“开放代理”窗口 |
| 代理性能问题 | 降低并发/超时；必要时关闭 broker | 任务失败而非绕过 |

原则：**没有任何自动降级路径**。所有降级都是操作员显式配置变更，并且必须在启动日志与审计中可见。

---

## 10. 实施分期与验收

### Gate A（前置安全修复，独立于沙箱）

- `CONNECT` 阶段判定（新增 `Requestheaders` 钩子或独立代理）；
- 强制模式下禁用 `maybePassthrough`（或让直通路径同样判定并记录）；
- 测试：允许列表外 `CONNECT` 必须 403；`*`/空列表行为；现有 HTTP 判定不回归。

### Gate B（X-01 主体）

- bootstrap + shim + per-task AF_UNIX 代理 + 前置断言 I1–I8；
- bwrap 参数调整（不 unshare net/user，cap-drop ALL）；
- 测试：
  1. 沙箱内 `connect` 公网 IP → `ENETUNREACH`；
  2. `getaddrinfo` 失败；
  3. 宿主 loopback 哨兵不可达；
  4. 通过 `HTTP_PROXY` 访问允许主机 → 200；非允许主机 → 403；
  5. `CONNECT` 非允许端口 → 403；
  6. 缺少 bwrap/userns/策略 → 任务失败且未执行命令；
  7. 任务结束无残留 socket/shim/netns。

### Gate C（部署矩阵）

- Docker 默认 seccomp、hardened overlay、K8s `hostUsers:false`、AppArmor 限制发行版各跑一次 canary；
- 记录“可用/不可用”矩阵；不可用组合在文档与 UI 中显式标注。

### Gate D（灰度）

- 仅对显式开启的任务生效；默认仍为 `host`；
- 观察期收集：拒绝率、代理错误、命名空间创建失败、任务失败原因；
- 在 Gate C 全部通过前，不建议把 broker 设为默认。

---

## 11. 风险登记

| # | 风险 | 等级 | 缓解 |
|---|---|---|---|
| R1 | 现有 `CONNECT`/透明直通缺口使“唯一出口”名不副实 | 高 | Gate A 先修，独立回归测试 |
| R2 | 部署环境禁用 userns，导致功能不可用并诱发运维回退 host | 高 | 启动探测 + UI 明示 + CI canary + 文档矩阵 |
| R3 | userns 扩大内核攻击面（提权类 CVE） | 中 | 内核补丁、最小镜像、seccomp；中期评估 gVisor |
| R4 | 代理成为单点故障与性能瓶颈 | 中 | 并发/超时/背压；失败即任务失败 |
| R5 | 允许列表域名解析与 rebinding/保留地址歧义 | 中 | 固定 IP、保留地址拒绝、显式 IP 条目 |
| R6 | 沙箱流量失去 MITM 正文证据 | 中 | v1 只记录元数据；后续按需为允许主机启用 CA |
| R7 | 命名空间/shim 泄漏，长期占用资源 | 中 | `PDEATHSIG`、任务清理、启动余量检查 |
| R8 | 同宿主 uid，跨任务文件读取仍可能（进程内被攻破） | 中 | 单租户已知边界；未来 userns 映射或每任务 uid |
| R9 | Landlock 不可用，缺少端口级纵深 | 低 | 不依赖；netns + seccomp 为主 |
| R10 | K8s/发行版差异导致“文档说支持、现场不可用” | 中 | Gate C 实测矩阵，禁止声称未验证组合 |

---

## 12. Go / No-Go 建议

**结论：有条件 GO（Conditional GO）。**

- **GO**：批准按 Gate A → B → C → D 推进 X-01，作为**显式 opt-in** 的第三种执行模式（`ARTEX_TOOL_SANDBOX=sandbox` + `ARTEX_SANDBOX_EGRESS=broker`），默认仍为 `host`。
- **No-Go（当前不批准）**：
  1. 不批准在 Gate A 完成前对外宣称“唯一出口代理”或“联网沙箱”——现有 `CONNECT` 与直通缺口会直接推翻该结论；
  2. 不批准在 Gate C（容器/K8s/AppArmor 矩阵）完成前把 broker 设为默认，或写入“生产可用”；
  3. 不批准依赖 Landlock 作为主控制（本沙箱 `ENOSYS`）；
  4. 不批准通过挂载 `docker.sock`、授予 `CAP_SYS_ADMIN`/`CAP_NET_ADMIN` 来实现隔离；
  5. 不批准任何形式的静默 host 回退。

spike 已证明方案 B 的核心假设成立（userns+netns 无特权可用、唯一出口通路可行、外部 TCP/DNS/宿主 loopback 不可达），因此进入实施阶段的技术风险可控；主要不确定性在部署环境是否允许 userns，以及必须先修的代理判定缺口。

---

## 13. 待决问题

1. 出口代理是复用 `traffic/`（增加 unix listener 与 CONNECT 判定）还是新建 `egress/` 包？倾向新建，避免录制与强制耦合；`traffic/` 的判定缺口仍需独立修复。
2. 沙箱流量是否需要正文证据？若需要，需设计“仅对允许主机签发短期 CA + 明确告知客户端”的方案，不能默认注入。
3. 每任务 netns 的创建时机：任务开始 vs 首次 Bash。前者更符合“每任务”，后者改动更小；建议任务级会话 + 空闲回收。
4. 端口策略默认值（仅 80/443）是否满足现有扫描工作流，需产品确认。
5. 是否引入 seccomp 过滤器拒绝 `setns`/`unshare`/`CLONE_NEW*`（纵深防御）及其对现有工具链的影响。

---

## 14. 参考

- `security/sandbox/sandbox.go:22-72`（模式、执行边界、工具包装）
- `security/sandbox/run_linux.go:59-103`（bubblewrap 参数）
- `security/sandbox/sandbox_test.go:89-135`（现有 canary）
- `traffic/egress.go:58-94`（允许列表匹配）
- `traffic/traffic.go:189-194, 243-267, 431-485`（代理、判定、直通）
- `server/manager.go:455-486`（出口拒绝留痕）
- `agent/worker.go:195-225`（代理环境变量）
- `Dockerfile:17-21`、`docker-compose.yml`、`docker-compose.hardened.yml`
- `docs/security-evolution/07-sandbox-and-egress.md:26-29`（当前限制）
- [X-01-netns-spike-record.md](X-01-netns-spike-record.md)（本次验证）
