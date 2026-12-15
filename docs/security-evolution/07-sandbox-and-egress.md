# 07 — 运行隔离与出站控制（实现边界）

本文件说明**已经强制生效的控制**、**仍然依赖部署的边界**，以及为什么这样取舍。

## 可选任务沙箱

`ARTEX_TOOL_SANDBOX` 默认为 `host`，保持已有命令行扫描、PTY、后台任务和 stdio MCP 的部署兼容性。
仅显式设为 `sandbox` 才启用严格本地隔离。严格模式下非 Linux、缺少 `bwrap`、命名空间创建失败、
工作区无法建立或命令启动失败都会返回错误，绝不回退宿主执行。

Linux 后端使用 `bubblewrap`：从空 tmpfs 根开始，仅只读挂载运行程序所需的 `/bin`、`/usr`、
共享库和少量系统配置，不挂载 `/root`、`/app/data` 或宿主临时目录；仅当前任务/会话目录可写。`--unshare-all`
创建独立 user、PID、IPC、UTS 与 network namespace；`--clearenv` 提供最小环境；
`--new-session --die-with-parent` 分离控制终端并约束生命周期。

- 内置 Read/Write/Edit/MultiEdit/LS/Glob 限制在工作区，绝对路径、`..` 和符号链接逃逸均被拒绝。
- Bash、自定义 command、Python script 统一走该后端；Grep 通过沙箱内的 `rg` 执行。
- 秘密变量在执行边界再次拒绝；非敏感代理配置不能绕过空网络命名空间。
- SDK 后台任务、Monitor 和 PTY shell 在沙箱模式禁用，避免其直接调用 `os/exec`。
- stdio MCP 尚未实现 per-server 隔离，因此沙箱模式拒绝启动。HTTP MCP 是另一个外部信任域，
  不受本地 namespace 自动保护，必须由操作员单独授权。

实现位于 `security/sandbox/`。Docker 镜像安装 `bubblewrap`；不需要 Docker socket，也不添加
`SYS_ADMIN`。内核是否允许 unprivileged user namespaces 仍取决于部署环境；不能创建时命令失败。

**当前功能限制**：独立 network namespace 会拒绝严格模式下的所有 Bash 网络，不是联网扫描代理。
严格模式只适合本地分析、离线样本处理和受控的 WebFetch/HTTP 工具；联网命令行扫描继续使用默认
`host` 模式及现有代理策略。
安全的“每任务联网 namespace + 强制出口代理”仍是后续工作，不能用 `HTTP_PROXY` 环境变量冒充。

## 已强制（代码层，可测试）

| 控制 | 位置 | 行为 |
|---|---|---|
| 出站白名单 | `traffic/egress.go` + `sink.Request` + `traffic/gate.go` | 强制模式下，代理在**建立连接前**返回 403；匹配精确主机、`.suffix`、CIDR、IP、`*`。HTTP 请求由 `sink.Request` 拦截；`CONNECT` 由代理端口前的 gate 在回复 `200 Connection Established` 之前按同一白名单拒绝（go-mitmproxy 的 `Request` 钩子不处理 `CONNECT`），并保留 `upstreamFor` 在拨号前兜底。覆盖 Bash（经 `HTTP_PROXY`）与 `WebFetch`（经记录代理）。 |
| 出站拒绝留痕 | `server/manager.go` 的 `OnEgressBlock` | 每次拒绝写一条 `sec_policy_decisions`（tool=egress）与一条审计事件。 |
| 搜索旁路封堵 | `guard.preToolUse` | 强制模式下，`web_search` 走独立出口、不经代理，因此直接拒绝，除非白名单为 `*`。 |
| 主机逃逸信号 | `security/policy/assess.go` | `/var/run/docker.sock`、`/proc/1/root`、`/proc/*/environ`、`nsenter`、`mount --bind`、`chroot /` 单独命中即 critical → quarantine。 |
| 凭据环境隔离 | `security/policy/isolate.go` | 敏感变量在启动时移出进程环境；已用真实子进程断言。 |
| 只读初始接触 | 运行策略开关 | 非只读白名单工具一律拦截。 |
| fail-closed | 运行策略开关（默认开） | 评估失败时高风险操作被拒绝。 |

危险反序列化与目标产物执行的命令级审批见
[`09-artifact-execution-guard.md`](09-artifact-execution-guard.md)。该控制不是沙箱。

## 仍然依赖部署（代码无法单独保证）

1. **安全的联网扫描沙箱**：如上文所述，严格模式 Bash 无网络，host 兼容模式不具任务隔离。
2. **应用内 HTTP/MCP 出口**：WebFetch、远程 MCP 和 LLM 调用不是 Bash 子进程，不由该 namespace 自动拦截；
   分别依赖现有代理白名单、显式信任配置和部署网络策略。
3. **文件工具路径约束不是内核文件沙箱**：内置文件工具做路径和符号链接校验；Bash 的 mount 隔离才由内核提供。
4. **凭据撤销 / Kill Switch**：已提供紧急停止——冻结全部工具调用、暂停所有非终态任务并吊销全部会话
   （token epoch）；仍然没有“撤销某个外部凭据/隔离某台节点”的通道。
5. **容器镜像与真实部署验收**：CI 的 Linux canary 验证 namespace 行为；镜像构建及生产内核兼容性需部署环境验证。

## 为什么不做"看起来像沙箱"的假隔离

任务书要求"未授权目标和越权工具调用可被阻断"并且"检测组件失效时高风险不 fail-open"。
一个只在 UI 上显示"已沙箱"、实际仍以宿主机权限执行的设计，会让操作者高估安全性。
因此这里选择：**能强制的强制（出站白名单、主机逃逸拦截、凭据剥离），不能强制的明确写清楚**。

## 验收参考

```
$ go test ./security/sandbox                         # 配置、路径、失败关闭
$ sudo apt-get install -y bubblewrap                 # Linux canary 前置条件
$ go test ./security/sandbox -run TestBubblewrapCanary -v
```

canary 只写一个临时工作区标记，检查工作区外临时文件不可读、父进程秘密不可见、
直接 TCP socket 被拒绝；不联网、不读真实凭据、不持久化。CI 中缺少 bwrap 或 namespace
创建失败是测试失败，不会以 skip 形成虚假的安全通过。
