# X-01 可行性验证记录：每任务网络命名空间与出口代理

- 日期：2026-12-15
- 环境：本任务沙箱（非生产、无特权）
- 目的：在实现前验证 ADR-0009 方案 B 的核心内核假设；不修改产品代码、不连接未授权目标
- 结论摘要：**核心假设成立**；`bwrap` 与 Docker 在本沙箱缺失，`Landlock` 不可用；另发现现有出口策略的 `CONNECT` 缺口（见 §8）

---

## 0. 环境基线

```bash
$ uname -a
Linux team-5-mvkxl 6.18.5 #1 SMP Wed Jan 28 20:01:07 UTC 2026 x86_64 GNU/Linux
$ cat /etc/os-release | head -3
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
$ id
uid=1000(trae) gid=1000(trae) groups=1000(trae)
$ grep -E 'Seccomp|CapEff|CapBnd|NoNewPrivs' /proc/self/status
CapEff:	0000000000000000
CapBnd:	00000000a80425fb
NoNewPrivs:	0
Seccomp:	0
Seccomp_filters:	0
$ cat /proc/sys/user/max_user_namespaces
7504
$ cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo "no unprivileged_userns_clone knob"
no unprivileged_userns_clone knob
$ cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo "no apparmor userns knob"
no apparmor userns knob
$ cat /sys/kernel/security/lsm 2>/dev/null || echo "lsm list unreadable"
lsm list unreadable
$ cat /proc/self/attr/current 2>/dev/null || echo unreadable
unreadable
```

工具可用性：

| 工具 | 路径 |
|---|---|
| `unshare` | `/usr/bin/unshare` |
| `ip` | `/usr/bin/ip` |
| `nsenter` | `/usr/bin/nsenter` |
| `python3` | `/usr/local/bin/python3`（3.13.5，支持 `os.unshare`） |
| `curl` | `/usr/bin/curl` |
| `go` | 系统 1.25.1；`GOTOOLCHAIN=auto` 解析到 1.26.3（满足 go.mod） |
| `bwrap` | **缺失** |
| `docker` / `podman` | **缺失** |
| `socat` | **缺失** |
| `slirp4netns` / `pasta` | **缺失** |
| `nft` / `iptables` | **缺失** |

说明：`CapEff=0` 表示进程没有任何有效 capability，因此以下结果都是在**完全无特权**条件下得到的。

---

## 1. S1：unprivileged user + network namespace

命令：

```bash
$ unshare -Urn true; echo "exit=$?"
exit=0
$ unshare -Urn sh -c 'ip -o link; echo "--addr--"; ip -o addr; echo "--route--"; ip route; readlink /proc/self/ns/net'
1: lo: <LOOPBACK> mtu 65536 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
--addr--
--route--
net:[4026532435]
```

结论：

- `CLONE_NEWUSER|CLONE_NEWNET` 在零 capability 下可创建；
- 新 netns 只有 `lo` 且 **DOWN**、无地址、**无路由**（这本身已阻断一切外部连接）；
- 需要在新 netns 内把 `lo` 拉起（需要该 userns 内的 `CAP_NET_ADMIN`，由 userns 自动拥有）才能使用本地 shim。

### 1.1 对照：特权 netns 不可用

```bash
$ unshare -n true; echo "exit=$?"
unshare: unshare failed: 不允许的操作
exit=1
$ ip netns add x01probe
mkdir /run/netns failed: Permission denied
```

结论：不能依赖 `ip netns`/特权助手；方案必须走 unprivileged userns。

### 1.2 每任务 netns 唯一性

```bash
$ for i in 1 2 3; do unshare -Urn readlink /proc/self/ns/net; done
net:[4026532365]
net:[4026532434]
net:[4026532502]
```

结论：连续创建得到不同 inode，可作为“每任务一个 netns”的基础。

---

## 2. S2：宿主 loopback 与外部地址不可达，AF_UNIX 可达

测试方式：宿主侧监听一个 TCP 端口与一个路径名 AF_UNIX socket；在 `unshare -Urn` 内分别尝试连接。

```bash
$ python3 /tmp/x01-spike/netns_probe.py
[netns] inode: net:[4026532366]
[netns] TCP 127.0.0.1:50745: BLOCKED ([Errno 101] Network is unreachable)
[netns] AF_UNIX connect: CONNECTED
[netns] TCP 203.0.113.1:80 (TEST-NET-3): BLOCKED ([Errno 101] Network is unreachable)
[host] listener on 127.0.0.1:50745
[host] connect to 127.0.0.1:50745: OK
[host] unix listener on /tmp/x01-spike/egress.sock
```

要点：

- 宿主 loopback 端口在 netns 内不可达（`ENETUNREACH`），因此沙箱无法访问管理 API、PostgreSQL、录制代理；
- 路径名 AF_UNIX socket 可跨 netns 访问（本内核实测），这是“宿主代理 → 任务 shim”通路的基础；
- 外部地址 `203.0.113.1:80`（RFC 5737 TEST-NET-3，保留文档地址）在路由层即失败，**未发出任何报文**。

脚本：

```python
# netns_probe.py
import os, socket, subprocess

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0)); srv.listen(1)
PORT = srv.getsockname()[1]
print("[host] listener on 127.0.0.1:%d" % PORT)
c = socket.create_connection(("127.0.0.1", PORT), timeout=2); c.close()
print("[host] connect to 127.0.0.1:%d: OK" % PORT)

UNIX = "/tmp/x01-spike/egress.sock"
try: os.unlink(UNIX)
except FileNotFoundError: pass
us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); us.bind(UNIX); us.listen(1)
print("[host] unix listener on %s" % UNIX)

probe = r'''
import os, socket
PORT=%d; UNIX=%r
def try_tcp():
    s=socket.socket(); s.settimeout(2)
    try:
        s.connect(("127.0.0.1",PORT)); print("[netns] TCP 127.0.0.1:%%d: CONNECTED (LEAK)"%%PORT)
    except OSError as e: print("[netns] TCP 127.0.0.1:%%d: BLOCKED (%%s)"%%(PORT,e))
    finally: s.close()
def try_unix():
    s=socket.socket(socket.AF_UNIX); s.settimeout(2)
    try:
        s.connect(UNIX); print("[netns] AF_UNIX connect: CONNECTED")
    except OSError as e: print("[netns] AF_UNIX connect: BLOCKED (%%s)"%%e)
    finally: s.close()
def try_external():
    s=socket.socket(); s.settimeout(2)
    try:
        s.connect(("203.0.113.1",80)); print("[netns] TCP 203.0.113.1:80: CONNECTED (LEAK)")
    except OSError as e: print("[netns] TCP 203.0.113.1:80 (TEST-NET-3): BLOCKED (%%s)"%%e)
    finally: s.close()
print("[netns] inode:", os.readlink("/proc/self/ns/net"))
try_tcp(); try_unix(); try_external()
''' % (PORT, UNIX)

subprocess.run(["unshare","-Urn","python3","-c",probe])
srv.close(); us.close(); os.unlink(UNIX)
```

---

## 3. S3：netns 内 shim + 宿主 AF_UNIX 代理的端到端通路

目标：验证“任务内唯一出口”——sandbox 内只连 `127.0.0.1:<shim>`，shim 再经 AF_UNIX 到达宿主代理；同时外部 TCP 仍不可达。

```bash
$ python3 /tmp/x01-spike/broker_spike.py
[netns] netns inode: net:[4026532365]
[netns] loopback brought UP
[netns] in-namespace shim listening on 127.0.0.1:41171
[netns] broker round-trip: ALLOWED
[netns] direct external TCP: BLOCKED ([Errno 101] Network is unreachable)
[host] egress proxy unix socket: /tmp/x01-spike/egress.sock
[host-proxy] received: GET http://example.com/ HTTP/1.1
```

结论：

- netns 内拉起 `lo` 后，本地 shim 可用；
- shim → 宿主 AF_UNIX → 宿主“代理”的链路可传输完整 HTTP 请求；
- 同一进程内直连外部地址仍失败，说明 loopback 可用不会带来外部出口；
- 生产实现中 shim 只做字节转发，策略判定全部在宿主代理（ADR-0009 §6.2）。

关键脚本（`inner.py`，在 `unshare -Urn` 内执行）：

```python
import os, socket, struct, sys, threading, time, fcntl

SOCK = sys.argv[1]

SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack("16sH", b"lo", 0)
flags = struct.unpack("16sH", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH", b"lo", flags | IFF_UP))
s.close()
print("[netns] netns inode:", os.readlink("/proc/self/ns/net"))
print("[netns] loopback brought UP")

ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", 0)); ls.listen(4)
PORT = ls.getsockname()[1]
print("[netns] in-namespace shim listening on 127.0.0.1:%d" % PORT)

def relay():
    while True:
        try: c, _ = ls.accept()
        except OSError: return
        u = socket.socket(socket.AF_UNIX)
        try:
            u.connect(SOCK)
            d = c.recv(4096); u.sendall(d)
            c.sendall(u.recv(4096))
        except OSError as e:
            print("[netns] relay error:", e)
        finally:
            c.close(); u.close()

threading.Thread(target=relay, daemon=True).start()
time.sleep(0.2)

c = socket.create_connection(("127.0.0.1", PORT), timeout=2)
c.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
print("[netns] broker round-trip:", c.recv(4096).split(b"\r\n\r\n")[-1].decode())
c.close()

x = socket.socket(); x.settimeout(2)
try:
    x.connect(("203.0.113.1", 80)); print("[netns] direct external TCP: CONNECTED (LEAK)")
except OSError as e:
    print("[netns] direct external TCP: BLOCKED (%s)" % e)
finally:
    x.close()
```

---

## 4. S4：DNS 旁路

```bash
$ python3 /tmp/x01-spike/dns_probe.py
[netns] resolv.conf: nameserver 10.97.214.215
[netns] direct DNS ipv4 : BLOCKED ([Errno 101] Network is unreachable)
[netns] direct DNS ipv6 : BLOCKED ([Errno 99] Cannot assign requested address)
[netns] getaddrinfo(example.com): FAILED ([Errno -3] Temporary failure in name resolution)
```

结论：

- netns 内保留了宿主 `/etc/resolv.conf` 的内容，但 nameserver 路由不可达，DNS 无法旁路；
- 直接 UDP/TCP 53 与 IPv6 均失败；
- 生产实现中域名解析只在宿主代理内进行，并受允许列表与保留地址规则约束（ADR-0009 §6.3）；
- 该测试未向 10.97.214.215 发出有效查询（路由层失败）。

---

## 5. S5：mount namespace 内 bind mount AF_UNIX socket

用于确认：即使 bwrap 建立独立 mount namespace，把宿主代理 socket 绑定进沙箱的路径仍然可用（本方案 v1 实际上不需要该 bind，因为 shim 在 bwrap 之外；此测试作为备选路径验证）。

```bash
$ unshare -Urnm sh -c '
  mount --bind /tmp/x01-spike/egress.sock /tmp/x01-spike/mnt/egress.sock
  stat -c "%F %a" /tmp/x01-spike/mnt/egress.sock
  python3 -c "...connect..."
'
[mntns] bind-mounted socket: socket 600
[mntns] connect via bind-mounted path: CONNECTED
```

结论：mount ns + netns 同时隔离时，路径名 socket 仍可通过 bind mount 暴露；`0600` 权限保留。

---

## 6. S6：现有严格模式在缺 bwrap 时 fail-closed

```bash
$ go test ./security/sandbox -run TestBubblewrapCanary -count=1 -v
=== RUN   TestBubblewrapCanary
    sandbox_test.go:118: bubblewrap must execute the canary: tool sandbox requires bubblewrap (bwrap); refusing host execution; output=
--- FAIL: TestBubblewrapCanary (0.00s)
FAIL
FAIL	github.com/Autumn-27/artex/security/sandbox	0.011s
```

结论：

- 本沙箱没有 `bwrap`，严格模式没有回退宿主，符合 fail-closed 设计；
- 因此本次无法复验 bwrap 的文件系统隔离与 `--unshare-all` 行为，需在 CI/镜像环境验证（CI 已安装 bubblewrap，见 `.github/workflows/ci.yml:28-40`）；
- 该失败也说明：新增 canary 不应在缺依赖时 skip，否则会形成虚假的安全通过。

其余 sandbox 单元测试通过：

```bash
$ go test ./security/sandbox -run 'TestModeDefaultsToCompatibleHost|TestToolsConfinePathsAndBackground|TestContainedPathRejectsEscapesAndSymlinks|TestRunRejectsSecretEnvironment' -count=1
ok  	github.com/Autumn-27/artex/security/sandbox	0.015s
```

---

## 7. S7：Landlock 可用性

```bash
$ go run .   # 调用 landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
LANDLOCK UNAVAILABLE: function not implemented
```

结论：

- 本内核/沙箱不提供 Landlock（`ENOSYS`），不能把它作为网络出口的主控制或必要条件；
- ADR-0009 因此以 netns 为主，seccomp 仅作纵深防御；若未来部署内核支持，可再评估端口级约束。

---

## 8. S8：现有出口代理的 CONNECT 判定缺口（重要发现）

测试程序：用仓库自身 `traffic` 包启动录制代理，允许列表仅 `allowed.example`，分别发送普通 HTTP 请求与原始 `CONNECT`。

```bash
$ GOTOOLCHAIN=go1.26.3 go run .
HTTP blocked.example: status 403
CONNECT 127.0.0.1:41563 -> HTTP/1.1 200 Connection Established
CONNECT tunnel payload: ""
time="..." level=error msg=EOF host="127.0.0.1:41563" in=Proxy.entry.httpsDialFirstAttack
```

结论：

- 普通 HTTP 请求被正确拒绝（403）；
- **未在允许列表中的 `CONNECT` 仍返回 200**，说明允许列表没有在 `CONNECT` 阶段生效；
- 代码依据：go-mitmproxy 的 `proxy/entry.go:220-253` 对 `CONNECT` 只触发 `Requestheaders`，而 `traffic/traffic.go:431-456` 的 `sink` 只实现 `Request`；
- 另外 `traffic/traffic.go:474-485` 的透明直通是 fail-open（不判定、不记录），目标方可诱导；
- 因此 ADR-0009 把“`CONNECT` 判定 + 关闭强制模式直通”列为实施前置 Gate A，而不是沙箱的可选项。

测试程序核心代码（临时目录，未写入仓库）：

```go
tr, _ := traffic.Open(dir, proxyAddr)
tr.SetEgressPolicy(traffic.EgressEnforce, "allowed.example")
go tr.Start()

// 1) 普通 HTTP → 期望 403
client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
    return &url.URL{Scheme: "http", Host: proxyAddr}, nil
}}}
resp, _ := client.Get("http://blocked.example/")
fmt.Println("HTTP blocked.example: status", resp.StatusCode)

// 2) 原始 CONNECT 到同一未授权主机 → 实测 200
c, _ := net.Dial("tcp", proxyAddr)
fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Addr(), target.Addr())
line, _ := bufio.NewReader(c).ReadString('\n')
fmt.Println("CONNECT ->", strings.TrimSpace(line))
```

---

## 9. 结果矩阵

| 假设 | 结果 | 证据 |
|---|---|---|
| 无 capability 可创建 user+net namespace | 通过 | S1 |
| 每任务 netns 相互独立 | 通过 | S1.2 |
| netns 内无外部路由，直连失败 | 通过 | S1、S2 |
| 宿主 loopback 服务不可达 | 通过 | S2 |
| netns 内 loopback 可拉起并使用 | 通过 | S3 |
| netns → 宿主 AF_UNIX 代理通路可行 | 通过 | S2、S3、S5 |
| DNS 无法旁路 | 通过 | S4 |
| mount ns 不破坏 socket 通路 | 通过 | S5 |
| 现有严格模式 fail-closed | 通过（缺 bwrap 时失败） | S6 |
| 现有出口策略覆盖 CONNECT | **不通过（缺口）** | S8 |
| Landlock 可作补充控制 | **不可用（ENOSYS）** | S7 |
| 容器内 userns 可用（Docker/K8s） | **未验证（本沙箱无 Docker）** | 环境基线 |
| bwrap 文件系统隔离复验 | **未验证（缺 bwrap）** | S6 |

---

## 10. 限制与说明

1. 本沙箱没有 Docker/Podman，无法验证 `docker-compose.hardened.yml` 下 seccomp/AppArmor 对 `unshare(CLONE_NEWUSER|CLONE_NEWNET)` 的影响；这是 ADR-0009 Gate C 的内容。
2. 本沙箱没有 `bwrap`，文件系统隔离沿用现有实现与 CI canary，本次未重复验证。
3. S3 的“宿主代理”是 Python 写的协议替身，用于验证字节通路与 shim 模型；不是产品代理，也未验证允许列表（允许列表缺口由 S8 单独验证）。
4. 所有连接尝试仅限 loopback 与 RFC 5737 保留地址（`203.0.113.0/24`）及 `1.1.1.1:53`；路由层失败，未扫描、未连接任何未授权目标。
5. 未修改产品代码；未提交、未推送；未改动许可证与上游署名。
6. 生产实现需在 CI 增加与 S1–S5 等价的自动化 canary，且缺 userns/bwrap 时必须失败而非 skip。

---

## 11. 复现方式

临时脚本位于本沙箱 `/tmp/x01-spike/`（不属于交付物）：

| 文件 | 用途 |
|---|---|
| `netns_probe.py` | S2：loopback/外部 TCP、AF_UNIX 可达性 |
| `inner.py` + `broker_spike.py` | S3：netns 内 shim 与宿主 AF_UNIX 往返 |
| `dns_probe.py` | S4：DNS/IPv6 旁路 |
| `landlock/main.go` | S7：Landlock ABI 探测 |
| `proxyconnect/main.go` | S8：`CONNECT` 允许列表缺口 |

运行前置：Linux、允许 unprivileged userns、`python3`；S7/S8 需要 Go 1.26.3 与仓库依赖（`GOTOOLCHAIN=go1.26.3`）。
