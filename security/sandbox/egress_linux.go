//go:build linux

// Per-task network namespace + egress broker (opt-in: ARTEX_TOOL_SANDBOX=sandbox
// with ARTEX_SANDBOX_EGRESS=broker).
//
// One sandboxed command in broker mode:
//
//	host process (this package)
//	 ├─ egress broker: AF_UNIX listener -> dials the configured egress proxy
//	 └─ shim, re-executed with CLONE_NEWUSER|CLONE_NEWNET (the per-task namespace)
//	      ├─ brings loopback up (CAP_NET_ADMIN, held only inside that namespace)
//	      ├─ listens on 127.0.0.1:<port> and relays to the broker socket
//	      └─ bubblewrap (--unshare-all --share-net): filesystem confinement only
//	           └─ the requested command; its proxy env points at 127.0.0.1:<port>
//
// The namespace owns no interface but loopback and no route, so direct TCP/UDP
// and DNS fail; the only exit is the broker, which forwards to the proxy that is
// already configured for this deployment (traffic recording proxy or the global
// egress proxy). No docker.sock, no CAP_SYS_ADMIN on the host and no Landlock:
// the user namespace is created unprivileged and capabilities stay inside it.

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	// shimConfigEnv carries the JSON shimConfig into the re-executed shim. Its
	// presence is what turns the child process into the shim.
	shimConfigEnv = "ARTEX_SANDBOX_SHIM_CONFIG"
	// shimFailurePrefix marks shim-side (infrastructure) failures so the parent
	// can report them as errors instead of as a command exit status.
	shimFailurePrefix = "[artex-egress-shim] "
	shimFailureCode   = 125
)

// shimConfig is the contract between the parent process and the shim it
// re-executes inside the task namespace.
type shimConfig struct {
	Probe            bool     `json:"probe,omitempty"`
	Upstream         string   `json:"upstream,omitempty"` // host path of the broker socket
	UpstreamUserinfo string   `json:"upstream_userinfo,omitempty"`
	WorkingDir       string   `json:"working_dir,omitempty"`
	Shell            string   `json:"shell,omitempty"`
	Argv             []string `json:"argv,omitempty"`
	Env              []string `json:"env,omitempty"` // proxy variables already removed
}

// proxyEnvNames are removed from the command environment: broker mode replaces
// them with the shim address so nothing can dial the host proxy directly.
var proxyEnvNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY"}

// caEnvNames carry a CA bundle path; the file is mounted read-only so HTTPS
// through a MITM recording proxy keeps verifying inside the sandbox.
var caEnvNames = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}

// RunShimIfRequested takes over the process when it was re-executed as the
// egress shim, returning its exit code. Callers in main() must invoke it before
// doing any other work; (0, false) means "not a shim, continue normally".
func RunShimIfRequested() (int, bool) {
	raw := os.Getenv(shimConfigEnv)
	if raw == "" {
		return 0, false
	}
	var cfg shimConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		shimFail("invalid shim configuration: %v", err)
	}
	if cfg.Probe {
		if err := probeNamespace(); err != nil {
			shimFail("%v", err)
		}
		return 0, true
	}
	return runShim(cfg), true
}

func shimFail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, shimFailurePrefix+format+"\n", args...)
	os.Exit(shimFailureCode)
}

// runEgressBroker runs one command inside a fresh user+network namespace whose
// only egress is the broker. Every precondition is asserted up front; a failure
// is returned as an error and never falls back to host execution.
func runEgressBroker(ctx context.Context, req Request) (string, error) {
	upstream, err := upstreamProxy(req.Env)
	if err != nil {
		return "", err
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		return "", errors.New("task egress broker requires bubblewrap (bwrap) for filesystem confinement; refusing host execution")
	}
	root, err := workspace(req.WorkingDir)
	if err != nil {
		return "", err
	}
	if err := probeTaskNamespace(ctx); err != nil {
		return "", fmt.Errorf("task egress broker preflight failed: %w", err)
	}
	if err := probeUpstream(ctx, upstream.addr); err != nil {
		return "", fmt.Errorf("task egress broker preflight failed: egress proxy %s is unreachable: %w", upstream.addr, err)
	}
	broker, err := newEgressBroker(upstream.addr)
	if err != nil {
		return "", fmt.Errorf("task egress broker: %w", err)
	}
	defer broker.Close()

	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("task egress broker: locate executable: %w", err)
	}
	cfg := shimConfig{
		Upstream:   broker.path,
		WorkingDir: root,
		Shell:      req.Shell,
		Argv:       req.Argv,
		Env:        commandEnv(req.Env),
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("task egress broker: encode shim configuration: %w", err)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, self)
	cmd.Env = []string{shimConfigEnv + "=" + string(encoded), "PATH=" + os.Getenv("PATH")}
	cmd.SysProcAttr = namespaceProcAttr()
	var out strings.Builder
	cmd.Stdin = req.Stdin
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	body := out.String()
	if runCtx.Err() != nil {
		return body, fmt.Errorf("sandbox command did not terminate: %w", runCtx.Err())
	}
	if strings.Contains(body, shimFailurePrefix) {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == shimFailureCode {
			return body, fmt.Errorf("task egress broker: %s", strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), shimFailurePrefix)))
		}
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Sprintf("%s\n[exit code %d]", body, exit.ExitCode()), nil
	}
	if err != nil {
		return body, fmt.Errorf("start task namespace shim: %w", err)
	}
	return body, nil
}

// namespaceProcAttr creates the per-task namespace unprivileged: the child is
// mapped to the invoking uid/gid, so its capabilities (CAP_NET_ADMIN included)
// are valid only inside the new user+network namespace.
func namespaceProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
		Setpgid:                    true,
	}
}

// probeTaskNamespace asserts that this deployment can build the namespace and
// bring loopback up. It runs the shim in probe mode, so it exercises exactly the
// code path a real command uses.
func probeTaskNamespace(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, self)
	cmd.Env = []string{shimConfigEnv + `={"probe":true}`}
	cmd.SysProcAttr = namespaceProcAttr()
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		reason = strings.TrimSpace(strings.TrimPrefix(reason, shimFailurePrefix))
		if reason == "" {
			reason = err.Error()
		}
		return fmt.Errorf("cannot create a per-task user/network namespace or enable loopback (%s); refusing to run without the broker", reason)
	}
	return nil
}

// probeNamespace is the shim half of the preflight: loopback must come up inside
// the namespace and accept a loopback connection.
func probeNamespace() error {
	if err := bringLoopbackUp(); err != nil {
		return fmt.Errorf("enable loopback in the task namespace: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on task namespace loopback: %w", err)
	}
	defer ln.Close()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("loopback is not usable in the task namespace: %w", err)
	}
	conn.Close()
	return nil
}

func probeUpstream(ctx context.Context, addr string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// upstream is the egress proxy this deployment already uses plus the optional
// proxy credentials, which are re-exposed on the local broker URL so clients
// keep sending Proxy-Authorization without seeing the host address.
type upstream struct {
	addr string
	user *url.Userinfo
}

// upstreamProxy reads the proxy the command environment already carries (the
// recording MITM proxy or the global egress proxy injected by the worker).
func upstreamProxy(env []string) (upstream, error) {
	values := map[string]string{}
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[strings.ToUpper(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	raw := ""
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if values[name] != "" {
			raw = values[name]
			break
		}
	}
	if raw == "" {
		return upstream{}, fmt.Errorf("task egress broker needs an egress proxy (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY); configure the traffic/global proxy or use %s=host", ModeEnv)
	}
	target := raw
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return upstream{}, fmt.Errorf("task egress broker: invalid egress proxy %q: %w", raw, err)
	}
	if parsed.Scheme != "http" {
		return upstream{}, fmt.Errorf("task egress broker supports only http:// forward proxies (got %q); the broker relays the client's proxy protocol unchanged, so socks5/https upstreams need %s=host", parsed.Scheme, ModeEnv)
	}
	if parsed.Host == "" {
		return upstream{}, fmt.Errorf("task egress broker: egress proxy %q has no host", raw)
	}
	return upstream{addr: parsed.Host, user: parsed.User}, nil
}

// commandEnv drops proxy variables so the sandboxed command can only see the
// broker, keeping everything else (proxy CA paths, locale) as provided.
func commandEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			out = append(out, entry)
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(name))
		drop := false
		for _, proxy := range proxyEnvNames {
			if upper == proxy {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, entry)
		}
	}
	return out
}

// caBinds returns the CA bundle paths referenced by the command environment,
// deduplicated, for read-only mounts into the filesystem sandbox.
func caBinds(env []string) []string {
	var binds []string
	seen := map[string]bool{}
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(name))
		relevant := false
		for _, ca := range caEnvNames {
			if upper == ca {
				relevant = true
				break
			}
		}
		if relevant && filepath.IsAbs(value) && !seen[value] {
			seen[value] = true
			binds = append(binds, value)
		}
	}
	return binds
}

// egressBroker accepts AF_UNIX connections from the task namespace and relays
// them to the egress proxy over the host network stack.
type egressBroker struct {
	path     string
	upstream string
	listener net.Listener
	dir      string
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

func newEgressBroker(upstreamAddr string) (*egressBroker, error) {
	dir, err := os.MkdirTemp("", "artex-egress-")
	if err != nil {
		return nil, fmt.Errorf("create broker directory: %w", err)
	}
	path := filepath.Join(dir, "broker.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("listen on broker socket: %w", err)
	}
	broker := &egressBroker{path: path, upstream: upstreamAddr, listener: listener, dir: dir, conns: map[net.Conn]struct{}{}}
	go broker.serve()
	return broker, nil
}

func (b *egressBroker) serve() {
	for {
		client, err := b.listener.Accept()
		if err != nil {
			return
		}
		go b.relay(client)
	}
}

func (b *egressBroker) relay(client net.Conn) {
	if !b.track(client) {
		client.Close()
		return
	}
	defer b.untrack(client)
	// Only the broker connects out; the namespace itself has no route.
	host, err := net.DialTimeout("tcp", b.upstream, 10*time.Second)
	if err != nil {
		client.Close()
		return
	}
	if !b.track(host) {
		host.Close()
		return
	}
	defer b.untrack(host)
	spliceConns(client, host)
}

func (b *egressBroker) track(conn net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns == nil {
		return false
	}
	b.conns[conn] = struct{}{}
	return true
}

func (b *egressBroker) untrack(conn net.Conn) {
	b.mu.Lock()
	if b.conns != nil {
		delete(b.conns, conn)
	}
	b.mu.Unlock()
	conn.Close()
}

func (b *egressBroker) Close() {
	b.listener.Close()
	b.mu.Lock()
	conns := b.conns
	b.conns = nil
	b.mu.Unlock()
	for conn := range conns {
		conn.Close()
	}
	os.RemoveAll(b.dir)
}

// runShim is the shim entry point: it runs inside the task namespace as its
// owner, configures loopback, exposes the broker on a loopback port and executes
// the confined command through bubblewrap (filesystem confinement only; the
// network namespace is inherited on purpose).
func runShim(cfg shimConfig) int {
	if err := bringLoopbackUp(); err != nil {
		shimFail("enable loopback in the task namespace: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		shimFail("listen on task namespace loopback: %v", err)
	}
	defer listener.Close()
	proxyURL := url.URL{Scheme: "http", Host: listener.Addr().String()}
	env := append(proxyEnv(proxyURL.String()), cfg.Env...)
	argv, err := bubblewrapArgs(cfg.WorkingDir, Request{WorkingDir: cfg.WorkingDir, Env: env, Shell: cfg.Shell, Argv: cfg.Argv}, bwrapOptions{ShareNet: true, ExtraBinds: caBinds(env)})
	if err != nil {
		shimFail("%v", err)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		shimFail("start confined command: %v", err)
	}
	go relayToBroker(listener, cfg.Upstream)
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		shimFail("confined command failed to run: %v", err)
	}
	return 0
}

// proxyEnv points every proxy-aware tool at the shim. NO_PROXY is deliberately
// absent: a bypass would be a direct connection, which this namespace cannot
// make anyway, so the only working path stays the broker.
func proxyEnv(proxyURL string) []string {
	return []string{
		"HTTP_PROXY=" + proxyURL, "HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL, "https_proxy=" + proxyURL,
		"ALL_PROXY=" + proxyURL, "all_proxy=" + proxyURL,
		"NODE_USE_ENV_PROXY=1",
	}
}

func relayToBroker(listener net.Listener, socket string) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		go func(client net.Conn) {
			broker, err := net.DialTimeout("unix", socket, 10*time.Second)
			if err != nil {
				client.Close()
				return
			}
			spliceConns(client, broker)
		}(client)
	}
}

func spliceConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(a, b); closeWrite(a) }()
	go func() { defer wg.Done(); io.Copy(b, a); closeWrite(b) }()
	wg.Wait()
	a.Close()
	b.Close()
}

func closeWrite(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
		return
	}
	_ = conn.Close()
}

// ifreq mirrors struct ifreq for the SIOC[GS]IFFLAGS ioctls.
type ifreq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

// bringLoopbackUp sets IFF_UP on lo. It needs CAP_NET_ADMIN in the namespace's
// owning user namespace and nothing on the host, so no privileged helper, no
// docker.sock and no host CAP_SYS_ADMIN are involved.
func bringLoopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var req ifreq
	copy(req.Name[:], "lo")
	if err := ifreqIoctl(fd, syscall.SIOCGIFFLAGS, &req); err != nil {
		return err
	}
	req.Flags |= syscall.IFF_UP | syscall.IFF_RUNNING
	return ifreqIoctl(fd, syscall.SIOCSIFFLAGS, &req)
}

func ifreqIoctl(fd int, request uintptr, req *ifreq) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(req)))
	if errno != 0 {
		return errno
	}
	return nil
}
