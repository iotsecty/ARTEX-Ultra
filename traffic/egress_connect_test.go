package traffic

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// startProxyForTest opens a recording proxy on loopback, installs mode/allow and
// starts it, returning the address clients should use as HTTP(S)_PROXY.
func startProxyForTest(t *testing.T, mode, allow string) (*Traffic, string) {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tr.SetEgressPolicy(mode, allow)
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if addr := tr.listenAddr(); addr != "" {
			return tr, addr
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// readProxyHead reads a response status line and headers from br.
func readProxyHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var sb strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read proxy response: %v (got %q)", err, sb.String())
		}
		sb.WriteString(line)
		if line == "\r\n" || line == "\n" {
			return sb.String()
		}
	}
}

// TestProxyRejectsUnlistedHostHTTP covers the HTTP path: an unlisted host is
// refused with the explicit platform-policy body before any dial.
func TestProxyRejectsUnlistedHostHTTP(t *testing.T) {
	_, addr := startProxyForTest(t, EgressEnforce, "allowed.example")
	proxyURL, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get("http://127.0.0.1:9/denied")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "egress blocked") {
		t.Fatalf("block body does not name the platform policy: %q", body)
	}
}

// TestProxyRejectsUnlistedHostConnect is the X-01 regression: a CONNECT to an
// unlisted host must be refused before any tunnel exists. The bytes pipelined
// behind the CONNECT head are the old bypass — they must never reach the target.
func TestProxyRejectsUnlistedHostConnect(t *testing.T) {
	_, addr := startProxyForTest(t, EgressEnforce, "allowed.example")

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	reached := make(chan struct{}, 1)
	go func() {
		c, aerr := target.Accept()
		if aerr == nil {
			reached <- struct{}{}
			_ = c.Close()
		}
	}()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	head := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Addr(), target.Addr())
	if _, err := conn.Write(append([]byte(head), []byte("GARBAGE")...)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CONNECT status = %d, want 403 (body %q)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "egress blocked") {
		t.Fatalf("CONNECT block body does not name the platform policy: %q", body)
	}
	select {
	case <-reached:
		t.Fatal("denied CONNECT reached the target")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestProxyAllowsListedHostConnect proves the gate is not a blanket CONNECT
// block: a listed host still gets its tunnel and traffic flows both ways.
func TestProxyAllowsListedHostConnect(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, aerr := echo.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	_, addr := startProxyForTest(t, EgressEnforce, "127.0.0.1")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	head := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo.Addr(), echo.Addr())
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	status := readProxyHead(t, br)
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT to an allowed host was not established: %q", status)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read tunnel echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tunnel echo = %q, want %q", buf, "ping")
	}
}

// TestProxyRecordsConnectDenial checks the refusal is reported through the same
// callback that writes the policy decision and audit event for HTTP blocks.
func TestProxyRecordsConnectDenial(t *testing.T) {
	tr, addr := startProxyForTest(t, EgressEnforce, "allowed.example")
	events := make(chan [3]string, 1)
	tr.OnEgressBlock(func(host, method, target string) {
		events <- [3]string{host, method, target}
	})

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}); err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	select {
	case ev := <-events:
		if ev[0] != "127.0.0.1" || ev[1] != http.MethodConnect || !strings.Contains(ev[2], "127.0.0.1:9") {
			t.Fatalf("denial event = %v, want host/method/target for CONNECT 127.0.0.1:9", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT denial was not recorded")
	}
}
