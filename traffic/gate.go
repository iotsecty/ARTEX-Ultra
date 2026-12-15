package traffic

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
)

// maxGateHead bounds the request line plus headers the gate buffers before it
// hands a connection to the embedded proxy. Anything larger is dropped instead
// of buffered without limit.
const maxGateHead = 64 << 10

// serveGate accepts client connections and relays them to the embedded proxy.
//
// CONNECT requests are checked against the outbound policy first. This cannot be
// done from an addon: go-mitmproxy's handleConnect answers "200 Connection
// Established" before it dials the target, and its Request hook is never called
// for CONNECT. A listener in front of the proxy is the only place that can
// refuse the tunnel before it exists.
//
// Requests other than the first one on a connection are relayed verbatim, so a
// CONNECT pipelined behind another request does not pass through here. That case
// is still refused by shouldInterceptHost + upstreamFor before any dial, so no
// bytes reach a host outside the allowlist.
func (t *Traffic) serveGate(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if t.stopping() {
				return nil
			}
			return err
		}
		go t.gateConn(conn)
	}
}

// gateConn inspects the first request of a client connection. A CONNECT to a
// host the policy does not allow gets an explicit 403 with the platform-policy
// body and the connection is closed; everything else is relayed to the embedded
// proxy unchanged.
func (t *Traffic) gateConn(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	head, method, target, err := readRequestHead(br)
	if err != nil {
		// Not HTTP/1.x, or an oversized head: drop it, as a bare proxy port would.
		return
	}
	if method == http.MethodConnect && !t.egressAllowed(target) {
		host := hostOnly(target)
		t.emitEgressBlock(host, method, "CONNECT "+target)
		_, _ = io.WriteString(client, connectBlockedResponse(host))
		return
	}
	backend, err := net.Dial("tcp", t.backendAddr)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer backend.Close()
	if _, err := backend.Write(head); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(backend, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, backend)
		done <- struct{}{}
	}()
	<-done
}

// readRequestHead consumes the request line and headers of the first HTTP/1.x
// request on a connection and returns them verbatim, plus the method and request
// target. Only the head is inspected; bodies and tunnel bytes pass through
// untouched.
func readRequestHead(br *bufio.Reader) (head []byte, method, target string, err error) {
	var buf []byte
	readLine := func() ([]byte, error) {
		var line []byte
		for {
			frag, rerr := br.ReadSlice('\n')
			line = append(line, frag...)
			buf = append(buf, frag...)
			if len(buf) > maxGateHead {
				return nil, errors.New("request head too large")
			}
			if rerr == bufio.ErrBufferFull {
				continue
			}
			return line, rerr
		}
	}
	line, err := readLine()
	if err != nil {
		return nil, "", "", err
	}
	fields := bytes.Fields(line)
	if len(fields) < 2 {
		return nil, "", "", errors.New("malformed request line")
	}
	method, target = string(fields[0]), string(fields[1])
	for {
		line, err = readLine()
		if err != nil {
			return nil, "", "", err
		}
		if len(line) <= 2 { // empty line: "\r\n" or "\n" ends the head
			break
		}
	}
	return buf, method, target, nil
}

// connectBlockedResponse is a complete HTTP response for a refused tunnel. The
// body is the same platform-policy message used for blocked HTTP requests, so a
// pentest agent reads it as an out-of-scope operation rather than a target WAF.
func connectBlockedResponse(host string) string {
	body := egressBlockBody(host)
	return fmt.Sprintf("HTTP/1.1 403 Forbidden\r\n"+
		"Content-Type: application/json\r\n"+
		"Content-Length: %d\r\n"+
		"Connection: close\r\n\r\n%s", len(body), body)
}
