package traffic

import (
	"errors"
	"net/url"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestEgressMatcher(t *testing.T) {
	m := parseEgressAllow([]string{"example.com, .corp.example, 10.0.0.0/8, 203.0.113.7"})
	if !m.Allowed("example.com") || !m.Allowed("EXAMPLE.com") {
		t.Fatal("exact host not allowed")
	}
	if m.Allowed("evil.com") {
		t.Fatal("unlisted host allowed")
	}
	sub := parseEgressAllow([]string{".corp.example"})
	if !sub.Allowed("a.corp.example") || !sub.Allowed("corp.example") || sub.Allowed("evilcorp.example") {
		t.Fatal("suffix matching is wrong")
	}
	cidr := parseEgressAllow([]string{"10.0.0.0/8"})
	if !cidr.Allowed("10.2.3.4") || cidr.Allowed("11.2.3.4") {
		t.Fatal("cidr matching is wrong")
	}
	ip := parseEgressAllow([]string{"203.0.113.7"})
	if !ip.Allowed("203.0.113.7") || !ip.Allowed("203.0.113.7:8443") {
		t.Fatal("ip matching is wrong")
	}
	star := parseEgressAllow([]string{"*"})
	if !star.Allowed("anything.example") {
		t.Fatal("wildcard should allow all")
	}
}

func TestSinkBlocksUnlistedHostWhenEnforcing(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressEnforce, "example.com")
	var blocked []string
	tr.OnEgressBlock(func(host, method, url string) { blocked = append(blocked, host) })

	s := &sink{t: tr}
	denied := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://evil.example/path"),
	}}
	s.Request(denied)
	if denied.Response == nil || denied.Response.StatusCode != 403 {
		t.Fatalf("denied request was not blocked: %+v", denied.Response)
	}
	if len(blocked) != 1 || blocked[0] != "evil.example" {
		t.Fatalf("block callback=%v", blocked)
	}

	allowed := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://example.com/ok"),
	}}
	s.Request(allowed)
	if allowed.Response != nil {
		t.Fatal("allowed request was blocked")
	}
	if len(blocked) != 1 {
		t.Fatalf("callback fired for an allowed host: %v", blocked)
	}
}

func TestSinkDoesNotBlockWhenRecordingOnly(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressOff, "")
	s := &sink{t: tr}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://evil.example/")}}
	s.Request(f)
	if f.Response != nil {
		t.Fatal("record-only mode blocked a request")
	}
}

func TestRefuseEgressOnlyWhenEnforcing(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressEnforce, "example.com")
	var blocked []string
	tr.OnEgressBlock(func(host, method, target string) {
		blocked = append(blocked, host+" "+method+" "+target)
	})

	// A host on the allowlist is dialed normally.
	if err := tr.refuseEgress("example.com:443", "CONNECT", "CONNECT example.com:443"); err != nil {
		t.Fatalf("allowed CONNECT refused: %v", err)
	}
	if len(blocked) != 0 {
		t.Fatalf("callback fired for an allowed host: %v", blocked)
	}

	// A host outside the allowlist is refused with the policy sentinel and the
	// refusal is reported once, with the CONNECT method and target.
	err := tr.refuseEgress("evil.example:443", "CONNECT", "CONNECT evil.example:443")
	if !errors.Is(err, errEgressDenied) {
		t.Fatalf("refuseEgress err = %v, want errEgressDenied", err)
	}
	if len(blocked) != 1 || blocked[0] != "evil.example CONNECT CONNECT evil.example:443" {
		t.Fatalf("block callback=%v", blocked)
	}

	// Record-only mode does not refuse anything.
	tr.SetEgressPolicy(EgressOff, "")
	if err := tr.refuseEgress("evil.example:443", "CONNECT", "CONNECT evil.example:443"); err != nil {
		t.Fatalf("record-only mode refused: %v", err)
	}
}

func TestEnforceModeDisablesPassthrough(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressEnforce, "example.com")
	f := &mproxy.Flow{Request: &mproxy.Request{URL: &url.URL{Host: "example.com:443"}}}

	// A proxy-caused error would normally flag the host for transparent
	// passthrough; while enforcing that would leave the allowlist, so it must
	// fail closed instead.
	tr.maybePassthrough(f, errors.New("http2: server sent GOAWAY"))
	if _, ok := tr.pass.Load("example.com"); ok {
		t.Fatal("enforce mode must not enable transparent passthrough")
	}

	// Denied hosts are never intercepted (no tunnel is set up), allowed hosts are.
	if tr.shouldInterceptHost("evil.example:443") {
		t.Fatal("denied host must not be intercepted")
	}
	if !tr.shouldInterceptHost("example.com:443") {
		t.Fatal("allowed host must be intercepted while enforcing")
	}

	// Record-only mode keeps the historical passthrough behaviour.
	tr.SetEgressPolicy(EgressOff, "")
	tr.maybePassthrough(f, errors.New("http2: server sent GOAWAY"))
	if _, ok := tr.pass.Load("example.com"); !ok {
		t.Fatal("record-only mode must still allow transparent passthrough")
	}
	if tr.shouldInterceptHost("example.com:443") {
		t.Fatal("passthrough host must not be intercepted in record-only mode")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
