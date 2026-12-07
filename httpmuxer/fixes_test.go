package httpmuxer

// Regression tests for the fixes of docs/BUG_ASSESSMENT_07122026.md. Each test
// names the finding it covers.

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/antoniomika/sish/utils"
	"github.com/antoniomika/syncmap"
	"github.com/spf13/viper"
)

// setTestViper sets config values for the rest of the test.
func setTestViper(t *testing.T, values map[string]any) {
	t.Helper()

	for key, value := range values {
		prev, had := viper.Get(key), viper.IsSet(key)
		viper.Set(key, value)
		t.Cleanup(func() {
			if had {
				viper.Set(key, prev)
			} else {
				viper.Set(key, nil)
			}
		})
	}
}

// B-12: the console doesn't show the credentials visitors send.
func TestRedactHeaders(t *testing.T) {
	setTestViper(t, map[string]any{"service-console-redact-headers": "authorization, cookie"})

	h := http.Header{
		"Authorization": {"Bearer secret"},
		"Cookie":        {"a=1", "b=2"},
		"Accept":        {"*/*"},
	}

	redacted := redactHeaders(h)

	if got := redacted.Get("Authorization"); got != redactedValue {
		t.Errorf("Authorization %q", got)
	}

	if got := redacted.Values("Cookie"); len(got) != 2 || got[0] != redactedValue || got[1] != redactedValue {
		t.Errorf("Cookie %q", got)
	}

	if got := redacted.Get("Accept"); got != "*/*" {
		t.Errorf("Accept %q", got)
	}

	if h.Get("Authorization") != "Bearer secret" {
		t.Error("the request's own headers were changed")
	}

	if redactHeaders(nil) == nil {
		t.Error("nil headers gave nil")
	}
}

// B-12: with service-console-max-content-length -1, a body is read before it
// is forwarded only up to maxConsoleBuffered. A larger one is forwarded whole
// and not recorded.
func TestReadConsoleBody(t *testing.T) {
	prev := maxConsoleBuffered
	maxConsoleBuffered = 8
	t.Cleanup(func() { maxConsoleBuffered = prev })

	read, body, complete, err := readConsoleBody(io.NopCloser(strings.NewReader("small")))
	if err != nil || !complete || string(read) != "small" {
		t.Errorf("small body: %q, %v, %v", read, complete, err)
	}

	if forwarded, _ := io.ReadAll(body); string(forwarded) != "small" {
		t.Errorf("small body forwarded as %q", forwarded)
	}

	large := strings.Repeat("x", 100)
	closed := false

	read, body, complete, err = readConsoleBody(&closeRecorder{Reader: strings.NewReader(large), closed: &closed})
	if err != nil || complete || read != nil {
		t.Errorf("large body: %d bytes, %v, %v", len(read), complete, err)
	}

	if forwarded, _ := io.ReadAll(body); string(forwarded) != large {
		t.Errorf("large body forwarded as %d bytes", len(forwarded))
	}

	_ = body.Close()
	if !closed {
		t.Error("closing the forwarded body didn't close the original")
	}

	if consoleDecodeLimit(-1) != maxConsoleDecoded || consoleDecodeLimit(10) != 10 {
		t.Error("consoleDecodeLimit")
	}
}

type closeRecorder struct {
	io.Reader
	closed *bool
}

func (c *closeRecorder) Close() error {
	*c.closed = true
	return nil
}

// B-13, B-27: idle connections to a backend expire before the tunnel's idle
// timeout, and the transport takes its limits from the config.
func TestBackendTransport(t *testing.T) {
	setTestViper(t, map[string]any{
		"http-backend-idle-timeout":            4 * time.Second,
		"idle-connection":                      true,
		"idle-connection-timeout":              4 * time.Second,
		"http-backend-response-header-timeout": 3 * time.Second,
		"http-backend-max-conns":               7,
	})

	if got := backendIdleTimeout(); got != 2*time.Second {
		t.Errorf("idle timeout %v, want 2s", got)
	}

	viper.Set("idle-connection", false)

	if got := backendIdleTimeout(); got != 4*time.Second {
		t.Errorf("idle timeout %v, want 4s", got)
	}

	rt, ok := RoundTripper().(*tunnelTransport)
	if !ok {
		t.Fatalf("RoundTripper is %T", RoundTripper())
	}

	if rt.base.ResponseHeaderTimeout != 3*time.Second || rt.base.MaxConnsPerHost != 7 || rt.base.IdleConnTimeout != 4*time.Second {
		t.Errorf("transport %v %v %v", rt.base.ResponseHeaderTimeout, rt.base.MaxConnsPerHost, rt.base.IdleConnTimeout)
	}

	// A socket address that isn't base64 is an error, not a dial to "".
	req, err := http.NewRequest(http.MethodGet, "http://not-base64!:80/", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = rt.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "unable to parse socket address") {
		t.Errorf("bad address: %v", err)
	}
}

// B-14: a request is HTTPS if sish terminated TLS, or if a trusted proxy says
// so. Others can't claim it.
func TestRequestIsHTTPS(t *testing.T) {
	trusted := func(remoteAddr string) bool { return strings.HasPrefix(remoteAddr, "10.") }

	req := func(remote, proto string, tlsState *tls.ConnectionState) *http.Request {
		r := &http.Request{RemoteAddr: remote, Header: http.Header{}, TLS: tlsState}
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}

		return r
	}

	cases := []struct {
		r    *http.Request
		want bool
	}{
		{req("1.2.3.4:1", "", &tls.ConnectionState{}), true},
		{req("1.2.3.4:1", "https", nil), false},
		{req("10.0.0.1:1", "https", nil), true},
		{req("10.0.0.1:1", "HTTPS, http", nil), true},
		{req("10.0.0.1:1", "http", nil), false},
		{req("10.0.0.1:1", "", nil), false},
	}

	for i, c := range cases {
		if got := requestIsHTTPS(c.r, trusted); got != c.want {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}

	if requestIsHTTPS(req("10.0.0.1:1", "https", nil), nil) {
		t.Error("no trusted proxies, yet the header was believed")
	}
}

// B-21, B-24, load balancing: the client that connected first decides the
// options of a shared HTTP binding, whichever client serves the request.
func TestHolderRequestOptions(t *testing.T) {
	setTestViper(t, map[string]any{"strip-http-path": true})

	now := time.Now()

	conn := func(connectedAt time.Time, opts utils.SessionOptions) *utils.SSHConnection {
		c := &utils.SSHConnection{ConnectedAt: connectedAt}
		c.SetOptions(opts)
		return c
	}

	holder := &utils.HTTPHolder{SSHConnections: syncmap.New[string, *utils.SSHConnection]()}
	holder.SSHConnections.Store("b", conn(now.Add(time.Second), utils.SessionOptions{StripPath: true, HostHeader: "late.example"}))
	holder.SSHConnections.Store("a", conn(now, utils.SessionOptions{StripPath: false}))
	holder.SSHConnections.Store("c", conn(now.Add(2*time.Second), utils.SessionOptions{StripPath: true, HostHeader: "later.example"}))

	for range 20 {
		host, strip := holderRequestOptions(holder)
		if host != "late.example" || strip {
			t.Fatalf("got %q, %v; want late.example, false", host, strip)
		}
	}

	empty := &utils.HTTPHolder{SSHConnections: syncmap.New[string, *utils.SSHConnection]()}
	if host, strip := holderRequestOptions(empty); host != "" || !strip {
		t.Errorf("no clients: %q, %v", host, strip)
	}
}

// B-24: a binding's path is stripped only at a segment boundary.
func TestStripPathPrefix(t *testing.T) {
	cases := []struct{ path, prefix, want string }{
		{"/api/users", "/api", "/users"},
		{"/api", "/api", "/"},
		{"/api?x=1", "/api", "/?x=1"},
		{"/apiv2/users", "/api", "/apiv2/users"},
		{"/other", "/api", "/other"},
		{"/x", "", "/x"},
		{"/x", "/", "/x"},
	}

	for _, c := range cases {
		if got := stripPathPrefix(c.path, c.prefix); got != c.want {
			t.Errorf("stripPathPrefix(%q, %q) = %q, want %q", c.path, c.prefix, got, c.want)
		}
	}
}

// https.go: a listener closed elsewhere ends Accept instead of being retried
// forever.
func TestProxyListenerStopsOnClosedListener(t *testing.T) {
	pL, _ := newTestProxyListener(t, 0)

	done := make(chan error, 1)
	go func() {
		_, err := pL.Accept()
		done <- err
	}()

	time.Sleep(20 * time.Millisecond)
	_ = pL.Listener.Close()

	select {
	case err := <-done:
		if !utils.IsListenerClosed(err) {
			t.Errorf("Accept: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept didn't return after the listener closed")
	}
}

// B-12: with -1, a response larger than maxConsoleBuffered reaches the
// visitor whole, unrecorded.
func TestForwarderPipelineLargeResponseWithConsole(t *testing.T) {
	enableConsole(t)

	prev := maxConsoleBuffered
	maxConsoleBuffered = 4
	t.Cleanup(func() { maxConsoleBuffered = prev })

	sock := startTunnelBackend(t)
	front, recorded := newTestFront(t, NewForwarder(), sock)

	payload := bytes.Repeat([]byte("y"), 64)

	req, err := http.NewRequest(http.MethodPost, front.URL+"/upload", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Host = "sub.example.com"

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(body, payload) {
		t.Fatalf("got %d bytes, %v", len(body), err)
	}

	record := nextRecord(t, recorded)
	if record.status != http.StatusOK {
		t.Errorf("status %d", record.status)
	}

	if got := record.console["responseBody"]; got != base64.StdEncoding.EncodeToString(notCapturedResponse) {
		t.Errorf("recorded body %v, want the not captured marker", got)
	}
}
