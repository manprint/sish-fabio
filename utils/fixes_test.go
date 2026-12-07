package utils

// Regression tests for the fixes of docs/BUG_ASSESSMENT_07122026.md. Each test
// names the finding it covers.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/antoniomika/syncmap"
	"github.com/jpillora/ipfilter"
	"github.com/pires/go-proxyproto"
	"github.com/spf13/viper"
	"github.com/vulcand/oxy/v2/roundrobin"
	"golang.org/x/crypto/ssh"
)

// testServerConn returns a real *ssh.ServerConn over loopback TCP. net.Pipe
// would deadlock on the version exchange, which both sides send at once.
func testServerConn(t *testing.T) *ssh.ServerConn {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	type result struct {
		conn *ssh.ServerConn
		err  error
	}

	results := make(chan result, 1)

	go func() {
		c, err := l.Accept()
		if err != nil {
			results <- result{nil, err}
			return
		}

		sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err == nil {
			go ssh.DiscardRequests(reqs)
			go func() {
				for nc := range chans {
					_ = nc.Reject(ssh.Prohibited, "")
				}
			}()
		}

		results <- result{sc, err}
	}()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	cc, cchans, creqs, err := ssh.NewClientConn(c, "test", &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}

	go ssh.DiscardRequests(creqs)
	go func() {
		for nc := range cchans {
			_ = nc.Reject(ssh.Prohibited, "")
		}
	}()

	r := <-results
	if r.err != nil {
		t.Fatal(r.err)
	}

	t.Cleanup(func() {
		_ = cc.Close()
		_ = r.conn.Close()
	})

	return r.conn
}

// newFixTestConn returns a connection with every channel set, on a real SSH
// connection.
func newFixTestConn(t *testing.T, messages int) *SSHConnection {
	t.Helper()

	return &SSHConnection{
		SSHConn:   testServerConn(t),
		Listeners: syncmap.New[string, net.Listener](),
		Closed:    &sync.Once{},
		Close:     make(chan bool),
		Exec:      make(chan bool),
		Messages:  make(chan string, messages),
		Session:   make(chan bool),
	}
}

// flakyListener fails Accept with EMFILE a set number of times, then hands
// out the connections sent on conns until it is closed.
type flakyListener struct {
	failures atomic.Int32
	accepts  atomic.Int32
	conns    chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func newFlakyListener(failures int32) *flakyListener {
	l := &flakyListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	l.failures.Store(failures)
	return l
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)

	if l.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	}

	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *flakyListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *flakyListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

// B-01: an Accept error such as EMFILE must not end the accept loop of a TCP
// forward. Only closing the listener ends it.
func TestTCPHolderHandleSurvivesAcceptErrors(t *testing.T) {
	l := newFlakyListener(3)

	tH := &TCPHolder{
		Listener:       l,
		SSHConnections: syncmap.New[string, *SSHConnection](),
		Balancers:      syncmap.New[string, *roundrobin.RoundRobin](),
	}

	done := make(chan struct{})
	go func() {
		tH.Handle(NewState())
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for l.accepts.Load() < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("Accept called %d times, want at least 4", l.accepts.Load())
		}

		time.Sleep(5 * time.Millisecond)
	}

	select {
	case <-done:
		t.Fatal("Handle returned while the listener was still open")
	default:
	}

	_ = l.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not return after the listener closed")
	}
}

func TestIsListenerClosed(t *testing.T) {
	if !IsListenerClosed(&net.OpError{Op: "accept", Err: net.ErrClosed}) {
		t.Error("net.ErrClosed not seen as closed")
	}

	if IsListenerClosed(os.NewSyscallError("accept", syscall.EMFILE)) {
		t.Error("EMFILE seen as closed")
	}

	if got := NextAcceptBackoff(0); got != 5*time.Millisecond {
		t.Errorf("first backoff = %v", got)
	}

	if got := NextAcceptBackoff(time.Second); got != time.Second {
		t.Errorf("backoff not capped: %v", got)
	}
}

// B-30: StartHandle runs one accept loop per holder however many bindings
// join it.
func TestTCPHolderStartHandleOnce(t *testing.T) {
	l := newFlakyListener(0)

	tH := &TCPHolder{
		Listener:       l,
		SSHConnections: syncmap.New[string, *SSHConnection](),
		Balancers:      syncmap.New[string, *roundrobin.RoundRobin](),
	}

	for range 3 {
		tH.StartHandle(NewState())
	}

	deadline := time.Now().Add(2 * time.Second)
	for l.accepts.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Give extra loops, if any, time to call Accept too.
	time.Sleep(50 * time.Millisecond)

	if n := l.accepts.Load(); n != 1 {
		t.Errorf("Accept called by %d loops, want 1", n)
	}

	_ = l.Close()

	noHandle := &TCPHolder{Listener: newFlakyListener(0), NoHandle: true}
	noHandle.StartHandle(NewState())
	time.Sleep(20 * time.Millisecond)

	if n := noHandle.Listener.(*flakyListener).accepts.Load(); n != 0 {
		t.Errorf("a NoHandle holder accepted %d times", n)
	}
}

// proxyHeaderCase sends visitors through a TCP holder shared by two clients and
// returns how many reached the backend with a PROXY header. Only the owner
// of the backend asked for ownerPP.
func proxyHeaderCase(t *testing.T, ownerPP, otherPP byte) int {
	t.Helper()

	dir := t.TempDir()
	sock := filepath.Join(dir, "owner.sock")

	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ul.Close() }()

	got := make(chan string, 16)

	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}

			go func(c net.Conn) {
				defer func() { _ = c.Close() }()

				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))

				buf := make([]byte, 128)
				n, _ := c.Read(buf)
				got <- string(buf[:n])
			}(c)
		}
	}()

	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	rr, err := roundrobin.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := rr.UpsertServer(&url.URL{Host: base64.StdEncoding.EncodeToString([]byte(sock))}); err != nil {
		t.Fatal(err)
	}

	owner := newFixTestConn(t, 100)
	owner.Listeners.Store(sock, ul)
	owner.SetOptions(SessionOptions{ProxyProto: ownerPP})

	other := newFixTestConn(t, 100)
	other.SetOptions(SessionOptions{ProxyProto: otherPP})

	tH := &TCPHolder{
		Listener:       tl,
		SSHConnections: syncmap.New[string, *SSHConnection](),
		Balancers:      syncmap.New[string, *roundrobin.RoundRobin](),
	}
	tH.Balancers.Store("", rr)
	tH.SSHConnections.Store(sock, owner)
	tH.SSHConnections.Store(filepath.Join(dir, "other.sock"), other)

	state := NewState()
	state.IPFilter = ipfilter.New(ipfilter.Options{})

	done := make(chan struct{})
	go func() {
		tH.Handle(state)
		close(done)
	}()

	withHeader := 0

	for range 10 {
		c, err := net.Dial("tcp", tl.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		_, _ = c.Write([]byte("HELLO\n"))

		select {
		case s := <-got:
			if strings.HasPrefix(s, "PROXY ") {
				withHeader++
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the backend got nothing")
		}

		// The backend closed its side, so the forward has finished once the
		// visitor reads EOF.
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}

	_ = tl.Close()
	<-done

	return withHeader
}

// B-07: the client that owns the backend a visitor is sent to decides whether
// the visitor gets a PROXY header, not whichever client shares the holder.
func TestTCPHolderProxyHeaderFromOwner(t *testing.T) {
	if n := proxyHeaderCase(t, 0, 1); n != 0 {
		t.Errorf("owner without proxy-protocol: %d/10 visitors got a header", n)
	}

	if n := proxyHeaderCase(t, 1, 0); n != 10 {
		t.Errorf("owner with proxy-protocol: %d/10 visitors got a header", n)
	}
}

// B-26: a visitor address that isn't TCP gives a header without addresses
// instead of a panic.
func TestProxyHeaderNonTCPAddresses(t *testing.T) {
	tcp := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	local := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 80}

	for _, remote := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234},
		&net.UnixAddr{Name: "/tmp/x.sock", Net: "unix"},
	} {
		for _, version := range []byte{1, 2} {
			h := ProxyHeader(version, remote, local)
			if h.Command != proxyproto.LOCAL {
				t.Errorf("%T v%d: command %v, want LOCAL", remote, version, h.Command)
			}

			var buf bytes.Buffer
			if _, err := h.WriteTo(&buf); err != nil {
				t.Errorf("%T v%d: %s", remote, version, err)
			}
		}
	}

	var buf bytes.Buffer
	if _, err := ProxyHeader(1, tcp, local).WriteTo(&buf); err != nil {
		t.Fatal(err)
	}

	if want := "PROXY TCP4 10.0.0.1 10.0.0.2 1234 80\r\n"; buf.String() != want {
		t.Errorf("TCP header %q, want %q", buf.String(), want)
	}
}

// B-03: a client that doesn't read its session must not hold up visitor
// connections. SendConnection never waits, and dropped messages are counted.
func TestSendConnectionDoesNotBlock(t *testing.T) {
	conn := newFixTestConn(t, 0)

	start := time.Now()
	for range 100 {
		conn.SendConnection("visitor", ConnectionEvent{})
	}

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("100 SendConnection calls took %v", elapsed)
	}

	if n := conn.DroppedMessages(); n != 100 {
		t.Errorf("dropped %d messages, want 100", n)
	}

	conn.Messages = make(chan string, 1)
	conn.TrySendMessage("kept")

	if msg := <-conn.Messages; msg != "kept" {
		t.Errorf("got %q", msg)
	}
}

// B-03: a blocking send gives up after blockingSendTimeout, or as soon as the
// connection closes.
func TestSendMessageBlockingIsBounded(t *testing.T) {
	prev := blockingSendTimeout
	blockingSendTimeout = 50 * time.Millisecond
	t.Cleanup(func() { blockingSendTimeout = prev })

	conn := newFixTestConn(t, 0)

	start := time.Now()
	conn.SendMessage("lost", true)

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("blocking send waited %v", elapsed)
	}

	if conn.DroppedMessages() != 1 {
		t.Errorf("dropped %d, want 1", conn.DroppedMessages())
	}

	close(conn.Close)

	start = time.Now()
	conn.SendMessage("closed", true)

	if elapsed := time.Since(start); elapsed > 25*time.Millisecond {
		t.Errorf("send to a closed connection waited %v", elapsed)
	}
}

// B-06: options are published as a whole, so readers never race with the
// exec request that sets them (run with -race).
func TestSessionOptionsConcurrentAccess(t *testing.T) {
	conn := &SSHConnection{}
	conn.SetOptions(SessionOptions{TCPAliasesAllowedUsers: []string{"a"}})

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for {
				select {
				case <-stop:
					return
				default:
				}

				o := conn.Options()
				_ = o.ProxyProto
				_ = len(o.TCPAliasesAllowedUsers)
			}
		}()
	}

	for i := range 1000 {
		opts := conn.Options()
		opts.ProxyProto = byte(i%2 + 1)
		opts.HostHeader = "host"
		conn.SetOptions(opts)
	}

	close(stop)
	wg.Wait()

	if conn.Options().HostHeader != "host" {
		t.Error("last options not visible")
	}
}

// B-21: a client that sends no exec request still gets strip-http-path.
func TestDefaultSessionOptionsStripPath(t *testing.T) {
	setViper(t, map[string]any{"strip-http-path": true})

	o := DefaultSessionOptions("fp")
	if !o.StripPath {
		t.Error("StripPath not taken from strip-http-path")
	}

	if len(o.TCPAliasesAllowedUsers) != 1 || o.TCPAliasesAllowedUsers[0] != "fp" {
		t.Errorf("allowed users %v", o.TCPAliasesAllowedUsers)
	}

	if !(&SSHConnection{}).Options().StripPath {
		t.Error("a connection without options doesn't strip the path")
	}
}

// B-24: a path prefix only matches at a segment boundary.
func TestPathHasPrefix(t *testing.T) {
	cases := []struct {
		path, prefix string
		want         bool
	}{
		{"/api", "/api", true},
		{"/api/v1", "/api", true},
		{"/api?x=1", "/api", true},
		{"/apiv2", "/api", false},
		{"/api-docs", "/api", false},
		{"/anything", "", true},
		{"/anything", "/", true},
		{"/api/x", "/api/", true},
		{"/ap", "/api", false},
	}

	for _, c := range cases {
		if got := PathHasPrefix(c.path, c.prefix); got != c.want {
			t.Errorf("PathHasPrefix(%q, %q) = %v, want %v", c.path, c.prefix, got, c.want)
		}
	}
}

// B-29: closing an old connection doesn't unregister a newer one that came
// back from the same remote address.
func TestRemoveSSHConnectionKeepsNewer(t *testing.T) {
	sc := testServerConn(t)
	state := NewState()

	older := &SSHConnection{SSHConn: sc}
	newer := &SSHConnection{SSHConn: sc}

	state.AddSSHConnection(older)
	state.AddSSHConnection(newer)
	state.RemoveSSHConnection(older)

	if got, ok := state.SSHConnections.Load(sc.RemoteAddr().String()); !ok || got != newer {
		t.Fatal("removing the older connection unregistered the newer one")
	}

	state.RemoveSSHConnection(newer)

	if _, ok := state.SSHConnections.Load(sc.RemoteAddr().String()); ok {
		t.Error("the newer connection is still registered")
	}
}

// B-08: a visitor that half-closes after its request still gets the response.
func TestCopyBothHalfClose(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "backend.sock")

	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ul.Close() }()

	go func() {
		c, err := ul.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()

		req, _ := io.ReadAll(c)
		time.Sleep(20 * time.Millisecond)
		_, _ = c.Write([]byte("RESPONSE-to-" + string(req)))
	}()

	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tl.Close() }()

	copied := make(chan struct{})

	go func() {
		defer close(copied)

		w, err := tl.Accept()
		if err != nil {
			return
		}

		r, err := net.Dial("unix", sock)
		if err != nil {
			_ = w.Close()
			return
		}

		CopyBoth(r, w)
	}()

	c, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	_, _ = c.Write([]byte("REQ"))
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))

	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}

	if string(resp) != "RESPONSE-to-REQ" {
		t.Errorf("visitor got %q", resp)
	}

	select {
	case <-copied:
	case <-time.After(2 * time.Second):
		t.Error("CopyBoth didn't return after both sides finished")
	}
}

// B-08: when neither side can half-close, CopyBoth still ends when one side
// finishes.
func TestCopyBothWithoutHalfClose(t *testing.T) {
	a, b := net.Pipe()
	c, d := net.Pipe()

	done := make(chan struct{})
	go func() {
		CopyBoth(b, c)
		close(done)
	}()

	go func() { _, _ = io.Copy(io.Discard, d) }()
	go func() { _, _ = io.Copy(io.Discard, a) }()

	_ = d.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CopyBoth didn't return")
	}

	_ = a.Close()
}

// B-18: addresses with a network prefix, several addresses and IPv6.
func TestParseAndGenerateAddress(t *testing.T) {
	cases := []struct {
		in, host, port string
	}{
		{"localhost:2222", "localhost", "2222"},
		{"tcp://localhost:2222", "localhost", "2222"},
		{"localhost:80,localhost:81", "localhost", "80"},
		{"tcp://127.0.0.1:80,127.0.0.1:81", "127.0.0.1", "80"},
		{"tcp://a:1,tcp://b:2,tcp://c:3", "a", "1"},
		{"[::1]:2222", "::1", "2222"},
	}

	for _, c := range cases {
		host, port, err := ParseAddress(c.in)
		if err != nil || host != c.host || port != c.port {
			t.Errorf("ParseAddress(%q) = %q, %q, %v", c.in, host, port, err)
		}
	}

	gen := map[string]string{
		"::1":                     "[::1]:8080",
		"[::1]":                   "[::1]:8080",
		"127.0.0.1":               "127.0.0.1:8080",
		"tcp://::1,localhost":     "tcp://[::1]:8080,localhost:8080",
		"":                        ":8080",
		"tcp://0.0.0.0,tcp://::":  "tcp://0.0.0.0:8080,tcp://[::]:8080",
		"localhost,tcp://[::]":    "localhost:8080,tcp://[::]:8080",
		"example.com,example.org": "example.com:8080,example.org:8080",
	}

	for in, want := range gen {
		if got := GenerateAddress(in, 8080); got != want {
			t.Errorf("GenerateAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// B-19: ports are read in base 10, and ranges that overlap count once.
func TestPortRanges(t *testing.T) {
	ranges, err := parsePortRanges("0100")
	if err != nil || len(ranges) != 1 || ranges[0].low != 100 {
		t.Errorf("0100 parsed as %v, %v", ranges, err)
	}

	if _, err := parsePortRanges("0x10"); err == nil {
		t.Error("hex port accepted")
	}

	ranges, err = parsePortRanges("45005-45010,45000-45004,45002-45003,46000")
	if err != nil {
		t.Fatal(err)
	}

	merged := mergePortRanges(ranges)
	want := []portRange{{45000, 45010}, {46000, 46000}}

	if len(merged) != len(want) {
		t.Fatalf("merged %v, want %v", merged, want)
	}

	for i := range want {
		if merged[i] != want[i] {
			t.Errorf("merged %v, want %v", merged, want)
		}
	}

	// A huge range is sampled a bounded number of times.
	start := time.Now()
	if _, err := GetRandomPortInRange("127.0.0.1", "1024-65535"); err != nil {
		t.Errorf("no port found: %s", err)
	}

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("picking a port took %v", elapsed)
	}
}

// B-23: banned-aliases matches an alias by name, name:port and name:*.
func TestAliasBanned(t *testing.T) {
	prev := bannedAliasList
	t.Cleanup(func() { bannedAliasList = prev })

	bannedAliasList = []string{"", "db", "cache:6379", "ssh:*"}

	cases := map[string]bool{
		"db:5432":    true,
		"db:22":      true,
		"cache:6379": true,
		"cache:6380": false,
		"ssh:2222":   true,
		"web:80":     false,
		"dbx:5432":   false,
	}

	for alias, want := range cases {
		if got := aliasBanned(alias); got != want {
			t.Errorf("aliasBanned(%q) = %v, want %v", alias, got, want)
		}
	}
}

// B-31: GetOpenAlias gives up when every random alias is taken, instead of
// looping forever.
func TestGetOpenAliasBounded(t *testing.T) {
	setViper(t, map[string]any{
		"bind-random-aliases":        false,
		"bind-random-aliases-length": 1,
		"alias-load-balancer":        false,
		"force-requested-aliases":    false,
	})

	state := NewState()
	for _, c := range "abcdefghijklmnopqrstuvwxyz0123456789" {
		state.AliasListeners.Store(string(c)+":80", &AliasHolder{})
	}

	done := make(chan string, 1)
	go func() {
		alias, _ := GetOpenAlias("a", "80", state, newTestSSHConnection())
		done <- alias
	}()

	select {
	case alias := <-done:
		if alias != "" {
			t.Errorf("got alias %q, though all are taken", alias)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GetOpenAlias didn't give up")
	}
}

// B-17: Setup can run again without the ban lists growing.
func TestSetupIdempotent(t *testing.T) {
	setViper(t, map[string]any{
		"banned-aliases":    "a,b",
		"banned-subdomains": "c",
	})

	Setup()
	aliases, subdomains := len(bannedAliasList), len(bannedSubdomainList)

	Setup()

	if len(bannedAliasList) != aliases || len(bannedSubdomainList) != subdomains {
		t.Errorf("lists grew: %d/%d aliases, %d/%d subdomains", len(bannedAliasList), aliases, len(bannedSubdomainList), subdomains)
	}

	viper.Set("banned-aliases", "")
	viper.Set("banned-subdomains", "")
	Setup()
}

// B-15: the TXT lookup of verify-dns is bounded, and skipped for names that
// can't be a domain.
func TestVerifyDNSTimeout(t *testing.T) {
	var dials atomic.Int32

	prev := dnsResolver
	dnsResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	t.Cleanup(func() { dnsResolver = prev })

	setViper(t, map[string]any{
		"verify-dns":         true,
		"verify-dns-timeout": 100 * time.Millisecond,
	})

	conn := &SSHConnection{SSHConn: &ssh.ServerConn{Permissions: &ssh.Permissions{
		Extensions: map[string]string{"pubKeyFingerprint": "SHA256:x"},
	}}}

	start := time.Now()
	match, _, err := verifyDNS("app.example.com", conn)

	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("lookup took %v", elapsed)
	}

	if match || err == nil {
		t.Errorf("match %v, err %v; want a timeout error", match, err)
	}

	dials.Store(0)

	if match, _, err := verifyDNS("app", conn); match || err != nil || dials.Load() != 0 {
		t.Errorf("single label name: match %v, err %v, %d lookups", match, err, dials.Load())
	}
}

// B-11: a source outside proxy-protocol-trusted-upstreams is not read for a
// header at all, and proxy-protocol-timeout 0 means no timeout.
func TestLoadProxyProtoConfig(t *testing.T) {
	prev := trustedUpstreams
	trustedUpstreams = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	t.Cleanup(func() { trustedUpstreams = prev })

	setViper(t, map[string]any{
		"proxy-protocol-use-timeout": true,
		"proxy-protocol-timeout":     time.Duration(0),
		"proxy-protocol-policy":      "use",
	})

	l := &proxyproto.Listener{}
	LoadProxyProtoConfig(l)

	if l.ReadHeaderTimeout >= 0 {
		t.Errorf("ReadHeaderTimeout %v, want negative (none)", l.ReadHeaderTimeout)
	}

	policy, err := l.ConnPolicy(proxyproto.ConnPolicyOptions{Upstream: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}})
	if err != nil || policy != proxyproto.SKIP {
		t.Errorf("untrusted source: policy %v, err %v; want SKIP", policy, err)
	}

	policy, err = l.ConnPolicy(proxyproto.ConnPolicyOptions{Upstream: &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 1}})
	if err != nil || policy != proxyproto.USE {
		t.Errorf("trusted source: policy %v, err %v; want USE", policy, err)
	}

	// A server that speaks first, behind a listener with the PROXY protocol,
	// gets its banner out at once to an untrusted client.
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	pl := &proxyproto.Listener{Listener: tl}
	LoadProxyProtoConfig(pl)
	defer func() { _ = pl.Close() }()

	go func() {
		c, err := pl.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()

		_ = c.RemoteAddr()
		_, _ = c.Write([]byte("220 banner\r\n"))
	}()

	c, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	_ = c.SetReadDeadline(time.Now().Add(time.Second))

	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "220 banner\r\n" {
		t.Errorf("banner %q, err %v", buf[:n], err)
	}
}

// B-09: connections whose key was removed from the keys directory are closed.
// Others, and keys accepted by the request URL, stay.
func TestRevokeRemovedKeys(t *testing.T) {
	keyFor := func() (ssh.PublicKey, string) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}

		return key, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}

	keptKey, kept := keyFor()
	_, removed := keyFor()
	_, external := keyFor()

	holderLock.Lock()
	prev := certHolder
	certHolder = []ssh.PublicKey{keptKey}
	holderLock.Unlock()
	t.Cleanup(func() {
		holderLock.Lock()
		certHolder = prev
		holderLock.Unlock()
	})

	state := NewState()

	newConn := func(key, source string) *SSHConnection {
		conn := newFixTestConn(t, 10)
		conn.SSHConn.Permissions = &ssh.Permissions{Extensions: map[string]string{
			"pubKey":              key,
			"pubKeyFingerprint":   "fp",
			pubKeySourceExtension: source,
		}}
		state.AddSSHConnection(conn)
		return conn
	}

	keptConn := newConn(kept, pubKeySourceDirectory)
	removedConn := newConn(removed, pubKeySourceDirectory)
	externalConn := newConn(external, "")

	RevokeRemovedKeys(state)

	select {
	case <-removedConn.Close:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection of the removed key is still open")
	}

	for name, conn := range map[string]*SSHConnection{"kept": keptConn, "external": externalConn} {
		select {
		case <-conn.Close:
			t.Errorf("the %s connection was closed", name)
		default:
		}
	}

	// The connection's names are freed once its cleanup ran.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := state.SSHConnections.Load(removedConn.SSHConn.RemoteAddr().String()); !ok {
			break
		}

		if time.Now().After(deadline) {
			t.Fatal("the revoked connection is still registered")
		}

		time.Sleep(5 * time.Millisecond)
	}
}

// B-16: Shutdown tells clients, closes them and waits for their forwards to
// be torn down.
func TestShutdown(t *testing.T) {
	prev := shutdownNoticeDelay
	shutdownNoticeDelay = time.Millisecond
	t.Cleanup(func() { shutdownNoticeDelay = prev })

	state := NewState()

	conns := []*SSHConnection{newFixTestConn(t, 10), newFixTestConn(t, 10)}
	for i, conn := range conns {
		state.AddSSHConnection(conn)

		name := filepath.Join(t.TempDir(), "fwd.sock")
		conn.Listeners.Store(name, nil)

		// Stands in for the forward's cleanup, which runs once Close fires.
		go func(conn *SSHConnection, delay time.Duration) {
			<-conn.Close
			time.Sleep(delay)
			conn.Listeners.Delete(name)
		}(conn, time.Duration(i+1)*20*time.Millisecond)
	}

	Shutdown(state, 2*time.Second)

	for i, conn := range conns {
		select {
		case <-conn.Close:
		default:
			t.Errorf("connection %d not closed", i)
		}

		if n := conn.ListenerCount(); n != 0 {
			t.Errorf("connection %d still has %d forwards", i, n)
		}

		select {
		case msg := <-conn.Messages:
			if !strings.Contains(msg, "shutting down") {
				t.Errorf("connection %d got %q", i, msg)
			}
		default:
			t.Errorf("connection %d got no notice", i)
		}
	}
}

// B-25: a new host key is written atomically, with the right mode.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh_key")

	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := writeFileAtomic(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new" {
		t.Errorf("file holds %q, %v", data, err)
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("mode %v, %v", info.Mode().Perm(), err)
	}

	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}

	if err := writeFileAtomic(filepath.Join(dir, "missing", "ssh_key"), []byte("x"), 0600); err == nil {
		t.Error("writing in a missing directory succeeded")
	}
}

// B-25: a missing host key is generated unless require-host-key is set, and a
// corrupt or required key stops sish instead of being replaced.
func TestLoadPrivateKey(t *testing.T) {
	switch os.Getenv("SISH_TEST_HOST_KEY") {
	case "corrupt":
		viper.Set("private-keys-directory", os.Getenv("SISH_TEST_KEY_DIR"))
		loadPrivateKey("")
		return
	case "required":
		viper.Set("private-keys-directory", os.Getenv("SISH_TEST_KEY_DIR"))
		viper.Set("require-host-key", true)
		loadPrivateKey("")
		return
	}

	dir := t.TempDir()
	setViper(t, map[string]any{"private-keys-directory": dir, "require-host-key": false})

	if signer := loadPrivateKey(""); signer == nil {
		t.Fatal("no key generated")
	}

	first, err := os.ReadFile(filepath.Join(dir, "ssh_key"))
	if err != nil {
		t.Fatal(err)
	}

	if signer := loadPrivateKey(""); signer == nil {
		t.Fatal("generated key not loaded")
	}

	second, _ := os.ReadFile(filepath.Join(dir, "ssh_key"))
	if !bytes.Equal(first, second) {
		t.Error("an existing key was replaced")
	}

	run := func(mode, dir string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLoadPrivateKey$")
		cmd.Env = append(os.Environ(), "SISH_TEST_HOST_KEY="+mode, "SISH_TEST_KEY_DIR="+dir)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	corrupt := t.TempDir()
	if err := os.WriteFile(filepath.Join(corrupt, "ssh_key"), []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}

	out, err := run("corrupt", corrupt)

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || !strings.Contains(out, "unable to parse host key") {
		t.Errorf("corrupt key: %v, %s", err, out)
	}

	data, _ := os.ReadFile(filepath.Join(corrupt, "ssh_key"))
	if string(data) != "not a key" {
		t.Error("the corrupt key was replaced")
	}

	empty := t.TempDir()

	out, err = run("required", empty)
	if !errors.As(err, &exitErr) || !strings.Contains(out, "unable to load host key") {
		t.Errorf("required key: %v, %s", err, out)
	}

	if _, err := os.Stat(filepath.Join(empty, "ssh_key")); err == nil {
		t.Error("a key was generated though require-host-key is set")
	}
}

// B-31: a bind-http-auth password may contain ':'.
func TestBindHTTPAuthPasswordWithColon(t *testing.T) {
	namedBindingConfig(t)

	hostURL, _ := GetOpenHost("user:pa:ss@app", NewState(), newTestSSHConnection())
	if hostURL == nil {
		t.Fatal("binding refused")
	}

	if password, _ := hostURL.User.Password(); hostURL.User.Username() != "user" || password != "pa:ss" {
		t.Errorf("credentials %q", hostURL.User.String())
	}
}

// B-31: a route keeps its admin console id when its client reconnects, and
// the id tells nothing about the route.
func TestConsoleRouteIDStable(t *testing.T) {
	c := NewWebConsole()
	route := "http://user:secret@app.example.com"

	c.AddRoute(route, "token", nil)
	id := c.RouteID(route)

	c.RemoveRoute(route)
	c.AddRoute(route, "token2", nil)

	if again := c.RouteID(route); again != id {
		t.Errorf("id changed from %q to %q", id, again)
	}

	if got, ok := c.RouteByID(id); !ok || got != route {
		t.Errorf("RouteByID(%q) = %q, %v", id, got, ok)
	}

	if strings.Contains(id, "secret") || strings.Contains(id, "app") {
		t.Errorf("id %q leaks the route", id)
	}

	if other := NewWebConsole().routeIDFor(route); other == id {
		t.Error("ids don't depend on the console's key")
	}
}

// B-31: if one address of a forward can't be bound, the ones already bound
// are released, and a closed listener drops what it accepted.
func TestListenReleasesOnError(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	freeAddr := free.Addr().String()
	_ = free.Close()

	if _, err := Listen(freeAddr + "," + busy.Addr().String()); err == nil {
		t.Fatal("listening on a busy address succeeded")
	}

	l, err := net.Listen("tcp", freeAddr)
	if err != nil {
		t.Fatalf("the first address is still bound: %s", err)
	}
	_ = l.Close()

	ml, err := Listen("tcp://" + freeAddr)
	if err != nil {
		t.Fatal(err)
	}

	if ListenerAddressKey(ml) != freeAddr || ListenerPort(ml) == 0 {
		t.Errorf("addresses %q, port %d", ListenerAddressKey(ml), ListenerPort(ml))
	}

	accepted := make(chan error, 1)
	go func() {
		_, err := ml.Accept()
		accepted <- err
	}()

	_ = ml.Close()

	select {
	case err := <-accepted:
		if !IsListenerClosed(err) {
			t.Errorf("Accept after Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept didn't return after Close")
	}

	if err := ml.Close(); !IsListenerClosed(err) {
		t.Errorf("second Close: %v", err)
	}
}
