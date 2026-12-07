package sshmuxer

// Regression tests for the fixes of docs/BUG_ASSESSMENT_07122026.md. Each test
// names the finding it covers.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testClient is an SSH client connected to a test server, which hands the
// forwarded-tcpip channels the server opens to forwarded.
type testClient struct {
	conn      ssh.Conn
	netConn   net.Conn
	forwarded chan ssh.NewChannel
}

// dialForwardingClient connects to addr and collects forwarded-tcpip channels.
func dialForwardingClient(t *testing.T, addr string) *testClient {
	t.Helper()

	netConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	conn, chans, reqs, err := ssh.NewClientConn(netConn, addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.Password("")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		_ = netConn.Close()
		t.Fatalf("ssh handshake: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	c := &testClient{conn: conn, netConn: netConn, forwarded: make(chan ssh.NewChannel, 16)}

	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			if nc.ChannelType() == "forwarded-tcpip" {
				c.forwarded <- nc
				continue
			}

			_ = nc.Reject(ssh.Prohibited, "unexpected channel")
		}
	}()

	return c
}

// forward asks for a remote forward and returns the port the server reports.
func (c *testClient) forward(t *testing.T, bindAddr string, port uint32) uint32 {
	t.Helper()

	ok, payload, err := c.conn.SendRequest("tcpip-forward", true, ssh.Marshal(&channelForwardMsg{Addr: bindAddr, Rport: port}))
	if err != nil || !ok {
		t.Fatalf("forward %q:%d not accepted: ok=%v err=%v", bindAddr, port, ok, err)
	}

	reply := &channelForwardReply{}
	if err := ssh.Unmarshal(payload, reply); err != nil {
		t.Fatal(err)
	}

	return reply.Rport
}

// echoNext accepts the next forwarded channel and echoes what it reads.
func (c *testClient) echoNext(t *testing.T) {
	t.Helper()

	select {
	case nc := <-c.forwarded:
		ch, reqs, err := nc.Accept()
		if err != nil {
			t.Fatal(err)
		}

		go ssh.DiscardRequests(reqs)
		go func() {
			defer func() { _ = ch.Close() }()
			_, _ = io.Copy(ch, ch)
		}()
	case <-time.After(5 * time.Second):
		t.Fatal("no forwarded-tcpip channel")
	}
}

// roundTrip sends msg to the forwarded port and checks it comes back.
func roundTrip(t *testing.T, c *testClient, port uint32, msg string) {
	t.Helper()

	visitor, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		t.Fatalf("dial forwarded port: %v", err)
	}
	defer func() { _ = visitor.Close() }()

	c.echoNext(t)

	if _, err := visitor.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}

	_ = visitor.SetReadDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(visitor, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q, err %v", buf, err)
	}
}

// B-20: -R :0 and -R '*:0' are TCP forwards on every address, not aliases.
func TestWildcardForwardsAreTCP(t *testing.T) {
	c := dialForwardingClient(t, startTestServer(t))

	for i, bindAddr := range []string{"", "*"} {
		port := c.forward(t, bindAddr, 0)
		if port == 0 {
			t.Fatalf("%q: no port assigned", bindAddr)
		}

		roundTrip(t, c, port, fmt.Sprintf("hello %d", i))
	}
}

// flakyUnixListener fails Accept with EMFILE a few times first.
type flakyUnixListener struct {
	net.Listener
	failures atomic.Int32
}

func (l *flakyUnixListener) Accept() (net.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	}

	return l.Listener.Accept()
}

// B-02: an Accept error on the unix socket of a forward, such as EMFILE, must
// not end the forward's accept loop.
func TestForwardSurvivesUnixAcceptErrors(t *testing.T) {
	prev := listenUnix
	listenUnix = func(network, address string) (net.Listener, error) {
		l, err := prev(network, address)
		if err != nil {
			return nil, err
		}

		fl := &flakyUnixListener{Listener: l}
		fl.failures.Store(3)

		return fl, nil
	}
	t.Cleanup(func() { listenUnix = prev })

	logs := captureLog(t)
	c := dialForwardingClient(t, startTestServer(t))

	port := c.forward(t, "localhost", 0)
	roundTrip(t, c, port, "after EMFILE")

	if !strings.Contains(logs.String(), "error accepting forwarded connection") {
		t.Error("the accept errors were not logged")
	}
}

// B-22: a direct-tcpip channel to an alias that doesn't exist is rejected,
// and the client's connection stays up.
func TestUnknownAliasRejectsOnlyTheChannel(t *testing.T) {
	client := dialTestServer(t, startTestServer(t))

	_, err := client.Dial("tcp", "missing:8080")

	var openErr *ssh.OpenChannelError
	if !errors.As(err, &openErr) || openErr.Reason != ssh.ConnectionFailed {
		t.Fatalf("dial unknown alias: %v, want a ConnectionFailed rejection", err)
	}

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("connection closed after the rejected alias: %v", err)
	}

	_ = session.Close()
}

// B-28: once a session opens late, its writer gets every message. The drain
// that runs while there is no session must not take them.
func TestLateSessionGetsMessages(t *testing.T) {
	client := dialTestServer(t, startTestServer(t))

	ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(&channelForwardMsg{Addr: "first", Rport: 80}))
	if err != nil || !ok {
		t.Fatalf("forward: ok=%v err=%v", ok, err)
	}

	// The drain starts after 2s without a session.
	time.Sleep(2500 * time.Millisecond)

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}

	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	lines := make(chan string, 64)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := out.Read(buf)
			if n > 0 {
				lines <- string(buf[:n])
			}

			if err != nil {
				close(lines)
				return
			}
		}
	}()

	const forwards = 5
	for i := range forwards {
		ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(&channelForwardMsg{Addr: fmt.Sprintf("late%d", i), Rport: 80}))
		if err != nil || !ok {
			t.Fatalf("forward %d: ok=%v err=%v", i, ok, err)
		}
	}

	var got strings.Builder
	deadline := time.After(5 * time.Second)

	for strings.Count(got.String(), "Starting SSH Forwarding service") < forwards {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("session closed; got:\n%s", got.String())
			}

			got.WriteString(line)
		case <-deadline:
			t.Fatalf("got %d of %d forward messages:\n%s", strings.Count(got.String(), "Starting SSH Forwarding service"), forwards, got.String())
		}
	}
}

// B-04, B-05: livenessConn closes a connection on which nothing arrives for
// the idle timeout, but not one on which data keeps arriving.
func TestLivenessConn(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()

	lc := &livenessConn{Conn: server}
	lc.SetIdleTimeout(100 * time.Millisecond)

	go func() {
		for range 6 {
			time.Sleep(50 * time.Millisecond)
			if _, err := client.Write([]byte("x")); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 1)
	for i := range 6 {
		if _, err := lc.Read(buf); err != nil {
			t.Fatalf("read %d failed while data flowed: %v", i, err)
		}
	}

	start := time.Now()
	_, err := lc.Read(buf)

	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("idle read: %v, want a timeout", err)
	}

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("idle timeout fired after %v", elapsed)
	}

	lc.SetIdleTimeout(0)

	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = client.Write([]byte("y"))
	}()

	if _, err := lc.Read(buf); err != nil {
		t.Errorf("read with the check off: %v", err)
	}
}

// unauthedTimeout is cleanup-unauthed-timeout in the tests (see TestMain).
const unauthedTimeout = 1500 * time.Millisecond

// B-04: a connection that doesn't log in is closed after the timeout, and one
// that did log in outlives it, since the timer is stopped.
func TestUnauthedTimeout(t *testing.T) {
	addr := startTestServer(t)

	client := dialTestServer(t, addr)

	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()

	start := time.Now()

	_ = silent.SetReadDeadline(time.Now().Add(10 * unauthedTimeout))
	_, err = io.Copy(io.Discard, silent)
	if err != nil {
		t.Fatalf("silent connection wasn't closed by the server: %v", err)
	}

	if elapsed := time.Since(start); elapsed < unauthedTimeout/2 {
		t.Fatalf("silent connection closed after %v, before the timeout", elapsed)
	}

	time.Sleep(unauthedTimeout / 2)

	if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("logged in connection closed by the unauthed timer: %v", err)
	}
}

// B-19: with force-requested-ports and port-bind-range (set in TestMain), -R 0
// asks for any port, so it gets one from the range instead of being refused.
func TestForceRequestedPortsAllowsPortZero(t *testing.T) {
	c := dialForwardingClient(t, startTestServer(t))

	port := c.forward(t, "localhost", 0)
	if port < 30000 || port > 60000 {
		t.Fatalf("port %d is not from port-bind-range", port)
	}

	roundTrip(t, c, port, "zero")
}
