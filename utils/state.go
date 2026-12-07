package utils

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/antoniomika/syncmap"
	"github.com/jpillora/ipfilter"
	"github.com/pires/go-proxyproto"
	"github.com/spf13/viper"
	"github.com/vulcand/oxy/v2/roundrobin"
)

// ListenerType represents any listener sish supports.
type ListenerType int

const (
	// AliasListener represents a tcp alias.
	AliasListener ListenerType = iota

	// HTTPListener represents a HTTP proxy.
	HTTPListener

	// TCPListener represents a generic tcp listener.
	TCPListener

	// ProcessListener represents a process specific listener.
	ProcessListener
)

// ListenerHolder represents a generic listener.
type ListenerHolder struct {
	net.Listener
	ListenAddr   string
	Type         ListenerType
	SSHConn      *SSHConnection
	OriginalAddr string
	OriginalPort uint32
	BoundPort    uint32
}

// HTTPHolder holds proxy and connection info.
type HTTPHolder struct {
	HTTPUrl        *url.URL
	SSHConnections *syncmap.Map[string, *SSHConnection]
	Forward        *httputil.ReverseProxy
	Balancer       *roundrobin.RoundRobin
}

// TunnelId identifies the tunnel in logs. It keeps the basic auth username
// from the URL and leaves out the password.
func (h *HTTPHolder) TunnelId() string {
	var user string
	if name := h.HTTPUrl.User.Username(); name != "" {
		user = name + "@"
	}

	return fmt.Sprintf("%s%s%s", user, h.HTTPUrl.Hostname(), h.HTTPUrl.Path)
}

// AliasHolder holds alias and connection info.
type AliasHolder struct {
	AliasHost      string
	SSHConnections *syncmap.Map[string, *SSHConnection]
	Balancer       *roundrobin.RoundRobin
}

// TunnelId identifies the tunnel in logs.
func (h *AliasHolder) TunnelId() string {
	return h.AliasHost
}

// TCPHolder holds proxy and connection info.
type TCPHolder struct {
	TCPHost        string
	Listener       net.Listener
	SSHConnections *syncmap.Map[string, *SSHConnection]
	SNIProxy       bool
	Balancers      *syncmap.Map[string, *roundrobin.RoundRobin]
	NoHandle       bool

	// HTTPS marks the SNI proxy in front of sish's own HTTPS listener.
	HTTPS bool

	handleOnce sync.Once
}

// StartHandle starts the holder's accept loop unless it runs already or the
// holder has none (NoHandle). Every binding on the holder can call it.
func (tH *TCPHolder) StartHandle(state *State) {
	if tH.NoHandle {
		return
	}

	tH.handleOnce.Do(func() {
		go tH.Handle(state)
	})
}

// RemoveTCPHolder unregisters a TCP holder and closes its listener. Its entries
// are removed first: once the listener closes, another binding can listen on the
// address and register its own holder there.
func RemoveTCPHolder(state *State, addr string, tH *TCPHolder) {
	if registered, ok := state.TCPListeners.Load(addr); ok && registered == tH {
		state.Listeners.Delete(addr)
		state.TCPListeners.Delete(addr)
	}

	if err := tH.Listener.Close(); err != nil {
		slog.Error(
			"error closing TCPListener",
			"err", err,
		)
	}
}

// ListenerAddressKey returns the addresses a listener is bound to, in the
// comma separated form Listen takes.
func ListenerAddressKey(l net.Listener) string {
	addrs := []net.Addr{l.Addr()}
	if ml, ok := l.Addr().(interface{ Addresses() []net.Addr }); ok {
		addrs = ml.Addresses()
	}

	keys := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		keys = append(keys, addr.String())
	}

	slices.Sort(keys)

	return strings.Join(keys, AddressSeparator)
}

// RedactRoute hides the basic auth password in an HTTP route so it can be logged.
func RedactRoute(route string) string {
	u, err := url.Parse(route)
	if err != nil {
		return "[unparseable route]"
	}

	return u.Redacted()
}

// ListenerPort returns the TCP port a listener is bound to, or 0 if it has none.
func ListenerPort(l net.Listener) int {
	// A multiListener is its own Addr and holds one address per network.
	addrs := []net.Addr{l.Addr()}
	if ml, ok := l.Addr().(interface{ Addresses() []net.Addr }); ok {
		addrs = ml.Addresses()
	}

	for _, addr := range addrs {
		if tcpAddr, ok := addr.(*net.TCPAddr); ok {
			return tcpAddr.Port
		}
	}

	return 0
}

// TunnelId identifies the tunnel in logs.
func (h *TCPHolder) TunnelId() string {
	return h.TCPHost
}

// IsListenerClosed reports whether an Accept error means the listener was
// closed, so accepting from it has to stop. Any other error, such as running
// out of file descriptors, can pass.
func IsListenerClosed(err error) bool {
	return errors.Is(err, net.ErrClosed)
}

// NextAcceptBackoff returns how long to wait before accepting again after an
// Accept error, given the previous wait.
func NextAcceptBackoff(prev time.Duration) time.Duration {
	return min(max(2*prev, 5*time.Millisecond), time.Second)
}

// Handle will copy connections from one handler to a roundrobin server. It
// returns once the listener is closed.
func (tH *TCPHolder) Handle(state *State) {
	backoff := time.Duration(0)

	for {
		cl, err := tH.Listener.Accept()
		if err != nil {
			if IsListenerClosed(err) {
				return
			}

			// Errors such as running out of file descriptors pass, so keep accepting.
			backoff = NextAcceptBackoff(backoff)

			slog.Error(
				"error accepting tcp connection",
				"err", err,
				"tcpHost", tH.TCPHost,
				"retryIn", backoff,
			)

			time.Sleep(backoff)
			continue
		}

		backoff = 0

		go tH.handleConn(state, cl)
	}
}

// closeConn closes a visitor connection that will not be forwarded.
func closeConn(cl net.Conn) {
	if err := cl.Close(); err != nil {
		slog.Error(
			"unable to close connection",
			"err", err,
		)
	}
}

// handleConn forwards one visitor connection to a backend of the holder.
func (tH *TCPHolder) handleConn(state *State, cl net.Conn) {
	// A panic here would take down every tunnel, not just this connection.
	defer func() {
		if r := recover(); r != nil {
			slog.Error(
				"panic handling tcp connection",
				"panic", r,
				"tcpHost", tH.TCPHost,
			)

			_ = cl.Close()
		}
	}()

	clientRemote, _, err := net.SplitHostPort(cl.RemoteAddr().String())

	if err != nil || state.IPFilter.Blocked(clientRemote) {
		closeConn(cl)

		if viper.GetBool("debug") {
			slog.Debug(
				"blocked connection",
				"remoteAddr", cl.RemoteAddr().String(),
				"localAddr", cl.LocalAddr().String(),
			)
		}

		return
	}

	var bufBytes []byte

	balancerName := ""
	if tH.SNIProxy {
		tlsHello, teeConn, err := PeekTLSHello(cl, viper.GetDuration("http-read-header-timeout"))
		if tlsHello == nil {
			// Visitors that send no TLS, or close early, are not server errors.
			slog.Debug(
				"unable to read tls hello",
				"err", err,
				"remoteAddr", cl.RemoteAddr().String(),
				"tcpHost", tH.TCPHost,
			)

			closeConn(cl)
			return
		}

		bufBytes = make([]byte, teeConn.Buffer.Buffered())

		_, err = io.ReadFull(teeConn, bufBytes)
		if err != nil {
			slog.Error(
				"unable to read buffered data",
				"err", err,
			)

			closeConn(cl)
			return
		}

		balancerName = tlsHello.ServerName
	}

	pB, ok := tH.Balancers.Load(balancerName)
	if !ok {
		tH.Balancers.Range(func(n string, b *roundrobin.RoundRobin) bool {
			if MatchesWildcardHost(balancerName, n) {
				pB = b
				return false
			}
			return true
		})

		if pB == nil {
			slog.Info(
				"unable to load connection location",
				"balancer", balancerName,
				"tcpHost", tH.TCPHost,
			)

			closeConn(cl)
			return
		}
	}

	balancer := pB

	connectionLocation, err := balancer.NextServer()
	if err != nil {
		slog.Error(
			"unable to load connection location",
			"err", err,
		)

		closeConn(cl)
		return
	}

	host, err := base64.StdEncoding.DecodeString(connectionLocation.Host)
	if err != nil {
		slog.Error(
			"unable to decode connection location",
			"err", err,
		)

		closeConn(cl)
		return
	}

	hostAddr := string(host)

	logLine := fmt.Sprintf("Accepted TCP connection from %s -> %s", cl.RemoteAddr().String(), cl.LocalAddr().String())

	// The client that owns the backend decides the options of the connection.
	sshConn := ListenerOwner(tH.SSHConnections, hostAddr)

	ev := ConnectionEvent{
		SSHConn:        sshConn,
		TunnelType:     "tcp",
		TunnelId:       tH.TunnelId(),
		ConnectionType: "tcp",
		RemoteAddr:     cl.RemoteAddr().String(),
		LocalAddr:      cl.LocalAddr().String(),
	}

	state.LogConnection(ev)

	if viper.GetBool("log-to-client") && sshConn != nil {
		sshConn.SendConnection(logLine, ev)
	}

	conn, err := net.Dial("unix", hostAddr)
	if err != nil {
		slog.Error(
			"unable to connect to tcp balancer",
			"err", err,
		)

		closeConn(cl)
		return
	}

	if sshConn != nil && sshConn.Options().ProxyProto != 0 {
		proxyProtoHeader := ProxyHeader(sshConn.Options().ProxyProto, cl.RemoteAddr(), cl.LocalAddr())

		_, err := proxyProtoHeader.WriteTo(conn)
		if err != nil && viper.GetBool("debug") {
			slog.Error(
				"error writing to conn",
				"err", err,
			)
		}
	}

	if bufBytes != nil {
		_, err := conn.Write(bufBytes)
		if err != nil {
			slog.Error(
				"unable to write to conn",
				"err", err,
			)

			closeConn(cl)
			_ = conn.Close()
			return
		}
	}

	CopyBoth(conn, cl)
}

// ProxyHeader returns the PROXY protocol header of the given version for a
// visitor connection. Addresses that are not TCP give a header without
// addresses (LOCAL in v2, UNKNOWN in v1), since there is no visitor to name.
func ProxyHeader(version byte, remote, local net.Addr) *proxyproto.Header {
	src, srcOK := remote.(*net.TCPAddr)
	dst, dstOK := local.(*net.TCPAddr)

	if !srcOK || !dstOK {
		return &proxyproto.Header{
			Version:           version,
			Command:           proxyproto.LOCAL,
			TransportProtocol: proxyproto.UNSPEC,
		}
	}

	return proxyproto.HeaderProxyFromAddrs(version, src, dst)
}

type Ports struct {
	// HTTPPort is used as a string override for the used HTTP port.
	HTTPPort int

	// HTTPSPort is used as a string override for the used HTTPS port.
	HTTPSPort int

	// SSHPort is used as a string override for the used SSH port.
	SSHPort int
}

// State handles overall state. It retains mutexed maps for various
// datastructures and shared objects.
type State struct {
	Console        *WebConsole
	SSHConnections *syncmap.Map[string, *SSHConnection]
	Listeners      *syncmap.Map[string, net.Listener]
	HTTPListeners  *syncmap.Map[string, *HTTPHolder]
	AliasListeners *syncmap.Map[string, *AliasHolder]
	TCPListeners   *syncmap.Map[string, *TCPHolder]
	IPFilter       *ipfilter.IPFilter
	Ports          *Ports

	// BindLock is held while a binding is checked and registered on a holder,
	// and while a holder loses its last backend and is removed. Nothing that
	// waits on a client may run while it is held.
	BindLock sync.Mutex

	// sshConnLock makes removing a connection from SSHConnections atomic
	// with checking that the entry is that connection.
	sshConnLock sync.Mutex
}

// AddSSHConnection registers a connection under its remote address.
func (s *State) AddSSHConnection(conn *SSHConnection) {
	s.sshConnLock.Lock()
	defer s.sshConnLock.Unlock()

	s.SSHConnections.Store(conn.SSHConn.RemoteAddr().String(), conn)
}

// RemoveSSHConnection unregisters a connection, unless its remote address
// already belongs to a newer connection: behind a proxy, addresses come back.
func (s *State) RemoveSSHConnection(conn *SSHConnection) {
	s.sshConnLock.Lock()
	defer s.sshConnLock.Unlock()

	addr := conn.SSHConn.RemoteAddr().String()
	if registered, ok := s.SSHConnections.Load(addr); ok && registered == conn {
		s.SSHConnections.Delete(addr)
	}
}

// NewState returns a new State struct.
func NewState() *State {
	return &State{
		SSHConnections: syncmap.New[string, *SSHConnection](),
		Listeners:      syncmap.New[string, net.Listener](),
		HTTPListeners:  syncmap.New[string, *HTTPHolder](),
		AliasListeners: syncmap.New[string, *AliasHolder](),
		TCPListeners:   syncmap.New[string, *TCPHolder](),
		IPFilter:       Filter,
		Console:        NewWebConsole(),
		Ports:          &Ports{},
	}
}

// ConnectionEvent describes a visitor connection that a tunnel accepted.
type ConnectionEvent struct {
	// SSHConn is the client whose user is logged, or nil if there is none.
	SSHConn        *SSHConnection
	TunnelType     string
	TunnelId       string
	ConnectionType string
	RemoteAddr     string
	LocalAddr      string
}

// LogConnection logs a visitor connection that a tunnel accepted.
func (s *State) LogConnection(ev ConnectionEvent) {
	slog.Info("accepted connection", ev.attrs()...)
}

func (ev ConnectionEvent) attrs() []any {
	return []any{
		"remoteAddr", ev.RemoteAddr,
		"localAddr", ev.LocalAddr,
		"tunnelType", ev.TunnelType,
		"tunnelId", ev.TunnelId,
		"connectionType", ev.ConnectionType,
		"user", ev.SSHConn.User(),
	}
}

// ListenerOwner returns the client in conns that has a listener on addr, or nil.
func ListenerOwner(conns *syncmap.Map[string, *SSHConnection], addr string) *SSHConnection {
	var owner *SSHConnection

	conns.Range(func(_ string, conn *SSHConnection) bool {
		if _, ok := conn.Listeners.Load(addr); ok {
			owner = conn
		}

		return owner == nil
	})

	return owner
}

// shutdownNoticeDelay gives the shutdown notice time to reach clients before
// their connections close.
var shutdownNoticeDelay = 250 * time.Millisecond

// Shutdown tells every client the server is stopping, closes their
// connections and waits up to timeout for their forwards to be torn down, so
// that their unix sockets are removed.
func Shutdown(state *State, timeout time.Duration) {
	conns := []*SSHConnection{}
	state.SSHConnections.Range(func(_ string, conn *SSHConnection) bool {
		conns = append(conns, conn)
		return true
	})

	for _, conn := range conns {
		conn.TrySendLog(slog.LevelWarn, "The server is shutting down.", "server shutting down")
	}

	if len(conns) > 0 {
		time.Sleep(shutdownNoticeDelay)
	}

	for _, conn := range conns {
		conn.CleanUp(state)
	}

	deadline := time.Now().Add(timeout)
	for _, conn := range conns {
		for conn.ListenerCount() > 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}
}
