// Package sshmuxer handles the underlying SSH server
// and multiplexing forwarding sessions.
package sshmuxer

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/antoniomika/sish/httpmuxer"
	"github.com/antoniomika/sish/utils"
	"github.com/antoniomika/syncmap"
	"github.com/pires/go-proxyproto"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
)

// Start initializes the ssh muxer service. It will start necessary components
// and begin listening for SSH connections.
func Start() {
	var (
		httpPort  int
		httpsPort int
		sshPort   int
	)

	_, httpPortString, err := utils.ParseAddress(viper.GetString("http-address"))
	if err != nil {
		utils.Fatal(
			"unable to parse address",
			"address", viper.GetString("http-address"),
			"err", err,
		)
	}

	_, httpsPortString, err := utils.ParseAddress(viper.GetString("https-address"))
	if err != nil {
		utils.Fatal(
			"unable to parse address",
			"address", viper.GetString("https-address"),
			"err", err,
		)
	}

	_, sshPortString, err := utils.ParseAddress(viper.GetString("ssh-address"))
	if err != nil {
		utils.Fatal(
			"unable to parse address",
			"address", viper.GetString("ssh-address"),
			"err", err,
		)
	}

	httpPort, err = strconv.Atoi(httpPortString)
	if err != nil {
		utils.Fatal(
			"unable to parse port",
			"port", httpPortString,
			"err", err,
		)
	}

	httpsPort, err = strconv.Atoi(httpsPortString)
	if err != nil {
		utils.Fatal(
			"unable to parse port",
			"port", httpsPortString,
			"err", err,
		)
	}

	sshPort, err = strconv.Atoi(sshPortString)
	if err != nil {
		utils.Fatal(
			"unable to parse port",
			"port", sshPortString,
			"err", err,
		)
	}

	if viper.GetInt("http-port-override") != 0 {
		httpPort = viper.GetInt("http-port-override")
	}

	if viper.GetInt("https-port-override") != 0 {
		httpsPort = viper.GetInt("https-port-override")
	}

	state := utils.NewState()
	state.Ports.HTTPPort = httpPort
	state.Ports.HTTPSPort = httpsPort
	state.Ports.SSHPort = sshPort

	state.Console.State = state

	utils.WatchKeys(state)

	go httpmuxer.Start(state)

	debugInterval := viper.GetDuration("debug-interval")

	if viper.GetBool("debug") && debugInterval > 0 {
		go func() {
			for {
				remoteAddrs := func(conns *syncmap.Map[string, *utils.SSHConnection]) []string {
					addrs := []string{}
					conns.Range(func(_ string, conn *utils.SSHConnection) bool {
						addrs = append(addrs, conn.SSHConn.RemoteAddr().String())
						return true
					})
					return addrs
				}

				listeners := []string{}
				state.Listeners.Range(func(key string, _ net.Listener) bool {
					listeners = append(listeners, key)
					return true
				})

				clients := map[string]any{}
				state.SSHConnections.Range(func(key string, value *utils.SSHConnection) bool {
					names := []string{}
					value.Listeners.Range(func(name string, _ net.Listener) bool {
						names = append(names, name)
						return true
					})

					clients[key] = map[string]any{"user": value.User(), "listeners": names}
					return true
				})

				httpListeners := map[string][]string{}
				state.HTTPListeners.Range(func(key string, value *utils.HTTPHolder) bool {
					httpListeners[utils.RedactRoute(key)] = remoteAddrs(value.SSHConnections)
					return true
				})

				aliasListeners := map[string][]string{}
				state.AliasListeners.Range(func(key string, value *utils.AliasHolder) bool {
					aliasListeners[key] = remoteAddrs(value.SSHConnections)
					return true
				})

				tcpListeners := map[string][]string{}
				state.TCPListeners.Range(func(key string, value *utils.TCPHolder) bool {
					tcpListeners[key] = remoteAddrs(value.SSHConnections)
					return true
				})

				consoleClients := map[string][]string{}
				state.Console.Clients.Range(func(key string, value []*utils.WebClient) bool {
					addrs := []string{}
					for _, cl := range value {
						addrs = append(addrs, cl.Conn.RemoteAddr().String())
					}

					consoleClients[utils.RedactRoute(key)] = addrs
					return true
				})

				// Only the routes, since the tokens grant console access.
				consoleRoutes := []string{}
				state.Console.RouteTokens.Range(func(key, _ string) bool {
					consoleRoutes = append(consoleRoutes, utils.RedactRoute(key))
					return true
				})

				slog.Debug(
					"server state",
					"goroutines", runtime.NumGoroutine(),
					"listeners", listeners,
					"clients", clients,
					"httpListeners", httpListeners,
					"aliasListeners", aliasListeners,
					"tcpListeners", tcpListeners,
					"consoleClients", consoleClients,
					"consoleRoutes", consoleRoutes,
				)

				time.Sleep(debugInterval)
			}
		}()
	}

	slog.Info(
		"starting SSH service",
		"address", viper.GetString("ssh-address"),
	)

	sshConfig := utils.GetSSHConfig()

	var listener net.Listener

	l, err := utils.Listen(viper.GetString("ssh-address"))
	if err != nil {
		utils.Fatal(
			"unable to listen",
			"address", viper.GetString("ssh-address"),
			"err", err,
		)
	}

	if viper.GetBool("proxy-protocol-listener") {
		hListener := &proxyproto.Listener{
			Listener: l,
		}

		utils.LoadProxyProtoConfig(hListener)
		listener = hListener
	} else {
		listener = l
	}

	state.Listeners.Store(viper.GetString("ssh-address"), listener)

	defer func() {
		// The shutdown below may have closed it already.
		err := listener.Close()
		if err != nil && !utils.IsListenerClosed(err) {
			slog.Error(
				"error closing listener",
				"err", err,
			)
		}

		state.Listeners.Delete(viper.GetString("ssh-address"))
	}()

	// SIGINT or SIGTERM stops accepting and shuts down in order. A second
	// signal kills the process, since stop restores the default handling.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		stop()

		slog.Info("shutting down")

		err := listener.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Error(
				"error closing listener",
				"err", err,
			)
		}
	}()

	backoff := time.Duration(0)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || utils.IsListenerClosed(err) {
				break
			}

			// Errors such as running out of file descriptors pass, so keep accepting.
			backoff = utils.NextAcceptBackoff(backoff)

			slog.Error(
				"error accepting from listener",
				"err", err,
				"retryIn", backoff,
			)

			time.Sleep(backoff)
			continue
		}

		backoff = 0

		go handleConn(conn, state, sshConfig)
	}

	utils.Shutdown(state, viper.GetDuration("shutdown-timeout"))
}

// handleConn handles a single accepted SSH connection: it performs the SSH
// handshake and wires up the per-connection goroutines (cleanup on close,
// request/channel handling, unbound/deadline cleanup and keepalives). It is
// split out of Start so the connection lifecycle can be exercised by tests.
func handleConn(conn net.Conn, state *utils.State, sshConfig *utils.SSHConfig) {
	clientRemote, _, err := net.SplitHostPort(conn.RemoteAddr().String())

	if err != nil || state.IPFilter.Blocked(clientRemote) {
		err := conn.Close()
		if err != nil {
			slog.Error(
				"error closing new conn",
				"err", err,
			)
		}

		if viper.GetBool("debug") {
			slog.Debug(
				"blocked connection",
				"remoteAddr", conn.RemoteAddr().String(),
				"localAddr", conn.LocalAddr().String(),
			)
		}

		return
	}

	// Liveness is measured on what the client sends, see livenessConn.
	lConn := &livenessConn{Conn: conn}

	// The whole handshake, authentication included, has to finish in time.
	var unauthedTimer *time.Timer
	if viper.GetBool("cleanup-unauthed") {
		timeout := viper.GetDuration("cleanup-unauthed-timeout")
		unauthedTimer = time.AfterFunc(timeout, func() {
			slog.Info(
				"closing connection that did not authenticate in time",
				"remoteAddr", conn.RemoteAddr().String(),
				"timeout", timeout,
			)

			err := conn.Close()
			if err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Error(
					"error closing unauthenticated connection",
					"err", err,
				)
			}
		})
	}

	// Scanners connect all the time, so only connections that log in are
	// logged at Info.
	slog.Debug(
		"accepted ssh connection",
		"remoteAddr", conn.RemoteAddr().String(),
	)

	sshConn, chans, reqs, err := ssh.NewServerConn(lConn, sshConfig.ServerConfig)

	// A timer that already fired has closed, or is closing, the connection.
	if unauthedTimer != nil && !unauthedTimer.Stop() && err == nil {
		err = errors.New("authentication timed out")
		_ = sshConn.Close()
	}

	if err != nil {
		slog.Debug(
			"ssh handshake failed",
			"remoteAddr", conn.RemoteAddr().String(),
			"err", err,
		)

		err := conn.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Error(
				"error closing connection",
				"err", err,
			)
		}
		return
	}

	algorithms := utils.NegotiatedAlgorithms(sshConn)

	slog.Info(
		"ssh connection established",
		"remoteAddr", conn.RemoteAddr().String(),
		"user", sshConn.User(),
		"kex", algorithms.KeyExchange,
		"hostKey", algorithms.HostKey,
		"clientVersion", string(sshConn.ClientVersion()),
	)

	pubKeyFingerprint := ""

	if sshConn.Permissions != nil {
		if _, ok := sshConn.Permissions.Extensions["pubKey"]; ok {
			pubKeyFingerprint = sshConn.Permissions.Extensions["pubKeyFingerprint"]
		}
	}

	holderConn := &utils.SSHConnection{
		SSHConn:     sshConn,
		HostKeys:    sshConfig.HostKeys,
		Listeners:   syncmap.New[string, net.Listener](),
		Closed:      &sync.Once{},
		Close:       make(chan bool),
		Exec:        make(chan bool),
		Messages:    make(chan string, utils.MessageBufferSize),
		Session:     make(chan bool),
		SetupLock:   &sync.Mutex{},
		ConnectedAt: time.Now(),
	}

	holderConn.SetOptions(utils.DefaultSessionOptions(pubKeyFingerprint))

	state.AddSSHConnection(holderConn)

	go func() {
		err := sshConn.Wait()
		if err != nil {
			slog.Debug(
				"closing SSH connection",
				"err", err,
			)
		}

		select {
		case <-holderConn.Close:
			break
		default:
			holderConn.CleanUp(state)
		}
	}()

	go handleRequests(reqs, holderConn, state)
	go handleChannels(chans, holderConn, state)

	if err := holderConn.HostKeys.Announce(sshConn); err != nil {
		slog.Debug(
			"error announcing host keys",
			"err", err,
		)
	}

	go func() {
		select {
		case <-holderConn.Exec:
		case <-time.After(viper.GetDuration("session-options-timeout")):
		case <-holderConn.Close:
			return
		}

		runTime := 0.0
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				runTime++

				opts := holderConn.Options()

				if opts.Deadline != nil && time.Now().After(*opts.Deadline) {
					holderConn.SendLog(slog.LevelInfo, "Connection deadline reached. Closing connection.", "connection deadline reached")
					time.Sleep(1 * time.Millisecond)
					holderConn.CleanUp(state)
					return
				}

				if ((viper.GetBool("cleanup-unbound") && runTime > viper.GetDuration("cleanup-unbound-timeout").Seconds()) || opts.AutoClose) && holderConn.ListenerCount() == 0 {
					holderConn.SendLog(slog.LevelInfo, "No forwarding requests sent. Closing connection.", "no forwarding requests sent")
					time.Sleep(1 * time.Millisecond)
					holderConn.CleanUp(state)
				}
			case <-holderConn.Close:
				return
			}
		}
	}()

	if viper.GetBool("ping-client") {
		tickDuration := viper.GetDuration("ping-client-interval")

		// From now on the client has to send something at least every
		// interval plus timeout. Replies to the keepalives below are enough
		// on an idle connection, and on a busy one any data counts, however
		// late a reply queued behind it arrives.
		lConn.SetIdleTimeout(tickDuration + viper.GetDuration("ping-client-timeout"))

		go func() {
			ticker := time.NewTicker(tickDuration)
			defer ticker.Stop()

			for {
				select {
				case <-ticker.C:
					_, _, err := sshConn.SendRequest("keepalive@sish", true, nil)
					if err != nil {
						slog.Debug(
							"error retrieving keepalive response",
							"err", err,
						)
						return
					}
				case <-holderConn.Close:
					return
				}
			}
		}()
	}
}

// livenessConn closes a connection on which the client has sent nothing for
// longer than its idle timeout. Unlike a deadline renewed by keepalive
// replies, it can't fire while data flows in, even if the replies queue
// behind that data on a slow link.
type livenessConn struct {
	net.Conn
	idleTimeout atomic.Int64
}

// SetIdleTimeout starts the check, or changes its timeout. Zero turns it off.
func (c *livenessConn) SetIdleTimeout(timeout time.Duration) {
	c.idleTimeout.Store(int64(timeout))

	// A read may already be waiting, with no deadline.
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}

	if err := c.SetReadDeadline(deadline); err != nil {
		slog.Debug(
			"unable to set read deadline",
			"err", err,
		)
	}
}

// Read extends the read deadline before every read, so the deadline only
// passes once nothing arrives for a whole idle timeout.
func (c *livenessConn) Read(b []byte) (int, error) {
	if timeout := time.Duration(c.idleTimeout.Load()); timeout > 0 {
		if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return 0, err
		}
	}

	return c.Conn.Read(b)
}
