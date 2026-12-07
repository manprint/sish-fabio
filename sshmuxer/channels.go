package sshmuxer

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/antoniomika/sish/utils"
	"github.com/logrusorgru/aurora"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
)

const (
	// commandSplitter is the character that terminates a prefix.
	commandSplitter = "="

	// proxyProtocolPrefix is used when deciding what proxy protocol
	// version to use.
	proxyProtocolPrefix = "proxy-protocol"

	// proxyProtoPrefixLegacy is used when deciding what proxy protocol
	// version to use.
	proxyProtoPrefixLegacy = "proxyproto"

	// hostHeaderPrefix is the host-header for a specific session.
	hostHeaderPrefix = "host-header"

	// stripPathPrefix defines whether or not to strip the path (if enabled globally).
	stripPathPrefix = "strip-path"

	// sniProxyPrefix defines whether or not to enable SNI Proxying (if enabled globally).
	sniProxyPrefix = "sni-proxy"

	// tcpAliasPrefix defines whether or not to enable TCP Aliasing (if enabled globally).
	tcpAliasPrefix = "tcp-alias"

	// localForwardPrefix defines whether or not a local forward is being used (allows for logging).
	localForwardPrefix = "local-forward"

	// autoClosePrefix defines whether or not a connection will close when all forwards are cleaned up.
	autoClosePrefix = "auto-close"

	// forceHTTPSPrefix defines whether or not a connection will redirect to https.
	forceHTTPSPrefix = "force-https"

	// tcpAddressPrefix defines whether or not to set the tcp address for a tcp forward.
	tcpAddressPrefix = "tcp-address"

	// tcpAliasesAllowedUsersPrefix defines a comma separated list of allowed key fingerprints to access TCP aliases.
	tcpAliasesAllowedUsersPrefix = "tcp-aliases-allowed-users"

	// deadlinePrefix defines a timestamp at which the connection will close automatically.
	deadlinePrefix = "deadline"

	// logFormatPrefix defines whether messages to the client are text or json.
	logFormatPrefix = "log-format"
)

// handleSession handles the channel when a user requests a session.
// This is how we send console messages.
func handleSession(newChannel ssh.NewChannel, sshConn *utils.SSHConnection, state *utils.State) {
	connection, requests, err := newChannel.Accept()
	if err != nil {
		sshConn.CleanUp(state)
		return
	}

	slog.Debug(
		"handling session for connection",
		"connection", connection,
	)

	// The welcome message waits for the shell or exec request, which may ask for json.
	sendWelcome := func() {
		welcomeMessage := viper.GetString("welcome-message")
		if welcomeMessage != "" {
			sshConn.SendLog(slog.LevelInfo, aurora.BgRed(welcomeMessage).String()+"\r\n", welcomeMessage)
		}
	}

	go func() {
		for {
			select {
			case c := <-sshConn.Messages:
				writeToSession(connection, c)
			case <-sshConn.Close:
				return
			}
		}
	}()

	go func() {
		for {
			data := make([]byte, 4096)
			dataRead, err := connection.Read(data)
			if err != nil && err == io.EOF {
				break
			} else if err != nil {
				select {
				case <-sshConn.Close:
					break
				default:
					sshConn.CleanUp(state)
				}
				break
			}

			if dataRead != 0 {
				if data[0] == 3 {
					sshConn.CleanUp(state)
				}
			}
		}
	}()

	go func() {
		for req := range requests {
			switch req.Type {
			case "shell":
				err := req.Reply(true, nil)
				if err != nil {
					slog.Error(
						"error replying to socket request",
						"err", err,
					)
				}

				sendWelcome()
				sshConn.ExecReceived()
			case "exec":
				execMsg := struct{ Command string }{}
				if err := ssh.Unmarshal(req.Payload, &execMsg); err != nil {
					slog.Error(
						"error unmarshaling exec payload",
						"err", err,
					)

					if err := req.Reply(false, nil); err != nil {
						slog.Error(
							"error replying to socket request",
							"err", err,
						)
					}

					continue
				}

				commandFlags := strings.Fields(execMsg.Command)

				for _, commandFlag := range commandFlags {
					if command, param, ok := strings.Cut(commandFlag, commandSplitter); ok && command == logFormatPrefix {
						sshConn.JSONLogs.Store(param == "json")
					}
				}

				sendWelcome()

				// The options are built on a copy and published at once: forwards
				// may already be serving requests that read them.
				opts := sshConn.Options()
				lateBindOptions := []string{}

				for _, commandFlag := range commandFlags {
					// Only the first separator splits, so values can hold it.
					command, param, ok := strings.Cut(commandFlag, commandSplitter)
					if !ok {
						continue
					}

					switch command {
					case proxyProtocolPrefix:
						fallthrough
					case proxyProtoPrefixLegacy:
						if !viper.GetBool("proxy-protocol") {
							break
						}
						opts.ProxyProto = getProxyProtoVersion(param)
						if opts.ProxyProto != 0 {
							sshConn.SendLog(
								slog.LevelInfo,
								fmt.Sprintf("Proxy protocol enabled for TCP connections. Using protocol version %d", int(opts.ProxyProto)),
								"option set",
								"option", proxyProtocolPrefix,
								"value", int(opts.ProxyProto),
							)
						}
					case hostHeaderPrefix:
						if !viper.GetBool("rewrite-host-header") {
							break
						}
						opts.HostHeader = param
						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Using host header %s for HTTP handlers", opts.HostHeader),
							"option set",
							"option", hostHeaderPrefix,
							"value", opts.HostHeader,
						)
					case stripPathPrefix:
						if !opts.StripPath {
							break
						}

						nstripPath, err := strconv.ParseBool(param)

						if err != nil {
							slog.Error(
								"unable to detect strip path setting",
								"err", err,
							)
						} else {
							opts.StripPath = nstripPath
						}

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Strip path for HTTP handlers set to: %t", opts.StripPath),
							"option set",
							"option", stripPathPrefix,
							"value", opts.StripPath,
						)
					case sniProxyPrefix:
						if !viper.GetBool("sni-proxy") {
							break
						}

						lateBindOptions = append(lateBindOptions, command)

						sniProxy, err := strconv.ParseBool(param)

						if err != nil {
							slog.Error(
								"unable to detect sni proxy setting",
								"err", err,
							)
						}

						opts.SNIProxy = sniProxy

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("SNI proxy for TCP forwards set to: %t", opts.SNIProxy),
							"option set",
							"option", sniProxyPrefix,
							"value", opts.SNIProxy,
						)
					case tcpAddressPrefix:
						if viper.GetBool("force-tcp-address") {
							break
						}

						lateBindOptions = append(lateBindOptions, command)

						// Anything else would reach the listener as a network or address list.
						if param != "localhost" && net.ParseIP(param) == nil {
							sshConn.SendLog(
								slog.LevelWarn,
								fmt.Sprintf("TCP address %s is not an IP address or localhost. Ignoring it.", param),
								"invalid option",
								"option", tcpAddressPrefix,
								"value", param,
							)
							break
						}

						opts.TCPAddress = param

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("TCP address for TCP forwards set to: %s", opts.TCPAddress),
							"option set",
							"option", tcpAddressPrefix,
							"value", opts.TCPAddress,
						)
					case tcpAliasPrefix:
						if !viper.GetBool("tcp-aliases") {
							break
						}

						lateBindOptions = append(lateBindOptions, command)

						tcpAlias, err := strconv.ParseBool(param)

						if err != nil {
							slog.Error(
								"unable to detect tcp alias setting",
								"err", err,
							)
						}

						opts.TCPAlias = tcpAlias

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("TCP alias for TCP forwards set to: %t", opts.TCPAlias),
							"option set",
							"option", tcpAliasPrefix,
							"value", opts.TCPAlias,
						)
					case autoClosePrefix:
						autoClose, err := strconv.ParseBool(param)

						if err != nil {
							slog.Error(
								"unable to detect auto close setting",
								"err", err,
							)
						}

						opts.AutoClose = autoClose

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Auto close for connection set to: %t", opts.AutoClose),
							"option set",
							"option", autoClosePrefix,
							"value", opts.AutoClose,
						)
					case forceHTTPSPrefix:
						if !viper.GetBool("force-https") {
							break
						}

						forceHTTPS, err := strconv.ParseBool(param)
						if err != nil {
							slog.Error(
								"unable to detect force https setting",
								"err", err,
							)
						}
						opts.ForceHTTPS = forceHTTPS
						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Force https for connection set to: %t", opts.ForceHTTPS),
							"option set",
							"option", forceHTTPSPrefix,
							"value", opts.ForceHTTPS,
						)
					case localForwardPrefix:
						localForward, err := strconv.ParseBool(param)

						if err != nil {
							slog.Error(
								"unable to detect tcp alias setting",
								"err", err,
							)
						}

						opts.LocalForward = localForward

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Connection used for local forwards set to: %t", opts.LocalForward),
							"option set",
							"option", localForwardPrefix,
							"value", opts.LocalForward,
						)
					case tcpAliasesAllowedUsersPrefix:
						if !viper.GetBool("tcp-aliases-allowed-users") {
							break
						}

						fingerPrints := strings.Split(param, ",")

						for i, fingerPrint := range fingerPrints {
							fingerPrints[i] = strings.TrimSpace(fingerPrint)
						}

						connPubKey := ""
						if sshConn.SSHConn.Permissions != nil {
							if _, ok := sshConn.SSHConn.Permissions.Extensions["pubKey"]; ok {
								connPubKey = sshConn.SSHConn.Permissions.Extensions["pubKeyFingerprint"]
							}
						}

						opts.TCPAliasesAllowedUsers = fingerPrints

						printKeys := slices.Clone(fingerPrints)
						if connPubKey != "" {
							opts.TCPAliasesAllowedUsers = append(slices.Clone(fingerPrints), connPubKey)
							printKeys = slices.Insert(printKeys, 0, fmt.Sprintf("%s (self)", connPubKey))
						}

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Allowed users for TCP Aliases set to: %s", strings.Join(printKeys, ", ")),
							"option set",
							"option", tcpAliasesAllowedUsersPrefix,
							"value", opts.TCPAliasesAllowedUsers,
						)
					case logFormatPrefix:
						logFormat := "text"
						if sshConn.JSONLogs.Load() {
							logFormat = "json"
						}

						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Log format for connection set to: %s", logFormat),
							"option set",
							"option", logFormatPrefix,
							"value", logFormat,
						)
					case deadlinePrefix:
						deadline, err := parseDeadline(param)
						if err != nil {
							slog.Error(
								"unable to parse deadline",
								"err", err,
								"param", param,
							)
							break
						}

						opts.Deadline = &deadline
						sshConn.SendLog(
							slog.LevelInfo,
							fmt.Sprintf("Deadline for connection set to: %s", opts.Deadline.UTC().Format("2006-01-02 15:04:05")),
							"option set",
							"option", deadlinePrefix,
							"value", opts.Deadline.UTC(),
						)
					}
				}

				sshConn.SetOptions(opts)

				// Options read when a forward is bound only reach forwards bound from now on.
				if len(lateBindOptions) > 0 && sshConn.ListenerCount() != 0 {
					sshConn.SendLog(
						slog.LevelWarn,
						fmt.Sprintf("Options %s arrived after forwards were set up. They only apply to new forwards.", strings.Join(lateBindOptions, ", ")),
						"late options",
						"options", lateBindOptions,
					)
				}

				err := req.Reply(true, nil)
				if err != nil {
					slog.Error(
						"error replying to socket request",
						"err", err,
					)
				}

				sshConn.ExecReceived()
			default:
				err := req.Reply(req.Type == "pty-req", nil)
				if err != nil {
					slog.Error(
						"error replying to socket request",
						"err", err,
					)
				}

				slog.Debug(
					"sub channel type",
					"type", req.Type,
					"wantReply", req.WantReply,
					"payloadSize", len(req.Payload),
				)
			}
		}
	}()
}

// handleAlias is used when handling a SSH connection to attach to an alias
// listener. A connection that can't be made is refused on its own: the
// client's other channels and forwards stay up.
func handleAlias(newChannel ssh.NewChannel, sshConn *utils.SSHConnection, state *utils.State) {
	// The allowed users of the alias come from its owner's exec options.
	select {
	case <-sshConn.Exec:
	case <-sshConn.Close:
		return
	case <-time.After(viper.GetDuration("session-options-timeout")):
	}

	reject := func(reason ssh.RejectionReason, message string) {
		if err := newChannel.Reject(reason, message); err != nil {
			slog.Debug(
				"error rejecting alias channel",
				"err", err,
			)
		}
	}

	check := &forwardedTCPPayload{}
	err := ssh.Unmarshal(newChannel.ExtraData(), check)
	if err != nil {
		slog.Error(
			"error unmarshaling information",
			"err", err,
		)
		reject(ssh.ConnectionFailed, "invalid direct-tcpip request")
		return
	}

	check.Addr = strings.ToLower(check.Addr)

	tcpAliasToConnect := fmt.Sprintf("%s:%d", check.Addr, check.Port)
	aH, ok := state.AliasListeners.Load(tcpAliasToConnect)
	if !ok {
		sshConn.Logger().Info(
			"unable to load tcp alias",
			"alias", tcpAliasToConnect,
		)
		reject(ssh.ConnectionFailed, fmt.Sprintf("tcp alias %s not found", tcpAliasToConnect))
		return
	}

	pubKeyFingerprint := ""

	if sshConn.SSHConn.Permissions != nil {
		if _, ok := sshConn.SSHConn.Permissions.Extensions["pubKey"]; ok {
			pubKeyFingerprint = sshConn.SSHConn.Permissions.Extensions["pubKeyFingerprint"]
		}
	}

	aliasAddr, err := selectAliasBackend(aH, pubKeyFingerprint, viper.GetBool("tcp-aliases-allowed-users"))
	if errors.Is(err, errAliasNotAllowed) {
		sshConn.Logger().Info(
			"connection not allowed because fingerprint is not found in allowed list",
			"alias", tcpAliasToConnect,
		)
		reject(ssh.Prohibited, fmt.Sprintf("not allowed to connect to tcp alias %s", tcpAliasToConnect))
		return
	}
	if err != nil {
		sshConn.Logger().Error(
			"error selecting next server",
			"alias", tcpAliasToConnect,
			"err", err,
		)
		reject(ssh.ConnectionFailed, fmt.Sprintf("tcp alias %s has no backend", tcpAliasToConnect))
		return
	}

	conn, err := net.Dial("unix", aliasAddr)
	if err != nil {
		sshConn.Logger().Error(
			"error connecting to alias",
			"alias", tcpAliasToConnect,
			"err", err,
		)
		reject(ssh.ConnectionFailed, fmt.Sprintf("unable to connect to tcp alias %s", tcpAliasToConnect))
		return
	}

	connection, requests, err := newChannel.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}

	go ssh.DiscardRequests(requests)

	slog.Debug(
		"handling alias connection",
		"connection", connection,
	)

	connString := sshConn.SSHConn.RemoteAddr().String()
	if pubKeyFingerprint != "" {
		connString = fmt.Sprintf("%s [%s (%s)]", connString, pubKeyFingerprint, sshConn.User())
	}

	logLine := fmt.Sprintf("Accepted alias connection from %s -> %s", connString, tcpAliasToConnect)

	ev := utils.ConnectionEvent{
		SSHConn:        sshConn,
		TunnelType:     "alias",
		TunnelId:       aH.TunnelId(),
		ConnectionType: "tcp",
		RemoteAddr:     connString,
		LocalAddr:      tcpAliasToConnect,
	}

	state.LogConnection(ev)

	if viper.GetBool("log-to-client") {
		if owner := utils.ListenerOwner(aH.SSHConnections, aliasAddr); owner != nil {
			owner.SendConnection(logLine, ev)
		}

		if sshConn.Options().LocalForward {
			sshConn.SendConnection(logLine, ev)
		}
	}

	utils.CopyBoth(conn, connection)
}

// writeToSession is where we write to the underlying session channel.
func writeToSession(connection ssh.Channel, c string) {
	_, err := connection.Write(append([]byte(c), []byte{'\r', '\n'}...))
	if err != nil {
		slog.Debug(
			"error trying to write message to session",
			"err", err,
		)
	}
}

// getProxyProtoVersion returns the proxy proto version selected by the client.
func getProxyProtoVersion(proxyProtoUserVersion string) byte {
	if viper.GetString("proxy-protocol-version") != "userdefined" {
		proxyProtoUserVersion = viper.GetString("proxy-protocol-version")
	}

	switch proxyProtoUserVersion {
	case "1":
		return 1
	case "2":
		return 2
	default:
		return 0
	}
}

// parseDeadline parses the deadline string provided by the client to a time object.
func parseDeadline(param string) (time.Time, error) {
	// Try parsing as an epoch time
	if epoch, err := strconv.ParseInt(param, 10, 64); err == nil {
		return time.Unix(epoch, 0), nil
	}

	// Try parsing as a duration
	if duration, err := time.ParseDuration(param); err == nil {
		return time.Now().Add(duration), nil
	}

	// Try parsing as a date-time
	layouts := []string{
		"2006-01-02 15:04:05",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04:05Z07:00",
	}
	for _, layout := range layouts {
		if deadline, err := time.Parse(layout, param); err == nil {
			return deadline, nil
		}
	}

	return time.Time{}, fmt.Errorf("invalid deadline format")
}
