package utils

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
)

const (
	// AddressSeparator is the separtor when providing multiple addresses.
	AddressSeparator = ","

	// NetworkSeparator is the sepator between a network and address.
	NetworkSeparator = "://"
)

// Listen returns a net.Listener that accepts on every address in a comma
// separated list. Each address may start with a network such as tcp://, and
// defaults to tcp. If one address can't be bound, the ones already bound are
// closed again.
func Listen(addresses string) (net.Listener, error) {
	m := &multiListener{
		accept: make(chan acceptResult),
		stop:   make(chan struct{}),
	}

	for _, address := range strings.Split(addresses, AddressSeparator) {
		network, addr, ok := strings.Cut(address, NetworkSeparator)
		if !ok {
			network, addr = "tcp", address
		}

		l, err := net.Listen(network, addr)
		if err != nil {
			for _, opened := range m.listeners {
				_ = opened.Close()
			}

			return nil, err
		}

		m.listeners = append(m.listeners, l)
	}

	for _, l := range m.listeners {
		go m.acceptFrom(l)
	}

	return m, nil
}

// acceptResult is what one of the listeners of a multiListener accepted.
type acceptResult struct {
	conn net.Conn
	err  error
}

// multiListener accepts on several listeners at once. It is its own Addr, and
// Addresses lists the address of each listener.
type multiListener struct {
	listeners []net.Listener
	accept    chan acceptResult
	stop      chan struct{}
	closeOnce sync.Once
}

// acceptFrom hands what l accepts to Accept until the multiListener closes.
func (m *multiListener) acceptFrom(l net.Listener) {
	for {
		conn, err := l.Accept()

		select {
		case m.accept <- acceptResult{conn, err}:
		case <-m.stop:
			// Nobody takes the connection any more.
			if conn != nil {
				_ = conn.Close()
			}

			return
		}
	}
}

// Accept returns the next connection from any of the listeners. Errors of a
// listener, such as running out of file descriptors, are passed on.
func (m *multiListener) Accept() (net.Conn, error) {
	select {
	case <-m.stop:
		return nil, net.ErrClosed
	case res := <-m.accept:
		return res.conn, res.err
	}
}

// Close closes every listener. Closing it again returns net.ErrClosed.
func (m *multiListener) Close() error {
	err := net.ErrClosed

	m.closeOnce.Do(func() {
		close(m.stop)

		errs := []error{}
		for _, l := range m.listeners {
			errs = append(errs, l.Close())
		}

		err = errors.Join(errs...)
	})

	return err
}

// Addr returns the multiListener itself, which names all its addresses.
func (m *multiListener) Addr() net.Addr {
	return m
}

// Addresses returns the address of each listener.
func (m *multiListener) Addresses() []net.Addr {
	addrs := make([]net.Addr, 0, len(m.listeners))
	for _, l := range m.listeners {
		addrs = append(addrs, l.Addr())
	}

	return addrs
}

// Network returns the networks of the listeners, separated by ";".
func (m *multiListener) Network() string {
	networks := make([]string, 0, len(m.listeners))
	for _, l := range m.listeners {
		networks = append(networks, l.Addr().Network())
	}

	return strings.Join(networks, ";")
}

// String returns the addresses of the listeners, separated by ";".
func (m *multiListener) String() string {
	addrs := make([]string, 0, len(m.listeners))
	for _, l := range m.listeners {
		addrs = append(addrs, l.Addr().String())
	}

	return strings.Join(addrs, ";")
}

// splitNetwork splits an address into its network prefix (such as "tcp://"),
// if it has one, and the rest.
func splitNetwork(address string) (string, string) {
	if network, rest, ok := strings.Cut(address, NetworkSeparator); ok {
		return network + NetworkSeparator, rest
	}

	return "", address
}

// ParseAddress returns the host and port of the first address in a list of
// addresses, each of which may start with a network such as tcp://.
func ParseAddress(addresses string) (string, string, error) {
	first, _, _ := strings.Cut(addresses, AddressSeparator)
	_, address := splitNetwork(strings.TrimSpace(first))

	return net.SplitHostPort(address)
}

// GenerateAddress generates an address string with ports set. IPv6 hosts are
// put in brackets.
func GenerateAddress(addresses string, port uint32) string {
	newAddressList := []string{}
	addressList := strings.Split(addresses, AddressSeparator)

	for _, address := range addressList {
		network, host := splitNetwork(address)
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

		newAddressList = append(newAddressList, network+net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)))
	}
	return strings.Join(newAddressList, AddressSeparator)
}
