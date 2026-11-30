//go:build unix

package sipline

import (
	"context"
	"net"
	"sync"
	"syscall"

	"github.com/ghbmrk/agentos/broker/netguard"
)

var socks sync.Map // address dialed -> the socket's descriptor

func init() {
	dialer := guardDialer
	guardDialer = func(g *netguard.Policy) *net.Dialer {
		d := dialer(g)
		inner := d.ControlContext
		d.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { socks.Store(address, int(fd)) })
			return inner(ctx, network, address, c)
		}
		return d
	}
}

// ShutWrite shuts the sending side of the line's last connection to
// address, as a link that can no longer send.
func ShutWrite(address string) error {
	fd, ok := socks.Load(address)
	if !ok {
		return syscall.ENOTCONN
	}
	return syscall.Shutdown(fd.(int), syscall.SHUT_WR)
}

// Connected reports whether l holds a connection to address.
func Connected(l *Line, address string) bool {
	_, err := l.ua.TransportLayer().GetConnection("tls", address)
	return err == nil
}

// ToProvider runs toProvider with the guard g's resolver.
func ToProvider(g *netguard.Policy, server, address string) error {
	host, port, _ := net.SplitHostPort(server)
	return toProvider(context.Background(), g.Resolver(), host, port, address)
}
