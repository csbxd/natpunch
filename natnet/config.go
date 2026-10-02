package natnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

type Addr = netip.AddrPort

type Syncer interface {
	Sync(ctx context.Context, addr Addr) error
}

type SyncFunc func(ctx context.Context, addr Addr) error

func (f SyncFunc) Sync(ctx context.Context, addr Addr) error {
	return f(ctx, addr)
}

func syncNoop(ctx context.Context, addr Addr) error {
	return nil
}

type Syncers []Syncer

func (s Syncers) Sync(ctx context.Context, addr Addr) error {
	for i := range s {
		if err := s[i].Sync(ctx, addr); err != nil {
			return err
		}
	}
	return nil
}

type TCPKeepAlive struct {
	Idle     time.Duration
	Interval time.Duration
	Count    int
}

type Config struct {
	LocalAddr *net.TCPAddr
	Network   string

	STUNServers    []string
	KeepAliveHosts []string

	Timeout           time.Duration
	ProbeInterval     time.Duration
	KeepAliveInterval time.Duration
	MaxErrors         int
	TCPKeepAlive      TCPKeepAlive

	Syncer Syncer

	// DialContext overrides the transport for probes and keepalives. The
	// supplied dialer owns source-address selection and TCP socket options.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// OnError reports retryable errors. Calls may be concurrent.
	OnError func(error)
}

var defaultLocalAddr = net.TCPAddr{
	IP:   net.IPv4zero,
	Port: 26656,
}

var defaultSTUNServers = []string{
	"turn.cloudflare.com:3478",
	"fwa.lifesizecloud.com:3478",
	"global.turn.twilio.com:3478",
	"stun.isp.net.au:3478",
	"stun.nextcloud.com:3478",
	"stun.freeswitch.org:3478",
	"stun.voip.blackberry.com:3478",
	"stunserver.stunprotocol.org:3478",
	"stun.sipnet.com:3478",
	"stun.radiojar.com:3478",
	"stun.sonetel.com:3478",
	"stun.telnyx.com:3478",
}

var defaultKeepAliveHosts = []string{
	"qq.com:80",
	"baidu.com:80",
}

func normalizeConfig(c *Config) error {
	if c.Network == "" {
		c.Network = "tcp4"
	}
	if c.LocalAddr == nil {
		c.LocalAddr = &defaultLocalAddr
	}
	if c.Network == "tcp4" {
		ip4 := c.LocalAddr.IP
		if ip4 == nil {
			ip4 = net.IPv4zero
		}
		ip4 = ip4.To4()
		if ip4 == nil {
			return errLocalAddrNotIPv4
		}
		c.LocalAddr = &net.TCPAddr{
			IP:   ip4,
			Port: c.LocalAddr.Port,
			Zone: c.LocalAddr.Zone,
		}
	}
	if len(c.STUNServers) == 0 {
		c.STUNServers = defaultSTUNServers
	}
	if len(c.KeepAliveHosts) == 0 {
		c.KeepAliveHosts = defaultKeepAliveHosts
	}
	if c.Timeout == 0 {
		c.Timeout = 3 * time.Second
	}
	if c.ProbeInterval == 0 {
		c.ProbeInterval = 15 * time.Second
	}
	if c.KeepAliveInterval == 0 {
		c.KeepAliveInterval = 15 * time.Second
	}
	if c.MaxErrors == 0 {
		c.MaxErrors = 3
	}
	if c.Syncer == nil {
		c.Syncer = SyncFunc(syncNoop)
	}
	if c.Timeout < 0 || c.ProbeInterval < 0 || c.KeepAliveInterval < 0 || c.MaxErrors < 0 {
		return errors.New("timeouts, intervals, and MaxErrors must not be negative")
	}
	return nil
}
