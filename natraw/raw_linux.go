//go:build linux

// Package natraw implements IPv4 TCP probes over Linux raw sockets without
// binding the application's TCP port. Only probe traffic enters its netstack.
package natraw

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Dialer owns raw probe connections. Each connection owns a BPF Netfilter link
// that suppresses kernel-generated resets for that connection's four-tuple.
// DialContext requires CAP_NET_RAW, CAP_NET_ADMIN, CAP_BPF and CAP_PERFMON,
// together with kernel BTF and BPF_NETFILTER support.
// It never changes the application's sockets, routing tables, forwarding
// settings or NAT rules.
type Dialer struct {
	local     net.TCPAddr
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	conns     map[*rawConn]struct{}
	dialWG    sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// NewDialer selects the application port. A nil/unspecified IP uses the source
// address selected by the kernel route for each destination. Port zero and
// IPv6 are not supported. It only validates and copies the configuration;
// sockets and BPF resources are created by DialContext. Call Close when done.
func NewDialer(local *net.TCPAddr) (*Dialer, error) {
	if local == nil || local.Port < 1 || local.Port > 65535 || local.Zone != "" {
		return nil, errors.New("natraw requires an IPv4 local address and a port in 1..65535")
	}
	ip := local.IP
	if len(ip) == 0 {
		ip = net.IPv4zero
	}
	ip = ip.To4()
	if ip == nil {
		return nil, errors.New("natraw supports IPv4 only")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Dialer{local: net.TCPAddr{IP: append(net.IP(nil), ip...), Port: local.Port},
		ctx: ctx, cancel: cancel, conns: make(map[*rawConn]struct{})}, nil
}

// DialContext implements the natnet.Config.DialContext hook. The context bounds
// setup and the TCP handshake; canceling it after return does not close the
// connection. Close either the connection or the Dialer to release resources.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp4" && network != "tcp" {
		return nil, fmt.Errorf("natraw supports tcp4 only, got %q", network)
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	d.dialWG.Add(1)
	d.mu.Unlock()
	defer d.dialWG.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "tcp", service)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %q", service)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.MustParseAddr("255.255.255.255") {
			continue
		}
		remote := netip.AddrPortFrom(ip, uint16(port))
		local, err := d.sourceAddress(ctx, remote)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		conn, err := d.dial(ctx, tuple{local, remote})
		if err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			conn.Close()
			return nil, net.ErrClosed
		}
		d.conns[conn] = struct{}{}
		d.mu.Unlock()
		go func() { <-conn.ctx.Done(); _ = conn.Close() }()
		return conn, nil
	}
	if len(errs) == 0 {
		return nil, errors.New("destination has no usable IPv4 address")
	}
	return nil, errors.Join(errs...)
}

func (d *Dialer) sourceAddress(ctx context.Context, remote netip.AddrPort) (netip.AddrPort, error) {
	// Connecting a UDP socket selects a route without sending any UDP packet.
	nd := net.Dialer{LocalAddr: &net.UDPAddr{IP: d.local.IP}}
	c, err := nd.DialContext(ctx, "udp4", remote.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer c.Close()
	ip, _ := netip.AddrFromSlice(c.LocalAddr().(*net.UDPAddr).IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(d.local.Port)), nil
}

// Close cancels pending dials and closes the dialer's remaining connections,
// releasing their sockets and BPF links. Concurrent and repeated calls are safe.
func (d *Dialer) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.cancel()
		d.mu.Unlock()
		d.dialWG.Wait()
		d.mu.Lock()
		conns := make([]*rawConn, 0, len(d.conns))
		for c := range d.conns {
			conns = append(conns, c)
		}
		d.mu.Unlock()
		for _, c := range conns {
			d.closeErr = errors.Join(d.closeErr, c.Close())
		}
	})
	return d.closeErr
}

type rawConn struct {
	*gonet.TCPConn
	dialer    *Dialer
	tuple     tuple
	ctx       context.Context
	cancel    context.CancelFunc
	lock      *os.File
	rx        *os.File
	tx        *net.IPConn
	rstLink   *os.File
	stack     *stack.Stack
	link      *channel.Endpoint
	txCancel  context.CancelFunc
	rxWG      sync.WaitGroup
	txWG      sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	ioMu      sync.Mutex
	ioErr     error
}

func (d *Dialer) dial(ctx context.Context, t tuple) (_ *rawConn, retErr error) {
	c := &rawConn{dialer: d, tuple: t}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, c.Close())
		}
	}()
	var err error
	if c.lock, err = t.lock(); err != nil {
		return nil, err
	}
	if err := checkKernelTuple(t); err != nil {
		return nil, err
	}
	c.tx, err = net.DialIP("ip4:tcp", &net.IPAddr{IP: t.local.Addr().AsSlice()}, &net.IPAddr{IP: t.remote.Addr().AsSlice()})
	if err != nil {
		return nil, fmt.Errorf("open raw TCP socket (CAP_NET_RAW required): %w", err)
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	mark := binary.LittleEndian.Uint32(random[:]) | 0x80000000
	mtu, err := configureSender(c.tx, mark)
	if err != nil {
		return nil, err
	}
	if c.rx, err = packetSocket(t); err != nil {
		return nil, err
	}
	if c.rstLink, err = newRSTLink(t, mark); err != nil {
		return nil, err
	}
	c.link = channel.New(128, mtu, "")
	c.stack = stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocolWithOptions(ipv4.Options{
			AllowExternalLoopbackTraffic: t.remote.Addr().IsLoopback() && t.local.Addr().IsLoopback(),
		})},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if err := c.stack.CreateNIC(1, c.link); err != nil {
		return nil, fmt.Errorf("create probe NIC: %s", err)
	}
	addr := tcpip.AddrFrom4(t.local.Addr().As4())
	if err := c.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("set probe address: %s", err)
	}
	c.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	txCtx, cancel := context.WithCancel(context.Background())
	c.txCancel = cancel
	c.rxWG.Add(1)
	c.txWG.Add(1)
	go c.receive()
	go c.transmit(txCtx)
	dialCtx, cancelDial := context.WithCancel(ctx)
	defer cancelDial()
	stop := context.AfterFunc(c.ctx, cancelDial)
	defer stop()
	c.TCPConn, err = gonet.DialTCPWithBind(dialCtx, c.stack,
		tcpip.FullAddress{NIC: 1, Addr: addr, Port: t.local.Port()},
		tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(t.remote.Addr().As4()), Port: t.remote.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		c.ioMu.Lock()
		err = errors.Join(err, c.ioErr)
		c.ioMu.Unlock()
		return nil, err
	}
	return c, nil
}

func configureSender(c *net.IPConn, mark uint32) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	mtu := 1500
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		for _, opt := range []struct{ level, name, value int }{
			{unix.IPPROTO_IP, unix.IP_HDRINCL, 1},
			{unix.SOL_SOCKET, unix.SO_MARK, int(mark)},
		} {
			if optionErr = unix.SetsockoptInt(int(fd), opt.level, opt.name, opt.value); optionErr != nil {
				return
			}
		}
		// This socket only sends. Avoid copying receive traffic into its queue.
		drop := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K}
		optionErr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &drop})
		if n, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU); err == nil && n < mtu {
			mtu = n
		}
	})
	if mtu < 68 {
		return 0, errors.New("route MTU is too small for IPv4")
	}
	return uint32(mtu), errors.Join(err, optionErr)
}

func (c *rawConn) fail(err error) {
	if c.ctx.Err() != nil {
		return
	}
	c.ioMu.Lock()
	if c.ioErr == nil {
		c.ioErr = err
	}
	c.ioMu.Unlock()
	c.cancel()
}

func (c *rawConn) receive() {
	defer c.rxWG.Done()
	raw, err := c.rx.SyscallConn()
	if err != nil {
		c.fail(err)
		return
	}
	b := make([]byte, 65535)
	oob := make([]byte, 128)
	for {
		var n, oobn, flags int
		var from unix.Sockaddr
		var recvErr error
		err := raw.Read(func(fd uintptr) bool {
			n, oobn, flags, from, recvErr = unix.Recvmsg(int(fd), b, oob, 0)
			return recvErr != unix.EAGAIN && recvErr != unix.EINTR
		})
		if err != nil || recvErr != nil {
			c.fail(errors.Join(err, recvErr))
			return
		}
		if sa, ok := from.(*unix.SockaddrLinklayer); ok && sa.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n < 20 {
			continue
		}
		if checksumOffloaded(oob[:oobn]) {
			completeChecksum(b[:n])
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b[:n]...))})
		c.link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}

func (c *rawConn) transmit(ctx context.Context) {
	defer c.txWG.Done()
	for {
		pkt := c.link.ReadContext(ctx)
		if pkt == nil {
			// Stack.Close/Wait ran before canceling this pump. Flush its last
			// reset before removing protection and closing the raw socket.
			for pkt = c.link.Read(); pkt != nil; pkt = c.link.Read() {
				_ = c.send(pkt)
			}
			return
		}
		if err := c.send(pkt); err != nil {
			c.fail(err)
			return
		}
	}
}

func (c *rawConn) send(pkt *stack.PacketBuffer) error {
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	b := v.AsSlice()
	if !matchesPacket(b, c.tuple.local, c.tuple.remote) {
		return nil
	}
	_ = c.tx.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := c.tx.Write(b)
	return err
}

func (c *rawConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		if c.rx != nil {
			c.rx.Close()
		}
		c.rxWG.Wait()
		if c.stack != nil {
			c.stack.Destroy()
		}
		if c.TCPConn != nil {
			_ = c.TCPConn.SetDeadline(time.Time{})
			_ = c.TCPConn.Close()
		}
		if c.txCancel != nil {
			c.txCancel()
		}
		c.txWG.Wait()
		if c.link != nil {
			c.link.Close()
		}
		if c.tx != nil {
			c.tx.Close()
		}
		if c.rstLink != nil {
			c.closeErr = c.rstLink.Close()
		}
		if c.lock != nil {
			c.lock.Close()
		}
		c.dialer.mu.Lock()
		delete(c.dialer.conns, c)
		c.dialer.mu.Unlock()
	})
	return c.closeErr
}

var _ net.Conn = (*rawConn)(nil)
