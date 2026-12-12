package natnet

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for event")
		var zero T
		return zero
	}
}

// Each new runner gets independent, test-controlled STUN and HTTP peers.
// Withhold the next STUN response to simulate a long interval without sleeps.
type testPeers struct {
	stun, http chan net.Conn
	published  chan Addr
}

func testPunchConfig() (PunchConfig, testPeers) {
	p := testPeers{make(chan net.Conn, 4), make(chan net.Conn, 4), make(chan Addr, 4)}
	return PunchConfig{
		Config: Config{
			Timeout: time.Hour, ProbeInterval: time.Millisecond, KeepAliveInterval: time.Hour,
			STUNServers: []string{"stun"}, KeepAliveHosts: []string{"http"},
			DialContext: func(ctx context.Context, _, host string) (net.Conn, error) {
				c, peer := net.Pipe()
				ch := p.stun
				if host == "http" {
					ch = p.http
				}
				select {
				case ch <- peer:
					return c, nil
				case <-ctx.Done():
					c.Close()
					peer.Close()
					return nil, ctx.Err()
				}
			},
			Syncer: SyncFunc(func(ctx context.Context, a Addr) error {
				select {
				case p.published <- a:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}),
		},
		ProbeRetries: 1, ProbeTimeout: time.Second,
	}, p
}

func binding(t *testing.T, c net.Conn, addr Addr) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [stunHeaderSize]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	if !addr.IsValid() {
		return
	}
	attr := makeXORAddressAttr(addr, [stunTxIDSize]byte(hdr[8:]))
	binary.BigEndian.PutUint16(hdr[:2], stunBindingResponse)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(attr)))
	if err := writeAll(c, append(hdr[:], attr...)); err != nil {
		t.Fatal(err)
	}
}

func primaryListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func wrap(t *testing.T, primary net.Listener, cfg PunchConfig) *PunchListener {
	t.Helper()
	l, err := WrapListener(t.Context(), primary, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

type observedListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *observedListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	return l.Listener.Accept()
}

func acceptOne(t *testing.T, l net.Listener) <-chan net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	return ch
}

func sendClient(t *testing.T, addr, data string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err = io.WriteString(c, data); err != nil {
		t.Fatal(err)
	}
	return c
}

func checkClient(t *testing.T, ch <-chan net.Conn, data string) {
	t.Helper()
	c := receive(t, ch)
	if c == nil {
		t.Fatal("listener closed")
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, len(data))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != data {
		t.Fatalf("received %q, %v; want %q", buf, err, data)
	}
	if wrapped, ok := c.(*prefixConn); ok && wrapped.prefix != nil {
		t.Fatal("peek buffer retained after drain")
	}
}

func TestPunchEarlyKeepAliveAndFirstAccept(t *testing.T) {
	primary := &observedListener{Listener: primaryListener(t)}
	cfg, peers := testPunchConfig()
	l := wrap(t, primary, cfg)
	addr := netip.MustParseAddrPort(l.Addr().String())
	http := receive(t, peers.http)
	http.SetDeadline(time.Now().Add(time.Second))
	if h, err := bufio.NewReader(http).ReadString('\n'); err != nil || h != "HEAD / HTTP/1.1\r\n" {
		t.Fatalf("early keepalive: %q %v", h, err)
	}
	stun := receive(t, peers.stun)
	binding(t, stun, netip.MustParseAddrPort("192.0.2.1:42"))
	binding(t, stun, addr)
	binding(t, stun, Addr{}) // previous observation was processed
	sendClient(t, addr.String(), "backlog")
	if primary.accepts.Load() != 0 || len(peers.published) != 0 || l.pending.Load() != nil {
		t.Fatal("accepted, probed or published before activation")
	}
	first := acceptOne(t, l)
	checkClient(t, first, "backlog")
	if got := receive(t, peers.published); got != addr {
		t.Fatalf("published %s", got)
	}
	second := acceptOne(t, l)
	client := sendClient(t, addr.String(), "application")
	server := receive(t, second)
	if _, ok := server.(*net.TCPConn); !ok || server.RemoteAddr().String() != client.LocalAddr().String() {
		t.Fatalf("fast path returned %T, expected unwrapped application connection", server)
	}
	server.Close()
}

func TestPunchRetryCacheAndChangedMapping(t *testing.T) {
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	cfg.ProbeRetries = 2
	var calls atomic.Int32
	cfg.ProbeDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, syscall.ECONNRESET
		}
		return (&net.Dialer{}).DialContext(ctx, network, primary.Addr().String())
	}
	l := wrap(t, primary, cfg)
	l.EnablePublish(cfg.Syncer)
	stun := receive(t, peers.stun)
	a := netip.MustParseAddrPort("192.0.2.1:8001")
	b := netip.MustParseAddrPort("192.0.2.1:8002")
	binding(t, stun, a)
	if got := receive(t, peers.published); got != a {
		t.Fatal(got)
	}
	for range 5 {
		binding(t, stun, a)
	}
	binding(t, stun, b)
	if got := receive(t, peers.published); got != b || calls.Load() != 3 {
		t.Fatalf("published %s after %d dials", got, calls.Load())
	}
}

func TestPunchPeekPreservesClients(t *testing.T) {
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	dialing, proceed := make(chan struct{}), make(chan struct{})
	cfg.ProbeDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		close(dialing)
		select {
		case <-proceed:
			return (&net.Dialer{}).DialContext(ctx, network, address)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	l := wrap(t, primary, cfg)
	l.EnablePublish(cfg.Syncer)
	addr := netip.MustParseAddrPort(l.Addr().String())
	binding(t, receive(t, peers.stun), addr)
	receive(t, dialing)
	for _, data := range []string{"GET / HTTP/1.1\r\n", "\x16\x03\x01", "NATNET-PROBE " + strings.Repeat("z", 32) + "\r\n"} {
		sendClient(t, l.Addr().String(), data)
		checkClient(t, acceptOne(t, l), data)
	}
	close(proceed)
	if got := receive(t, peers.published); got != addr {
		t.Fatal(got)
	}
}

func TestPunchRotation(t *testing.T) {
	for _, mode := range []string{"reset", "timeout", "http", "forged reply"} {
		t.Run(mode, func(t *testing.T) {
			primary := primaryListener(t)
			cfg, peers := testPunchConfig()
			cfg.ProbeTimeout = 200 * time.Millisecond
			bad := netip.MustParseAddrPort("192.0.2.1:8791")
			cfg.ProbeDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != bad.String() {
					return (&net.Dialer{}).DialContext(ctx, network, address)
				}
				switch mode {
				case "reset":
					return nil, syscall.ECONNRESET
				case "timeout":
					<-ctx.Done()
					return nil, ctx.Err()
				case "http":
					c, peer := net.Pipe()
					go serveHTTP(peer)
					return c, nil
				default:
					c, peer := net.Pipe()
					go func() {
						defer peer.Close()
						req, _ := bufio.NewReader(peer).ReadString('\n')
						io.WriteString(peer, strings.Replace(req, "PROBE ", "PROBE-OK ", 1))
					}()
					return c, nil
				}
			}
			candidates := make(chan string, fallbackPorts)
			cfg.ListenContext = func(ctx context.Context, network, address string) (net.Listener, error) {
				candidates <- address
				if len(candidates) == 1 {
					return nil, syscall.EADDRINUSE
				}
				return Listen(ctx, network, address)
			}
			rotated := make(chan int, 1)
			cfg.OnRotate = func(from, to int) { rotated <- to }
			l := wrap(t, primary, cfg)
			accepted := acceptOne(t, l)
			old := receive(t, peers.stun)
			binding(t, old, bad)
			port := receive(t, rotated)
			first := netip.MustParseAddrPort(receive(t, candidates))
			if int(first.Port()) != nextEvenPort(primary.Addr().(*net.TCPAddr).Port) || port%2 != 0 || port >= 32768 || port == int(first.Port()) {
				t.Fatalf("unexpected rotation %s -> %s -> %d", primary.Addr(), first, port)
			}
			var one [1]byte
			if _, err := old.Read(one[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("old STUN: %v", err)
			}
			addr := netip.AddrPortFrom(first.Addr(), uint16(port))
			binding(t, receive(t, peers.stun), addr)
			if got := receive(t, peers.published); got != addr {
				t.Fatalf("published %s", got)
			}
			sendClient(t, primary.Addr().String(), "primary")
			checkClient(t, accepted, "primary")
			sendClient(t, addr.String(), "aux")
			checkClient(t, acceptOne(t, l), "aux")
			l.Close()
			for _, address := range []string{primary.Addr().String(), addr.String()} {
				if c, err := net.DialTimeout("tcp4", address, time.Second); err == nil {
					c.Close()
					t.Fatalf("listener still open on %s", address)
				}
			}
		})
	}
}

func TestPunchWrongSocketAndRetiredAuxiliary(t *testing.T) {
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	rotated := make(chan int, 4)
	cfg.OnRotate = func(_, to int) { rotated <- to }
	l := wrap(t, primary, cfg)
	client := acceptOne(t, l)
	addr := netip.MustParseAddrPort(primary.Addr().String())
	// Fail the primary, then route the first auxiliary's probe back to
	// this same process but to the wrong (still listening) socket.
	foreign, host := startHTTPServer(t)
	defer foreign.Close()
	binding(t, receive(t, peers.stun), netip.MustParseAddrPort(host))
	first := receive(t, rotated)
	binding(t, receive(t, peers.stun), addr)
	second := receive(t, rotated)
	if first == second {
		t.Fatalf("reused failed port %d", first)
	}
	old := netip.AddrPortFrom(addr.Addr(), uint16(first))
	if c, err := net.DialTimeout("tcp4", old.String(), time.Second); err == nil {
		c.Close()
		t.Fatalf("retired auxiliary %s still open", old)
	}
	good := netip.AddrPortFrom(addr.Addr(), uint16(second))
	binding(t, receive(t, peers.stun), good)
	if got := receive(t, peers.published); got != good {
		t.Fatalf("published %s", got)
	}
	sendClient(t, addr.String(), "alive")
	checkClient(t, client, "alive")
}

func TestPunchBoundedBackoffAndCancellation(t *testing.T) {
	for port, want := range map[int]int{6680: 6682, 6681: 6682, 32765: 32766, 32766: 20000, 65535: 20000} {
		if got := nextEvenPort(port); got != want {
			t.Fatalf("after %d got %d, want %d", port, got, want)
		}
	}
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	cfg.RotationBackoff = time.Hour
	candidates := make(chan string, fallbackPorts+1)
	cfg.ListenContext = func(ctx context.Context, network, address string) (net.Listener, error) {
		select {
		case candidates <- address:
		case <-ctx.Done():
		}
		return nil, syscall.EADDRINUSE
	}
	cfg.ProbeDialContext = func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l, err := WrapListener(ctx, primary, cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.EnablePublish(cfg.Syncer)
	binding(t, receive(t, peers.stun), netip.MustParseAddrPort("192.0.2.1:8791"))
	port := primary.Addr().(*net.TCPAddr).Port
	for range fallbackPorts {
		port = nextEvenPort(port)
		if got := netip.MustParseAddrPort(receive(t, candidates)); int(got.Port()) != port || !got.Addr().IsLoopback() {
			t.Fatalf("unexpected candidate %s", got)
		}
	}
	select {
	case <-candidates:
		t.Fatal("unbounded fallback pool")
	case <-peers.stun:
		t.Fatal("retried without backoff")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	receive(t, l.done)
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after cancellation: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPunchCloseInterruptsIO(t *testing.T) {
	for _, early := range []bool{true, false} {
		cfg, peers := testPunchConfig()
		cfg.ProbeTimeout = time.Hour
		blocked := make(chan net.Conn, 1)
		cfg.ProbeDialContext = func(context.Context, string, string) (net.Conn, error) {
			c, peer := net.Pipe()
			blocked <- peer
			return c, nil
		}
		l := wrap(t, primaryListener(t), cfg)
		stun, http := receive(t, peers.stun), receive(t, peers.http)
		conns := []net.Conn{stun, http}
		if !early {
			l.EnablePublish(cfg.Syncer)
			binding(t, stun, netip.MustParseAddrPort(l.Addr().String()))
			conns = append(conns, receive(t, blocked))
		}
		closed := make(chan error, 1)
		go func() { closed <- l.Close() }()
		if err := receive(t, closed); err != nil {
			t.Fatal(err)
		}
		for _, peer := range conns {
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("peer still open: %v", err)
			}
		}
		if len(peers.published) != 0 {
			t.Fatal("published during shutdown")
		}
	}
}

func TestPunchReverifyAndPublishFailure(t *testing.T) {
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	cfg.ReverifyInterval = time.Nanosecond
	var calls atomic.Int32
	fail := errors.New("publisher offline")
	reported := make(chan error, 1)
	cfg.OnError = func(err error) { reported <- err }
	l := wrap(t, primary, cfg)
	l.EnablePublish(SyncFunc(func(ctx context.Context, addr Addr) error {
		if calls.Add(1) == 1 {
			return fail
		}
		return cfg.Syncer.Sync(ctx, addr)
	}))
	stun := receive(t, peers.stun)
	addr := netip.MustParseAddrPort(l.Addr().String())
	binding(t, stun, addr)
	if err := receive(t, reported); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	for range 2 {
		binding(t, stun, addr)
		if got := receive(t, peers.published); got != addr {
			t.Fatal(got)
		}
	}
}

func TestPunchMappingChangeCancelsStaleProbe(t *testing.T) {
	primary := primaryListener(t)
	cfg, peers := testPunchConfig()
	cfg.ProbeTimeout = time.Hour
	started := make(chan struct{})
	stale := netip.MustParseAddrPort("192.0.2.1:8791")
	cfg.ProbeDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == stale.String() {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	l := wrap(t, primary, cfg)
	l.EnablePublish(cfg.Syncer)
	stun := receive(t, peers.stun)
	binding(t, stun, stale)
	receive(t, started)
	current := netip.MustParseAddrPort(primary.Addr().String())
	binding(t, stun, current)
	if got := receive(t, peers.published); got != current {
		t.Fatalf("published %s", got)
	}
}
