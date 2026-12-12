package natnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// PunchConfig configures WrapListener. The runner uses tcp4 and the current
// listener's port. LocalAddr may override the source IP. As with Start, a
// custom DialContext takes responsibility for selecting the source port.
type PunchConfig struct {
	Config
	ListenContext    func(context.Context, string, string) (net.Listener, error)
	ProbeDialContext func(context.Context, string, string) (net.Conn, error)
	ProbeTimeout     time.Duration // per inbound attempt, default 3s
	ProbeRetries     int           // total attempts, default 3
	ReverifyInterval time.Duration // checked on STUN updates, default 5m
	RotationBackoff  time.Duration // pause after exhausting the pool, default 5s
	OnRotate         func(fromPort, toPort int)
}

// PunchListener multiplexes the primary socket and at most one fallback.
// Addr always describes the primary. Callbacks must honor cancellation and
// must not call Close synchronously.
type PunchListener struct {
	primary *punchSocket
	cfg     PunchConfig
	ctx     context.Context
	cancel  context.CancelCauseFunc
	done    chan struct{}
	once    sync.Once
	ready   chan Syncer
	conns   chan net.Conn
	wg      sync.WaitGroup
	pending atomic.Pointer[challenge]
}

type punchSocket struct {
	net.Listener
	failed  chan error
	retired chan struct{}
}

// Only auxiliaries have a retirement signal. The primary lives until shutdown.
func (s *punchSocket) retire() {
	if s.retired != nil {
		close(s.retired)
		s.Close()
	}
}

// WrapListener takes ownership of primary on success and starts STUN and
// keepalive immediately. The first Accept (or EnablePublish) starts accepting
// connections and verifying the latest mapping before publishing it.
func WrapListener(ctx context.Context, primary net.Listener, cfg PunchConfig) (*PunchListener, error) {
	if primary == nil {
		return nil, errors.New("nil primary listener")
	}
	addr, ok := primary.Addr().(*net.TCPAddr)
	if !ok || addr.Port == 0 {
		return nil, errors.New("punching requires a bound TCP listener")
	}
	if cfg.ProbeTimeout < 0 || cfg.ProbeRetries < 0 || cfg.ReverifyInterval < 0 || cfg.RotationBackoff < 0 {
		return nil, errors.New("negative punch timeout, retry count or interval")
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 3 * time.Second
	}
	if cfg.ProbeRetries == 0 {
		cfg.ProbeRetries = 3
	}
	if cfg.ReverifyInterval == 0 {
		cfg.ReverifyInterval = 5 * time.Minute
	}
	if cfg.RotationBackoff == 0 {
		cfg.RotationBackoff = 5 * time.Second
	}
	if cfg.ListenContext == nil {
		cfg.ListenContext = Listen
	}
	if cfg.ProbeDialContext == nil {
		cfg.ProbeDialContext = (&net.Dialer{}).DialContext
	}
	cfg.Network = "tcp4"
	if cfg.LocalAddr == nil {
		cfg.LocalAddr = addr
		if addr.IP.IsUnspecified() {
			cfg.LocalAddr = &net.TCPAddr{IP: net.IPv4zero}
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	l := &PunchListener{
		primary: &punchSocket{Listener: primary},
		cfg:     cfg,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		ready:   make(chan Syncer, 1),
		conns:   make(chan net.Conn),
	}
	r, updates, err := l.start(addr.Port)
	if err != nil {
		cancel(err)
		return nil, err
	}
	go l.run(r, updates)
	return l, nil
}

// EnablePublish activates the listener with a late-bound publisher. Call it
// before the first Accept to override Config.Syncer. Only the first call wins.
func (l *PunchListener) EnablePublish(s Syncer) {
	l.once.Do(func() { l.ready <- s })
}

func (l *PunchListener) Addr() net.Addr { return l.primary.Addr() }

func (l *PunchListener) Accept() (net.Conn, error) {
	l.EnablePublish(l.cfg.Syncer)
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.ctx.Done():
		if err := context.Cause(l.ctx); !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (l *PunchListener) Close() error {
	l.cancel(net.ErrClosed)
	<-l.done
	return nil
}

func (l *PunchListener) report(err error) {
	if l.ctx.Err() == nil && l.cfg.OnError != nil {
		l.cfg.OnError(err)
	}
}

// The runner cancels the old mapping on change, interrupting a slow probe
// or publication without confusing a superseded address with a failed port.
type mapping struct {
	ctx    context.Context
	cancel context.CancelFunc
	addr   Addr
}

func (l *PunchListener) start(port int) (*Runner, <-chan *mapping, error) {
	cfg := l.cfg.Config
	cfg.LocalAddr = &net.TCPAddr{IP: cfg.LocalAddr.IP, Port: port}
	// One writer per runner. Keep only the latest observation during startup
	// or a slow publication. A new runner never inherits the old one's data.
	updates := make(chan *mapping, 1)
	var current *mapping
	cfg.Syncer = SyncFunc(func(ctx context.Context, addr Addr) error {
		if current == nil || current.addr != addr {
			if current != nil {
				current.cancel()
			}
			mappingCtx, cancel := context.WithCancel(ctx)
			current = &mapping{ctx: mappingCtx, cancel: cancel, addr: addr}
		}
		select {
		case <-updates:
		default:
		}
		updates <- current
		return nil
	})
	r, err := Start(l.ctx, cfg)
	return r, updates, err
}

func (l *PunchListener) run(r *Runner, updates <-chan *mapping) {
	defer close(l.done)
	defer l.wg.Wait()
	defer l.primary.Close()
	var publisher Syncer
	select {
	case <-l.ctx.Done():
		r.Close()
		return
	case publisher = <-l.ready:
	}
	l.acceptFrom(l.primary)
	active := l.primary
	base := l.Addr().(*net.TCPAddr)
	pool := portPool{base: *base, port: base.Port}
	for {
		l.monitor(active, updates, publisher)
		r.Close()
		active.retire()
		if l.ctx.Err() != nil {
			return
		}

		prev := pool.port
		active = l.nextSocket(&pool)
		if active == nil {
			return
		}
		if active != l.primary {
			l.acceptFrom(active)
		}
		if l.cfg.OnRotate != nil && prev != pool.port {
			l.cfg.OnRotate(prev, pool.port)
		}
		var err error
		r, updates, err = l.start(pool.port)
		if err != nil {
			active.retire()
			l.cancel(err)
			return
		}
	}
}

// monitor serializes verification and publication independently of the runner,
// so rotation can stop and join both outbound loops without a self-deadlock.
func (l *PunchListener) monitor(socket *punchSocket, updates <-chan *mapping, publisher Syncer) {
	var published *mapping
	var verifiedAt time.Time
	for {
		select {
		case <-l.ctx.Done():
			return
		case err := <-socket.failed:
			l.report(err)
			return
		case m := <-updates:
			if m == published && time.Since(verifiedAt) < l.cfg.ReverifyInterval {
				continue
			}
			err := l.verify(m.ctx, socket, m.addr)
			if m.ctx.Err() != nil {
				continue
			}
			if err != nil {
				l.report(fmt.Errorf("inbound probe %s on %s failed: %w", m.addr, socket.Addr(), err))
				return
			}
			if publisher != nil {
				if err := publisher.Sync(m.ctx, m.addr); err != nil {
					if m.ctx.Err() == nil {
						l.report(fmt.Errorf("publish verified address %s: %w", m.addr, err))
					}
					continue
				}
			}
			published, verifiedAt = m, time.Now()
		}
	}
}

const fallbackPorts = 32

func nextEvenPort(port int) int {
	next := port + 2 - port%2
	if next >= 32768 {
		return 20000
	}
	return next
}

type portPool struct {
	base           net.TCPAddr
	port, attempts int
}

// After a full cycle let old mappings expire, then retry the still-open primary.
func (l *PunchListener) nextSocket(pool *portPool) *punchSocket {
	candidate := pool.base
	for pool.attempts < fallbackPorts && l.ctx.Err() == nil {
		pool.attempts++
		pool.port = nextEvenPort(pool.port)
		candidate.Port = pool.port
		ln, err := l.cfg.ListenContext(l.ctx, "tcp", candidate.String())
		if err == nil {
			return &punchSocket{Listener: ln, failed: make(chan error, 1), retired: make(chan struct{})}
		}
		l.report(fmt.Errorf("listen on fallback %s: %w", &candidate, err))
	}
	select {
	case <-l.ctx.Done():
		return nil
	case <-time.After(l.cfg.RotationBackoff):
		pool.attempts = 0
		pool.port = pool.base.Port
		return l.primary
	}
}

func (l *PunchListener) acceptFrom(socket *punchSocket) {
	l.wg.Go(func() {
		var delay time.Duration
		for l.ctx.Err() == nil {
			conn, err := socket.Accept()
			if err != nil {
				if e, ok := err.(net.Error); ok && e.Temporary() {
					delay = min(time.Second, max(5*time.Millisecond, delay*2))
					select {
					case <-l.ctx.Done():
						return
					case <-time.After(delay):
						continue
					}
				}
				if socket == l.primary {
					l.cancel(err)
				} else {
					socket.failed <- err
				}
				return
			}
			delay = 0
			if probe := l.pending.Load(); probe != nil {
				// A slow client must not block the probe behind it.
				l.wg.Go(func() { l.inspect(socket, conn, probe) })
			} else {
				l.deliver(socket, conn)
			}
		}
	})
}

func (l *PunchListener) deliver(socket *punchSocket, conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-socket.retired:
		conn.Close()
	case <-l.ctx.Done():
		conn.Close()
	}
}
