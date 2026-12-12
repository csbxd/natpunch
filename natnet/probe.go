package natnet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Only one attempt is live at a time. A remote echo of the right response
// is insufficient without independent confirmation from the active socket.
type challenge struct {
	socket         *punchSocket
	request, reply string
	handled        chan struct{}
}

func (l *PunchListener) verify(ctx context.Context, socket *punchSocket, addr Addr) error {
	var err error
	for attempt := 0; attempt < l.cfg.ProbeRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		if err = l.probe(ctx, socket, addr); err == nil {
			break
		}
	}
	return err
}

func (l *PunchListener) probe(parent context.Context, socket *punchSocket, addr Addr) error {
	ctx, cancel := context.WithTimeout(parent, l.cfg.ProbeTimeout)
	defer cancel()
	var token [16]byte
	rand.Read(token[:])
	nonce := hex.EncodeToString(token[:])
	p := &challenge{
		socket: socket, request: "NATNET-PROBE " + nonce + "\r\n",
		reply: "NATNET-PROBE-OK " + nonce + "\r\n", handled: make(chan struct{}, 1),
	}
	l.pending.Store(p)
	defer l.pending.Store(nil)

	conn, err := l.cfg.ProbeDialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := writeAll(conn, []byte(p.request)); err != nil {
		return err
	}
	reply := make([]byte, len(p.reply))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != p.reply {
		return errors.New("invalid probe reply")
	}
	select {
	case <-p.handled:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *PunchListener) inspect(socket *punchSocket, conn net.Conn, p *challenge) {
	// Read only until the first mismatch, including for a fragmented prefix.
	// Never leave a probe deadline on an application connection.
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, len(p.request))
	n := 0
	for n < len(buf) {
		count, err := conn.Read(buf[n:])
		n += count
		if string(buf[:n]) != p.request[:n] || err != nil {
			break
		}
	}
	if n == len(buf) && string(buf) == p.request {
		defer conn.Close()
		if socket == p.socket && l.pending.Load() == p && writeAll(conn, []byte(p.reply)) == nil {
			select {
			case p.handled <- struct{}{}:
			default:
			}
		}
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if n > 0 {
		conn = &prefixConn{Conn: conn, prefix: buf[:n]}
	}
	l.deliver(socket, conn)
}

type prefixConn struct {
	net.Conn
	mu     sync.Mutex
	prefix []byte
}

func (c *prefixConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if len(c.prefix) == 0 {
		c.mu.Unlock()
		return c.Conn.Read(b)
	}
	n := copy(b, c.prefix)
	c.prefix = c.prefix[n:]
	if len(c.prefix) == 0 {
		c.prefix = nil
	}
	c.mu.Unlock()
	return n, nil
}
