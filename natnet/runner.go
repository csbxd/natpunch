package natnet

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

type Runner struct {
	cancel context.CancelFunc
	done   chan struct{}

	mu  sync.Mutex
	err error
}

func Start(ctx context.Context, cfg Config) (*Runner, error) {
	if err := normalizeConfig(&cfg); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	r := &Runner{
		cancel: cancel,
		done:   make(chan struct{}),
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.setErr(runProbe(ctx, cfg))
	}()
	go func() {
		defer wg.Done()
		r.setErr(runKeepAlive(ctx, cfg))
	}()
	go func() {
		wg.Wait()
		close(r.done)
	}()
	return r, nil
}

func (r *Runner) Close() error {
	r.cancel()
	return r.Wait()
}

func (r *Runner) Wait() error {
	<-r.done
	r.mu.Lock()
	err := r.err
	r.mu.Unlock()
	return err
}

func (r *Runner) setErr(err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
}

func runProbe(ctx context.Context, cfg Config) error {
	var serverIdx uint
	var last Addr
	for {
		err := runProbeConn(ctx, cfg, cfg.STUNServers[serverIdx%uint(len(cfg.STUNServers))], &last)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if err := sleepOrDone(ctx, cfg.ProbeInterval); err != nil {
				return err
			}
		}
		serverIdx++
	}
}

func runProbeConn(ctx context.Context, cfg Config, server string, last *Addr) error {
	conn, err := dialWithTimeout(ctx, cfg, server, false)
	if err != nil {
		return err
	}
	defer conn.Close()

	client := NewSTUNClient(conn)
	var errCnt int
	for errCnt <= cfg.MaxErrors {
		addr, err := client.BindingRequest(cfg.Timeout)
		if err != nil {
			errCnt++
		} else {
			errCnt = 0
			if addr != *last {
				if cfg.Syncer != nil {
					if err := cfg.Syncer.Sync(ctx, addr); err != nil {
						errCnt++
					} else {
						*last = addr
					}
				} else {
					*last = addr
				}
			}
		}
		if err := sleepOrDone(ctx, cfg.ProbeInterval); err != nil {
			return err
		}
	}
	return nil
}

func dialWithTimeout(ctx context.Context, cfg Config, address string, keepAlive bool) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if keepAlive {
		return dialKeepAlive(dialCtx, cfg.LocalAddr, cfg.Network, address, cfg.TCPKeepAlive)
	}
	return Dial(dialCtx, cfg.LocalAddr, cfg.Network, address)
}

func sleepOrDone(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
