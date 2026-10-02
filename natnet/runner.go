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

type Runner struct {
	cancel context.CancelFunc
	done   chan struct{}

	err atomic.Pointer[error]
}

var noErr error

func Start(ctx context.Context, cfg Config) (*Runner, error) {
	if err := normalizeConfig(&cfg); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	r := &Runner{
		cancel: cancel,
		done:   make(chan struct{}),
	}
	r.err.Store(&noErr)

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
	return *r.err.Load()
}

func (r *Runner) setErr(err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	r.err.CompareAndSwap(&noErr, &err)
}

func runProbe(ctx context.Context, cfg Config) error {
	var serverIdx uint
	ticker := time.NewTicker(cfg.ProbeInterval)
	defer ticker.Stop()
	for {
		server := cfg.STUNServers[serverIdx%uint(len(cfg.STUNServers))]
		if err := runProbeConn(ctx, cfg, server, ticker); err != nil && ctx.Err() == nil && cfg.OnError != nil {
			cfg.OnError(fmt.Errorf("STUN %s: %w", server, err))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		serverIdx++
	}
}

func runProbeConn(ctx context.Context, cfg Config, server string, ticker *time.Ticker) error {
	conn, err := dialWithTimeout(ctx, cfg, server, false)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	client := NewSTUNClient(conn)
	var errCnt int
	var lastErr error
	for errCnt <= cfg.MaxErrors {
		addr, err := client.BindingRequest(cfg.Timeout)
		if err == nil {
			err = cfg.Syncer.Sync(ctx, addr)
		}
		if err != nil {
			errCnt++
			lastErr = err
		} else {
			errCnt = 0
		}
		if err := waitTickOrDone(ctx, ticker); err != nil {
			return err
		}
	}
	return lastErr
}

func dialWithTimeout(ctx context.Context, cfg Config, address string, keepAlive bool) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	if cfg.DialContext != nil {
		return cfg.DialContext(dialCtx, cfg.Network, address)
	}
	if keepAlive {
		return dialKeepAlive(dialCtx, cfg.LocalAddr, cfg.Network, address, cfg.TCPKeepAlive)
	}
	return Dial(dialCtx, cfg.LocalAddr, cfg.Network, address)
}

func waitTickOrDone(ctx context.Context, t *time.Ticker) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
