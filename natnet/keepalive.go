package natnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

func runKeepAlive(ctx context.Context, cfg Config) error {
	var serverIdx uint
	ticker := time.NewTicker(cfg.KeepAliveInterval)
	defer ticker.Stop()
	for {
		host := cfg.KeepAliveHosts[serverIdx%uint(len(cfg.KeepAliveHosts))]
		if err := runKeepAliveConn(ctx, cfg, host, ticker); err != nil && ctx.Err() == nil && cfg.OnError != nil {
			cfg.OnError(fmt.Errorf("keepalive %s: %w", host, err))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		serverIdx++
	}
}

func runKeepAliveConn(ctx context.Context, cfg Config, host string, ticker *time.Ticker) error {
	conn, err := dialWithTimeout(ctx, cfg, host, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var req [512]byte
	const reqPrefix = "HEAD / HTTP/1.1\r\nHost: "
	const reqSuffix = "\r\nConnection: keep-alive\r\n\r\n"
	if len(reqPrefix)+len(host)+len(reqSuffix) > len(req) {
		return errHTTPRequestTooLarge
	}
	b := req[:0]
	b = append(b, reqPrefix...)
	b = append(b, host...)
	b = append(b, reqSuffix...)

	var buf [1024]byte
	var errCnt int
	var lastErr error
	for errCnt <= cfg.MaxErrors {
		if err := httpKeepAlive(conn, b, buf[:], cfg.Timeout); err != nil {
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

func httpKeepAlive(conn net.Conn, req, buf []byte, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if err := writeAll(conn, req); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	n, err := conn.Read(buf)
	if err == nil || (n > 0 && errors.Is(err, io.EOF)) {
		return nil
	}
	if isTimeout(err) {
		return nil
	}
	return err
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
