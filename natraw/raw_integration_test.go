//go:build linux

package natraw

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func requireIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("NATPUNCH_RAW_TEST") != "1" {
		t.Skip("set NATPUNCH_RAW_TEST=1 inside an isolated root network namespace")
	}
}

func newTestDialer(t *testing.T, port int) *Dialer {
	t.Helper()
	d, err := NewDialer(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func echoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln
}

func exchange(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, bytes.NewReader(payload))
		written <- err
	}()
	got := make([]byte, len(payload))
	_, err := io.ReadFull(conn, got)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo payload corrupted")
	}
}

func TestRawEcho(t *testing.T) {
	requireIntegration(t)
	ln := echoServer(t)
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
	cancel() // A completed connection must survive cancellation of its dial.
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.LocalAddr().(*net.TCPAddr).Port != 26656 {
		t.Fatal(c.LocalAddr())
	}
	exchange(t, c, []byte("raw TCP without a bound application socket"))
	exchange(t, c, bytes.Repeat([]byte("segmentation-and-flow-control"), 10000))
}

type socketOption struct{ level, name, value int }

func applicationListener(t *testing.T, family int, wildcard bool, options []socketOption, device bool) net.Listener {
	t.Helper()
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "business-listener")
	defer f.Close()
	if family == unix.AF_INET6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, opt := range options {
		if err := unix.SetsockoptInt(fd, opt.level, opt.name, opt.value); err != nil {
			t.Fatalf("setsockopt(%d, %d): %v", opt.level, opt.name, err)
		}
	}
	if device {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo"); err != nil {
			t.Fatal(err)
		}
	}
	if family == unix.AF_INET6 {
		err = unix.Bind(fd, &unix.SockaddrInet6{Port: 26656})
	} else {
		addr := [4]byte{}
		if !wildcard {
			addr = [4]byte{127, 0, 0, 1}
		}
		err = unix.Bind(fd, &unix.SockaddrInet4{Port: 26656, Addr: addr})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 32); err != nil {
		t.Fatal(err)
	}
	ln, err := net.FileListener(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func businessExchange(t *testing.T, ln net.Listener) {
	t.Helper()
	client, err := net.DialTimeout("tcp4", "127.0.0.1:26656", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	_, _ = client.Write([]byte("business")) // Also wakes TCP_DEFER_ACCEPT.
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.(*net.TCPConn).SetLinger(0) // Fixture must not leave TIME_WAIT.
	_ = server.SetDeadline(time.Now().Add(time.Second))
	var data [8]byte
	if _, err := io.ReadFull(server, data[:]); err != nil || string(data[:]) != "business" {
		t.Fatalf("business read: %q, %v", data, err)
	}
	_, _ = server.Write(data[:])
	if _, err := io.ReadFull(client, data[:]); err != nil || string(data[:]) != "business" {
		t.Fatalf("business echo: %q, %v", data, err)
	}
}

func TestRawSocketMatrix(t *testing.T) {
	requireIntegration(t)
	cases := []struct {
		name             string
		family           int
		wildcard, device bool
		options          []socketOption
	}{
		{name: "no_reuse_wildcard", family: unix.AF_INET, wildcard: true},
		{name: "no_reuse_specific", family: unix.AF_INET},
		{name: "reuseaddr", family: unix.AF_INET, wildcard: true, options: []socketOption{{unix.SOL_SOCKET, unix.SO_REUSEADDR, 1}}},
		{name: "reuseport", family: unix.AF_INET, wildcard: true, options: []socketOption{{unix.SOL_SOCKET, unix.SO_REUSEPORT, 1}}},
		{name: "both_reuse", family: unix.AF_INET, wildcard: true, options: []socketOption{{unix.SOL_SOCKET, unix.SO_REUSEADDR, 1}, {unix.SOL_SOCKET, unix.SO_REUSEPORT, 1}}},
		{name: "dual_stack", family: unix.AF_INET6, wildcard: true},
		{name: "bind_to_device", family: unix.AF_INET, wildcard: true, device: true},
		{name: "freebind", family: unix.AF_INET, options: []socketOption{{unix.SOL_IP, unix.IP_FREEBIND, 1}}},
		{name: "transparent", family: unix.AF_INET, options: []socketOption{{unix.SOL_IP, unix.IP_TRANSPARENT, 1}}},
		{name: "defer_accept", family: unix.AF_INET, options: []socketOption{{unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 1}}},
		{name: "nodelay_keepalive", family: unix.AF_INET, options: []socketOption{{unix.IPPROTO_TCP, unix.TCP_NODELAY, 1}, {unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 1}}},
		{name: "small_buffers", family: unix.AF_INET, options: []socketOption{{unix.SOL_SOCKET, unix.SO_SNDBUF, 2048}, {unix.SOL_SOCKET, unix.SO_RCVBUF, 2048}}},
		{name: "fastopen", family: unix.AF_INET, options: []socketOption{{unix.IPPROTO_TCP, unix.TCP_FASTOPEN, 16}}},
	}
	for _, tc := range cases {
		for _, first := range []string{"business_first", "raw_first"} {
			t.Run(tc.name+"/"+first, func(t *testing.T) {
				peer := echoServer(t)
				d := newTestDialer(t, 26656)
				var app net.Listener
				if first == "business_first" {
					app = applicationListener(t, tc.family, tc.wildcard, tc.options, tc.device)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				probe, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer probe.Close()
				if app == nil {
					app = applicationListener(t, tc.family, tc.wildcard, tc.options, tc.device)
				}
				exchange(t, probe, []byte("probe-before-business"))
				businessExchange(t, app)
				exchange(t, probe, []byte("probe-after-business"))
				if err := probe.Close(); err != nil {
					t.Fatal(err)
				}
				businessExchange(t, app)
			})
		}
	}
}

func TestRawIPv6OnlyListener(t *testing.T) {
	requireIntegration(t)
	app := applicationListener(t, unix.AF_INET6, true, []socketOption{{unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1}}, false)
	peer := echoServer(t)
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	probe, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	exchange(t, probe, []byte("IPv4 probe alongside IPv6-only listener"))
	if c, err := net.DialTimeout("tcp4", "127.0.0.1:26656", time.Second); err == nil {
		c.Close()
		t.Fatal("IPv4 mapped to IPv6-only listener")
	}
	client, err := net.DialTimeout("tcp6", "[::1]:26656", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	app.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	accepted, err := app.Accept()
	if err != nil {
		t.Fatal(err)
	}
	accepted.(*net.TCPConn).SetLinger(0)
	accepted.Close()
}

func TestRawLifecycle(t *testing.T) {
	requireIntegration(t)
	peer := echoServer(t)
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(ctx, "tcp4", peer.Addr().String()); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("duplicate tuple: %v", err)
	}
	exchange(t, probe, []byte("duplicate tuple must preserve the active probe"))
	if err := probe.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Read(make([]byte, 1)); err == nil {
		t.Fatal("read without data must time out")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("read deadline: %v", err)
	}
	exchange(t, probe, []byte("deadline-can-be-reset"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := d.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := d.DialContext(ctx, "tcp4", peer.Addr().String()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed dialer: %v", err)
	}
	assertNoLinks(t)
}
