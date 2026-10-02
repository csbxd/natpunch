package natnet

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunnerSyncsAndCloses(t *testing.T) {
	stunLn, stunAddr := startSTUNServer(t, netip.MustParseAddrPort("203.0.113.7:26656"))
	defer stunLn.Close()

	httpLn, httpAddr := startHTTPServer(t)
	defer httpLn.Close()

	ctx := context.Background()
	got := make(chan Addr, 1)
	r, err := Start(ctx, Config{
		LocalAddr:         &net.TCPAddr{IP: net.IPv4zero, Port: 0},
		STUNServers:       []string{stunAddr},
		KeepAliveHosts:    []string{httpAddr},
		Timeout:           200 * time.Millisecond,
		ProbeInterval:     10 * time.Millisecond,
		KeepAliveInterval: 10 * time.Millisecond,
		MaxErrors:         1,
		Syncer: SyncFunc(func(ctx context.Context, addr Addr) error {
			select {
			case got <- addr:
			default:
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	select {
	case addr := <-got:
		if addr.String() != "203.0.113.7:26656" {
			t.Fatalf("got %s", addr)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for sync")
	}

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerSwitchesSTUNServerWithoutSleep(t *testing.T) {
	badLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	badAddr := badLn.Addr().String()
	badLn.Close()

	stunLn, stunAddr := startSTUNServer(t, netip.MustParseAddrPort("203.0.113.10:26658"))
	defer stunLn.Close()

	httpLn, httpAddr := startHTTPServer(t)
	defer httpLn.Close()

	got := make(chan Addr, 1)
	r, err := Start(context.Background(), Config{
		LocalAddr:         &net.TCPAddr{IP: net.IPv4zero, Port: 0},
		STUNServers:       []string{badAddr, stunAddr},
		KeepAliveHosts:    []string{httpAddr},
		Timeout:           100 * time.Millisecond,
		ProbeInterval:     time.Second,
		KeepAliveInterval: time.Second,
		MaxErrors:         1,
		Syncer: SyncFunc(func(ctx context.Context, addr Addr) error {
			select {
			case got <- addr:
			default:
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	select {
	case addr := <-got:
		if addr.String() != "203.0.113.10:26658" {
			t.Fatalf("got %s", addr)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("timeout waiting for sync")
	}
}

func TestRunnerSyncsEveryProbe(t *testing.T) {
	stunLn, stunAddr := startSTUNServer(t, netip.MustParseAddrPort("203.0.113.8:26657"))
	defer stunLn.Close()

	httpLn, httpAddr := startHTTPServer(t)
	defer httpLn.Close()

	var calls atomic.Int32
	r, err := Start(context.Background(), Config{
		LocalAddr:         &net.TCPAddr{IP: net.IPv4zero, Port: 0},
		STUNServers:       []string{stunAddr},
		KeepAliveHosts:    []string{httpAddr},
		Timeout:           200 * time.Millisecond,
		ProbeInterval:     10 * time.Millisecond,
		KeepAliveInterval: 10 * time.Millisecond,
		MaxErrors:         1,
		Syncer: SyncFunc(func(ctx context.Context, addr Addr) error {
			calls.Add(1)
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if calls.Load() >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatalf("sync calls = %d; want at least 2", calls.Load())
	}
}

func startSTUNServer(t *testing.T, public Addr) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSTUN(conn, public)
		}
	}()
	return ln, ln.Addr().String()
}

func serveSTUN(conn net.Conn, public Addr) {
	defer conn.Close()
	for {
		var req [stunHeaderSize]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			return
		}
		if binary.BigEndian.Uint16(req[2:4]) != 0 {
			return
		}
		var txid [stunTxIDSize]byte
		copy(txid[:], req[8:20])
		attr := makeXORAddressAttr(public, txid)
		var hdr [stunHeaderSize]byte
		binary.BigEndian.PutUint16(hdr[0:2], stunBindingResponse)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(attr)))
		binary.BigEndian.PutUint32(hdr[4:8], stunCookie)
		copy(hdr[8:20], txid[:])
		if writeAll(conn, hdr[:]) != nil {
			return
		}
		if writeAll(conn, attr) != nil {
			return
		}
	}
}

func startHTTPServer(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveHTTP(conn)
		}
	}()
	return ln, ln.Addr().String()
}

func serveHTTP(conn net.Conn) {
	defer conn.Close()
	var buf [512]byte
	for {
		if _, err := conn.Read(buf[:]); err != nil {
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")); err != nil {
			return
		}
	}
}

func TestRunnerCloseInterruptsCustomTransport(t *testing.T) {
	opened := make(chan net.Conn, 2)
	r, err := Start(context.Background(), Config{
		Timeout: time.Hour,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			local, peer := net.Pipe()
			opened <- peer
			return local, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for range 2 {
		select {
		case peer := <-opened:
			defer peer.Close()
		case <-time.After(time.Second):
			t.Fatal("custom transport not called")
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt blocked I/O")
	}
}

func TestRunnerReportsDialErrors(t *testing.T) {
	errWant := errors.New("offline")
	reported := make(chan error, 10)
	r, err := Start(context.Background(), Config{
		STUNServers: []string{"stun:1"}, KeepAliveHosts: []string{"http:2"},
		ProbeInterval: time.Hour, KeepAliveInterval: time.Hour,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errWant
		},
		OnError: func(err error) {
			select {
			case reported <- err:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for range 2 {
		select {
		case err := <-reported:
			if !errors.Is(err, errWant) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("missing error callback")
		}
	}
}

func TestRunnerRejectsNegativeIntervals(t *testing.T) {
	for _, cfg := range []Config{{Timeout: -1}, {ProbeInterval: -1}, {KeepAliveInterval: -1}, {MaxErrors: -1}} {
		if r, err := Start(context.Background(), cfg); err == nil {
			r.Close()
			t.Fatalf("accepted invalid config: %+v", cfg)
		}
	}
}

func TestRunnerReportsRepeatedPublishErrors(t *testing.T) {
	stun, addr := startSTUNServer(t, netip.MustParseAddrPort("203.0.113.9:26656"))
	defer stun.Close()
	http, host := startHTTPServer(t)
	defer http.Close()
	want := errors.New("publisher unavailable")
	reported := make(chan error, 4)
	r, err := Start(context.Background(), Config{
		STUNServers: []string{addr}, KeepAliveHosts: []string{host}, MaxErrors: 1,
		ProbeInterval: time.Millisecond, KeepAliveInterval: time.Hour,
		Syncer: SyncFunc(func(context.Context, Addr) error { return want }),
		OnError: func(err error) {
			select {
			case reported <- err:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	select {
	case err := <-reported:
		if !errors.Is(err, want) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("repeated publisher errors were hidden")
	}
}
