//go:build linux

package natraw

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/csbxd/natpunch/natnet"
)

// Requires 198.18.0.1 in the test namespace and an independent peer exposing
// TCP echo (:9000), TCP STUN (:3478) and HTTP keepalive (:8080).
// NATPUNCH_RAW_PEER selects the peer's IPv4 address.
func TestRawNetwork(t *testing.T) {
	requireIntegration(t)
	peer := os.Getenv("NATPUNCH_RAW_PEER")
	if peer == "" {
		t.Skip("set NATPUNCH_RAW_PEER to a configured TCP/STUN/HTTP test peer")
	}
	local := net.ParseIP("198.18.0.1")
	d, err := NewDialer(&net.TCPAddr{IP: local, Port: 26656})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	c, err := d.DialContext(ctx, "tcp4", peer+":9000")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, bytes.Repeat([]byte("raw-echo-with-loss-and-reordering"), 4000))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 8*time.Second)
	stun, err := d.DialContext(ctx, "tcp4", peer+":3478")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer stun.Close()
	client := natnet.NewSTUNClient(stun)
	for range 3 {
		mapped, err := client.BindingRequest(5 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if mapped != netip.MustParseAddrPort("198.18.0.1:26656") {
			t.Fatal(mapped)
		}
	}
	stun.Close()
	var probes atomic.Int32
	r, err := natnet.Start(context.Background(), natnet.Config{
		LocalAddr: &net.TCPAddr{IP: local, Port: 26656}, DialContext: d.DialContext,
		STUNServers: []string{peer + ":3478"}, KeepAliveHosts: []string{peer + ":8080"},
		ProbeInterval: 100 * time.Millisecond, KeepAliveInterval: 100 * time.Millisecond, Timeout: 4 * time.Second,
		Syncer: natnet.SyncFunc(func(_ context.Context, addr natnet.Addr) error {
			if addr != netip.MustParseAddrPort("198.18.0.1:26656") {
				t.Errorf("mapped %s", addr)
			}
			probes.Add(1)
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	deadline := time.Now().Add(12 * time.Second)
	for probes.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if probes.Load() < 3 {
		t.Fatalf("only %d STUN probes", probes.Load())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoLinks(t)
}

func TestRawRunnerRecoversAndCancels(t *testing.T) {
	requireIntegration(t)
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepts, probes atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				var request [20]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil {
					return
				}
				// Split the STUN response across separate TCP writes, then close
				// the connection. The runner must reconnect for the next probe.
				response := make([]byte, 32)
				binary.BigEndian.PutUint16(response, 0x0101)
				binary.BigEndian.PutUint16(response[2:], 12)
				copy(response[4:20], request[4:20])
				binary.BigEndian.PutUint16(response[20:], 0x0020)
				binary.BigEndian.PutUint16(response[22:], 8)
				response[25] = 1
				binary.BigEndian.PutUint16(response[26:], 26656^0x2112)
				binary.BigEndian.PutUint32(response[28:], 0x7f000001^0x2112a442)
				for _, b := range response {
					if _, err := conn.Write([]byte{b}); err != nil {
						return
					}
				}
				// Keep the socket owned while queued fragments/FIN are delivered.
				// Immediate Close can orphan unacked data, which Linux may reset
				// under memory pressure before a race-instrumented peer reads it.
				_ = conn.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	d := newTestDialer(t, 26656)
	echo := echoServer(t)
	r, err := natnet.Start(context.Background(), natnet.Config{
		DialContext: d.DialContext, STUNServers: []string{ln.Addr().String()}, KeepAliveHosts: []string{echo.Addr().String()},
		ProbeInterval: 10 * time.Millisecond, KeepAliveInterval: 10 * time.Millisecond, Timeout: time.Second, MaxErrors: 1,
		Syncer:  natnet.SyncFunc(func(_ context.Context, addr natnet.Addr) error { probes.Add(1); return nil }),
		OnError: func(err error) { t.Log(err) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	deadline := time.Now().Add(4 * time.Second)
	for probes.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if probes.Load() < 3 || accepts.Load() < 3 {
		t.Fatalf("probes=%d, accepts=%d", probes.Load(), accepts.Load())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoLinks(t)
}
