//go:build linux

package natraw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRawFailuresAndReconnect(t *testing.T) {
	requireIntegration(t)
	d := newTestDialer(t, 26656)
	for _, address := range []string{"invalid", "127.0.0.2:0", "127.0.0.2:65536", "[::1]:80", "0.0.0.0:80", "224.0.0.1:80"} {
		if c, err := d.DialContext(context.Background(), "tcp4", address); err == nil {
			c.Close()
			t.Fatalf("accepted %s", address)
		}
	}
	if _, err := d.DialContext(context.Background(), "udp", "127.0.0.2:80"); err == nil {
		t.Fatal("accepted UDP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialContext(ctx, "tcp4", "127.0.0.2:80"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	peer := echoServer(t)
	address := peer.Addr().String()
	peer.Close()
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := d.DialContext(ctx, "tcp4", address)
		cancel()
		if err == nil {
			c.Close()
			t.Fatal("connected to closed port")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("remote RST was incorrectly filtered")
		}
		assertNoLinks(t)
	}
	peer2 := echoServer(t)
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := d.DialContext(ctx, "tcp4", peer2.Addr().String())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, c, []byte("reconnect same four tuple"))
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		assertNoLinks(t)
	}
}

func TestRawCanceledHandshake(t *testing.T) {
	requireIntegration(t)
	peer := echoServer(t)
	port := strconv.Itoa(peer.Addr().(*net.TCPAddr).Port)
	args := []string{"OUTPUT", "-p", "tcp", "-s", "127.0.0.2", "--sport", port, "-d", "127.0.0.1", "--dport", "26656", "--tcp-flags", "SYN,ACK", "SYN,ACK", "-j", "DROP"}
	if out, err := exec.Command("iptables", append([]string{"-I"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	defer exec.Command("iptables", append([]string{"-D"}, args...)...).Run()
	for _, mode := range []string{"deadline", "dialer_close"} {
		t.Run(mode, func(t *testing.T) {
			d := newTestDialer(t, 26656)
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			if mode == "dialer_close" {
				cancel()
				ctx, cancel = context.WithCancel(context.Background())
			}
			defer cancel()
			done := make(chan error, 1)
			go func() {
				c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
				if c != nil {
					c.Close()
				}
				done <- err
			}()
			if mode == "dialer_close" {
				time.Sleep(50 * time.Millisecond)
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if mode == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected handshake timeout, got %v", err)
				}
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, net.ErrClosed) {
					t.Fatalf("canceled handshake: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("canceled handshake leaked")
			}
			assertNoLinks(t)
		})
	}
}

func TestRawBusinessRestartAndParallelProbes(t *testing.T) {
	requireIntegration(t)
	d := newTestDialer(t, 26656)
	var conns []net.Conn
	for range 3 {
		peer := echoServer(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	for range 3 {
		app := applicationListener(t, unix.AF_INET, true, nil, false)
		businessExchange(t, app)
		app.Close()
		for _, c := range conns {
			exchange(t, c, []byte("business restart does not close raw probes"))
		}
	}
	// A normal connection to an unrelated closed port must still receive RST.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var nd net.Dialer
	if c, err := nd.DialContext(ctx, "tcp4", "127.0.0.1:26656"); err == nil {
		c.Close()
		t.Fatal("closed business port accepted")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unrelated RST incorrectly blocked")
	}
}

func TestRawExistingKernelConnection(t *testing.T) {
	requireIntegration(t)
	peer := echoServer(t)
	nd := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 26656}}
	c, err := nd.DialContext(context.Background(), "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.(*net.TCPConn).SetLinger(0)
	d := newTestDialer(t, 26656)
	if raw, err := d.DialContext(context.Background(), "tcp4", peer.Addr().String()); !errors.Is(err, unix.EADDRINUSE) {
		if raw != nil {
			raw.Close()
		}
		t.Fatalf("existing kernel tuple: %v", err)
	}
	exchange(t, c, []byte("existing kernel connection survives"))
	assertNoLinks(t)
}

func TestRawPeerClose(t *testing.T) {
	requireIntegration(t)
	for _, reset := range []bool{false, true} {
		t.Run(fmt.Sprintf("reset_%v", reset), func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.2:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if reset {
					_ = c.(*net.TCPConn).SetLinger(0)
				}
				c.Close()
			}()
			d := newTestDialer(t, 26656)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			_, err = c.Read(make([]byte, 1))
			if !reset && !errors.Is(err, io.EOF) {
				t.Fatalf("FIN: %v", err)
			}
			if reset && (err == nil || errors.Is(err, io.EOF)) {
				t.Fatalf("RST: %v", err)
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("peer close timed out: %v", err)
			}
		})
	}
}

func TestRawLinkLifetimeAfterCrash(t *testing.T) {
	requireIntegration(t)
	if peer := os.Getenv("NATPUNCH_CRASH_PEER"); peer != "" {
		d := newTestDialer(t, 26656)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp4", peer)
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, c, []byte("before crash"))
		info, err := bpfInfo(int(c.(*rawConn).rstLink.Fd()), 64)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("raw-crash-ready %d\n", binary.NativeEndian.Uint32(info[4:]))
		select {}
	}
	peer := echoServer(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRawLinkLifetimeAfterCrash$", "-test.timeout=20s")
	cmd.Env = append(os.Environ(), "NATPUNCH_CRASH_PEER="+peer.Addr().String())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	ready := make(chan uint32, 1)
	go func() {
		s := bufio.NewScanner(stdout)
		for s.Scan() {
			var id uint32
			if n, err := fmt.Sscanf(s.Text(), "raw-crash-ready %d", &id); n == 1 && err == nil {
				ready <- id
				return
			}
		}
		ready <- 0
	}()
	var linkID uint32
	select {
	case linkID = <-ready:
		if linkID == 0 {
			t.Fatal("crash child failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crash child not ready")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	// Assert the exact child's link is gone before starting another probe.
	assertLinkDetached(t, linkID)
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, []byte("restart after SIGKILL"))
}

func TestRawConcurrentCloseAndDial(t *testing.T) {
	requireIntegration(t)
	for range 8 {
		d := newTestDialer(t, 26656)
		peer := echoServer(t)
		var wg sync.WaitGroup
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
			if err == nil {
				c.Close()
			}
		})
		wg.Go(func() {
			if err := d.Close(); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		peer.Close()
		assertNoLinks(t)
	}
}

func TestRawCloseInterruptsRead(t *testing.T) {
	requireIntegration(t)
	d := newTestDialer(t, 26656)
	peer := echoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked read returned nil")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake a blocked read")
	}
	assertNoLinks(t)
}

func TestRawWriteDeadline(t *testing.T) {
	requireIntegration(t)
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.(*net.TCPConn).SetReadBuffer(1024)
			accepted <- c
		}
	}()
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case peer := <-accepted:
		defer peer.Close()
	case <-time.After(time.Second):
		t.Fatal("peer did not accept")
	}
	c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	data := make([]byte, 8<<20)
	n, err := c.Write(data)
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() || n == len(data) {
		t.Fatalf("write n=%d, err=%v", n, err)
	}
}

func TestRawKernelTimeWait(t *testing.T) {
	requireIntegration(t)
	peer := echoServer(t)
	nd := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 26657}}
	c, err := nd.DialContext(context.Background(), "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	c.Close() // Normal close, leaving the kernel's local tuple in TIME_WAIT.
	target := tuple{netip.MustParseAddrPort("127.0.0.1:26657"), remote}
	deadline := time.Now().Add(time.Second)
	for {
		b, err := os.ReadFile("/proc/net/tcp")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 3 && f[3] == "06" {
				a, _ := procAddress(f[1])
				r, _ := procAddress(f[2])
				found = found || (a == target.local && r == target.remote)
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture did not enter TIME_WAIT")
		}
		time.Sleep(time.Millisecond)
	}
	d := newTestDialer(t, 26657)
	if probe, err := d.DialContext(context.Background(), "tcp4", peer.Addr().String()); !errors.Is(err, unix.EADDRINUSE) {
		if probe != nil {
			probe.Close()
		}
		t.Fatalf("raw probe collided with kernel TIME_WAIT: %v", err)
	}
	other := echoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	probe, err := d.DialContext(ctx, "tcp4", other.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	exchange(t, probe, []byte("different raw tuple works during kernel TIME_WAIT"))
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 26657}); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("kernel TIME_WAIT bind behavior changed: %v", err)
	}
}

func TestRawDialerIsolation(t *testing.T) {
	requireIntegration(t)
	first, second := newTestDialer(t, 26656), newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	one, err := first.DialContext(ctx, "tcp4", echoServer(t).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	two, err := second.DialContext(ctx, "tcp4", echoServer(t).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer two.Close()
	info, err := bpfInfo(int(one.(*rawConn).rstLink.Fd()), 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	assertLinkDetached(t, binary.NativeEndian.Uint32(info[4:]))
	exchange(t, two, []byte("another dialer's BPF link stays attached"))
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoLinks(t)
}
