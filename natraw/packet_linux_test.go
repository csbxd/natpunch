//go:build linux

package natraw

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestRawRequiresPrivileges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged caller")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err == nil {
		unix.Close(fd)
		t.Skip("caller has CAP_NET_RAW")
	}
	if !errors.Is(err, unix.EPERM) {
		t.Fatal(err)
	}
	d, err := NewDialer(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 26656})
	if err != nil {
		t.Fatalf("configuration requires no privileges: %v", err)
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c, err := d.DialContext(ctx, "tcp4", "127.0.0.2:9000"); !errors.Is(err, unix.EPERM) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("expected raw capability error from DialContext, got %v", err)
	}
}

func TestInvalidLocalAddress(t *testing.T) {
	for _, local := range []*net.TCPAddr{nil, {Port: 0}, {Port: -1}, {Port: 65536}, {IP: net.IPv6loopback, Port: 26656}, {Port: 26656, Zone: "eth0"}} {
		if d, err := NewDialer(local); err == nil {
			d.Close()
			t.Fatalf("accepted invalid address: %v", local)
		}
	}
}

func TestProcAddress(t *testing.T) {
	for _, addr := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		b := addr.AsSlice()
		for i := 0; i < len(b); i += 4 {
			n := binary.NativeEndian.Uint32(b[i:])
			binary.BigEndian.PutUint32(b[i:], n)
		}
		const digits = "0123456789ABCDEF"
		s := ""
		for _, v := range b {
			s += string([]byte{digits[v>>4], digits[v&15]})
		}
		got, err := procAddress(s + ":6820")
		if err != nil || got != netip.AddrPortFrom(addr.Unmap(), 26656) {
			t.Fatalf("got %s, %v", got, err)
		}
	}
	for _, input := range []string{"", "GGGGGGGG:6820", "01:6820", "0100007F:10000", "0100007F:bad:port"} {
		if _, err := procAddress(input); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestPacketChecksumAndTuple(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.1:26656")
	dst := netip.MustParseAddrPort("198.51.100.2:3478")
	for _, size := range []int{0, 1, 2, 7, 512, 1460} {
		b := make([]byte, 40+size)
		b[0], b[9], b[32] = 0x45, unix.IPPROTO_TCP, 5<<4
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		copy(b[12:16], src.Addr().AsSlice())
		copy(b[16:20], dst.Addr().AsSlice())
		binary.BigEndian.PutUint16(b[20:], src.Port())
		binary.BigEndian.PutUint16(b[22:], dst.Port())
		for i := 40; i < len(b); i++ {
			b[i] = byte(i)
		}
		completeChecksum(b)
		pseudo := header.PseudoHeaderChecksum(6, tcpip.AddrFrom4(src.Addr().As4()), tcpip.AddrFrom4(dst.Addr().As4()), uint16(len(b)-20))
		if got := checksum.Checksum(b[20:], pseudo); got != 0xffff {
			t.Fatalf("size %d checksum=%x", size, got)
		}
		if !matchesPacket(b, src, dst) || matchesPacket(b, dst, src) {
			t.Fatal("incorrect tuple match")
		}
		for n := range 40 {
			if matchesPacket(b[:n], src, dst) {
				t.Fatalf("accepted truncated packet: %d", n)
			}
		}
		b[0] = 0x4f
		if len(b) < 80 && matchesPacket(b, src, dst) {
			t.Fatal("accepted invalid IP header length")
		}
	}
}

func FuzzPacketParsing(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 40}, "0100007F:6820")
	f.Fuzz(func(t *testing.T, b []byte, proc string) {
		completeChecksum(b)
		matchesPacket(b, netip.MustParseAddrPort("127.0.0.1:26656"), netip.MustParseAddrPort("127.0.0.2:3478"))
		checksumOffloaded(b)
		procAddress(proc)
	})
}
