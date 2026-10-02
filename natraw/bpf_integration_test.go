//go:build linux

package natraw

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func bpfInfo(fd int, size int) ([]byte, error) {
	info := make([]byte, size)
	attr := make([]byte, 16)
	var pin runtime.Pinner
	pin.Pin(&info[0])
	defer pin.Unpin()
	binary.NativeEndian.PutUint32(attr, uint32(fd))
	binary.NativeEndian.PutUint32(attr[4:], uint32(size))
	binary.NativeEndian.PutUint64(attr[8:], uint64(uintptr(unsafe.Pointer(&info[0]))))
	_, err := bpfCall(unix.BPF_OBJ_GET_INFO_BY_FD, attr)
	return info, err
}

// Inspect only this process's descriptors. Other processes/namespaces may
// legitimately have their own links, including programs with the same name.
func ownedLinkIDs() ([]uint32, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	var ids []uint32
	for _, entry := range entries {
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if target != "anon_inode:bpf_link" {
			continue
		}
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return nil, err
		}
		info, err := bpfInfo(fd, 64)
		if errors.Is(err, unix.EBADF) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if binary.NativeEndian.Uint32(info) == unix.BPF_LINK_TYPE_NETFILTER {
			ids = append(ids, binary.NativeEndian.Uint32(info[4:]))
		}
	}
	return ids, nil
}

func assertNoLinks(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ids, err := ownedLinkIDs()
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked BPF links: %v", ids)
		}
		time.Sleep(time.Millisecond)
	}
}

func assertLinkDetached(t *testing.T, id uint32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		attr := make([]byte, 12)
		binary.NativeEndian.PutUint32(attr, id)
		fd, err := bpfCall(unix.BPF_LINK_GET_FD_BY_ID, attr)
		if errors.Is(err, unix.ENOENT) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		unix.Close(fd)
		if time.Now().After(deadline) {
			t.Fatalf("BPF link %d still attached", id)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRawNoExternalCommands(t *testing.T) {
	requireIntegration(t)
	peer := echoServer(t)
	t.Setenv("PATH", t.TempDir())
	d := newTestDialer(t, 26656)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, []byte("no iptables, nft, tc, bpftool, or clang in PATH"))
	info, err := bpfInfo(int(c.(*rawConn).rstLink.Fd()), 64)
	if err != nil {
		t.Fatal(err)
	}
	if binary.NativeEndian.Uint32(info) != unix.BPF_LINK_TYPE_NETFILTER || binary.NativeEndian.Uint32(info[16:]) != unix.NFPROTO_IPV4 || binary.NativeEndian.Uint32(info[20:]) != unix.NF_INET_LOCAL_OUT || int32(binary.NativeEndian.Uint32(info[24:])) > rstPriority {
		t.Fatalf("unexpected BPF link info: %x", info)
	}
	if ids, err := ownedLinkIDs(); err != nil || len(ids) != 1 {
		t.Fatalf("connection must own one BPF link: %v, %v", ids, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	assertLinkDetached(t, binary.NativeEndian.Uint32(info[4:]))
	assertNoLinks(t)
}

func testRunGuard(t *testing.T, program *os.File, packet []byte) uint32 {
	t.Helper()
	attr := make([]byte, 80)
	var pin runtime.Pinner
	pin.Pin(&packet[0])
	defer pin.Unpin()
	binary.NativeEndian.PutUint32(attr, uint32(program.Fd()))
	binary.NativeEndian.PutUint32(attr[8:], uint32(len(packet)))
	binary.NativeEndian.PutUint64(attr[16:], uint64(uintptr(unsafe.Pointer(&packet[0]))))
	if _, err := bpfCall(unix.BPF_PROG_TEST_RUN, attr); err != nil {
		t.Fatal(err)
	}
	return binary.NativeEndian.Uint32(attr[4:])
}

func guardPacket(tuple tuple, ihl int, flags byte) []byte {
	b := make([]byte, ihl+20)
	b[0] = 0x40 | byte(ihl/4)
	b[8] = 64
	b[9] = unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], tuple.local.Addr().AsSlice())
	copy(b[16:20], tuple.remote.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[ihl:], tuple.local.Port())
	binary.BigEndian.PutUint16(b[ihl+2:], tuple.remote.Port())
	b[ihl+12] = 5 << 4
	b[ihl+13] = flags
	completeChecksum(b)
	return b
}

func TestBPFGuardVerdicts(t *testing.T) {
	requireIntegration(t)
	layout, err := runningBPFLayout()
	if err != nil {
		t.Fatal(err)
	}
	tuple := tuple{netip.MustParseAddrPort("192.0.2.1:26656"), netip.MustParseAddrPort("198.51.100.2:3478")}
	program, err := loadRSTProgram(rstProgram(layout, tuple, 0xfedcba98))
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	for _, ihl := range []int{20, 24, 60} {
		for flags := 0; flags <= 255; flags++ {
			want := uint32(nfAccept)
			if flags&4 != 0 {
				want = nfDrop
			}
			if got := testRunGuard(t, program, guardPacket(tuple, ihl, byte(flags))); got != want {
				t.Fatalf("IHL=%d flags=%x verdict=%d want=%d", ihl, flags, got, want)
			}
		}
	}
	for _, offset := range []int{12, 15, 16, 19, 20, 21, 22, 23} {
		b := guardPacket(tuple, 20, 0x14)
		b[offset] ^= 1
		if testRunGuard(t, program, b) != nfAccept {
			t.Fatalf("unrelated tuple byte %d dropped", offset)
		}
	}
	for _, mutate := range []func([]byte){func(b []byte) { b[0] = 0x65 }, func(b []byte) { b[0] = 0x44 }, func(b []byte) { b[9] = 17 }, func(b []byte) { b[7] = 1 }} {
		b := guardPacket(tuple, 20, 4)
		mutate(b)
		if testRunGuard(t, program, b) != nfAccept {
			t.Fatal("non-matching header dropped")
		}
	}
	b := guardPacket(tuple, 20, 4)
	for length := 20; length < 40; length++ {
		if testRunGuard(t, program, b[:length]) != nfAccept {
			t.Fatalf("truncated packet %d dropped", length)
		}
	}
	// Test-run skbs have mark zero: a matching mark must exempt even RST.
	exempt, err := loadRSTProgram(rstProgram(layout, tuple, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer exempt.Close()
	if testRunGuard(t, exempt, b) != nfAccept {
		t.Fatal("own packet mark not exempt")
	}
}

func TestBPFGuardMarkedPackets(t *testing.T) {
	requireIntegration(t)
	tuple := tuple{netip.MustParseAddrPort("127.0.0.1:26656"), netip.MustParseAddrPort("127.0.0.2:9000")}
	const mark = 0xfedcba98
	link, err := newRSTLink(tuple, mark)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	receiver, err := net.ListenIP("ip4:tcp", &net.IPAddr{IP: tuple.remote.Addr().AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.DialIP("ip4:tcp", &net.IPAddr{IP: tuple.local.Addr().AsSlice()}, &net.IPAddr{IP: tuple.remote.Addr().AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for _, packetMark := range []uint32{0, mark, mark ^ 1} {
		if _, err := configureSender(sender, packetMark); err != nil {
			t.Fatal(err)
		}
		_, err := sender.Write(guardPacket(tuple, 20, 4))
		if packetMark == mark && err != nil {
			t.Fatal(err)
		}
		if packetMark != mark && err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatal(err)
		}
		receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err = receiver.Read(make([]byte, 128))
		if packetMark == mark && err != nil {
			t.Fatalf("marked reset dropped: %v", err)
		}
		if packetMark != mark {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("unmarked reset escaped: %v", err)
			}
		}
	}
}
