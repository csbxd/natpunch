//go:build linux

package natraw

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The packet socket receives IPv4 packets without Ethernet headers. Unlike an
// AF_INET receive socket it also exposes checksum-offload status, which is
// needed for correct TCP checksums on loopback and veth interfaces.
func packetSocket(t tuple) (*os.File, error) {
	protocol := int(binary.NativeEndian.Uint16([]byte{0x08, 0x00}))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "natraw-packets")
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		f.Close()
		return nil, err
	}
	filter := tupleFilter(t)
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func tupleFilter(t tuple) []unix.SockFilter {
	src, dst := t.remote.Addr().As4(), t.local.Addr().As4()
	return []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 9},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.IPPROTO_TCP, Jf: 13},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: binary.BigEndian.Uint32(src[:]), Jf: 11},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: binary.BigEndian.Uint32(dst[:]), Jf: 9},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		// Non-initial fragments have no TCP header. The stack reassembles
		// them; the egress check prevents replies to unrelated tuples.
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x1fff, Jt: 6},
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(t.remote.Port()), Jf: 4},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(t.local.Port()), Jf: 2},
		{Code: unix.BPF_JMP | unix.BPF_JA, K: 0},
		{Code: unix.BPF_RET | unix.BPF_K, K: 65535},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
}

func matchesPacket(b []byte, src, dst netip.AddrPort) bool {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != unix.IPPROTO_TCP {
		return false
	}
	hlen := int(b[0]&15) * 4
	if hlen < 20 || len(b) < hlen+20 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return false
	}
	return netip.AddrFrom4([4]byte(b[12:16])) == src.Addr() &&
		netip.AddrFrom4([4]byte(b[16:20])) == dst.Addr() &&
		binary.BigEndian.Uint16(b[hlen:]) == src.Port() && binary.BigEndian.Uint16(b[hlen+2:]) == dst.Port()
}

func checksumOffloaded(oob []byte) bool {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for _, msg := range msgs {
		if msg.Header.Level == unix.SOL_PACKET && msg.Header.Type == unix.PACKET_AUXDATA && len(msg.Data) >= 20 {
			status := binary.NativeEndian.Uint32(msg.Data)
			return status&(unix.TP_STATUS_CSUM_VALID|unix.TP_STATUS_CSUMNOTREADY) != 0
		}
	}
	return false
}

// The channel NIC performs software checksum validation. Complete checksums
// only when PACKET_AUXDATA says the kernel/NIC has already validated them or
// deliberately left them partial (e.g. loopback). Never repair untrusted wire
// checksums: those must still be rejected by the TCP stack.
func completeChecksum(b []byte) {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != unix.IPPROTO_TCP || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
		return
	}
	hlen, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:4]))
	if hlen < 20 || total < hlen+20 || total > len(b) {
		return
	}
	b[hlen+16], b[hlen+17] = 0, 0
	sum := uint32(unix.IPPROTO_TCP + total - hlen)
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	segment := b[hlen:total]
	for len(segment) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(segment))
		segment = segment[2:]
	}
	if len(segment) == 1 {
		sum += uint32(segment[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[hlen+16:], ^uint16(sum))
}

// Do not intercept an already existing kernel TCP connection. Listening
// sockets are deliberately allowed. The application must not subsequently
// create an outbound connection with this exact probe tuple.
func checkKernelTuple(t tuple) error {
	for _, filename := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(filename)
		if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(filename, "6") {
			continue
		}
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] == "0A" {
				continue
			}
			local, e1 := procAddress(fields[1])
			remote, e2 := procAddress(fields[2])
			if e1 == nil && e2 == nil && local == t.local && remote == t.remote {
				return fmt.Errorf("kernel TCP connection already uses %s: %w", t.name(), unix.EADDRINUSE)
			}
		}
	}
	return nil
}

func procAddress(s string) (netip.AddrPort, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return netip.AddrPort{}, errors.New("invalid proc TCP address")
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, errors.New("invalid proc TCP IP")
	}
	for i := 0; i < len(b); i += 4 {
		n := binary.BigEndian.Uint32(b[i:])
		binary.NativeEndian.PutUint32(b[i:], n)
	}
	ip, _ := netip.AddrFromSlice(b)
	port, err := strconv.ParseUint(parts[1], 16, 16)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), err
}
