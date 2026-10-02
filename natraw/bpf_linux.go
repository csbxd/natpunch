//go:build linux

package natraw

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	nfDrop           = 0
	nfAccept         = 1
	rstPriority      = -301 // Before raw OUTPUT (-300) and conntrack (-200).
	dynptrReadHelper = 201  // enum bpf_func_id, stable Linux UAPI.
)

func bpfCall(command int, attr []byte) (int, error) {
	fd, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(command), uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	runtime.KeepAlive(attr)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// The caller owns the unpinned link. It holds the program alive, and closing
// its FD detaches the hook. No global registry or recovery operation is needed.
func newRSTLink(t tuple, mark uint32) (*os.File, error) {
	layout, err := runningBPFLayout()
	if err != nil {
		return nil, err
	}
	program, err := loadRSTProgram(rstProgram(layout, t, mark))
	if err != nil {
		return nil, err
	}
	defer program.Close()
	return attachRSTProgram(program)
}

func loadRSTProgram(instructions []byte) (*os.File, error) {
	const name = "natraw_rst"
	license := []byte("Dual BSD/GPL\x00")
	log := make([]byte, 64<<10)
	attr := make([]byte, 72)
	put := func(off int, n uint32) { binary.NativeEndian.PutUint32(attr[off:], n) }
	put(0, unix.BPF_PROG_TYPE_NETFILTER)
	put(4, uint32(len(instructions)/8))
	var pinned runtime.Pinner
	defer pinned.Unpin()
	for _, item := range []struct {
		off int
		b   []byte
	}{{8, instructions}, {16, license}, {32, log}} {
		pinned.Pin(&item.b[0])
		binary.NativeEndian.PutUint64(attr[item.off:], uint64(uintptr(unsafe.Pointer(&item.b[0]))))
	}
	put(24, 1)
	put(28, uint32(len(log)))
	copy(attr[48:64], name)
	put(68, unix.BPF_NETFILTER)
	fd, err := bpfCall(unix.BPF_PROG_LOAD, attr)
	// A pending signal can interrupt the verifier with EAGAIN. bpf(2)
	// specifies retrying with the same arguments; other errors are final.
	for attempt := 0; errors.Is(err, unix.EAGAIN) && attempt < 3; attempt++ {
		clear(log)
		fd, err = bpfCall(unix.BPF_PROG_LOAD, attr)
	}
	if err != nil {
		return nil, fmt.Errorf("load BPF_NETFILTER program: %w: %s", err, strings.TrimRight(string(log), "\x00"))
	}
	return os.NewFile(uintptr(fd), name), nil
}

func attachRSTProgram(program *os.File) (*os.File, error) {
	attr := make([]byte, 32)
	binary.NativeEndian.PutUint32(attr, uint32(program.Fd()))
	binary.NativeEndian.PutUint32(attr[8:], unix.BPF_NETFILTER)
	binary.NativeEndian.PutUint32(attr[16:], unix.NFPROTO_IPV4)
	binary.NativeEndian.PutUint32(attr[20:], unix.NF_INET_LOCAL_OUT)
	for attempt := 0; attempt < 8; attempt++ {
		priority := int32(rstPriority)
		if attempt != 0 {
			// BPF netfilter hooks require unique priorities in a namespace.
			// Keep every retry before raw/conntrack and away from INT_MIN.
			var random [4]byte
			if _, err := rand.Read(random[:]); err != nil {
				return nil, err
			}
			priority -= int32(binary.NativeEndian.Uint32(random[:]) & 0x3fffffff)
		}
		binary.NativeEndian.PutUint32(attr[24:], uint32(priority))
		fd, err := bpfCall(unix.BPF_LINK_CREATE, attr)
		if errors.Is(err, unix.EBUSY) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("attach BPF_NETFILTER OUTPUT hook: %w", err)
		}
		return os.NewFile(uintptr(fd), "natraw-netfilter-link"), nil
	}
	return nil, fmt.Errorf("allocate BPF_NETFILTER hook priority: %w", unix.EBUSY)
}

// Instructions are assembled in Go; neither building nor running requires an
// external BPF compiler. Only the context/BTF accesses and dynptr calls are
// kernel-specific. All packet loads read bounded copies on the BPF stack.
type bpfInstruction struct {
	code, dst, src byte
	off            int16
	imm            int32
}

func rstProgram(layout bpfLayout, t tuple, mark uint32) []byte {
	var p []bpfInstruction
	var acceptJumps []int
	emit := func(code, dst, src byte, off int16, imm int32) {
		p = append(p, bpfInstruction{code, dst, src, off, imm})
	}
	mov := func(dst, src byte) { emit(0xbf, dst, src, 0, 0) }
	imm := func(dst byte, value int32) { emit(0xb7, dst, 0, 0, value) }
	add := func(dst byte, value int32) { emit(0x07, dst, 0, 0, value) }
	jump := func(code, reg byte, value int32) {
		acceptJumps = append(acceptJumps, len(p))
		emit(code, reg, 0, 0, value)
	}
	read := func(offsetRegister byte, length int32) {
		mov(1, 10)
		add(1, -96)
		imm(2, length)
		mov(3, 10)
		add(3, -16)
		if offsetRegister == 0 {
			imm(4, 0)
		} else {
			mov(4, offsetRegister)
		}
		imm(5, 0)
		emit(0x85, 0, 0, 0, dynptrReadHelper)
		jump(0x55, 0, 0)
	}
	// r6 = ctx->skb (a verifier-trusted BTF pointer).
	emit(0x79, 6, 1, layout.contextSKB, 0)
	emit(0x61, 7, 6, layout.skbMark, 0)
	// JMP32 compares the unsigned mark without sign extending bit 31.
	jump(0x16, 7, int32(mark))
	mov(1, 6)
	imm(2, 0)
	mov(3, 10)
	add(3, -16)
	emit(0x85, 0, unix.BPF_PSEUDO_KFUNC_CALL, 0, layout.fromSKB)
	jump(0x55, 0, 0)
	// Read fixed IPv4 header; dynptr_read handles non-linear skbs too.
	read(0, 20)
	emit(0x71, 7, 10, -96, 0)
	mov(8, 7)
	emit(0x57, 8, 0, 0, 0xf0)
	jump(0x55, 8, 0x40)
	emit(0x57, 7, 0, 0, 15)
	jump(0xa5, 7, 5)
	emit(0x67, 7, 0, 0, 2) // r7=IHL bytes
	emit(0x71, 8, 10, -87, 0)
	jump(0x55, 8, unix.IPPROTO_TCP)
	// Pass non-initial IPv4 fragments. A kernel-generated RST fits its first fragment.
	emit(0x69, 8, 10, -90, 0)
	var fragmentMask [2]byte
	binary.BigEndian.PutUint16(fragmentMask[:], 0x1fff)
	emit(0x57, 8, 0, 0, int32(binary.NativeEndian.Uint16(fragmentMask[:])))
	jump(0x55, 8, 0)
	local, remote := t.local.Addr().As4(), t.remote.Addr().As4()
	emit(0x61, 8, 10, -84, 0)
	jump(0x56, 8, int32(binary.NativeEndian.Uint32(local[:])))
	emit(0x61, 8, 10, -80, 0)
	jump(0x56, 8, int32(binary.NativeEndian.Uint32(remote[:])))
	read(7, 20)
	var ports [4]byte
	binary.BigEndian.PutUint16(ports[:], t.local.Port())
	binary.BigEndian.PutUint16(ports[2:], t.remote.Port())
	emit(0x61, 8, 10, -96, 0)
	jump(0x56, 8, int32(binary.NativeEndian.Uint32(ports[:])))
	emit(0x71, 8, 10, -83, 0)
	emit(0x57, 8, 0, 0, 4)
	jump(0x15, 8, 0)
	imm(0, nfDrop)
	emit(0x95, 0, 0, 0, 0)
	accept := len(p)
	imm(0, nfAccept)
	emit(0x95, 0, 0, 0, 0)
	for _, i := range acceptJumps {
		p[i].off = int16(accept - i - 1)
	}
	b := make([]byte, len(p)*8)
	var endian [2]byte
	binary.NativeEndian.PutUint16(endian[:], 1)
	for i, ins := range p {
		o := i * 8
		b[o] = ins.code
		if endian[0] == 1 {
			b[o+1] = ins.dst | ins.src<<4
		} else {
			b[o+1] = ins.dst<<4 | ins.src
		}
		binary.NativeEndian.PutUint16(b[o+2:], uint16(ins.off))
		binary.NativeEndian.PutUint32(b[o+4:], uint32(ins.imm))
	}
	return b
}
