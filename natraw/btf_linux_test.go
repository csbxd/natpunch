//go:build linux

package natraw

import (
	"encoding/binary"
	"os"
	"testing"
)

func btfFixture(order binary.ByteOrder) []byte {
	str := []byte{0}
	name := func(s string) uint32 {
		o := uint32(len(str))
		str = append(str, []byte(s)...)
		str = append(str, 0)
		return o
	}
	var types []byte
	words := func(values ...uint32) {
		for _, v := range values {
			b := make([]byte, 4)
			order.PutUint32(b, v)
			types = append(types, b...)
		}
	}
	words(name("u32"), 1<<24, 4, 32)                           // ID 1
	words(0, 5<<24|1, 4, name("mark"), 1, 0)                   // ID 2: anonymous union
	words(name("sk_buff"), 4<<24|1, 32, 0, 2, 128)             // ID 3: mark at 16 bytes
	words(0, 2<<24, 3)                                         // ID 4: pointer
	words(name("bpf_nf_ctx"), 4<<24|1, 16, name("skb"), 4, 64) // ID 5
	words(0, 13<<24, 1)                                        // ID 6: function prototype
	words(name("bpf_dynptr_from_skb"), 12<<24, 6)              // ID 7
	b := make([]byte, 24)
	order.PutUint16(b, 0xeb9f)
	b[2] = 1
	order.PutUint32(b[4:], 24)
	order.PutUint32(b[12:], uint32(len(types)))
	order.PutUint32(b[16:], uint32(len(types)))
	order.PutUint32(b[20:], uint32(len(str)))
	return append(append(b, types...), str...)
}

func TestBTFLayout(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		b := btfFixture(order)
		layout, err := parseBPFLayout(b)
		if err != nil {
			t.Fatal(err)
		}
		if layout != (bpfLayout{contextSKB: 8, skbMark: 16, fromSKB: 7}) {
			t.Fatal(layout)
		}
		for n := 0; n < len(b); n++ {
			if _, err := parseBPFLayout(b[:n]); err == nil {
				t.Fatalf("accepted truncation %d", n)
			}
		}
		for _, mutate := range []func([]byte){
			func(b []byte) { b[0] = 0 }, func(b []byte) { b[2] = 2 }, func(b []byte) { order.PutUint32(b[8:], 0xffffffff) },
			func(b []byte) { order.PutUint32(b[12:], 0xffffffff) }, func(b []byte) { order.PutUint32(b[16:], 0xffffffff) },
			func(b []byte) { order.PutUint32(b[20:], 0xffffffff) }, func(b []byte) { order.PutUint32(b[24:], 0xffffffff) },
		} {
			copy := append([]byte(nil), b...)
			mutate(copy)
			if _, err := parseBPFLayout(copy); err == nil {
				t.Fatal("accepted malformed BTF")
			}
		}
	}
}

func TestRunningKernelBTF(t *testing.T) {
	requireIntegration(t)
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		t.Skip("kernel BTF not mounted")
	}
	layout, err := runningBPFLayout()
	if err != nil {
		t.Fatal(err)
	}
	if layout.contextSKB < 0 || layout.skbMark < 0 || layout.fromSKB <= 0 {
		t.Fatal(layout)
	}
	t.Logf("ctx.skb=%d sk_buff.mark=%d kfunc=%d", layout.contextSKB, layout.skbMark, layout.fromSKB)
}

func FuzzBTFLayout(f *testing.F) {
	f.Add(btfFixture(binary.LittleEndian))
	f.Add(btfFixture(binary.BigEndian))
	f.Fuzz(func(t *testing.T, b []byte) { parseBPFLayout(b) })
}
