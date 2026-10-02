//go:build linux

package natraw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
)

// Only the two member offsets and one kfunc ID used by our program are resolved.
// Reading the running kernel's BTF avoids hardcoding sk_buff layout or requiring
// clang, libbpf, an ELF loader, or a BPF Go dependency.
type bpfLayout struct {
	contextSKB, skbMark int16
	fromSKB             int32
}

var runningBPFLayout = sync.OnceValues(func() (bpfLayout, error) {
	b, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		return bpfLayout{}, fmt.Errorf("read kernel BTF: %w", err)
	}
	return parseBPFLayout(b)
})

type btfType struct {
	name, info, size uint32
	extra            []byte
}
type btfData struct {
	order   binary.ByteOrder
	strings []byte
	types   []btfType // type ID zero is void
}

func parseBTF(b []byte) (*btfData, error) {
	if len(b) < 24 {
		return nil, errors.New("short BTF header")
	}
	var order binary.ByteOrder
	switch {
	case binary.LittleEndian.Uint16(b) == 0xeb9f:
		order = binary.LittleEndian
	case binary.BigEndian.Uint16(b) == 0xeb9f:
		order = binary.BigEndian
	default:
		return nil, errors.New("invalid BTF magic")
	}
	if b[2] != 1 || b[3] != 0 {
		return nil, errors.New("unsupported BTF version/flags")
	}
	hlen := uint64(order.Uint32(b[4:]))
	section := func(off, size uint32) ([]byte, error) {
		start, end := hlen+uint64(off), hlen+uint64(off)+uint64(size)
		if hlen < 24 || start > uint64(len(b)) || end > uint64(len(b)) {
			return nil, errors.New("BTF section outside file")
		}
		return b[start:end], nil
	}
	types, err := section(order.Uint32(b[8:]), order.Uint32(b[12:]))
	if err != nil {
		return nil, err
	}
	str, err := section(order.Uint32(b[16:]), order.Uint32(b[20:]))
	if err != nil {
		return nil, err
	}
	if len(str) == 0 || str[0] != 0 {
		return nil, errors.New("invalid BTF string table")
	}
	d := &btfData{order: order, strings: str, types: []btfType{{}}}
	for len(types) > 0 {
		if len(types) < 12 {
			return nil, errors.New("truncated BTF type")
		}
		t := btfType{name: order.Uint32(types), info: order.Uint32(types[4:]), size: order.Uint32(types[8:])}
		kind, count := t.info>>24&31, int(t.info&0xffff)
		length := 0
		switch kind {
		case 1, 14, 17:
			length = 4
		case 3:
			length = 12
		case 4, 5, 15, 19:
			length = 12 * count
		case 6, 13:
			length = 8 * count
		case 2, 7, 8, 9, 10, 11, 12, 16, 18:
		default:
			return nil, fmt.Errorf("unsupported BTF kind %d", kind)
		}
		if length > len(types)-12 {
			return nil, errors.New("truncated BTF type data")
		}
		t.extra = types[12 : 12+length]
		if _, err := d.name(t.name); err != nil {
			return nil, err
		}
		d.types = append(d.types, t)
		types = types[12+length:]
	}
	return d, nil
}

func (d *btfData) name(offset uint32) (string, error) {
	if uint64(offset) >= uint64(len(d.strings)) {
		return "", errors.New("BTF name outside string table")
	}
	s := d.strings[offset:]
	n := bytes.IndexByte(s, 0)
	if n < 0 {
		return "", errors.New("unterminated BTF name")
	}
	return string(s[:n]), nil
}

func (d *btfData) find(kind uint32, name string) (uint32, error) {
	for id, t := range d.types {
		if t.info>>24&31 != kind {
			continue
		}
		n, err := d.name(t.name)
		if err != nil {
			return 0, err
		}
		if n == name {
			return uint32(id), nil
		}
	}
	return 0, fmt.Errorf("kernel BTF lacks %s", name)
}

func (d *btfData) field(id uint32, name string, depth int) (uint32, bool, error) {
	if id == 0 || uint64(id) >= uint64(len(d.types)) || depth > 32 {
		return 0, false, errors.New("invalid or recursive BTF member type")
	}
	t := d.types[id]
	kind := t.info >> 24 & 31
	if kind == 8 || kind == 9 || kind == 10 || kind == 11 || kind == 18 {
		return d.field(t.size, name, depth+1)
	}
	if kind != 4 && kind != 5 {
		return 0, false, nil
	}
	for p := t.extra; len(p) > 0; p = p[12:] {
		n, err := d.name(d.order.Uint32(p))
		if err != nil {
			return 0, false, err
		}
		typeID, offset := d.order.Uint32(p[4:]), d.order.Uint32(p[8:])
		bitfield := uint32(0)
		if t.info>>31 != 0 {
			bitfield = offset >> 24
			offset &= 0xffffff
		}
		if n == name {
			if bitfield != 0 || offset%8 != 0 {
				return 0, false, fmt.Errorf("BTF field %s is not byte-aligned", name)
			}
			return offset / 8, true, nil
		}
		if n == "" {
			member, found, err := d.field(typeID, name, depth+1)
			if err != nil {
				return 0, false, err
			}
			if found {
				if offset%8 != 0 {
					return 0, false, errors.New("unaligned anonymous BTF member")
				}
				if uint64(offset/8)+uint64(member) > 0xffffffff {
					return 0, false, errors.New("BTF member offset overflow")
				}
				return offset/8 + member, true, nil
			}
		}
	}
	return 0, false, nil
}

func parseBPFLayout(b []byte) (bpfLayout, error) {
	d, err := parseBTF(b)
	if err != nil {
		return bpfLayout{}, err
	}
	getOffset := func(structure, field string, width uint32) (int16, error) {
		id, err := d.find(4, structure)
		if err != nil {
			return 0, err
		}
		offset, found, err := d.field(id, field, 0)
		if err != nil {
			return 0, err
		}
		if !found || offset > 32767 || uint64(offset)+uint64(width) > uint64(d.types[id].size) {
			return 0, fmt.Errorf("kernel BTF lacks usable %s.%s", structure, field)
		}
		return int16(offset), nil
	}
	var result bpfLayout
	result.contextSKB, err = getOffset("bpf_nf_ctx", "skb", 8)
	if err != nil {
		return result, err
	}
	result.skbMark, err = getOffset("sk_buff", "mark", 4)
	if err != nil {
		return result, err
	}
	id, err := d.find(12, "bpf_dynptr_from_skb")
	if err != nil {
		return result, err
	}
	if id > 0x7fffffff {
		return result, errors.New("invalid BTF kfunc ID")
	}
	result.fromSKB = int32(id)
	return result, nil
}
