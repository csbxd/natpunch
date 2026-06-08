package natnet

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseXORMappedAddressIPv4(t *testing.T) {
	var txid [stunTxIDSize]byte
	for i := range txid {
		txid[i] = byte(i + 1)
	}

	want := netip.MustParseAddrPort("127.0.0.1:8080")
	body := makeXORAddressAttr(want, txid)

	got, err := parseMappedAddress(body, txid)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %s; want %s", got, want)
	}
}

func TestParseXORMappedAddressIPv6(t *testing.T) {
	var txid [stunTxIDSize]byte
	for i := range txid {
		txid[i] = byte(0xa0 + i)
	}

	want := netip.MustParseAddrPort("[2001:db8::1]:443")
	body := makeXORAddressAttr(want, txid)

	got, err := parseMappedAddress(body, txid)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %s; want %s", got, want)
	}
}

func TestMappedAddressFallback(t *testing.T) {
	want := netip.MustParseAddrPort("192.0.2.1:12345")
	ip := want.Addr().As4()

	var body [12]byte
	binary.BigEndian.PutUint16(body[0:2], stunMappedAddress)
	binary.BigEndian.PutUint16(body[2:4], 8)
	body[5] = stunIPv4
	binary.BigEndian.PutUint16(body[6:8], want.Port())
	copy(body[8:12], ip[:])

	got, err := parseMappedAddress(body[:], [stunTxIDSize]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %s; want %s", got, want)
	}
}

func TestParseXORMappedAddressIPv4NoAlloc(t *testing.T) {
	var txid [stunTxIDSize]byte
	for i := range txid {
		txid[i] = byte(i + 1)
	}
	body := makeXORAddressAttr(netip.MustParseAddrPort("127.0.0.1:8080"), txid)

	allocs := testing.AllocsPerRun(1000, func() {
		addr, err := parseMappedAddress(body, txid)
		if err != nil {
			t.Fatal(err)
		}
		if addr.Port() != 8080 {
			t.Fatal(addr)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocs=%v; want 0", allocs)
	}
}

func TestByteEq(t *testing.T) {
	if !byteEq([]byte("abc"), []byte("abc")) {
		t.Fatal("equal slices reported different")
	}
	if byteEq([]byte("abc"), []byte("abd")) {
		t.Fatal("different slices reported equal")
	}
}

func makeXORAddressAttr(addr Addr, txid [stunTxIDSize]byte) []byte {
	if addr.Addr().Is4() {
		var body [12]byte
		ip := addr.Addr().As4()
		binary.BigEndian.PutUint16(body[0:2], stunXORMappedAddress)
		binary.BigEndian.PutUint16(body[2:4], 8)
		body[5] = stunIPv4
		binary.BigEndian.PutUint16(body[6:8], addr.Port()^uint16(stunCookie>>16))
		body[8] = ip[0] ^ byte((stunCookie>>24)&0xff)
		body[9] = ip[1] ^ byte((stunCookie>>16)&0xff)
		body[10] = ip[2] ^ byte((stunCookie>>8)&0xff)
		body[11] = ip[3] ^ byte(stunCookie&0xff)
		return body[:]
	}

	var body [24]byte
	ip := addr.Addr().As16()
	binary.BigEndian.PutUint16(body[0:2], stunXORMappedAddress)
	binary.BigEndian.PutUint16(body[2:4], 20)
	body[5] = stunIPv6
	binary.BigEndian.PutUint16(body[6:8], addr.Port()^uint16(stunCookie>>16))
	body[8] = ip[0] ^ byte((stunCookie>>24)&0xff)
	body[9] = ip[1] ^ byte((stunCookie>>16)&0xff)
	body[10] = ip[2] ^ byte((stunCookie>>8)&0xff)
	body[11] = ip[3] ^ byte(stunCookie&0xff)
	for i := 0; i < stunTxIDSize; i++ {
		body[i+12] = ip[i+4] ^ txid[i]
	}
	return body[:]
}
