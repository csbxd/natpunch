package natnet

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	stunBindingRequest  = 0x0001
	stunBindingResponse = 0x0101

	stunMappedAddress    = 0x0001
	stunXORMappedAddress = 0x0020

	stunIPv4 = 0x01
	stunIPv6 = 0x02

	stunHeaderSize = 20
	stunTxIDSize   = 12
	stunMaxMessage = 1500
	stunCookie     = 0x2112a442
)

type STUNClient struct {
	conn net.Conn
}

func NewSTUNClient(conn net.Conn) STUNClient {
	return STUNClient{conn: conn}
}

func (c STUNClient) BindingRequest(timeout time.Duration) (Addr, error) {
	var req [stunHeaderSize]byte
	var txid [stunTxIDSize]byte

	fillTxID(txid[:])
	binary.BigEndian.PutUint16(req[0:2], stunBindingRequest)
	binary.BigEndian.PutUint32(req[4:8], stunCookie)
	copy(req[8:], txid[:])

	deadline := time.Now().Add(timeout)
	if err := c.conn.SetDeadline(deadline); err != nil {
		return Addr{}, err
	}
	if err := writeAll(c.conn, req[:]); err != nil {
		return Addr{}, err
	}

	var hdr [stunHeaderSize]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return Addr{}, err
	}
	if binary.BigEndian.Uint16(hdr[0:2]) != stunBindingResponse {
		return Addr{}, errSTUNBadType
	}
	if binary.BigEndian.Uint32(hdr[4:8]) != stunCookie {
		return Addr{}, errSTUNBadMagicCookie
	}
	if !byteEq(hdr[8:20], txid[:]) {
		return Addr{}, errSTUNBadTransactionID
	}

	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if n > stunMaxMessage-stunHeaderSize {
		return Addr{}, errSTUNBadLength
	}
	var body [stunMaxMessage - stunHeaderSize]byte
	if _, err := io.ReadFull(c.conn, body[:n]); err != nil {
		return Addr{}, err
	}
	return parseMappedAddress(body[:n], txid)
}

func fillTxID(dst []byte) {
	if _, err := rand.Read(dst); err == nil {
		return
	}
	x := uint64(time.Now().UnixNano())
	for i := range dst {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		dst[i] = byte(x)
	}
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func parseMappedAddress(body []byte, txid [stunTxIDSize]byte) (Addr, error) {
	var mapped Addr
	for len(body) >= 4 {
		typ := binary.BigEndian.Uint16(body[0:2])
		n := int(binary.BigEndian.Uint16(body[2:4]))
		body = body[4:]
		if n > len(body) {
			return Addr{}, errSTUNBadLength
		}
		if align4(n) > len(body) {
			return Addr{}, errSTUNBadLength
		}
		if typ == stunXORMappedAddress || typ == stunMappedAddress {
			addr, err := parseAddressAttr(body[:n], txid, typ == stunXORMappedAddress)
			if err != nil {
				return Addr{}, err
			}
			if typ == stunXORMappedAddress {
				return addr, nil
			}
			mapped = addr
		}
		body = body[align4(n):]
	}
	if mapped.IsValid() {
		return mapped, nil
	}
	return Addr{}, errNoSTUNMappedAddress
}

func parseAddressAttr(b []byte, txid [stunTxIDSize]byte, xor bool) (Addr, error) {
	if len(b) < 4 || b[0] != 0 {
		return Addr{}, errSTUNBadAddress
	}
	port := binary.BigEndian.Uint16(b[2:4])
	if xor {
		port ^= uint16(stunCookie >> 16)
	}
	switch b[1] {
	case stunIPv4:
		if len(b) < 8 {
			return Addr{}, errSTUNBadAddress
		}
		var ip [4]byte
		copy(ip[:], b[4:8])
		if xor {
			ip[0] ^= byte((stunCookie >> 24) & 0xff)
			ip[1] ^= byte((stunCookie >> 16) & 0xff)
			ip[2] ^= byte((stunCookie >> 8) & 0xff)
			ip[3] ^= byte(stunCookie & 0xff)
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
	case stunIPv6:
		if len(b) < 20 {
			return Addr{}, errSTUNBadAddress
		}
		var ip [16]byte
		copy(ip[:], b[4:20])
		if xor {
			ip[0] ^= byte((stunCookie >> 24) & 0xff)
			ip[1] ^= byte((stunCookie >> 16) & 0xff)
			ip[2] ^= byte((stunCookie >> 8) & 0xff)
			ip[3] ^= byte(stunCookie & 0xff)
			for i := 0; i < stunTxIDSize; i++ {
				ip[i+4] ^= txid[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port), nil
	default:
		return Addr{}, errSTUNBadAddress
	}
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func byteEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
