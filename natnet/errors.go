package natnet

import "errors"

var (
	errLocalAddrNotIPv4     = errors.New("local address is not IPv4")
	errNoSTUNMappedAddress  = errors.New("stun mapped address not found")
	errSTUNMessageTooShort  = errors.New("stun message too short")
	errSTUNBadMagicCookie   = errors.New("bad stun magic cookie")
	errSTUNBadTransactionID = errors.New("bad stun transaction id")
	errSTUNBadType          = errors.New("bad stun message type")
	errSTUNBadLength        = errors.New("bad stun message length")
	errSTUNBadAddress       = errors.New("bad stun address attribute")
	errHTTPRequestTooLarge  = errors.New("http keepalive request is too large")
)
