package natnet

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func Listen(ctx context.Context, network, address string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: controlReuse,
	}
	return lc.Listen(ctx, network, address)
}

func Dial(ctx context.Context, localAddr net.Addr, network, address string) (net.Conn, error) {
	d := net.Dialer{
		LocalAddr:      localAddr,
		ControlContext: controlReuseContext,
	}
	return d.DialContext(ctx, network, address)
}

func SetReuse(conn syscall.Conn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		sockErr = setReuse(fd)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func controlReuse(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = setReuse(fd)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func controlReuseContext(ctx context.Context, network, address string, c syscall.RawConn) error {
	return controlReuse(network, address, c)
}

func dialKeepAlive(ctx context.Context, localAddr net.Addr, network, address string, keepAlive TCPKeepAlive) (net.Conn, error) {
	d := net.Dialer{
		LocalAddr: localAddr,
		ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				sockErr = setReuse(fd)
				if sockErr == nil {
					sockErr = setTCPKeepAlive(fd, keepAlive)
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, network, address)
}

func setReuse(fd uintptr) error {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
}

func setTCPKeepAlive(fd uintptr, keepAlive TCPKeepAlive) error {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1); err != nil {
		return err
	}
	if keepAlive.Idle > 0 {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, seconds(keepAlive.Idle)); err != nil {
			return err
		}
	}
	if keepAlive.Interval > 0 {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, seconds(keepAlive.Interval)); err != nil {
			return err
		}
	}
	if keepAlive.Count > 0 {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPCNT, keepAlive.Count)
	}
	return nil
}

func seconds(d time.Duration) int {
	n := int(d / time.Second)
	if n == 0 {
		return 1
	}
	return n
}
