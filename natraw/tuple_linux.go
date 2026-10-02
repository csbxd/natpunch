//go:build linux

package natraw

import (
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

type tuple struct{ local, remote netip.AddrPort }

func (t tuple) name() string { return "natraw:" + t.local.String() + "-" + t.remote.String() }

// An abstract Unix socket reserves the probe tuple across processes in this
// network namespace without binding a TCP port. Closing its FD releases it,
// including when the process is killed.
func (t tuple) lock() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: "@" + t.name()}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("raw probe tuple %s is already in use: %w", t.name(), err)
	}
	return os.NewFile(uintptr(fd), t.name()), nil
}
