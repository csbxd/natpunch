//go:build linux

package natweb

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/csbxd/natpunch/natnet"
	"github.com/csbxd/natpunch/natraw"
)

// runRaw stops on the first reported probe or keepalive failure. The manager
// retains the task configuration so the user can retry after fixing the cause.
func runRaw(ctx context.Context, local string, publish func(string)) (retErr error) {
	if ctx.Err() != nil {
		return nil
	}
	addr, err := net.ResolveTCPAddr("tcp4", local)
	if err != nil {
		return fmt.Errorf("resolve source address: %w", err)
	}
	dialer, err := natraw.NewDialer(addr)
	if err != nil {
		return fmt.Errorf("create raw dialer: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, dialer.Close()) }()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 1)
	runner, err := natnet.Start(ctx, natnet.Config{
		Network:     "tcp4",
		DialContext: dialer.DialContext,
		Syncer: natnet.SyncFunc(func(ctx context.Context, addr natnet.Addr) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			publish(addr.String())
			return nil
		}),
		OnError: func(err error) {
			if ctx.Err() != nil {
				return
			}
			select {
			case failures <- err:
			default:
			}
			// OnError runs inside the runner. Cancel here, then wait below;
			// calling runner.Close in this callback would wait for itself.
			cancel()
		},
	})
	if err != nil {
		return fmt.Errorf("start probes: %w", err)
	}
	<-ctx.Done()
	closeErr := runner.Close()
	select {
	case err := <-failures:
		return errors.Join(err, closeErr)
	default:
		return closeErr
	}
}
