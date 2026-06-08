package natnet

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestSyncersStopsOnError(t *testing.T) {
	addr := netip.MustParseAddrPort("203.0.113.9:26656")
	errWant := errors.New("stop")
	var calls int
	s := Syncers{
		SyncFunc(func(ctx context.Context, got Addr) error {
			calls++
			if got != addr {
				t.Fatalf("got %s; want %s", got, addr)
			}
			return errWant
		}),
		SyncFunc(func(ctx context.Context, got Addr) error {
			calls++
			return nil
		}),
	}
	if err := s.Sync(context.Background(), addr); !errors.Is(err, errWant) {
		t.Fatalf("got %v; want %v", err, errWant)
	}
	if calls != 1 {
		t.Fatalf("calls=%d; want 1", calls)
	}
}
