# natnet

Small TCP NAT mapping helper.

`natnet` opens TCP connections from the same local address with
`SO_REUSEADDR`/`SO_REUSEPORT`, probes the public address with STUN over TCP,
and keeps the mapping warm with a plain HTTP HEAD loop.

## API

```go
r, err := natnet.Start(ctx, natnet.Config{
	LocalAddr: &net.TCPAddr{Port: 26656},
	Syncer: natnet.SyncFunc(func(ctx context.Context, addr natnet.Addr) error {
		// publish addr to DNS, CDN origin settings, etc.
		return nil
	}),
})
if err != nil {
	return err
}
defer r.Close()
```

`Start` owns two goroutines: one STUN probe loop and one keepalive loop.
`Close` cancels both loops and waits for them. `Wait` returns the first
non-cancel error recorded by either loop.

Public addresses are represented as `netip.AddrPort`. The STUN client uses
fixed stack buffers for binding requests and responses; keepalive requests use
a fixed request buffer and one read buffer per connection.

Use `natnet.Syncers{cf, fy}` to publish the same address to multiple targets.

For an unmodified application that already owns its port, use
[`natraw`](../natraw/README.md) and set `Config.DialContext` to its dialer.
Custom dialers own source selection and TCP socket options. `OnError` optionally
reports retryable probe/keepalive failures and may be called concurrently.
Cancellation closes active connections so blocked I/O does not delay shutdown.

`Config` is copied by value at `Start`. Slice fields are not copied; do not
mutate them while the runner is active.
