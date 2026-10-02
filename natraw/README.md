# natraw

Linux IPv4 TCP NAT probes for an unmodified application. The application can
already own its port, with `SO_REUSEADDR` and `SO_REUSEPORT` disabled, or start
after the probes. Business connections go directly to its normal kernel TCP
listener. There is no proxy, tunnel, packet forwarding, or local NAT rule.

`natraw` uses a raw IPv4 socket to send TCP packets with the application's source
IP and port. A filtered packet socket receives only probe traffic. gVisor's
netstack implements TCP handshakes, sequencing, checksums, flow control,
retransmissions and reassembly; it does not handle the application's traffic.
The pinned gVisor Go-module revision supports this module's Go 1.25 baseline.

## Requirements

Requires a 64-bit Linux kernel with `BPF_NETFILTER` (Linux 6.4+), readable kernel
BTF at `/sys/kernel/btf/vmlinux`, procfs, and `CAP_NET_RAW`, `CAP_NET_ADMIN`,
`CAP_BPF` and `CAP_PERFMON` for this implementation.
The relevant kernel options are `CONFIG_BPF_SYSCALL`, `CONFIG_NETFILTER_BPF_LINK`
and `CONFIG_DEBUG_INFO_BTF`.

The RST filter directly reads `skb->mark`. The upstream verifier requires
`CAP_PERFMON` (or the broader `CAP_SYS_ADMIN`) for this kernel-structure access;
checking only the permissions for the Netfilter program type misses this
requirement. See [the verifier check](https://github.com/torvalds/linux/blob/v6.18/kernel/bpf/verifier.c#L6715-L6732).
Successful tests with unrestricted root do not establish a minimum capability
set. A service's effective capabilities still matter when it runs as UID 0.

The package uses `bpf()` directly. It needs no `iptables`, `nft`, `tc`, `bpftool`,
clang, libbpf or libnftnl, and does not depend on the kernel's `nf_tables` module.
Netfilter core and BPF remain required.

## Usage

```go
d, err := natraw.NewDialer(&net.TCPAddr{Port: 26656})
if err != nil {
    return err
}
defer d.Close()

r, err := natnet.Start(ctx, natnet.Config{
    DialContext: d.DialContext,
    Syncer: publisher, // Existing natcf/natfy clients also work here.
    OnError: func(err error) { log.Print(err) },
})
if err != nil {
    return err
}
defer r.Close() // Stop the runner before closing its dialer.
```

The public API consists of `NewDialer`, `Dialer.DialContext` and `Dialer.Close`.
`NewDialer` validates and copies the source-address configuration without
opening sockets or loading BPF. `DialContext` creates the actual resources and
reports permission, kernel-support and connection errors. With `natnet.Start`,
retryable dial failures are reported through `OnError`.

An unspecified source IP uses the kernel's route-based address selection. The
application must listen on the selected IPv4 address/port, or an IPv4-capable
wildcard. The public port is selected by the upstream NAT and may differ from
the configured source port.

The dialer selects the source address and port. `natnet.Config.LocalAddr` and
`TCPKeepAlive` do not configure a custom `DialContext`; raw mode uses the runner's
STUN/HTTP traffic for keepalive. A successful dial survives cancellation of its
dial context. Closing the connection or dialer interrupts its I/O and releases
its resources. Probe closure aborts that userspace TCP connection with RST;
connections are not handed over to the business application.

## BPF link ownership

Linux does not know about userspace TCP connections. Even if a business listener
exists, probe replies can make the kernel send RST. Before sending the first
SYN, the dialer loads a small `BPF_PROG_TYPE_NETFILTER` program and attaches an
unpinned `bpf_link` at IPv4 LOCAL_OUT, before raw/conntrack processing. It matches
exactly the local IP/port, remote IP/port, and RST flag. Its own marked raw packets
are exempt, so a probe can still close/reset correctly. Business tuples pass
through unchanged. Parallel probes receive distinct hook priorities as required
by the kernel.

The eBPF instructions are assembled in Go. Member offsets and the
`bpf_dynptr_from_skb` function ID are resolved from the running kernel's BTF.
Bounded dynptr reads handle both linear and non-linear packet buffers. No BPF
compiler is needed at build time or deployment time.

An abstract Unix socket lock reserves each probe four-tuple within its network
namespace. Duplicate probes and existing kernel TCP connections (including
TIME_WAIT and IPv4-mapped IPv6 connections) are rejected. The application must
not later create a connection with that exact probe four-tuple; listening and
connections to other remote endpoints are independent.

Each probe connection directly owns one unpinned BPF link. The program's
loading descriptor is closed immediately after attachment; the link keeps the
program alive. After the probe's final marked reset is sent, connection `Close`
closes the link and releases its tuple lock. Failed dials use the same teardown
path. `Dialer.Close` cancels pending dials and closes its remaining connections.

The kernel also releases link descriptors on process exit, including SIGKILL.
There is no pinned state or
global recovery operation. Existing firewall rules are never edited. The raw
sender uses a random nonzero packet mark; existing policy routing that matches
marks can affect its route.

## Limits

- IPv4 TCP only. No UDP hole punching or IPv6 probe transport. An IPv6-only
  business listener cannot accept the resulting IPv4 mapping.
- Root access on the endpoint does not change upstream NAT behavior. A STUN
  result proves the observed mapping; external reachability still depends on
  mapping/filtering policy, firewalls and every NAT in the path. Validate from
  an independent Internet client. Hairpin success alone is not that validation.
- The business listener's normal address/interface restrictions and TIME_WAIT
  rules still apply. Raw probes do not reserve the kernel's TCP port, or let an
  unmodified business program bypass its own `bind()` conflicts.
- Only probe packets use packet capture; they arrive before host INPUT filtering.
  Business traffic continues through the host's normal firewall and TCP stack.
- The sender uses the kernel's route MTU (capped at 1500). This adapter currently
  captures TCP, not ICMP path-MTU updates; paths whose usable MTU is smaller than
  the route MTU can stall large probe responses. STUN and HEAD requests are small,
  but this dialer is not intended as a general-purpose replacement TCP transport.
