# natpunch

TCP NAT hole punching helpers.

- `natnet`: TCP socket reuse, STUN probing, and keepalive.
- [`natraw`](natraw/README.md): Linux raw TCP probes for unmodified applications,
  without sharing their socket or proxying business traffic.
- [`natweb`](natweb/README.md): a small HTTP task manager with optional JSON persistence.
- `nathttp`: HTTP/TLS listeners backed by `natnet`.
- `natcf`: Cloudflare DNS and Origin Rule syncer.
- `natfy`: Fastly backend syncer.
