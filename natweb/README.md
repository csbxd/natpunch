# natweb

Simple Linux HTTP management for raw IPv4 TCP NAT probes. Uses the Go standard
library and an embedded page; no database, frontend build, or extra Go module.
Runtime requirements are the same as [natraw](../natraw/README.md).

## Run

```sh
CGO_ENABLED=0 go build -o natpunch-web ./cmd/natpunch-web
sudo ./natpunch-web
```

Open `http://127.0.0.1:8080`. Enter an optional name, optional local IPv4 address,
and the business application's TCP port. Creating a task starts probing.
Leave the IP empty to let the route select it. The business application runs
normally and keeps its own listener.

The page supports start, stop, retry, delete and copying the last public
mapping. A successful STUN result indicates an observed mapping; verify actual
reachability from an external client. Reported probe/keepalive failures stop
the task and show the error; use Retry after correcting the cause.

There are two flags:

| Flag | Default | Purpose |
| --- | --- | --- |
| `-listen` | `127.0.0.1:8080` | Management HTTP address |
| `-file` | empty | Optional JSON task file |

Without `-file`, task configurations exist only in memory and disappear on
exit. For persistence, choose a file in an existing directory:

```sh
sudo ./natpunch-web -file ./tasks.json
```

The file is created on the first configuration change. It contains only task
IDs, names, source addresses and enabled flags. Each successful change is saved
atomically. A failed save leaves the configuration and active tasks unchanged.
Restarting restores enabled tasks; stopped tasks stay stopped. Public mappings,
timestamps and errors are rediscovered. Shutting down releases probes without
disabling saved tasks.

The management service has no login and defaults to loopback. Remote access can
use an SSH tunnel; an explicit `-listen` address should be on a trusted network.

## Embed

```go
manager, err := natweb.New("") // Or a JSON file path.
if err != nil {
    return err
}
defer manager.Close()

server := &http.Server{Addr: "127.0.0.1:8080", Handler: manager.Handler()}
return server.ListenAndServe()
```

The JSON API uses `GET /api/tasks`, `POST /api/tasks` with `{"name":"node",
"local":"0.0.0.0:26656"}`, `POST /api/tasks/{id}/start`,
`POST /api/tasks/{id}/stop`, and `DELETE /api/tasks/{id}`. Mutations require
`Content-Type: application/json`; cross-origin browser mutations are rejected.
