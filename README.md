# decoyhttp

Defensive vulnerability-emulation middleware for Go `net/http` and `chi`.

One middleware instance has one configured vulnerability and one matching
server persona. The emulators are:

- `CVE-2026-142748` — IIS/ASP.NET Framework pre-authentication RCE detection
  surface.
- `EXPOSURE-GIT-CONFIG` — exposed `.git/config` honeytoken with a canary
  credential.
- `EXPOSURE-ENV-FILE` — exposed `.env` honeytoken with canary secrets.

The middleware returns synthetic responses, records hits, and never executes
attacker input, reads files, or makes outbound requests. Hits can be classified
and delivered to an operator webhook through a bounded asynchronous queue.

## Install

```sh
go get github.com/m7medVision/decoyhttp
```

The standalone decoy server ships as a signed binary and container image with
each `vX.Y.Z` tag:

```sh
docker run --rm -p 8080:8080 ghcr.io/m7medvision/decoyhttp:v0.1.2
```

## Configuration

```go
middleware, err := catalog.Middleware(catalog.Config{
    Enabled:       true,
    Vulnerability: "CVE-2026-142748",
})
if err != nil {
    return err
}
```

`Enabled: false` returns an identity middleware. An enabled configuration with
an empty or unknown vulnerability ID returns an error before the server starts.
Only one vulnerability ID is accepted.

For a honeytoken profile, `Canary` sets the token embedded in the synthetic
response. When empty, a unique token is generated per middleware instance:

```go
middleware, err := catalog.Middleware(catalog.Config{
    Enabled:       true,
    Vulnerability: "EXPOSURE-GIT-CONFIG",
    Canary:        "dcy_your_unique_token",
})
```

`catalog.Resolve` returns the same configuration as a `Resolved` value with
the matching persona, standalone handler, persona error page, canary token, and
wrapped middleware. The standalone server uses it so the wire-level persona,
HTTP pages, and emulator always agree.

## `net/http`

```go
handler := middleware(realAppHandler)
```

## `chi`

```go
router := chi.NewRouter()
router.Use(middleware)
router.Get("/health", healthHandler)
```

The middleware signature is standard `func(http.Handler) http.Handler`, so no
chi adapter is required.

## Emulators

### `CVE-2026-142748`

```text
emulators/CVE-2026-142748/
```

The emulator recognizes the NemesIIS request signature, extracts a bounded
alphanumeric scanner marker, and returns:

- `200`
- `X-Marker: <marker>`
- a synthetic `NEMESIIS-RCE:` body

It never compiles or executes the injected payload.

### Honeytoken exposures

```text
emulators/EXPOSURE-GIT-CONFIG/
emulators/EXPOSURE-ENV-FILE/
```

These emulators answer common exposure probes with plausible, synthetic files:

- `GET`/`HEAD /.git/config` returns a Git config whose remote URL embeds the
  canary credential.
- `GET`/`HEAD /.env`, `/.env.local`, `/.env.production`, `/.env.prod`, and
  `/.env.staging` return an environment file with canary values in credential
  fields.

Each profile uses the `personas/nginx` identity. Every hit carries the served
token in `Hit.Canary`, so the operator can alert when the token is presented
again. Incoming request URLs, hosts, and headers are also checked for the
active canary; a match emits a synthetic `CANARY-REPLAY` hit.

## Detection and webhooks

`decoyhttp.Hit` records the time, emulator, method, path, raw query, remote
address, client IP, user agent, referer, and canary token.

`detect.Signals` labels hits from common scanners, agents, and automation
clients (for example `agent:strix`, `agent:artex`, `scanner:nuclei`,
`scanner:sqlmap`, `client:headless-browser`), as well as
`honeytoken:issued` and `canary:replay`.

`webhook.Notifier` is a bounded asynchronous `WithOnHit` adapter:

```go
notifier, err := webhook.New(webhook.Config{
    URL:    "https://alerts.internal.example/decoy",
    Secret: os.Getenv("DECOY_WEBHOOK_SECRET"),
})
if err != nil {
    return err
}
defer notifier.Shutdown(context.Background())

middleware, err := catalog.Middleware(cfg, decoyhttp.WithOnHit(notifier.Notify))
```

`Notify` never blocks on network I/O. When the queue is full, hits are dropped
and `Dropped()` is incremented. Failed deliveries are retried with bounded
backoff; `OnError` reports terminal failures. When `Secret` is set, requests
carry `X-Decoy-Timestamp` and `X-Decoy-Signature: sha256=<hex HMAC-SHA256 of
"<timestamp>.<body>">`.

Webhook payloads are JSON with `event` (`decoy.hit` or `canary.replay`),
emulator metadata, request correlation fields, `canary_token`, and `signals`.

## Standalone server

```sh
go run ./cmd/decoyhttp \
  -addr 127.0.0.1:8080 \
  -vulnerability EXPOSURE-GIT-CONFIG \
  -canary dcy_demo_token_1234 \
  -webhook-url https://alerts.internal.example/decoy \
  -webhook-secret "$DECOY_WEBHOOK_SECRET"
```

Flags:

- `-addr` — listen address (default `:8080`).
- `-enabled` — enable the decoy (default `true`).
- `-vulnerability` — one ID from `catalog.IDs()` (default `CVE-2026-142748`).
- `-canary` — honeytoken token; generated per start and logged when unset.
- `-webhook-url` / `-webhook-secret` — asynchronous hit delivery endpoint and
  optional HMAC secret.

The standalone listener also uses `internal/wirefront` so Go's pre-middleware
parse errors and `OPTIONS *` replies carry the selected persona and error page
instead of a Go fingerprint.

## Run the example

```sh
go run ./examples/CVE-2026-142748 -addr :8080
```

Verify it with the official Nuclei template against the local server:

```sh
nuclei -u http://127.0.0.1:8080 -t /path/to/CVE-2026-142748.yaml
```

Do not expose the example to the public internet. In a deployment, isolate the
origin and alert on `WithOnHit`.

## Project layout

```text
decoyhttp/                       core contract, engine, response boundary
emulators/CVE-2026-142748/       NemesIIS vulnerability emulator
emulators/EXPOSURE-GIT-CONFIG/   exposed Git config honeytoken
emulators/EXPOSURE-ENV-FILE/     exposed .env honeytoken
personas/iis/                    IIS/ASP.NET fingerprint and standalone pages
personas/nginx/                  nginx fingerprint and standalone pages
catalog/                         vulnerability ID to profile resolution
detect/                          hit classification and canary replay watcher
webhook/                         bounded asynchronous hit delivery adapter
cmd/decoyhttp/                   standalone decoy server, the released binary
internal/wirefront/              persona rewrite for pre-middleware HTTP replies
internal/testutil/rawhttp/       raw HTTP test helpers
examples/CVE-2026-142748/        standalone verification server
testdata/nuclei/                 verification template run by CI
architecture_test.go             dependency rule and safety invariants as a test
```

The canonical vulnerability ID is used in the directory, configuration,
catalog, metadata, and hit events. The Go package name is `cve2026142748`
because Go package identifiers cannot contain hyphens; exposure emulators use
`exposuregitconfig` and `exposureenvfile`.
