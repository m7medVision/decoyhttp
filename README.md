# decoyhttp

Defensive vulnerability-emulation middleware for Go `net/http` and `chi`.

One middleware instance has one configured vulnerability and one matching
server persona. The current emulator is `CVE-2026-142748`, an IIS/ASP.NET
Framework pre-authentication RCE detection surface.

The middleware returns synthetic responses, records hits, and never executes
attacker input, reads files, or makes outbound requests.

## Install

```sh
go get github.com/m7medVision/decoyhttp
```

The standalone decoy server ships as a signed binary and container image with
each `vX.Y.Z` tag:

```sh
docker run --rm -p 8080:8080 ghcr.io/m7medvision/decoyhttp:vX.Y.Z
```

See [docs/CI.md](docs/CI.md) for the release pipeline and how to verify a
download.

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

## Current emulator

```text
emulators/CVE-2026-142748/
```

The emulator recognizes the NemesIIS request signature, extracts a bounded
alphanumeric scanner marker, and returns:

- `200`
- `X-Marker: <marker>`
- a synthetic `NEMESIIS-RCE:` body

It never compiles or executes the injected payload.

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
decoyhttp/                 core contract, engine, response boundary
emulators/CVE-2026-142748/ one vulnerability emulator
personas/iis/              IIS/ASP.NET fingerprint and standalone pages
catalog/                   vulnerability ID to profile resolution
cmd/decoyhttp/             standalone decoy server, the released binary
internal/testutil/rawhttp/ raw HTTP test helpers
examples/CVE-2026-142748/  standalone verification server
testdata/nuclei/           verification template run by CI
docs/DESIGN.md             architecture and safety invariants
docs/CI.md                 pipeline, gates, release flow
architecture_test.go       dependency rule and safety invariants as a test
```

The canonical vulnerability ID is used in the directory, configuration,
catalog, metadata, and hit events. The Go package name is `cve2026142748`
because Go package identifiers cannot contain hyphens.
