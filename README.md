# go2sleep

`go2sleep` is a proof-of-concept for the Go `net/http` HTTP/2 Trailer-map
memory amplification issue. It takes a target URL, opens one or more HTTP/2
connections, and sends 250 streams each with a `Trailer` declaration that
expands to 500 `Request.Trailer` entries. It never sends a request body, so
body-reading handlers stay blocked while the maps are retained; enough
connections can exhaust the target's memory.

Only use this against systems you own or are explicitly authorized to test.

## Affected versions

Go 1.6 and newer.

## Build

```sh
go mod tidy
go build -o go2sleep .
```

## Usage

```sh
go2sleep https://example.com/test

# More connections
go2sleep -conns 50 https://example.com/test

# Reset-queue variant (needs a slow handler that ignores RST_STREAM)
go2sleep -queue -conns 2 https://example.com/slow-endpoint
```

Flags must come before the URL:

```text
-conns N          parallel HTTP/2 connections (default 10)
-streams N        active streams per connection (1..250, default 250)
-names N          Trailer names per request (1..500, default 500)
-queued N         queued requests in -queue mode (0..1000, default 1000)
-body-headers     send content-type/content-length (default true)
-queue            use the 250-active + 1000-queued reset variant
-insecure         skip TLS certificate verification
-timeout D        dial/TLS/settings timeout (default 10s)
-delay D          wait before resetting active streams in queue mode
-verbose          extra diagnostics
```

## How it works

- 500 unique two-character trailer names, value length 1499 bytes.
- The first HEADERS inserts `trailer: aa,ab,...,tf` into the 4096-byte HPACK
  dynamic table; later HEADERS frames are 5-7 bytes of HPACK and reference it.
- `MaxHeaderValueCount=500` is exactly hit; `MaxHeaderBytes=1 MiB` is not.
- No DATA/END_STREAM is sent, so body-reading handlers block and retain the
  request.

The target's `MaxHeaderValueCount`/`MaxHeaderBytes`/`ReadTimeout` and
`HTTP2.MaxConcurrentStreams` determine how much memory a connection can pin.

## Single-connection baseline

| Mode | Server memory per connection | Traffic per connection |
| --- | --- | --- |
| Active (250 streams) | ~15-19 MiB, estimate 18 MiB | ~5.3 KB |
| Queue (250 active + 1000 queued) | ~65-78 MiB, estimate 72 MiB | ~37.5 KB |

These figures include the Go runtime, 250 handler goroutines, 500 Trailer map
entries per request, and framework overhead.

## Connection sizing

Sized at 80% of target memory using the 18 MiB and 72 MiB estimates, rounded
to the nearest whole connection:

| Target memory | Active conns | Active traffic | Queue conns | Queue traffic |
| --- | --- | --- | --- | --- |
| 256 MiB | 11 | 58 KB | 3 | 113 KB |
| 512 MiB | 23 | 122 KB | 6 | 225 KB |
| 1 GiB | 46 | 244 KB | 11 | 413 KB |
| 2 GiB | 91 | 482 KB | 23 | 863 KB |
| 4 GiB | 182 | 965 KB | 46 | 1.68 MB |
| 8 GiB | 364 | 1.88 MB | 91 | 3.33 MB |
| 16 GiB | 728 | 3.77 MB | 182 | 6.67 MB |

Actual usage depends on the target's HTTP/2 limits and handler behavior.

## Mitigation

```go
srv := &http.Server{
    ReadHeaderTimeout:   5 * time.Second,
    ReadTimeout:         30 * time.Second,
    IdleTimeout:         60 * time.Second,
    MaxHeaderBytes:      64 << 10,
    MaxHeaderValueCount: 100,
    HTTP2: &http.HTTP2Config{
        MaxConcurrentStreams: 100,
        SendPingTimeout:      10 * time.Second,
        PingTimeout:          5 * time.Second,
    },
}
```

Also limit connections at the listener or proxy, and avoid exposing HTTP/2
directly to untrusted clients without header and stream limits.
