# QUIC Transport Layer API

The transport layer provides a high-level, easy-to-use interface for building QUIC applications. It handles connection management, stream lifecycle, and TLS certificate management automatically.

## Features

- **Secure TLS Defaults**: Requires explicit certificates; optional self-signed generation for local testing
- **Connection Pooling**: Manages multiple connections efficiently
- **Stream Management**: Easy-to-use stream API with read/write helpers
- **Client & Server**: Full support for both client and server sides
- **Structured Logging**: JSON-formatted logs for monitoring and debugging
- **Error Handling**: Comprehensive error types for robust applications

## API Overview

### Server-Side API

#### QuicTransport

Main server-side type for accepting connections.

```zig
const transport = @import("quic").transport;

const config = transport.QuicTransport.Config{
    .address = "0.0.0.0",
    .port = 4433,
    .max_connections = 100,
    .idle_timeout_ms = 30000,
    .cert_path = "certs/server.crt",
    .key_path = "certs/server.key",
};

var quic_transport = try transport.QuicTransport.init(allocator, config);
defer quic_transport.deinit();

// Start listening
try quic_transport.listen();

// Accept connections in a loop
while (true) {
    try quic_transport.poll(10); // Poll for incoming packets

    const conn = quic_transport.accept() catch |err| {
        if (err == transport.QuicError.WouldBlock) continue;
        return err;
    };

    // Handle connection...
}
```

#### QuicConnection

Represents an established QUIC connection.

```zig
// Accept a stream from the client
const stream = try conn.acceptStream();
defer stream.close();

// Or open a new stream to the client
const new_stream = try conn.openStream(true); // true = bidirectional
defer new_stream.close();
```

#### QuicStream

Represents a QUIC stream with read/write operations.

```zig
// Read data
var buf: [4096]u8 = undefined;
const n = try stream.read(&buf);

// Write data
const written = try stream.write("Hello, QUIC!");
_ = written;

// Write all data (handles fragmentation)
try stream.writeAll(large_data);

// Read until the buffer is full or the stream ends
const total = try stream.readAll(&buf);
_ = total;

// Read a line (useful for text protocols)
const line = try stream.readLine(1024);
defer allocator.free(line);

// End our direction of the stream; the peer then reads the end of it
try stream.finish();
```

`read` and `write` never wait. `readAll`, `writeAll`, `readLine` and `finish`
wait for data, flow control and congestion control. Without any progress for
`stream.io_timeout_ms` (default 30 s) they return `error.Timeout`:

- After `readAll` or `writeAll`, `stream.transferred` says how many bytes were
  moved, also on an error. Go on with the rest of the buffer.
- After `readLine`, the stream keeps the incomplete line. The next read of any
  kind returns it first. `readLine` returns `error.WouldBlock` at once if
  nothing has arrived, and `error.EndOfStream` when the stream has ended.

- If the peer resets the stream, reads return `error.StreamReset`: data is
  missing. `api.readStream` returns 0 in that case, as at a normal end;
  `api.readStreamResult` tells the two apart.
- After more than 1024 resets on a connection, a read at the end of an old
  stream can return `error.StreamEndUnknown`: the connection does not know any
  more whether the peer finished or reset it. Treat the data as incomplete.
- `acceptStream` returns each stream once, also to several threads, and
  `error.WouldBlock` if there is no new one. To find more data on a stream, read
  it. `api.acceptStream` is different: it returns a stream again when more data
  has arrived, and `api.acceptNewStream` does not. Use only one of the two on a
  connection.

`io_timeout_ms` does not limit the whole call. A peer that sends a byte now and
then keeps `readAll` waiting, so a server needs its own limit for a request.

A server stream polls the transport while it waits, unless another thread does.
Endpoint callbacks then run on the thread that uses the stream.

Several threads may call `poll`. Polls and stream calls take turns: a call waits
for the polls that run, and new polls wait for the call. A long poll timeout
delays the stream calls of other threads by up to that time.

Endpoint callbacks run inside a poll, so they must not use server streams or
connections; hand the work to another thread. Such calls return
`error.CalledFromPoll`. `close`, `destroyStream` and `destroyConnection` only log
an error and do nothing. A callback may call `tryAccept`, but not `accept`,
`waitForAccepted`, `poll` or `drainPendingDestroy`.

### Closing and Ownership

| Object | Owner | Freed by |
|--------|-------|----------|
| `QuicConnection` | `QuicTransport` | `destroyConnection` or `QuicTransport.deinit` |
| `QuicStream` | `QuicConnection` | `destroyStream`, or with its connection |
| `QuicClientStream` | `QuicClient` | `QuicClientStream.deinit` or `QuicClient.deinit` |
| Line from `readLine` | Caller | The allocator of the transport or client |

- `close()` never frees and can be repeated. On a stream it sends FIN, or
  RESET_STREAM if `writeAll` failed and the rest was not sent since. That
  reset can also drop data of earlier, successful writes that the peer has not
  received yet. "The rest" is counted in bytes, whatever they contain. On a
  connection it sends CONNECTION_CLOSE, and `QuicClient.deinit` does so too.
- A closed stream, or a stream whose `QuicConnection` was closed, returns
  `error.StreamFailed`. If the peer closed the connection, streams return what
  has arrived and then `error.ConnectionClosed`.
- `close()` on a stream also gives up reading: data that was not read, or that
  arrives later, is dropped. The stream is released when the peer ends it. To
  end only your direction and still read the answer, call `finish()`. Code that
  uses `api` directly calls `api.discardStream` for a stream that it does not
  read to the end; `api.closeStream` ends only the sending side.
- `destroyStream` gives up reading too, but does not end the sending side: call
  `close` or `finish` first.
- Closing a connection drops data that the peer has not acknowledged. If the
  data matters, wait for an answer from the peer first.

### Client-Side API

#### QuicClient

Client-side connection type.

```zig
var client = transport.QuicClient.init(allocator);
defer client.deinit();

// Connect to server. Only the CAs in this PEM file are trusted
try client.connectEx("127.0.0.1", 4433, "certs/ca.crt", null, null);

// Wait for handshake to complete
try client.waitForHandshake(5);

// Get a stream
const stream = try client.getStream();
defer stream.deinit();

// Use the stream
try stream.writeAll("GET / HTTP/1.1\r\n\r\n");
var buf: [4096]u8 = undefined;
const n = try stream.read(&buf);
```

### Error Types

```zig
pub const QuicError = error{
    InitFailed,
    ConnectionFailed,
    StreamFailed,
    WriteError,
    ReadError,
    InvalidAddress,
    CertificateError,
    EndpointInitFailed,
    AcceptFailed,
    HandshakeError,
    Timeout,
    WouldBlock,
    Closed,
    InvalidState,
    HandshakeFailed,
    TransportParametersFailed,
    FlowControlViolation,
    ProtocolViolation,
    IdleTimeout,
    ConnectionClosed,
};
```

## Configuration

### QuicTransport.Config

Server-side configuration options:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `address` | `[]const u8` | `"0.0.0.0"` | Bind address |
| `port` | `u16` | `7567` | Bind port |
| `max_connections` | `usize` | `1000` | Maximum concurrent connections |
| `idle_timeout_ms` | `u64` | `30000` | Idle timeout in milliseconds |
| `max_stream_data` | `u64` | `16 MiB` | Received data per stream that the application has not read yet |
| `max_data` | `u64` | `256 MiB` | The same for all streams of a connection together |
| `cert_path` | `?[]const u8` | `null` | Path to TLS certificate |
| `key_path` | `?[]const u8` | `null` | Path to TLS private key |
| `ca_path` | `?[]const u8` | `null` | PEM file with the CAs trusted for client certificates. Needs `require_client_cert`. See [Connection with mTLS](#connection-with-mtls) |
| `require_client_cert` | `bool` | `false` | Require a client certificate |
| `allow_insecure` | `bool` | `false` | Skip certificate validation (testing only; refused with `error.InsecureTestingNotEnabled` unless built with `-Dtls-insecure-testing=true`) |
| `auto_generate_certs` | `bool` | `false` | Auto-generate self-signed cert/key (testing only) |

## Examples

### Simple HTTP/1.1-style Server

```zig
const std = @import("std");
const transport = @import("quic").transport;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const config = transport.QuicTransport.Config{
        .port = 8443,
        .cert_path = "certs/server.crt",
        .key_path = "certs/server.key",
    };

    var quic_transport = try transport.QuicTransport.init(allocator, config);
    defer quic_transport.deinit();

    try quic_transport.listen();
    std.debug.print("Server listening on port {d}\n", .{config.port});

    while (true) {
        quic_transport.drainPendingDestroy();
        try quic_transport.poll(10);

        const conn = quic_transport.accept() catch |err| {
            if (err == transport.QuicError.ConnectionFailed) continue;
            return err;
        };

        const thread = try std.Thread.spawn(.{}, handleConnection, .{ &quic_transport, conn });
        thread.detach();
    }
}

fn handleConnection(server: *transport.QuicTransport, conn: *transport.QuicConnection) void {
    // Closes the connection and frees it with its streams.
    defer server.destroyConnection(conn);

    const stream = conn.acceptStream() catch return;
    defer stream.close();

    var buf: [4096]u8 = undefined;
    _ = stream.read(&buf) catch return;

    const response = "HTTP/1.1 200 OK\r\n" ++
        "Content-Length: 13\r\n\r\n" ++
        "Hello, QUIC!\n";
    stream.writeAll(response) catch return;
    stream.finish() catch return;

    // Lost packets are repeated only while the connection is open: wait until
    // the client closes it, for 5 s at most.
    for (0..5_000) |_| {
        if (conn.isDrained()) break;
        std.Io.Threaded.global_single_threaded.io().sleep(.fromMilliseconds(1), .awake) catch break;
    }
}
```

### Simple Client

```zig
const std = @import("std");
const transport = @import("quic").transport;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var client = transport.QuicClient.init(allocator);
    defer client.deinit();

    // Only the CAs in this PEM file are trusted
    try client.connectEx("127.0.0.1", 8443, "certs/ca.crt", null, null);
    try client.waitForHandshake(5);

    const stream = try client.getStream();
    defer stream.deinit();

    try stream.writeAll("GET / HTTP/1.1\r\n\r\n");

    var buf: [4096]u8 = undefined;
    const n = try stream.read(&buf);

    std.debug.print("Response: {s}\n", .{buf[0..n]});
}
```

## Certificate Management

The transport layer requires explicit certificates by default:

1. **Explicit Certificates**: Provide `cert_path` and `key_path` in the configuration
2. **Optional Auto-Generation**: Set `auto_generate_certs = true` to create self-signed certs for local testing
3. **No Fail-Open**: Missing or invalid certs return an error instead of disabling TLS

### Generating Certificates Manually

```bash
# Generate self-signed ECDSA P-256 certificate
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout certs/server.key \
    -out certs/server.crt \
    -days 365 -nodes \
    -subj "/C=US/ST=State/L=City/O=Company/CN=localhost"
```

For local development, you can also run `./create_test_certs.sh` to generate
test certificates under `tests/certs/` and point `cert_path`/`key_path` there
(testing only).

## Logging

The transport layer outputs structured JSON logs for easy parsing:

```json
{"component":"transport","transport":"quic","tls":"true","port":4433}
{"level":"DEBUG","component":"quic_server","msg":"server startup","use_tls":true}
{"level":"DEBUG","component":"quic_server","msg":"connection accepted","total_connections":1}
```

## Best Practices

1. **Always close resources**: Use `defer` to ensure connections and streams are properly closed.
2. **Use the nonblocking contract**: Treat `QuicError.WouldBlock` as retryable control flow.
3. **Use transport-owned cleanup**: Call `destroyConnection(conn)` from workers and `drainPendingDestroy()` in the main poll/accept loop.
4. **Poll regularly**: Call `poll()` regularly to process incoming packets and timers.
5. **Wait for handshake**: Always call `waitForHandshake(timeout_secs)` on the client before using streams.

## Advanced Features

### Connection with mTLS

A server that requires client certificates, and accepts only those of the CAs in
`ca_path`:

```zig
const config = transport.QuicTransport.Config{
    .port = 8443,
    .cert_path = "certs/server.crt",
    .key_path = "certs/server.key",
    .require_client_cert = true,
    .ca_path = "certs/ca.crt",
};
```

A client that trusts only the CAs in `certs/ca.crt`, and sends its certificate:

```zig
try client.connectEx("127.0.0.1", 8443, "certs/ca.crt", "certs/client.crt", "certs/client.key");
```

- The files are PEM. A CA file may hold several certificates and nothing else
  between `BEGIN` and `END` markers. Of the client's certificate file, only the
  first certificate is sent.
- A file that is missing, empty or malformed fails with `error.CertificateError`,
  and so does a client certificate without its key.
- `listen` fails with `error.CaPathWithoutRequireClientCert` if `ca_path` is set
  without `require_client_cert`, because clients would not be authenticated.
- Without `ca_path`, the process-wide trust store decides about client
  certificates. It trusts nothing unless the application has set it.

The endpoint API (`src/quic/api.zig`) does not load files; `QuicTransport` and
`QuicClient.connectEx` do. Load the certificates yourself and set these fields:

| Field | Side | Content |
|-------|------|---------|
| `inline_client_ca_der` | Server | CAs trusted for client certificates, DER |
| `inline_ca_chain_der` | Client | CAs trusted for the server certificate, DER |
| `inline_client_cert_der` | Client | Certificate to send, DER |
| `inline_client_priv_key` | Client | Its private key |

Their memory must outlive the endpoint. An empty list of CAs is refused with
`error.EmptyTrustAnchors`. A `ca_path` in `QuicConfig` without the list of that
side is refused with `error.CaPathNotLoaded`, and on a server without
`require_client_cert` with `error.CaPathWithoutRequireClientCert`.

**Known limit with tls v0.1.32: two CAs with the same name.** This concerns CA
files and inline lists alike. Of several CAs that have the issuer's name, only
the first is tried. If it is the wrong one, the connection is refused. During a
CA key change, put the CA that issued the current certificates first. While
peers have certificates from both CAs, no order works for all of them. tls
v0.1.33 removes this limit.

### Insecure Connections (Testing Only)

For testing, you can connect without certificate validation. The build has to
permit it: `zig build -Dtls-insecure-testing=true`, or in the `build.zig` of a
package that depends on this one, for its test build only:

```zig
const quic_dep = b.dependency("quic", .{ .@"tls-insecure-testing" = true, ... });
```

Otherwise the call fails with `error.InsecureTestingNotEnabled`.

```zig
try client.connectInsecure("127.0.0.1", 8443, true);
```

**Warning**: Never use insecure connections in production!

## Performance Considerations

- **Connection Pooling**: The transport layer maintains a pool of active connections
- **Stream Multiplexing**: Multiple streams can be active on a single connection
- **Flow Control**: Automatic flow control prevents overwhelming the receiver
- **Congestion Control**: Built-in NewReno congestion control algorithm

## See Also

- [QUIC Protocol Specification](https://www.rfc-editor.org/rfc/rfc9000.html)
- [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)
- [Geode And Dependent-System Migration Guide](GEODE_TRANSPORT_MIGRATION.md)
