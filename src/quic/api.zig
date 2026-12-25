// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Public QUIC convenience API bridging applications with the transport core.
//!
//! The helpers in this module wrap primitives whose normative behaviour comes
//! from RFC 9000 (transport), RFC 9001 (handshake/TLS), and RFC 9221 (DATAGRAM
//! extension). Inline comments reference the sections that motivated the
//! implementation so consumers can trace behaviour back to the specification.
const std = @import("std");
const logger = @import("quic_logger");
// Observability seam (otel). When `-Dwith_otel=false` every helper
// here collapses to a comptime-known no-op and the otel dep is never
// resolved (verified by otel/scripts/verify-consumer-noop.sh).
const observability = @import("observability");

/// Re-export the PEM helpers used for TLS certificate handling.
pub const pem = @import("pem.zig");

const config = @import("config.zig");
const endpoint = @import("quic_endpoint");
const loop_backend = @import("loop_backend.zig");
const conn_mod = @import("quic_conn");
const crypto_mod = @import("quic_crypto");

const posix = std.posix;

/// High-level QUIC configuration options, re-exported for convenience.
pub const QuicConfig = config.QuicConfig;
/// QUIC endpoint that owns sockets and connection state.
pub const QuicEndpoint = endpoint.Endpoint;
/// Metadata about a poll iteration (number of datagrams processed).
pub const PollStats = endpoint.PollStats;
/// Event loop backend abstraction for timer/poll integration.
pub const LoopBackend = loop_backend.LoopBackend;
/// Alias for the QUIC connection type exposed to API consumers.
pub const Connection = conn_mod.Connection;
/// Backwards-compatible name for `Connection`.
pub const QuicConnection = conn_mod.Connection;
/// Stream identifier type emitted by stream helpers.
pub const QuicStreamId = u64;

/// Supported QUIC protocol versions for this implementation.
pub const QuicVersion = enum { v1, v2 };
/// Connection role used when creating endpoints or connections.
pub const Role = enum { Client, Server };

/// Sentinel error when `accept` would block because no connections are queued.
pub const AcceptError = error{WouldBlock};

/// Create and initialize a QUIC endpoint bound to `bind_addr`.
pub fn endpointInit(alloc: *std.mem.Allocator, bind_addr: []const u8, cfg: *const QuicConfig) !*QuicEndpoint {
    const ep = try alloc.create(QuicEndpoint);
    errdefer alloc.destroy(ep);
    ep.* = try QuicEndpoint.init(alloc.*, bind_addr, cfg);
    return ep;
}

/// Tear down an endpoint created via `endpointInit`.
pub fn endpointDeinit(ep: *QuicEndpoint) void {
    const allocator = ep.allocator;
    ep.deinit();
    allocator.destroy(ep);
}

/// Initiate a client-side connection to `server_addr` and optional `server_name` SNI.
///
/// RFC 9000 §7.2 requires clients to send an Initial probe sized to the path MTU.
/// We satisfy this by immediately calling `clientSendInitialProbe`, which pads to
/// 1200 bytes per §14.1 before any handshake data is exchanged.
///
/// `server_addr` is "host:port" ("[v6]:port" for IPv6). Host names are looked
/// up in /etc/hosts only: there is no DNS resolution, and IPv6 zone ids are
/// not supported. An unlisted name fails with `error.HostNotFound`, a zone id
/// with `error.UnsupportedZoneId`, malformed input with `error.InvalidAddress`
/// (see `endpoint/utils.zig` `resolveAny`). Resolve names yourself and pass a
/// numeric address when DNS is needed.
pub fn connect(ep: *QuicEndpoint, server_addr: []const u8, server_name: []const u8) !*Connection {
    const conn = try ep.connectClient(server_addr);
    errdefer {
        // Connection failed before we returned to the caller — end the
        // span (if started) with an error status so the failure is
        // captured even though the caller never sees `*Connection`.
        if (conn.obs_span_active) {
            observability.endConnectionSpan(conn.obs_span, false, "connect failed");
            conn.obs_span_active = false;
        }
        // The connection is registered with the endpoint (connection map,
        // timers, PTO-dirty and pending-handshake sets). Freeing it directly
        // left those entries pointing at freed memory: the next poll or
        // endpoint deinit used it after free. Tear it down through the
        // endpoint, under its mutex like api.destroy. A poll on another thread
        // may be working through the PTO-dirty set: pto_lifetime_mu keeps the
        // connection until that is done (lock order pto_lifetime_mu -> mu).
        const io = std.Io.Threaded.global_single_threaded.io();
        ep.pto_lifetime_mu.lockUncancelable(io);
        defer ep.pto_lifetime_mu.unlock(io);
        ep.mu.lockUncancelable(io);
        defer ep.mu.unlock(io);
        ep.destroyConnections(&[_]*Connection{conn});
    }
    // Observability: open one span per client connection. The seam's
    // `enabled = false` path is a comptime no-op; the call below
    // collapses to nothing in the disabled build.
    conn.obs_span = observability.startConnectionSpan(.client, server_addr);
    conn.obs_span_active = observability.enabled;
    if (server_name.len != 0) {
        try conn.setServerName(server_name);
    }
    try ep.clientSendInitialProbe(conn);
    return conn;
}

/// Pop the next accepted connection or return `error.WouldBlock` when none are queued.
pub fn accept(ep: *QuicEndpoint) AcceptError!*Connection {
    const conn = ep.popAccepted() orelse return error.WouldBlock;
    startServerSpanIfNeeded(conn);
    return conn;
}

/// Attempt to fetch an accepted connection without surfacing an error.
pub fn tryAccept(ep: *QuicEndpoint) ?*Connection {
    const conn = ep.popAccepted() orelse return null;
    startServerSpanIfNeeded(conn);
    return conn;
}

/// Block until a connection is available or timeout expires.
/// Returns the accepted connection, or null on timeout.
/// Caller must ensure poll() is driven on another thread so packets are processed.
///
/// The connection may still be in its handshake, unless
/// `defer_accept_until_stream` is set. Every call must have returned before the
/// endpoint is closed: closing it does not wake a waiting thread.
pub fn waitForAccepted(ep: *QuicEndpoint, timeout_ms: u32) ?*Connection {
    const conn = ep.waitForAccepted(timeout_ms) orelse return null;
    startServerSpanIfNeeded(conn);
    return conn;
}

/// Format a SockAddr to "ip:port" for the `network.peer.address`
/// attribute. Best-effort — returns "unknown" on overflow rather than
/// failing telemetry. Buffer is owned by the caller; the resulting
/// slice is a view into `buf`.
fn formatPeerAddr(buf: []u8, peer: conn_mod.SockAddr) []const u8 {
    const family = peer.family();
    if (family == std.posix.AF.INET) {
        const sin: *const std.posix.sockaddr.in = @ptrCast(@alignCast(&peer.storage));
        const port = std.mem.bigToNative(u16, sin.port);
        const a = peer.getIpBytes();
        return std.fmt.bufPrint(
            buf,
            "{d}.{d}.{d}.{d}:{d}",
            .{ a[0], a[1], a[2], a[3], port },
        ) catch "unknown";
    } else if (family == std.posix.AF.INET6) {
        const sin6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(&peer.storage));
        const port = std.mem.bigToNative(u16, sin6.port);
        return std.fmt.bufPrint(buf, "[ipv6]:{d}", .{port}) catch "unknown";
    }
    return "unknown";
}

/// Best-effort: open a server-side span for an accepted connection
/// the first time the application observes it. Idempotent — re-running
/// against an already-spanned connection is a no-op. When
/// `-Dwith_otel=false` the entire body collapses to a single load of
/// `obs_span_active` (always false in that build) and the function
/// returns immediately.
fn startServerSpanIfNeeded(conn: *Connection) void {
    if (!observability.enabled) return;
    if (conn.obs_span_active) return;
    var addr_buf: [64]u8 = undefined;
    const peer_addr = formatPeerAddr(&addr_buf, conn.peer);
    conn.obs_span = observability.startConnectionSpan(.server, peer_addr);
    conn.obs_span_active = true;
}

/// Schedule a QUIC timer relative to now, returning the timer handle.
pub fn scheduleTimer(ep: *QuicEndpoint, delay_ms: u32) !u64 {
    return ep.scheduleTimer(delay_ms);
}

/// Cancel the timer identified by `id`, returning true if it was removed.
pub fn cancelTimer(ep: *QuicEndpoint, id: u64) bool {
    return ep.cancelTimer(id);
}

/// Drive network IO and timers for up to `timeout_ms` milliseconds.
pub fn poll(ep: *QuicEndpoint, timeout_ms: i32) !void {
    return ep.poll(timeout_ms);
}

/// Drive IO like `poll` but report how many datagrams were drained.
pub fn pollStats(ep: *QuicEndpoint, timeout_ms: i32) !PollStats {
    return ep.pollWithStats(timeout_ms);
}

/// Override the per-cycle server socket-drain cap (0 = compiled default).
/// Bounds the kernel UDP rx_queue under a reconnect storm independent of the
/// expensive per-class processing budgets (acceptor-wedge RC-A). Call once at
/// startup, before poll workers start. See endpoint.setServerSocketDrainPackets.
pub const setServerSocketDrainPackets = endpoint.setServerSocketDrainPackets;
pub const serverSocketDrainPackets = endpoint.serverSocketDrainPackets;
pub const serverInitialProcessingBudget = endpoint.serverInitialProcessingBudget;
pub const setServerInitialProcessingBudget = endpoint.setServerInitialProcessingBudget;

/// Poll repeatedly with zero timeout to advance outstanding work.
pub fn flush(ep: *QuicEndpoint, iterations: usize) void {
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        ep.flushTimers();
        ep.poll(0) catch |err| {
            logger.warn("flush poll iteration failed: {s}", .{@errorName(err)});
        };
    }
}

/// Return the platform default loop backend for new endpoints.
pub fn defaultLoopBackend() LoopBackend {
    return loop_backend.defaultLoopBackend();
}

/// Derive Initial secrets for a given destination connection ID and version.
pub fn deriveInitialSecretsForConfig(dst_conn_id: []const u8, quic_version: u32, is_server: bool) crypto_mod.InitialSecrets {
    return crypto_mod.deriveInitialSecretsForConfig(dst_conn_id, quic_version, is_server);
}

/// Close the connection and tell the peer in a CONNECTION_CLOSE frame.
///
/// During the handshake the peer gets it in Initial and Handshake packets,
/// which say APPLICATION_ERROR instead of `app_error_code` and `reason`
/// (RFC 9000 §10.2.3). The connection is then closed here also when an error
/// says that the peer could not be told. After the handshake an error means
/// that the connection is still open and the call can be repeated. Closing a
/// closed connection does nothing.
///
/// The frame is sent once. Stream data that the peer has not acknowledged is
/// not sent again.
pub fn close(conn: *Connection, app_error_code: u64, reason: []const u8) !void {
    const result = conn.closeByApplication(app_error_code, reason);
    // Observability: end the connection span on graceful close. `ok`
    // is true iff the application supplied error_code 0 (clean close).
    // When `-Dwith_otel=false` this branch is comptime-eliminated.
    if (conn.obs_span_active) {
        observability.endConnectionSpan(conn.obs_span, app_error_code == 0, reason);
        conn.obs_span_active = false;
    }
    return result;
}

/// Deprecated: Use `close(conn, error_code, "")` instead.
///
/// Close a connection with an error code and empty reason phrase.
pub fn closeConnection(conn: *Connection, app_error_code: u64) !void {
    return close(conn, app_error_code, "");
}

/// Check if a peer has acknowledged the handshake via HANDSHAKE_DONE.
///
/// RFC 9000 §7.4 outlines the HANDSHAKE_DONE signal a server sends once TLS
/// authentication is complete. Applications can use this flag to delay 1-RTT
/// data until the peer confirms the handshake state.
pub fn handshakeDoneSeen(conn: *Connection) bool {
    return conn.handshake_done_seen;
}

/// Return true once the TLS handshake has fully completed.
///
/// RFC 9000 §4.1.1: The handshake is complete when the endpoint has received
/// and verified the peer's Finished message. This is distinct from handshake
/// confirmation (§4.1.2) which additionally requires key confirmation.
pub fn handshakeComplete(conn: *Connection) bool {
    return @atomicLoad(bool, &conn.peer_finished_verified, .acquire);
}

/// Determine if 1-RTT keys are confirmed per QUIC handshake rules.
///
/// RFC 9000 §4.1 describes key confirmation: endpoints must not send 1-RTT data
/// until they installed confirmed keys. This helper relays that state to callers.
pub fn isHandshakeConfirmed(conn: *Connection) bool {
    return conn.hasConfirmedAppTxKeys();
}

/// Indicate whether the connection has entered the draining state.
pub fn isDrained(conn: *Connection) bool {
    return conn.closed;
}

/// The error that ended the handshake of a closed connection, or null.
pub fn handshakeError(conn: *Connection) ?anyerror {
    // An open connection may have dropped a packet and recorded why.
    return if (conn.closed) conn.last_handshake_error else null;
}

/// The code with which the peer refused the handshake (RFC 9000 §20), or null.
pub fn peerCloseCode(conn: *Connection) ?u64 {
    return if (conn.closed) conn.peer_close_code else null;
}

pub const CloseReason = conn_mod.CloseReason;

/// Why the connection ended, or null while it is open.
///
/// Writes to a connection that ended return `error.ConnectionClosed`. Reads
/// return what arrived before, and then the same error.
pub fn closeReason(conn: *const Connection) ?CloseReason {
    return conn.closeReason();
}

/// Retrieve the negotiated ALPN protocol string, if any.
///
/// RFC 9001 §4.6 negotiates application protocols via TLS ALPN. QUIC exposes
/// the negotiated value to applications for post-handshake dispatch decisions.
///
/// Call it only after `handshakeComplete` has returned true: before that, the
/// handshake may still be storing the value.
pub fn getNegotiatedAlpn(conn: *Connection) ?[]const u8 {
    return conn.getNegotiatedAlpn();
}

/// Return a view of the peer's QUIC transport parameters.
///
/// RFC 9000 §7.4.1 transports parameters in the handshake. We provide access to
/// the encoded blob so advanced consumers can inspect extension values directly.
///
/// Call it only after `handshakeComplete` has returned true: before that, the
/// handshake may still be storing the value.
pub fn getPeerTransportParams(conn: *Connection) ?[]const u8 {
    return conn.getPeerTransportParams();
}

/// Transmit a QUIC DATAGRAM frame carrying `data`.
///
/// The data is sent whole or not at all. `error.DatagramNotSupported`: the peer
/// did not advertise `max_datagram_frame_size` (RFC 9221 §3).
/// `error.DatagramTooLarge`: the frame exceeds that limit or one packet.
pub fn sendDatagram(conn: *Connection, data: []const u8) !usize {
    try conn.sendDatagram(data);
    return data.len;
}

/// The largest payload `sendDatagram` takes on this connection now.
///
/// 0 if the peer does not support DATAGRAM (RFC 9221 §3) or the handshake is
/// not complete. The value can change with the path MTU, so query it again
/// after `error.DatagramTooLarge`.
pub fn maxDatagramPayload(conn: *Connection) usize {
    return conn.maxDatagramPayload();
}

/// Receive a pending DATAGRAM frame into `buf`, returning the payload length.
///
/// Per RFC 9221 §5, DATAGRAM reception is unreliable and unordered. The helper
/// exposes this by returning the raw payload length without imposing ordering.
///
/// After `error.WouldBlock`, wait with a time limit and read again: nothing wakes
/// the caller when the last packet of a closed connection brings no data.
/// `error.ConnectionClosed` is final.
pub fn recvDatagram(conn: *Connection, buf: []u8) !usize {
    return conn.popDatagram(buf);
}

/// Check whether any unreceived DATAGRAM frames are queued.
///
/// QUIC-H3-002: Allows HTTP/3 adapters to poll for datagram availability
/// without blocking.
pub fn hasDatagram(conn: *const Connection) bool {
    return conn.dgram_inbox.items.len > 0;
}

/// Per-connection readiness flags for event-driven dispatch.
///
/// QUIC-H3-003: Replaces busy-poll loops in HTTP/3 client/server with a
/// single readiness query returning all actionable state at once.
pub const ReadinessFlags = struct {
    /// True when at least one remotely-initiated stream is waiting to be accepted.
    has_incoming_streams: bool = false,
    /// True when at least one unreceived DATAGRAM is queued.
    has_datagram: bool = false,
    /// True once the TLS handshake is fully confirmed and 1-RTT keys are ready.
    handshake_complete: bool = false,
    /// True when the connection has entered the draining/closed state.
    connection_closed: bool = false,
    /// True when at least one stream became writable after flow-control unblock.
    has_writable_streams: bool = false,
};

/// Query per-connection readiness flags without blocking.
///
/// QUIC-H3-003: Returns a snapshot of connection state that HTTP/3 adapters
/// can use to drive event loops without busy-polling. Callers should still
/// call `poll` to advance IO; this helper only inspects cached state.
pub fn pollReady(conn: *const Connection) ReadinessFlags {
    return .{
        .has_incoming_streams = conn.hasIncomingStreams(),
        .has_datagram = conn.dgram_inbox.items.len > 0,
        .handshake_complete = conn.hasConfirmedAppTxKeys(),
        .connection_closed = conn.closed,
        .has_writable_streams = conn.writable_streams.items.len > 0,
    };
}

/// Check whether any streams became writable after flow-control unblock.
///
/// QUIC-H3-004: MAX_STREAM_DATA, MAX_DATA and MAX_STREAMS may unblock streams
/// on which a call failed with `error.FlowControlBlocked` or a write used up
/// the credit, and streams opened before the handshake beyond the limit the
/// peer then set. This helper lets callers detect that without scanning the
/// full stream map. It says nothing about `openStream` after
/// `error.OutOfStreams`: that stream does not exist yet, so try again.
pub fn hasWritableStreams(conn: *const Connection) bool {
    return conn.writable_streams.items.len > 0;
}

/// Pop the next stream that became writable after flow-control unblock.
///
/// QUIC-H3-004: Returns `null` when no streams are pending. Each stream ID
/// appears at most once per unblock event, but callers should re-check
/// actual flow-control headroom before writing.
/// Uses swapRemove for O(1) dequeue — writable stream notification order is not guaranteed.
pub fn popWritableStream(conn: *Connection) ?QuicStreamId {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return conn.popWritableStream();
}

/// Allocate a new stream, optionally bidirectional.
///
/// RFC 9000 §2.1 permits endpoints to create bidirectional and unidirectional
/// streams. The boolean mirrors the transport parameter `initial_max_streams_*`.
///
/// `error.OutOfStreams`: the peer's stream limit is reached, or the peer has
/// not ended 1024 bidirectional streams that we tore down. Only the first
/// changes with MAX_STREAMS.
pub fn openStream(conn: *Connection, bidirectional: bool) !QuicStreamId {
    return conn.openStream(bidirectional);
}

/// Convenience helper for opening a unidirectional stream.
pub fn openUni(conn: *Connection) !QuicStreamId {
    return conn.openStream(false);
}

/// Accept the next remotely initiated stream.
///
/// Stream acceptance honours the MAX_STREAMS flow control described in RFC 9000
/// §4.7; if the peer exhausts credit the underlying connection will block.
///
/// This returns a stream again each time more data has arrived on it. Look the
/// id up before you start work for it, or use `acceptNewStream`. Do not use
/// both on one connection: see there.
///
/// After `error.WouldBlock`, wait with a time limit and call again; see `readStream`.
pub fn acceptStream(conn: *Connection) !QuicStreamId {
    return conn.acceptStream();
}

/// As `acceptStream`, but return each stream once, also when several threads
/// accept. More data on a stream that this returned does not show in
/// `hasIncomingStreams` or `acceptStream` either: read the stream to find it.
///
/// Use either this or `acceptStream` on a connection, never both: this does not
/// know which streams `acceptStream` returned, so it returns such a stream once
/// more when more data arrives, and the stream then has two owners.
/// `transport.QuicConnection.acceptStream` uses this one.
pub fn acceptNewStream(conn: *Connection) !QuicStreamId {
    return conn.acceptNewStream();
}

/// Report whether any streams are waiting to be accepted.
///
/// This mirrors the MAX_STREAMS semantics in RFC 9000 §4.6: if the peer opened
/// streams beyond credit, this returns false until more arrive.
pub fn hasIncomingStreams(conn: *const Connection) bool {
    return conn.hasIncomingStreams();
}

/// Return a stream that the peer opened and that still has state, or null.
///
/// It is the first one in the order of the map, which is not the order of the
/// stream IDs and can change with each new stream. Other threads may poll or
/// use the connection meanwhile.
pub fn getFirstStream(conn: *Connection) ?QuicStreamId {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return conn.getFirstStream();
}

/// Write application data to a stream, returning bytes accepted.
///
/// RFC 9000 §4.1/§4.4 specify per-stream flow control. Short writes indicate the
/// connection cannot exceed the peer's advertised credit.
pub fn writeStream(conn: *Connection, stream_id: QuicStreamId, data: []const u8, fin: bool) !usize {
    return conn.writeStream(stream_id, data, fin);
}

/// Read stream data into `buffer`, yielding the number of bytes copied.
///
/// Data arrives in-order within a stream per RFC 9000 §2.2. Partial reads follow
/// from the fragmentation rules and receiver flow control in §4.1.
///
/// 0 means that no more data will come: the peer finished the stream or reset
/// it. Use `readStreamResult` where cut-off data must not pass for complete.
///
/// After `error.WouldBlock`, wait with a time limit and read again: nothing wakes
/// the caller when the last packet of a closed connection brings no data.
/// `error.ConnectionClosed` is final.
pub fn readStream(conn: *Connection, stream_id: QuicStreamId, buffer: []u8) !usize {
    return conn.readStream(stream_id, buffer);
}

/// Result of `readStreamResult`.
pub const StreamRead = conn_mod.StreamRead;

/// As `readStream`, but tell the end of a stream from a reset.
///
/// `fin` is true once the peer finished the stream and all of its data has
/// been read, which can be together with the last bytes. Stop there.
///
/// - `error.StreamReset`: the peer reset the stream (RFC 9000 §3.2), so data
///   is missing; what arrived before may be dropped unread.
/// - `error.StreamEndUnknown`: the stream is over and there is no more data,
///   but the connection does not know any more whether the peer finished or
///   reset it. Treat the data as incomplete.
/// - `error.WouldBlock`: nothing has arrived.
///
/// The connection releases a stream that ended in both directions, also before
/// the application has asked for the end. After that it remembers the last
/// 1024 resets, and as many normal ends that no call has reported. So
/// `error.StreamEndUnknown` needs more than 1024 resets on the connection, or a
/// reset for which there was no memory, and a stream that is not newer than one
/// of the forgotten ones. A stream that ended normally never gives
/// `error.StreamReset`, and one that the peer reset never gives `fin`.
pub fn readStreamResult(conn: *Connection, stream_id: QuicStreamId, buffer: []u8) !StreamRead {
    return conn.readStreamResult(stream_id, buffer);
}

/// Test if the identified stream has received FIN from the peer (RX side only).
///
/// RFC 9000 §3.1 defines half-close semantics using FIN bits. This checks
/// whether the peer's FIN has been received, not whether we have sent ours.
/// It is true once all data before the FIN has arrived, also if some of it has
/// not been read yet: `readStream` returns 0 at the end. Other threads may poll
/// or use the connection meanwhile. It is also true after a reset by the peer;
/// see `readStream`.
pub fn isStreamFinished(conn: *Connection, stream_id: QuicStreamId) bool {
    // One section for the whole answer: the stream can be retired at any time.
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return conn.isStreamFinished(stream_id);
}

/// Gracefully close a stream by sending a STREAM frame with FIN.
///
/// RFC 9000 §3.3: FIN signals the end of stream data. The peer can still read
/// any data sent before FIN. For abrupt stream termination, use `resetStream`.
pub fn closeStream(conn: *Connection, stream_id: QuicStreamId, app_error_code: u64) !void {
    return conn.closeStream(stream_id, app_error_code);
}

/// Give up reading `stream_id`: unread data is dropped, and so is what still
/// arrives. The stream must not be read any more. Our sending side goes on.
///
/// Call this for a stream that is not read to its end. Otherwise the stream
/// stays open, and counts against the number of streams that the peer may
/// open, for as long as the connection lives. With this it is released when our
/// side is finished too and the peer ends the stream. Dropped bytes return
/// their flow control credit (RFC 9000 §4.1). The peer is not told to stop.
///
/// `closeStream` and `writeStream` with `fin` end only our sending side; they
/// do not give up reading.
pub fn discardStream(conn: *Connection, stream_id: QuicStreamId) !void {
    return conn.discardStream(stream_id);
}

/// Abort a stream by sending RESET_STREAM with an application error code.
///
/// RFC 9000 §19.4: RESET_STREAM terminates sending on a stream and signals the
/// peer that any data beyond final_size will never arrive. Unlike `closeStream`
/// (graceful FIN), this marks the stream as aborted. On an error nothing was
/// sent and the call can be repeated.
///
/// QUIC-H3-001: Public API for HTTP/3 adapters to reset streams on error.
pub fn resetStream(conn: *Connection, stream_id: QuicStreamId, app_error_code: u64) !void {
    return conn.resetStream(stream_id, app_error_code);
}

/// Remove a connection from all endpoint bookkeeping and free it.
///
/// Locking: when other threads poll `ep`, the caller MUST hold
/// `ep.pto_lifetime_mu` and `ep.mu`, taken in this order. Without the first, a
/// poll could still be using the connection to recompute its timers. If a poll
/// worker still pins the connection, `ep.mu` is released while waiting for that
/// worker and re-acquired before return (see the lock order on `Endpoint.mu`),
/// so state read under `ep.mu` before the call must be re-validated after it.
/// Single-threaded callers that poll and destroy on one thread never hold a
/// pin at this point and need no lock.
///
/// All other calls of the application on `conn` must have returned before.
pub fn destroy(ep: *QuicEndpoint, conn: *Connection) void {
    // Single-element batch — identical teardown to the historical inline body
    // (mark + route-cache clear → remove from accepted/retired/conns → timers →
    // deinit/free), now sharing the one O(N + keys) sweep with `destroyBatch`.
    ep.destroyConnections(&[_]*Connection{conn});
}

/// Tear down many connections in one sweep of the endpoint connection map
/// instead of one O(map) scan per connection. The server drain loop uses this to
/// bound the `mu` hold while freeing a connection-churn backlog (acceptor-wedge
/// fix). Caller MUST hold the same two mutexes as for `destroy`; `ep.mu` may be
/// released and re-acquired inside (see `destroy`).
pub fn destroyBatch(ep: *QuicEndpoint, conns: []const *Connection) void {
    ep.destroyConnections(conns);
}

/// Inspect the bound UDP socket and return its port number in host byte order.
///
/// RFC 9000 §9.1 describes path validation using socket tuples; this helper is
/// used by tests/tools that need to assert listener bindings.
///
/// QUAL-10: returns `0` as an explicit sentinel when the local address cannot be
/// queried or the family is unrecognized. Callers that must distinguish "not yet
/// bound / query failed" from a real port should not rely on this test/tooling
/// helper.
pub fn getPort(ep: *QuicEndpoint) u16 {
    const addr = ep.transport.getLocalAddr() catch return 0;
    return switch (addr.storage.family) {
        posix.AF.INET => blk: {
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&addr.storage));
            break :blk std.mem.bigToNative(u16, sin.port);
        },
        posix.AF.INET6 => blk: {
            const sin6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&addr.storage));
            break :blk std.mem.bigToNative(u16, sin6.port);
        },
        else => 0,
    };
}

test "handshake status helpers distinguish completion from confirmation" {
    var allocator = std.testing.allocator;
    var c: Connection = undefined;
    c.init(&allocator, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();

    try std.testing.expect(!handshakeDoneSeen(&c));
    try std.testing.expect(!handshakeComplete(&c));
    try std.testing.expect(!isHandshakeConfirmed(&c));

    c.handshake_done_seen = true;
    c.peer_finished_verified = true;
    try std.testing.expect(handshakeDoneSeen(&c));
    try std.testing.expect(handshakeComplete(&c));
    try std.testing.expect(!isHandshakeConfirmed(&c));

    c.app_tx_keys = .{
        .key = [_]u8{0x11} ** 16,
        .iv = [_]u8{0x22} ** 12,
        .hp = [_]u8{0x33} ** 16,
    };
    try std.testing.expect(isHandshakeConfirmed(&c));
}

test "pollReady reports cached connection readiness without mutating queues" {
    var allocator = std.testing.allocator;
    var c: Connection = undefined;
    c.init(&allocator, .Server, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();

    try c.pushDatagram("abc");
    try c.incoming_stream_queue.append(allocator, 0);
    try c.writable_streams.append(allocator, 4);
    c.peer_finished_verified = true;
    c.app_tx_keys = .{
        .key = [_]u8{0x44} ** 16,
        .iv = [_]u8{0x55} ** 12,
        .hp = [_]u8{0x66} ** 16,
    };

    const ready = pollReady(&c);
    try std.testing.expect(ready.has_datagram);
    try std.testing.expect(ready.has_incoming_streams);
    try std.testing.expect(ready.has_writable_streams);
    try std.testing.expect(ready.handshake_complete);
    try std.testing.expect(!ready.connection_closed);
    try std.testing.expectEqual(@as(usize, 1), c.dgram_inbox.items.len);
    try std.testing.expectEqual(@as(usize, 1), c.incoming_stream_queue.items.len);
    try std.testing.expectEqual(@as(usize, 1), c.writable_streams.items.len);
}
