// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! High-level QUIC transport layer providing connection and stream management.
//! This layer provides a convenient interface for building QUIC applications.
//!
//! RFC 9000 §7 and §10 outline endpoint responsibilities (handshake, timeout,
//! connection lifecycle) that this abstraction orchestrates. Stream helpers map
//! directly to §§2–4, while TLS handling aligns with RFC 9001 §4.
//!
//! Who owns what:
//!
//! - `QuicTransport` owns each `QuicConnection` that `accept`, `tryAccept` and
//!   `waitForAccepted` return, until `destroyConnection` or `deinit` frees it.
//!   `QuicConnection.close` ends the connection but keeps the object.
//! - `QuicConnection` owns each `QuicStream` that `acceptStream` and
//!   `openStream` return, until `destroyStream` frees it or the connection
//!   itself is freed.
//! - `QuicClient` owns each `QuicClientStream`, until `QuicClientStream.deinit`
//!   or `QuicClient.deinit` frees it. The client must not move in memory once
//!   it is connected.
//! - Closing never frees and can be repeated. A closed stream, and a stream
//!   whose `QuicConnection` was closed, returns `error.StreamFailed`. When the
//!   connection was closed from below, by the peer for example, buffered data
//!   can still be read and then streams return `error.ConnectionClosed`.
//! - A line from `readLine` belongs to the caller, who frees it with the
//!   allocator of the transport or client.
//! - Slices that `api` returns for a connection (`getNegotiatedAlpn`,
//!   `getPeerTransportParams`) and `getPeerCertificateDer` belong to the
//!   connection. Copy them to keep them longer than it.

const std = @import("std");
const compat = @import("compat");
const logger = @import("quic_logger");
const builtin = @import("builtin");
const api = @import("quic_api");
const tls_files = @import("tls_files.zig");
/// For defaults that must not differ from those of the endpoint.
const quic_defaults = api.QuicConfig{ .alpn = &.{} };

/// Zig 0.16.0 compat: milliTimestamp() was removed.
fn milliTimestamp() i64 {
    return compat.milliTimestamp();
}

/// Zig 0.16 compat: replacement for removed std.time.nanoTimestamp().
fn nanoTimestampCompat() i128 {
    return compat.nanoTimestamp();
}

/// Zig 0.16.0 compat: std.Thread.sleep() was removed.
fn nanosleep(ns: u64) void {
    compat.threadSleep(ns);
}

/// Errors that can occur during QUIC operations.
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
    HandshakeFailed,
    HandshakeError,
    /// The handshake reached `handshake_timeout_ms`.
    HandshakeTimeout,
    Timeout,
    WouldBlock,
    Closed,
    InvalidState,
    TransportParametersFailed,
    FlowControlViolation,
    ProtocolViolation,
    IdleTimeout,
    ConnectionClosed,
    /// The peer reset the stream: its data is not complete.
    StreamReset,
    /// The stream is over, but whether the peer finished or reset it was
    /// forgotten: see `api.readStreamResult`.
    StreamEndUnknown,
    /// A callback of the endpoint used a server stream or connection. That
    /// would wait for the poll that runs the callback. Do it on another
    /// thread, or after the poll.
    CalledFromPoll,
};

/// How long a stream helper waits without any progress before it returns
/// `error.Timeout`: the default idle timeout of a connection. Change it per
/// stream with `io_timeout_ms`.
pub const default_io_timeout_ms: u32 = 30_000;
/// `close` cannot report a failure and often runs in a `defer`, so it retries
/// a FIN, RESET_STREAM or CONNECTION_CLOSE that the socket refuses only this
/// long.
const close_timeout_ms: u32 = 1_000;
/// One wait inside a server stream helper. Other threads cannot use their
/// streams while it polls, so it is short.
const server_wait_ms: u32 = 1;
/// One wait inside a client stream helper; an arriving packet ends it.
const client_wait_ms: i32 = 10;
/// Error code of the RESET_STREAM that `close` sends after a failed `writeAll`.
/// The meaning of these codes belongs to the application protocol, which this
/// layer does not know; use `api.resetStream` before `close` to choose one.
const incomplete_write_code: u64 = 0;

/// Limits how long a stream helper waits without progress.
const Patience = struct {
    timeout_ms: u32,
    since_ns: i128,
    waited: bool = false,

    fn init(timeout_ms: u32) Patience {
        return .{ .timeout_ms = timeout_ms, .since_ns = compat.monotonicNanoTimestamp() };
    }

    fn progress(self: *Patience) void {
        self.since_ns = compat.monotonicNanoTimestamp();
        self.waited = false;
    }

    /// Let `stream` work on the network once, or give up.
    fn wait(self: *Patience, stream: anytype) error{Timeout}!void {
        if (self.expired()) return error.Timeout;
        stream.waitForNetwork();
    }

    /// Unless the timeout is 0, allow one wait even if this thread was not
    /// scheduled for longer than the timeout.
    fn expired(self: *Patience) bool {
        const waited = self.waited;
        self.waited = true;
        if (!waited and self.timeout_ms > 0) return false;
        const elapsed = compat.monotonicNanoTimestamp() - self.since_ns;
        return elapsed >= @as(i128, self.timeout_ms) * std.time.ns_per_ms;
    }
};

pub const RecvEnd = enum { open, finished, reset };

/// Stream operations that `QuicStream` and `QuicClientStream` share. `stream`
/// has `connection()`, `enterIo()`, `leaveIo()`, `waitForNetwork()` and the
/// fields used here. Only a single attempt runs inside enterIo, never a wait.
const stream_ops = struct {
    /// Errors that mean "nothing happened, try again later".
    fn isTransient(err: anyerror) bool {
        return switch (err) {
            error.WouldBlock, error.FlowControlBlocked, error.KeysNotReady => true,
            else => false,
        };
    }

    fn write(stream: anytype, data: []const u8) !usize {
        try stream.enterIo();
        defer stream.leaveIo();
        const sid = stream.quic_stream_id orelse return QuicError.StreamFailed;
        const qc = try stream.connection();
        if (api.isDrained(qc)) return QuicError.ConnectionClosed;
        const n = try api.writeStream(qc, sid, data, false);
        stream.unsent -|= n;
        return n;
    }

    fn writeAll(stream: anytype, data: []const u8) !void {
        stream.transferred = 0;
        if (data.len == 0) return;
        // The caller may send what an earlier call left over in parts.
        stream.unsent = @max(stream.unsent, data.len);
        var patience = Patience.init(stream.io_timeout_ms);
        while (stream.transferred < data.len) {
            // 0: the congestion window is full or the handshake still runs.
            const n = write(stream, data[stream.transferred..]) catch |err| blk: {
                if (!isTransient(err)) return err;
                break :blk 0;
            };
            if (n == 0) {
                try patience.wait(stream);
                continue;
            }
            stream.transferred += n;
            patience.progress();
        }
    }

    /// Read what is there now: first the bytes an incomplete `readLine` left.
    fn read(stream: anytype, buf: []u8) !usize {
        const sid = stream.quic_stream_id orelse return QuicError.StreamFailed;
        const kept = @min(buf.len, stream.partial_line.items.len);
        if (kept > 0) {
            @memcpy(buf[0..kept], stream.partial_line.items[0..kept]);
            dropPrefix(&stream.partial_line, kept);
            return kept;
        }
        return readNew(stream, sid, buf);
    }

    fn readNew(stream: anytype, sid: api.QuicStreamId, buf: []u8) !usize {
        try stream.enterIo();
        defer stream.leaveIo();
        const qc = try stream.connection();
        switch (stream.recv_end) {
            .open => {},
            .finished => return 0,
            .reset => return QuicError.StreamReset,
        }
        const result = api.readStreamResult(qc, sid, buf) catch |err| switch (err) {
            error.StreamReset => {
                stream.recv_end = .reset;
                return QuicError.StreamReset;
            },
            else => return err,
        };
        if (result.fin) stream.recv_end = .finished;
        return result.len;
    }

    fn readAll(stream: anytype, buf: []u8) !usize {
        stream.transferred = 0;
        var patience = Patience.init(stream.io_timeout_ms);
        while (stream.transferred < buf.len) {
            const n = read(stream, buf[stream.transferred..]) catch |err| {
                if (err != error.WouldBlock) return err;
                try patience.wait(stream);
                continue;
            };
            if (n == 0) break;
            stream.transferred += n;
            patience.progress();
        }
        return stream.transferred;
    }

    fn readLine(stream: anytype, max_size: usize, interrupt_check: ?*const fn () bool) ![]u8 {
        const line = &stream.partial_line;
        var patience = Patience.init(stream.io_timeout_ms);
        var searched: usize = 0;
        while (true) {
            stream.transferred = line.items.len;
            if (interrupt_check) |interrupted| {
                if (interrupted()) return error.Interrupted;
            }
            const sid = stream.quic_stream_id orelse return QuicError.StreamFailed;
            if (max_size == 0) return error.EndOfStream;
            if (lineLength(line.items, searched, max_size)) |len| {
                const out = try stream.allocator.dupe(u8, line.items[0..len]);
                dropPrefix(line, len);
                stream.transferred = len;
                return out;
            }
            searched = line.items.len;
            // Room first: a byte that was read must not be lost.
            try line.ensureUnusedCapacity(stream.allocator, 1);
            var one: [1]u8 = undefined;
            const n = readNew(stream, sid, &one) catch |err| {
                if (err != error.WouldBlock or line.items.len == 0) return err;
                try patience.wait(stream);
                continue;
            };
            if (n == 0) return if (line.items.len == 0) error.EndOfStream else error.UnexpectedEndOfStream;
            line.appendAssumeCapacity(one[0]);
            patience.progress();
        }
    }

    /// Length of the line at the start of `bytes`, or null if it is not
    /// complete. The first `searched` bytes hold no newline.
    fn lineLength(bytes: []const u8, searched: usize, max_size: usize) ?usize {
        const end = @min(bytes.len, max_size);
        if (searched < end) {
            if (std.mem.indexOfScalar(u8, bytes[searched..end], '\n')) |i| return searched + i + 1;
        }
        return if (bytes.len >= max_size) max_size else null;
    }

    fn dropPrefix(list: *std.ArrayList(u8), len: usize) void {
        std.mem.copyForwards(u8, list.items, list.items[len..]);
        list.items.len -= len;
    }

    fn sendEnd(stream: anytype, end: enum { fin, reset }) !void {
        try stream.enterIo();
        defer stream.leaveIo();
        const sid = stream.quic_stream_id orelse return QuicError.StreamFailed;
        const qc = try stream.connection();
        if (api.isDrained(qc)) return QuicError.ConnectionClosed;
        if (end == .reset) return api.resetStream(qc, sid, incomplete_write_code);
        // Not writeStream: with a full congestion window that returns 0 and
        // sends no FIN, and it wants data credit, which a FIN does not need.
        return api.closeStream(qc, sid, 0);
    }

    fn finish(stream: anytype) !void {
        var patience = Patience.init(stream.io_timeout_ms);
        while (true) {
            sendEnd(stream, .fin) catch |err| {
                if (!isTransient(err)) return err;
                try patience.wait(stream);
                continue;
            };
            stream.unsent = 0;
            return;
        }
    }

    /// Drop what the peer sends, so that the stream can end without us.
    fn stopReading(stream: anytype) void {
        stream.enterIo() catch return refuseInPoll("close");
        defer stream.leaveIo();
        const sid = stream.quic_stream_id orelse return;
        const qc = stream.connection() catch return;
        if (api.isDrained(qc)) return;
        api.discardStream(qc, sid) catch |err| {
            logger.warn("stream {d} stays open: {s}", .{ sid, @errorName(err) });
        };
    }

    fn close(stream: anytype) void {
        if (stream.insidePoll()) return refuseInPoll("close");
        const sid = stream.quic_stream_id orelse return;
        defer stream.quic_stream_id = null;
        const qc = stream.connection() catch return;
        // Nobody can read it after this.
        defer stopReading(stream);
        // Bit 1 marks a unidirectional stream (RFC 9000 §2.1): one that the
        // peer opened has nothing to finish.
        if (sid & 0x2 != 0 and qc.isPeerInitiatedStream(sid)) return;
        var patience = Patience.init(@min(stream.io_timeout_ms, close_timeout_ms));
        while (true) {
            // After a failed writeAll, a FIN would make the data look complete.
            return sendEnd(stream, if (stream.unsent > 0) .reset else .fin) catch |err| switch (err) {
                // Finished or reset already, or no peer left to tell.
                error.StreamStopped, error.ConnectionClosed => {},
                // The peer has never heard of this stream.
                error.KeysNotReady, error.FlowControlBlocked => {},
                error.WouldBlock => {
                    patience.wait(stream) catch {
                        logger.warn("stream {d} closed without telling the peer: the socket accepts no data", .{sid});
                        return;
                    };
                    continue;
                },
                else => logger.warn("stream {d} closed without telling the peer: {s}", .{ sid, @errorName(err) }),
            };
        }
    }
};

/// For calls that cannot return `error.CalledFromPoll`.
fn refuseInPoll(comptime call: []const u8) void {
    logger.err(call ++ " did nothing: a callback of the endpoint must not use server objects", .{});
}

/// Close the connection and tell the peer. Retries for a short time while the
/// socket is full, without `poll_sync`, so that other threads go on.
fn closeInner(qc: *api.QuicConnection, poll_sync: ?*PollSync) void {
    var patience = Patience.init(close_timeout_ms);
    while (true) {
        const result = blk: {
            if (poll_sync) |ps| ps.enterIo();
            defer if (poll_sync) |ps| ps.leaveIo();
            break :blk api.closeConnection(qc, 0);
        };
        result catch |err| {
            // During the handshake the connection is closed in any case.
            if (err == error.WouldBlock and !api.isDrained(qc) and !patience.expired()) {
                nanosleep(std.time.ns_per_ms);
                continue;
            }
            logger.warn("connection closed without telling the peer: {s}", .{@errorName(err)});
        };
        return;
    }
}

pub const PollSync = @import("poll_sync.zig").PollSync;

/// High-level QUIC transport for managing endpoints and connections.
pub const QuicTransport = struct {
    allocator: std.mem.Allocator,
    config: Config,
    endpoint: ?*api.QuicEndpoint = null,
    connections: std.ArrayList(*QuicConnection),
    connections_mutex: std.Io.Mutex = std.Io.Mutex.init,
    pending_destroy: std.ArrayList(*api.QuicConnection),
    pending_destroy_mutex: std.Io.Mutex = std.Io.Mutex.init,
    /// Wrapped connections that are not destroyed yet. `pending_destroy` has
    /// room for all of them, so that queueing one cannot fail. Protected by
    /// `pending_destroy_mutex`, which nobody may hold while entering
    /// `poll_sync` or destroying a connection; see `drainPendingDestroy`.
    destroy_slots: usize = 0,
    poll_sync: PollSync = .{},
    /// Path to the TLS certificate file.
    cert_path: ?[]const u8,
    /// Path to the TLS private key file.
    key_path: ?[]const u8,
    /// Internal QUIC configuration object.
    quic_config: ?*api.QuicConfig = null,

    /// Configuration options for the QUIC transport.
    pub const Config = struct {
        address: []const u8 = "0.0.0.0",
        port: u16 = 7567,
        // Implementation guard to cap concurrent connections; not normative.
        max_connections: usize = 1000,
        // RFC 9000 §10.1 idle timeout (converted to transport config later)
        idle_timeout_ms: u64 = 30000,
        // RFC 9000 §4.1 flow control: received data that the application has
        // not read yet, per stream and per connection. The defaults are those
        // of QuicConfig.
        max_stream_data: u64 = quic_defaults.max_stream_data,
        max_data: u64 = quic_defaults.max_data,
        /// See QuicConfig.handshake_timeout_ms; 0 = no limit.
        handshake_timeout_ms: u32 = quic_defaults.handshake_timeout_ms,
        /// See QuicConfig.max_half_open_connections; 0 = no limit.
        max_half_open_connections: usize = quic_defaults.max_half_open_connections,
        /// See QuicConfig.keep_alive_interval_ms; 0 = no keep-alives.
        keep_alive_interval_ms: u32 = 0,
        /// Path to the TLS certificate file.
        /// Required for secure server operation.
        cert_path: ?[]const u8 = null,
        /// Path to the TLS private key file.
        /// Required for secure server operation.
        key_path: ?[]const u8 = null,
        /// Path to a PEM file with the CA certificates that are trusted for
        /// client certificates, and no others. Needs `require_client_cert`:
        /// `listen` fails with error.CaPathWithoutRequireClientCert without it,
        /// and with error.CertificateError if the file cannot be used.
        ca_path: ?[]const u8 = null,
        /// Controls TLS certificate validation only. When true, self-signed and
        /// expired certificates are accepted. Does NOT affect Retry integrity
        /// verification, connection ID matching, or amplification protection.
        /// For development and testing only — never enable in production.
        /// Refused with error.InsecureTestingNotEnabled unless the build sets
        /// `-Dtls-insecure-testing=true`.
        allow_insecure: bool = false,
        /// Auto-generate a self-signed certificate if cert/key are missing. Off by default.
        auto_generate_certs: bool = false,
        /// Require client certificate authentication (mTLS). Server only.
        /// `ca_path` names the trusted CAs. Without it, the process-wide trust
        /// store decides, which trusts nothing unless the application sets it.
        require_client_cert: bool = false,
        /// Validate each client's address with a Retry packet before keeping
        /// state for it (RFC 9000 §8.1.2). Off by default, because it adds a
        /// round trip to every handshake. Without it a spoofed ClientHello
        /// costs a connection, and draws up to three times its size in
        /// answers (§8.1). Turn it on for servers that face untrusted networks.
        enable_retry: bool = false,
    };

    /// Initializes a new QUIC transport with the given configuration.
    pub fn init(allocator: std.mem.Allocator, config: Config) !QuicTransport {
        return QuicTransport{
            .allocator = allocator,
            .config = config,
            .connections = try std.ArrayList(*QuicConnection).initCapacity(allocator, 0),
            .pending_destroy = try std.ArrayList(*api.QuicConnection).initCapacity(allocator, 0),
            .cert_path = config.cert_path,
            .key_path = config.key_path,
        };
    }

    /// Deinitializes the transport, closing all connections and releasing resources.
    pub fn deinit(self: *QuicTransport) void {
        self.drainPendingDestroy();

        self.connections_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        var conns = self.connections;
        self.connections = .empty;
        self.connections_mutex.unlock(std.Io.Threaded.global_single_threaded.io());

        for (conns.items) |conn| {
            const inner = conn.quic_connection orelse conn.inner;
            conn.close();
            if (self.endpoint) |ep| {
                destroyUnderEndpointLock(ep, inner);
            } else {
                inner.deinit();
            }
            conn.releaseStreams();
            self.allocator.destroy(conn);
        }
        conns.deinit(self.allocator);

        self.drainPendingDestroy();
        self.pending_destroy.deinit(self.allocator);
        // Now deinitialize endpoint
        if (self.endpoint) |ep| {
            api.endpointDeinit(ep);
            self.endpoint = null;
        }
        if (self.quic_config) |cfg| {
            tls_files.freeCredentials(self.allocator, cfg);
            self.allocator.destroy(cfg);
            self.quic_config = null;
        }
    }

    /// Starts listening for incoming QUIC connections on the configured address and port.
    ///
    /// RFC 9000 §7.1 requires servers to validate client addresses before
    /// completing the handshake; this listener ensures Initial padding and
    /// optional Retry support via the shared `QuicConfig` knobs. Certificate
    /// loading adheres to RFC 9001 §4.4 expectations for TLS server endpoints.
    pub fn listen(self: *QuicTransport) !void {
        // CANARY: REQ=REQ-GQL-074; FEATURE="Network Transport"; ASPECT=QUICListener; STATUS=TESTED; TEST=e2e_quic_startup; OWNER=wire; UPDATED=2025-09-25
        if (self.endpoint != null) return error.AlreadyListening;

        const cert_path = self.cert_path orelse {
            logger.debugPrint("{{\"component\":\"transport\",\"error\":\"missing certificate path\"}}\n", .{});
            return QuicError.CertificateError;
        };
        const key_path = self.key_path orelse {
            logger.debugPrint("{{\"component\":\"transport\",\"error\":\"missing private key path\"}}\n", .{});
            return QuicError.CertificateError;
        };

        if (self.config.ca_path != null and !self.config.require_client_cert) {
            logger.warn("quic_server: ca_path is set but require_client_cert is not: clients would not be authenticated", .{});
            return error.CaPathWithoutRequireClientCert;
        }
        const client_ca = if (self.config.ca_path) |path| try tls_files.loadCertificates(self.allocator, path) else null;
        errdefer if (client_ca) |ders| tls_files.freeCertificates(self.allocator, ders);

        // Check if certificates exist
        var cert_exists = true;
        std.Io.Dir.cwd().access(std.Io.Threaded.global_single_threaded.io(), cert_path, .{}) catch {
            cert_exists = false;
        };
        var key_exists = true;
        std.Io.Dir.cwd().access(std.Io.Threaded.global_single_threaded.io(), key_path, .{}) catch {
            key_exists = false;
        };

        const bind_host = if (std.mem.eql(u8, self.config.address, "localhost"))
            "127.0.0.1"
        else
            self.config.address;
        const bind_addr = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ bind_host, self.config.port });
        defer self.allocator.free(bind_addr);

        // Auto-generate self-signed certificates only when explicitly enabled.
        if (!cert_exists or !key_exists) {
            if (self.config.auto_generate_certs) {
                try self.generateSelfSignedCert(cert_path, key_path);
                logger.debugPrint("TLS_CERT_AUTOGENERATED cert_path=\"{s}\" key_path=\"{s}\"\n", .{ cert_path, key_path });
                cert_exists = true;
                key_exists = true;
            } else {
                logger.debugPrint("{{\"component\":\"transport\",\"error\":\"certificate or key missing\"}}\n", .{});
                return QuicError.CertificateError;
            }
        }

        // Print startup JSON exactly once
        logger.debugPrint("{{\"component\":\"transport\",\"transport\":\"quic\",\"tls\":\"true\",\"port\":{}}}\n", .{self.config.port});
        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"server startup\",\"use_tls\":true,\"cert_exists\":{},\"key_exists\":{}}}\n", .{ cert_exists, key_exists });

        // Load certificate files (TLS required)
        var inline_cert_der: ?[]u8 = null;
        errdefer if (inline_cert_der) |cert| self.allocator.free(cert);
        var inline_priv_key: ?[]u8 = null;
        errdefer if (inline_priv_key) |key| tls_files.freeKey(self.allocator, key);
        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"loading certificate files\",\"cert_path\":\"{s}\",\"key_path\":\"{s}\"}}\n", .{ cert_path, key_path });

        const tls_io = std.Io.Threaded.global_single_threaded.io();
        const cert_file = std.Io.Dir.cwd().openFile(tls_io, cert_path, .{}) catch |err| {
            logger.debugPrint("{{\"level\":\"ERROR\",\"component\":\"quic_server\",\"msg\":\"failed to open certificate file\",\"path\":\"{s}\",\"error\":\"{}\"}}\n", .{ cert_path, err });
            return QuicError.CertificateError;
        };
        defer cert_file.close(tls_io);

        const cert_stat = try cert_file.stat(tls_io);
        const cert_size = cert_stat.size;
        const cert_pem = try self.allocator.alloc(u8, cert_size);
        defer self.allocator.free(cert_pem);
        _ = try cert_file.readPositionalAll(tls_io, cert_pem, 0);
        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"loaded certificate\",\"size\":{}}}\n", .{cert_size});

        inline_cert_der = api.pem.parseCertificate(self.allocator, cert_pem) catch |err| {
            logger.debugPrint("{{\"level\":\"ERROR\",\"component\":\"quic_server\",\"msg\":\"failed to parse certificate\",\"path\":\"{s}\",\"error\":\"{}\"}}\n", .{ cert_path, err });
            return QuicError.CertificateError;
        };

        const key_file = std.Io.Dir.cwd().openFile(tls_io, key_path, .{}) catch |err| {
            logger.debugPrint("{{\"level\":\"ERROR\",\"component\":\"quic_server\",\"msg\":\"failed to open private key file\",\"path\":\"{s}\",\"error\":\"{}\"}}\n", .{ key_path, err });
            return QuicError.CertificateError;
        };
        defer key_file.close(tls_io);

        const key_stat = try key_file.stat(tls_io);
        const key_size = key_stat.size;
        const key_pem = try self.allocator.alloc(u8, key_size);
        defer tls_files.freeKey(self.allocator, key_pem);
        _ = try key_file.readPositionalAll(tls_io, key_pem, 0);
        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"loaded private key\",\"size\":{}}}\n", .{key_size});

        inline_priv_key = api.pem.parsePrivateKey(self.allocator, key_pem) catch |err| {
            logger.debugPrint("{{\"level\":\"ERROR\",\"component\":\"quic_server\",\"msg\":\"failed to parse private key\",\"path\":\"{s}\",\"error\":\"{}\"}}\n", .{ key_path, err });
            return QuicError.CertificateError;
        };

        // Initialize QUIC with TLS
        const cfg = try self.allocator.create(api.QuicConfig);
        errdefer self.allocator.destroy(cfg);
        cfg.* = .{
            .version = .v1,
            .allow_insecure = self.config.allow_insecure,
            .alpn = &[_][]const u8{"quic-zig/1"},
            .cc = .newreno,
            .enable_datagram = false,
            .enable_spin_bit = false,
            .grease = true,
            .compatible_vn = false,
            .enable_retry = self.config.enable_retry,
            .token_secret = null,
            .token_expiry_ms = 60000,
            .enable_pacing = false,
            .max_datagram_size = 1200,
            .max_data = self.config.max_data,
            .max_stream_data = self.config.max_stream_data,
            .max_idle_timeout_ms = @intCast(self.config.idle_timeout_ms),
            .handshake_timeout_ms = self.config.handshake_timeout_ms,
            .max_half_open_connections = self.config.max_half_open_connections,
            .keep_alive_interval_ms = self.config.keep_alive_interval_ms,
            .max_udp_payload = 1350,
            .cert_path = cert_path,
            .key_path = key_path,
            .ca_path = if (self.config.ca_path) |p| p else null,
            .aead_confidentiality_limit_override = null,
            .aead_integrity_limit_override = null,
            .max_connections = self.config.max_connections,
            .inline_server_cert_der = inline_cert_der,
            .inline_server_priv_p256 = inline_priv_key,
            .require_client_cert = self.config.require_client_cert,
            .inline_client_ca_der = client_ca,
        };

        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"initializing endpoint\",\"bind_addr\":\"{s}\"}}\n", .{bind_addr});
        self.endpoint = try api.endpointInit(&self.allocator, bind_addr, cfg);
        self.quic_config = cfg;
        logger.debugPrint("{{\"level\":\"DEBUG\",\"component\":\"quic_server\",\"msg\":\"endpoint initialized successfully\"}}\n", .{});

        // Print startup log in JSON format
        if (self.config.require_client_cert) {
            logger.debugPrint("{{\"level\":\"INFO\",\"msg\":\"mTLS: client certs required\"}}\n", .{});
        }
        logger.debugPrint("{{\"component\":\"transport\",\"transport\":\"quic\",\"tls\":\"true\",\"port\":{d}}}\n", .{self.config.port});
    }

    fn generateSelfSignedCert(_: *QuicTransport, cert_path: []const u8, key_path: []const u8) !void {
        // Process spawning allocates argv/environment storage. The global
        // single-threaded Io uses a failing allocator, even when no worker
        // threads are needed. Keep this startup operation synchronous.
        var threaded = std.Io.Threaded.init(std.heap.smp_allocator, .{
            .async_limit = .nothing,
            .concurrent_limit = .nothing,
        });
        defer threaded.deinit();
        const gen_io = threaded.io();
        if (std.fs.path.dirname(cert_path)) |dir| {
            std.Io.Dir.cwd().createDirPath(gen_io, dir) catch {};
        }
        if (std.fs.path.dirname(key_path)) |dir| {
            std.Io.Dir.cwd().createDirPath(gen_io, dir) catch {};
        }

        // Generate self-signed certificate using OpenSSL command
        var child = try std.process.spawn(gen_io, .{
            .argv = &[_][]const u8{
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "365",
                "-subj",
                "/CN=localhost",
            },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        defer child.kill(gen_io);
        const term = try child.wait(gen_io);

        if (term != .exited or term.exited != 0) {
            return QuicError.CertificateError;
        }

        // Set secure permissions (0600)
        // On Windows, chmod is not supported, so we skip permission changes
        if (builtin.os.tag != .windows) {
            const cert_file = try std.Io.Dir.cwd().openFile(gen_io, cert_path, .{});
            defer cert_file.close(gen_io);
            try cert_file.setPermissions(gen_io, std.Io.File.Permissions.fromMode(0o600));

            const key_file = try std.Io.Dir.cwd().openFile(gen_io, key_path, .{});
            defer key_file.close(gen_io);
            try key_file.setPermissions(gen_io, std.Io.File.Permissions.fromMode(0o600));
        }
    }

    /// `api.destroy` requires the endpoint mutex (it mutates conns/accepted/
    /// retired and may release + re-acquire `mu` while waiting for poll workers
    /// that pin the connection). Take the same locks, in the same order, as
    /// geode's deferred-destroy drain: pto_lifetime_mu -> mu.
    fn destroyUnderEndpointLock(ep: *api.QuicEndpoint, inner: *api.QuicConnection) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        ep.pto_lifetime_mu.lockUncancelable(io);
        defer ep.pto_lifetime_mu.unlock(io);
        ep.mu.lockUncancelable(io);
        defer ep.mu.unlock(io);
        api.destroy(ep, inner);
    }

    /// Process deferred connection destructions queued by worker threads.
    /// Must be called by the polling thread, but not in a callback of the
    /// endpoint: it can wait for the callback that runs.
    ///
    /// Order: `PollSync` first, then `pending_destroy_mutex`, and that one is
    /// free again before a connection is destroyed. Both waiting for a turn and
    /// `destroyUnderEndpointLock` wait for running polls, whose callbacks may
    /// take the mutex (`tryAccept`).
    pub fn drainPendingDestroy(self: *QuicTransport) void {
        // Without work, do not hold up stream calls.
        if (!self.hasPendingDestroy()) return;

        self.poll_sync.enterPoll();
        defer self.poll_sync.leavePoll();

        while (self.takePendingDestroy()) |inner_conn| {
            if (self.endpoint) |ep| {
                destroyUnderEndpointLock(ep, inner_conn);
            } else {
                inner_conn.deinit();
            }
        }
    }

    fn hasPendingDestroy(self: *QuicTransport) bool {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.pending_destroy_mutex.lockUncancelable(io);
        defer self.pending_destroy_mutex.unlock(io);
        return self.pending_destroy.items.len != 0;
    }

    /// The next connection to destroy. Gives its slot back.
    fn takePendingDestroy(self: *QuicTransport) ?*api.QuicConnection {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.pending_destroy_mutex.lockUncancelable(io);
        defer self.pending_destroy_mutex.unlock(io);
        const inner_conn = self.pending_destroy.pop() orelse return null;
        self.destroy_slots -|= 1;
        return inner_conn;
    }

    fn reserveDestroySlot(self: *QuicTransport) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.pending_destroy_mutex.lockUncancelable(io);
        defer self.pending_destroy_mutex.unlock(io);
        try self.pending_destroy.ensureTotalCapacity(self.allocator, self.destroy_slots + 1);
        self.destroy_slots += 1;
    }

    fn releaseDestroySlot(self: *QuicTransport) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.pending_destroy_mutex.lockUncancelable(io);
        defer self.pending_destroy_mutex.unlock(io);
        self.destroy_slots -= 1;
    }

    fn wrapAcceptedConnection(self: *QuicTransport, quic_conn: *api.QuicConnection) !*QuicConnection {
        try self.reserveDestroySlot();
        errdefer self.releaseDestroySlot();
        const conn = try self.allocator.create(QuicConnection);
        errdefer self.allocator.destroy(conn);
        conn.* = QuicConnection{
            .allocator = self.allocator,
            .quic_connection = quic_conn,
            .inner = quic_conn,
            .streams = .empty,
            .poll_sync = &self.poll_sync,
            .endpoint = self.endpoint,
        };

        self.connections_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.connections_mutex.unlock(std.Io.Threaded.global_single_threaded.io());
        try self.connections.append(self.allocator, conn);
        return conn;
    }

    /// Accepts an incoming QUIC connection from a client.
    ///
    /// Blocks for up to ~3 seconds waiting for a connection with incoming
    /// streams (completed handshake per RFC 9000 §7.2).
    ///
    /// This method drives endpoint polling internally so it can be used as
    /// the sole event driver.  For lower idle-CPU usage, prefer calling
    /// poll() on a dedicated thread and using tryAccept() or
    /// waitForAccepted() to dequeue connections.
    pub fn accept(self: *QuicTransport) !*QuicConnection {
        if (self.endpoint) |ep| {
            var pending_conn: ?*api.QuicConnection = null;
            const deadline = milliTimestamp() + 3000;

            while (milliTimestamp() < deadline) {
                self.drainPendingDestroy();

                // Drive one poll cycle to process packets / advance handshakes.
                self.poll_sync.enterPoll();
                ep.poll(50) catch |err| {
                    self.poll_sync.leavePoll();
                    return err;
                };
                self.poll_sync.leavePoll();

                if (pending_conn == null) {
                    pending_conn = api.tryAccept(ep);
                }
                if (pending_conn) |qc| {
                    if (api.hasIncomingStreams(qc)) {
                        return self.wrapAcceptedConnection(qc);
                    }
                }
            }

            if (pending_conn) |qc| {
                return self.wrapAcceptedConnection(qc);
            }
            return QuicError.WouldBlock;
        }
        return QuicError.InvalidState;
    }

    /// Attempt to accept without blocking.
    ///
    /// This is a lightweight O(1) check of the accepted queue.  It does NOT
    /// call poll() — the caller must ensure poll() is driven separately
    /// (e.g. on a dedicated thread or interleaved in the event loop) so that
    /// incoming packets are processed and connections reach the accepted queue.
    ///
    /// Previous behaviour called ep.poll(10) on every invocation, which caused
    /// ~40% idle CPU when called in a loop due to repeated PollSync locking,
    /// timer processing, and syscall overhead.
    pub fn tryAccept(self: *QuicTransport) ?*QuicConnection {
        const ep = self.endpoint orelse return null;
        const qc = api.tryAccept(ep) orelse return null;
        return self.wrapAcceptedConnection(qc) catch null;
    }

    /// Block until a connection is available or timeout expires.
    ///
    /// Unlike accept(), this does NOT drive endpoint polling.  The caller
    /// must ensure poll() is called on a separate thread so that incoming
    /// packets are processed and the handshake completes.  Uses a condition
    /// variable internally so idle CPU is near zero.
    ///
    /// The connection may still be in its handshake. Every call must have
    /// returned before the transport is closed: closing it does not wake a
    /// waiting thread.
    pub fn waitForAccepted(self: *QuicTransport, timeout_ms: u32) ?*QuicConnection {
        const ep = self.endpoint orelse return null;
        const qc = api.waitForAccepted(ep, timeout_ms) orelse return null;
        return self.wrapAcceptedConnection(qc) catch null;
    }

    fn untrackConnection(self: *QuicTransport, conn: *QuicConnection) bool {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.connections_mutex.lockUncancelable(io);
        defer self.connections_mutex.unlock(io);
        const i = std.mem.indexOfScalar(*QuicConnection, self.connections.items, conn) orelse return false;
        _ = self.connections.swapRemove(i);
        return true;
    }

    /// Remove, close, and reclaim a connection wrapper and its streams. They
    /// must not be used any more. A connection that this transport does not
    /// own, for example one that was destroyed already, is ignored. Does
    /// nothing but log an error in a callback of the endpoint.
    pub fn destroyConnection(self: *QuicTransport, conn: *QuicConnection) void {
        if (self.poll_sync.isPolling()) return refuseInPoll("destroyConnection");
        if (!self.untrackConnection(conn)) {
            logger.warn("destroyConnection: the transport does not own this connection", .{});
            return;
        }
        const inner = conn.quic_connection orelse conn.inner;
        conn.close();
        self.pending_destroy_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        // wrapAcceptedConnection reserved the room.
        self.pending_destroy.appendAssumeCapacity(inner);
        self.pending_destroy_mutex.unlock(std.Io.Threaded.global_single_threaded.io());
        conn.releaseStreams();
        self.allocator.destroy(conn);
    }

    /// Polls the endpoint for network events with the specified timeout in milliseconds.
    ///
    /// RFC 9000 §6 mandates timers for loss detection and idle timeout. We feed
    /// the endpoint so that PTO/idle timers managed by recovery (RFC 9002) fire.
    ///
    /// Several threads may poll. Polls and stream calls take turns: a call
    /// waits for the polls that run, new polls wait for the call. So a long
    /// `timeout_ms` delays stream calls of other threads by up to that time.
    ///
    /// Also frees the connections given to `destroyConnection`, so that a
    /// server which polls and uses tryAccept() does not collect them.
    pub fn poll(self: *QuicTransport, timeout_ms: u32) !void {
        self.drainPendingDestroy();
        if (self.endpoint) |ep| {
            const timeout_i32: i32 = if (timeout_ms > std.math.maxInt(i32))
                std.math.maxInt(i32)
            else
                @intCast(timeout_ms);
            self.poll_sync.enterPoll();
            defer self.poll_sync.leavePoll();
            try api.poll(ep, timeout_i32);
        }
    }
};

/// Represents an active QUIC connection that can manage multiple streams.
pub const QuicConnection = struct {
    allocator: std.mem.Allocator,
    quic_connection: ?*api.QuicConnection,
    /// Compatibility alias used by geode integration.
    inner: *api.QuicConnection,
    streams: std.ArrayList(*QuicStream),
    /// Protects `streams`. Taken inside `PollSync.enterIo` and before the lock
    /// of the inner connection.
    streams_mutex: std.Io.Mutex = .init,
    streams_init: bool = false,
    next_stream_id: usize = 0,
    poll_sync: ?*PollSync = null,
    /// Lets the stream helpers poll when no other thread does.
    endpoint: ?*api.QuicEndpoint = null,

    /// Close the connection and tell the peer. Streams end without a FIN, so
    /// that the peer does not take unfinished data for complete: call `close`
    /// or `finish` on them first. Data that the peer has not acknowledged is
    /// not sent again.
    ///
    /// The streams stay valid and return `error.StreamFailed` until the
    /// transport frees this connection.
    ///
    /// Does nothing but log an error in a callback of the endpoint.
    pub fn close(self: *QuicConnection) void {
        if (self.insidePoll()) return refuseInPoll("QuicConnection.close");
        const qc = blk: {
            if (self.poll_sync) |ps| ps.enterIo();
            defer if (self.poll_sync) |ps| ps.leaveIo();
            {
                self.lockStreams();
                defer self.unlockStreams();
                for (self.streams.items) |s| s.quic_stream_id = null;
            }
            defer self.quic_connection = null;
            break :blk self.quic_connection orelse return;
        };
        // The endpoint keeps the connection until the transport destroys it.
        closeInner(qc, self.poll_sync);
    }

    /// Whether this thread runs a callback of the endpoint.
    fn insidePoll(self: *QuicConnection) bool {
        return if (self.poll_sync) |ps| ps.isPolling() else false;
    }

    fn enterIo(self: *QuicConnection) QuicError!void {
        const ps = self.poll_sync orelse return;
        if (!ps.tryEnterIo()) return QuicError.CalledFromPoll;
    }

    fn lockStreams(self: *QuicConnection) void {
        self.streams_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    fn unlockStreams(self: *QuicConnection) void {
        self.streams_mutex.unlock(std.Io.Threaded.global_single_threaded.io());
    }

    /// Free the streams that the application did not destroy.
    fn releaseStreams(self: *QuicConnection) void {
        for (self.streams.items) |s| s.free();
        self.streams.deinit(self.allocator);
        self.streams = .empty;
        self.streams_init = false;
    }

    /// Accepts an incoming bidirectional stream on this connection.
    ///
    /// RFC 9000 §2.1 permits peers to open bidirectional streams subject to
    /// MAX_STREAMS credit. The underlying API enforces those limits before this
    /// helper returns a live `QuicStream`.
    ///
    /// Returns each stream once, also when several threads call this, and
    /// `error.WouldBlock` if there is no new one. More data on a stream does
    /// not return it again, not even after it was closed or destroyed. Do
    /// not call `api.acceptStream` on the same connection.
    pub fn acceptStream(self: *QuicConnection) !*QuicStream {
        // CANARY: REQ=REQ-GQL-074; FEATURE="Network Transport"; ASPECT=QUICStream; STATUS=TESTED; TEST=TestCANARY_REQ_GQL_074_QUICStream; OWNER=wire; UPDATED=2025-09-22

        const stream = try self.allocator.create(QuicStream);
        errdefer self.allocator.destroy(stream);

        try self.enterIo();
        defer {
            if (self.poll_sync) |ps| ps.leaveIo();
        }

        const qc = self.quic_connection orelse return QuicError.StreamFailed;

        self.lockStreams();
        defer self.unlockStreams();
        // Memory first: a stream that was accepted cannot be given back.
        try self.streams.ensureUnusedCapacity(self.allocator, 1);
        const stream_id = try api.acceptNewStream(qc);

        stream.* = QuicStream{
            .allocator = self.allocator,
            .quic_stream_id = stream_id,
            .parent_connection = self,
            .stream_id = @intCast(stream_id),
            .poll_sync = self.poll_sync,
        };

        self.streams_init = true;
        self.streams.appendAssumeCapacity(stream);
        return stream;
    }

    /// Opens a new stream on this connection, either bidirectional or unidirectional.
    ///
    /// RFC 9000 §3.1 describes stream state machines. We return a handle that
    /// keeps the stream ID for later RESET/FIN signalling.
    pub fn openStream(self: *QuicConnection, bidirectional: bool) !*QuicStream {
        // CANARY: REQ=REQ-GQL-074; FEATURE="Network Transport"; ASPECT=QUICStreamOpen; STATUS=TESTED; TEST=TestCANARY_REQ_GQL_074_QUICStreamOpen; OWNER=wire; UPDATED=2025-09-22

        const stream = try self.allocator.create(QuicStream);
        errdefer self.allocator.destroy(stream);

        try self.enterIo();
        defer {
            if (self.poll_sync) |ps| ps.leaveIo();
        }

        const qc = self.quic_connection orelse return QuicError.StreamFailed;
        self.lockStreams();
        defer self.unlockStreams();
        // Memory first: an opened stream cannot be given back.
        try self.streams.ensureUnusedCapacity(self.allocator, 1);
        const stream_id = try api.openStream(qc, bidirectional);
        stream.* = QuicStream{
            .allocator = self.allocator,
            .quic_stream_id = stream_id,
            .parent_connection = self,
            .stream_id = @intCast(stream_id),
            .poll_sync = self.poll_sync,
        };

        self.streams_init = true;
        self.streams.appendAssumeCapacity(stream);
        return stream;
    }

    /// Whether `acceptStream` has a stream to return. It can still return
    /// `error.WouldBlock`, if another thread was faster or the stream is over.
    pub fn hasIncomingStreams(self: *QuicConnection) bool {
        const qc = self.quic_connection orelse return false;
        return api.hasIncomingStreams(qc);
    }

    pub fn isDrained(self: *QuicConnection) bool {
        const qc = self.quic_connection orelse return true;
        return api.isDrained(qc);
    }

    pub fn isHandshakeConfirmed(self: *QuicConnection) bool {
        const qc = self.quic_connection orelse return false;
        return api.isHandshakeConfirmed(qc);
    }

    /// The peer's leaf certificate (DER), or null until the handshake has
    /// proven that the peer holds its private key. Always null with
    /// `allow_insecure`, which verifies nothing.
    ///
    /// The connection owns the bytes: they stay valid and unchanged until it
    /// is destroyed, also after it is closed. Copy them to keep them longer.
    pub fn getPeerCertificateDer(self: *QuicConnection) ?[]const u8 {
        const qc = self.quic_connection orelse return null;
        // One section for both: see Connection.peer_finished_verified.
        const io = std.Io.Threaded.global_single_threaded.io();
        qc.mu.lockUncancelable(io);
        defer qc.mu.unlock(io);
        return if (qc.peer_finished_verified) qc.peer_leaf_cert else null;
    }

    fn untrackStream(self: *QuicConnection, stream: *QuicStream) bool {
        self.lockStreams();
        defer self.unlockStreams();
        const i = std.mem.indexOfScalar(*QuicStream, self.streams.items, stream) orelse return false;
        _ = self.streams.swapRemove(i);
        return true;
    }

    /// Free `stream`, which must not be used any more. Data that was not read
    /// is dropped, as in `close`, but this does not end our direction: call
    /// `close` or `finish` first, or the peer waits for the end of the stream,
    /// which stays open. A stream that this connection does not own, for example one
    /// that was destroyed already, is ignored.
    ///
    /// Waits for running polls. In a callback of the endpoint, which runs
    /// inside a poll, this does nothing but log an error; the stream is then
    /// still valid, and freed with its connection at the latest.
    pub fn destroyStream(self: *QuicConnection, stream: *QuicStream) void {
        if (self.insidePoll()) return refuseInPoll("destroyStream");
        if (!self.untrackStream(stream)) {
            logger.warn("destroyStream: the connection does not own this stream", .{});
            return;
        }
        stream_ops.stopReading(stream);
        stream.free();
    }
};

/// Represents a QUIC stream for reading and writing data.
pub const QuicStream = struct {
    allocator: std.mem.Allocator,
    quic_stream_id: ?api.QuicStreamId,
    parent_connection: *QuicConnection,
    stream_id: usize = 0,
    read_buffer: []u8 = &[_]u8{},
    poll_sync: ?*PollSync = null,
    /// How long `readAll`, `writeAll`, `readLine` and `finish` wait without any
    /// progress before they return `error.Timeout`. 0: do not wait. This does
    /// not limit the whole call: a peer that moves one byte now and then keeps
    /// it going. A server needs its own limit for a request.
    io_timeout_ms: u32 = default_io_timeout_ms,
    /// Bytes that the last `readAll` or `writeAll` moved, also when it returned
    /// an error: go on with the rest of the buffer. After an error from
    /// `readLine`, the bytes of the incomplete line, which the stream keeps.
    transferred: usize = 0,
    /// Bytes of a line that `readLine` could not complete. The next read of
    /// any kind returns them first.
    partial_line: std.ArrayList(u8) = .empty,
    /// Bytes that a failed `writeAll` did not send and no write has made up
    /// for since. While this is not 0, `close` resets the stream instead of
    /// finishing it.
    unsent: usize = 0,
    /// How the peer ended the stream, once a read has reported it.
    recv_end: RecvEnd = .open,

    /// Finish the stream, if that is still open, and stop using it in both
    /// directions. The peer reads the end of the stream after all data. What
    /// it sends that was not read yet is dropped, also if it arrives later: to
    /// end only our direction and still read the answer, call `finish`. If the last `writeAll`
    /// failed and the rest was not sent since, this resets the stream instead,
    /// and the peer gets an error. The reset can also drop data from earlier,
    /// successful writes that the peer has not received yet. Does not free the
    /// stream; can be repeated.
    pub fn close(self: *QuicStream) void {
        stream_ops.close(self);
    }

    fn free(self: *QuicStream) void {
        self.partial_line.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn connection(self: *QuicStream) QuicError!*api.QuicConnection {
        return self.parent_connection.quic_connection orelse QuicError.StreamFailed;
    }

    fn insidePoll(self: *QuicStream) bool {
        return if (self.poll_sync) |ps| ps.isPolling() else false;
    }

    fn enterIo(self: *QuicStream) QuicError!void {
        const ps = self.poll_sync orelse return;
        if (!ps.tryEnterIo()) return QuicError.CalledFromPoll;
    }

    fn leaveIo(self: *QuicStream) void {
        if (self.poll_sync) |ps| ps.leaveIo();
    }

    /// Poll, unless another thread does or this one must not; then only wait.
    fn waitForNetwork(self: *QuicStream) void {
        if (self.parent_connection.endpoint) |ep| if (self.poll_sync) |ps| {
            if (ps.tryEnterPoll()) {
                defer ps.leavePoll();
                if (ep.poll(server_wait_ms)) |_| return else |err| {
                    logger.warn("poll in a stream helper failed: {s}", .{@errorName(err)});
                }
            }
        };
        nanosleep(server_wait_ms * std.time.ns_per_ms);
    }

    /// Send what can be sent now and return how much that was; 0 or
    /// `error.WouldBlock` or `error.FlowControlBlocked` if nothing.
    pub fn write(self: *QuicStream, data: []const u8) !usize {
        return stream_ops.write(self, data);
    }

    /// Send all of `data`, waiting for flow control, congestion control and the
    /// handshake as needed. On an error `transferred` says how many bytes were
    /// sent; send only the rest again. Until that is done, `close` resets the
    /// stream. The bytes are on their way, not acknowledged: keep polling so
    /// that lost ones are repeated.
    ///
    /// If no other thread polls the transport, this does, and the callbacks
    /// of the endpoint then run on this thread, for all connections. They must
    /// not use a server stream, which would wait for the poll they run in:
    /// that returns `error.CalledFromPoll`.
    ///
    /// This cannot make progress while the calling thread is inside
    /// `PollSync.enterIo`. While another thread stays there, this waits for it
    /// without a time limit.
    pub fn writeAll(self: *QuicStream, data: []const u8) !void {
        return stream_ops.writeAll(self, data);
    }

    /// Read what is there now. 0 is the end of the stream; `error.WouldBlock`
    /// means that nothing has arrived, `error.StreamReset` that the peer gave
    /// up the stream.
    pub fn read(self: *QuicStream, buf: []u8) !usize {
        return stream_ops.read(self, buf);
    }

    /// Read until `buf` is full or the stream ends, waiting for data as needed.
    /// Returns the bytes read; fewer than `buf.len` means that the stream
    /// ended. `error.StreamReset`: the peer gave up the stream, so data is
    /// missing. `error.StreamEndUnknown`: the stream is over, but it is not
    /// known any more whether data is missing; only possible after more than
    /// 1024 resets on the connection (see `api.readStreamResult`). On an error
    /// `buf[0..transferred]` holds what arrived.
    /// Polls as `writeAll` does.
    pub fn readAll(self: *QuicStream, buf: []u8) !usize {
        return stream_ops.readAll(self, buf);
    }

    /// Read a line, including its newline, of at most `max_size` bytes. The
    /// caller frees it.
    ///
    /// - `error.WouldBlock`: nothing has arrived yet. This does not wait.
    /// - `error.Timeout`: the rest of the line did not arrive in time. The
    ///   stream keeps the part that did; call again to go on.
    /// - `error.EndOfStream`: the stream ended.
    /// - `error.UnexpectedEndOfStream`: it ended within a line. `read` returns
    ///   that part.
    /// - `error.StreamReset`: the peer gave up the stream. `read` returns the
    ///   part of a line that arrived, then this error.
    /// - `error.StreamEndUnknown`: as for `readAll`.
    pub fn readLine(self: *QuicStream, max_size: usize) ![]u8 {
        return stream_ops.readLine(self, max_size, null);
    }

    /// End the stream in our direction: the peer reads the end of the stream
    /// after all data (RFC 9000 §3.1). Reading goes on. This declares the data
    /// complete, also after a failed `writeAll`.
    pub fn finish(self: *QuicStream) !void {
        return stream_ops.finish(self);
    }
};

/// Client-side QUIC support for connecting to QUIC servers.
pub const QuicClient = struct {
    allocator: std.mem.Allocator,
    endpoint: ?*api.QuicEndpoint = null,
    quic_connection: ?*api.QuicConnection = null,
    server_addr: []const u8 = "",
    server_port: u16 = 7567,
    is_quic: bool = false,
    quic_config: ?*api.QuicConfig = null,
    /// Streams that the application did not deinit.
    streams: std.ArrayList(*QuicClientStream) = .empty,
    streams_mutex: std.Io.Mutex = .init,
    // Set these before connecting.
    /// See QuicConfig.max_idle_timeout_ms.
    idle_timeout_ms: u32 = 300000,
    /// See QuicConfig.handshake_timeout_ms; 0 = no limit. `waitForHandshake`
    /// cannot wait longer than this.
    handshake_timeout_ms: u32 = quic_defaults.handshake_timeout_ms,
    /// See QuicConfig.keep_alive_interval_ms.
    keep_alive_interval_ms: u32 = 0,

    /// Initializes a new QUIC client.
    pub fn init(allocator: std.mem.Allocator) QuicClient {
        return QuicClient{
            .allocator = allocator,
        };
    }

    /// Close the connection, tell the server, and free everything including
    /// the streams, which must not be used any more. Data that the server has
    /// not acknowledged is not sent again.
    pub fn deinit(self: *QuicClient) void {
        for (self.streams.items) |stream| stream.free();
        self.streams.deinit(self.allocator);
        self.streams = .empty;
        if (self.quic_connection) |conn| {
            closeInner(conn, null);
            self.quic_connection = null;
        }
        if (self.endpoint) |ep| {
            api.endpointDeinit(ep);
            self.endpoint = null;
        }
        if (self.quic_config) |cfg| {
            tls_files.freeCredentials(self.allocator, cfg);
            self.allocator.destroy(cfg);
            self.quic_config = null;
        }
    }

    /// Connects to a QUIC server at the specified address and port.
    /// Connecting again, even after a close, needs `deinit` first.
    pub fn connect(self: *QuicClient, address: []const u8, port: u16) !void {
        return self.connectInsecure(address, port, false);
    }

    /// Connects to a QUIC server with optional insecure mode (allows self-signed certificates).
    /// Connecting again, even after a close, needs `deinit` first.
    pub fn connectInsecure(self: *QuicClient, address: []const u8, port: u16, allow_insecure: bool) !void {
        const normalized_address = if (std.mem.eql(u8, address, "localhost"))
            "127.0.0.1"
        else
            address;

        const server_addr_str = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ normalized_address, port });
        defer self.allocator.free(server_addr_str);

        const config: api.QuicConfig = .{
            .version = .v1,
            .alpn = &[_][]const u8{"quic-zig/1"},
            .cc = .newreno,
            .enable_datagram = false,
            .enable_spin_bit = false,
            .grease = true,
            .compatible_vn = false,
            .enable_retry = false,
            .token_secret = null,
            .token_expiry_ms = 60000,
            .enable_pacing = false,
            .max_datagram_size = 1200,
            .max_idle_timeout_ms = self.idle_timeout_ms,
            .handshake_timeout_ms = self.handshake_timeout_ms,
            .keep_alive_interval_ms = self.keep_alive_interval_ms,
            .max_udp_payload = 1350,
            .cert_path = null,
            .key_path = null,
            .ca_path = null,
            .allow_insecure = allow_insecure,
            .aead_confidentiality_limit_override = null,
            .aead_integrity_limit_override = null,
            .inline_server_cert_der = null,
            .inline_server_priv_p256 = null,
        };

        // With insecure mode, use localhost SNI to match self-signed CN defaults.
        const sni = if (allow_insecure) "localhost" else normalized_address;
        try self.dial(config, server_addr_str, sni);
        self.server_addr = normalized_address;
        self.server_port = port;
    }

    /// Connect with certificate validation. The paths name PEM files. `ca` is
    /// mandatory: only the CAs in it are trusted for this connection, not the
    /// process-wide trust store. `cert` and `key` go together: the client then
    /// proves its identity with the first certificate in `cert`; others in that
    /// file are not sent. A file that cannot be used, or only one of `cert` and
    /// `key`, is error.CertificateError.
    /// Connecting again, even after a close, needs `deinit` first.
    pub fn connectEx(self: *QuicClient, address: []const u8, port: u16, ca: ?[]const u8, cert: ?[]const u8, key: ?[]const u8) !void {
        const normalized_address = if (std.mem.eql(u8, address, "localhost"))
            "127.0.0.1"
        else
            address;

        const server_addr_str = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ normalized_address, port });
        defer self.allocator.free(server_addr_str);

        const has_ca = ca != null;
        if (!has_ca) {
            // Fail closed: do not implicitly disable certificate verification.
            // Callers must provide a CA bundle (recommended) or explicitly opt into
            // insecure verification via `connectInsecure(...)` for testing only.
            //
            // Use `warn` (not `err`): the returned `QuicError.CertificateError`
            // is the API contract that callers act on, and at the default
            // `LOG_LEVEL=err` the warn message is gated out — leaving test
            // stderr clean (the geode-compat test deliberately exercises this
            // path via `expectError`, and any stderr write turns Zig's build
            // runner into emitting a misleading "failed command:" diagnostic
            // even when the test exits 0). Operators tuning `LOG_LEVEL=warn`
            // or lower still see the guidance.
            logger.warn("quic_client: connectEx requires a CA certificate (use connectInsecure for insecure testing)", .{});
            return QuicError.CertificateError;
        }
        if ((cert == null) != (key == null)) {
            logger.warn("quic_client: a client certificate and its private key go together", .{});
            return QuicError.CertificateError;
        }
        var config: api.QuicConfig = .{
            .version = .v1,
            .alpn = &[_][]const u8{"quic-zig/1"},
            .cc = .newreno,
            .enable_datagram = false,
            .enable_spin_bit = false,
            .grease = true,
            .compatible_vn = false,
            .enable_retry = false,
            .token_secret = null,
            .token_expiry_ms = 60000,
            .enable_pacing = false,
            .max_datagram_size = 1200,
            .max_idle_timeout_ms = self.idle_timeout_ms,
            .handshake_timeout_ms = self.handshake_timeout_ms,
            .keep_alive_interval_ms = self.keep_alive_interval_ms,
            .max_udp_payload = 1350,
            // A cert_path here would make the endpoint a server.
            .cert_path = null,
            .key_path = null,
            .ca_path = ca.?,
            .allow_insecure = false,
            .aead_confidentiality_limit_override = null,
            .aead_integrity_limit_override = null,
            .inline_server_cert_der = null,
            .inline_server_priv_p256 = null,
        };

        // After dial they belong to self.quic_config.
        errdefer tls_files.freeCredentials(self.allocator, &config);
        config.inline_ca_chain_der = try tls_files.loadCertificates(self.allocator, ca.?);
        if (cert) |path| config.inline_client_cert_der = try tls_files.loadCertificate(self.allocator, path);
        if (key) |path| config.inline_client_priv_key = try tls_files.loadKey(self.allocator, path);

        try self.dial(config, server_addr_str, normalized_address);
        self.server_addr = normalized_address;
        self.server_port = port;
    }

    /// Create the endpoint and connect. On failure `self` is unchanged and
    /// everything is freed, so the caller can connect again. After a success
    /// it needs `deinit` first: streams may still use the old connection.
    fn dial(self: *QuicClient, config: api.QuicConfig, server_addr: []const u8, sni: []const u8) !void {
        if (self.endpoint != null) return error.AlreadyConnected;
        const cfg = try self.allocator.create(api.QuicConfig);
        errdefer self.allocator.destroy(cfg);
        cfg.* = config;

        // The endpoint uses cfg, so it is freed first.
        const ep = try api.endpointInit(&self.allocator, "0.0.0.0:0", cfg);
        errdefer api.endpointDeinit(ep);
        const conn = try api.connect(ep, server_addr, sni);

        self.quic_config = cfg;
        self.endpoint = ep;
        self.quic_connection = conn;
        self.is_quic = true;
    }

    /// Waits for the TLS handshake to complete with a timeout.
    /// Returns HandshakeError after `timeout_secs`, HandshakeTimeout when
    /// `handshake_timeout_ms` ends the handshake before that, and
    /// HandshakeFailed at once when it ends for another reason.
    pub fn waitForHandshake(self: *QuicClient, timeout_secs: u32) !void {
        if (!self.is_quic or self.quic_connection == null) {
            return QuicError.InvalidState;
        }

        const timeout_ns = @as(u64, timeout_secs) * std.time.ns_per_s;
        const start = nanoTimestampCompat();
        while (nanoTimestampCompat() - start < timeout_ns) {
            // poll(10) blocks on epoll/kqueue for up to 10ms — no additional sleep needed (PAR-007)
            try self.endpoint.?.poll(10);
            if (api.isDrained(self.quic_connection.?)) {
                if (api.closeReason(self.quic_connection.?) != .handshake_timeout) return QuicError.HandshakeFailed;
                logger.warn("quic_client: no handshake within handshake_timeout_ms = {d}", .{self.handshake_timeout_ms});
                return QuicError.HandshakeTimeout;
            }
            if (api.isHandshakeConfirmed(self.quic_connection.?)) return;
        }
        return QuicError.HandshakeError;
    }

    /// Open a stream. Free it with `QuicClientStream.deinit`; the client frees
    /// what is left.
    pub fn openStream(self: *QuicClient, bidirectional: bool) !*QuicClientStream {
        const qc = self.quic_connection orelse return QuicError.InvalidState;
        const ep = self.endpoint orelse return QuicError.InvalidState;
        const stream = try self.allocator.create(QuicClientStream);
        errdefer self.allocator.destroy(stream);

        const io = std.Io.Threaded.global_single_threaded.io();
        self.streams_mutex.lockUncancelable(io);
        defer self.streams_mutex.unlock(io);
        // Memory first: an opened stream cannot be given back.
        try self.streams.ensureUnusedCapacity(self.allocator, 1);
        stream.* = .{
            .allocator = self.allocator,
            .quic_stream_id = try api.openStream(qc, bidirectional),
            .quic_connection = qc,
            .client = self,
            .endpoint = ep,
        };
        self.streams.appendAssumeCapacity(stream);
        return stream;
    }

    fn forgetStream(self: *QuicClient, stream: *QuicClientStream) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.streams_mutex.lockUncancelable(io);
        defer self.streams_mutex.unlock(io);
        const i = std.mem.indexOfScalar(*QuicClientStream, self.streams.items, stream) orelse return;
        _ = self.streams.swapRemove(i);
    }

    /// Opens a new bidirectional stream on the connection.
    pub fn getStream(self: *QuicClient) !*QuicClientStream {
        return self.openStream(true);
    }

    pub fn poll(self: *QuicClient, timeout_ms: u32) !void {
        if (self.endpoint) |ep| {
            const timeout_i32: i32 = if (timeout_ms > std.math.maxInt(i32))
                std.math.maxInt(i32)
            else
                @intCast(timeout_ms);
            try api.poll(ep, timeout_i32);
        }
    }
};

/// Represents a client-side QUIC stream for reading and writing data.
pub const QuicClientStream = struct {
    allocator: std.mem.Allocator,
    quic_stream_id: ?api.QuicStreamId,
    quic_connection: *api.QuicConnection,
    client: ?*QuicClient,
    endpoint: *api.QuicEndpoint,
    /// How long `readAll`, `writeAll`, `readLine` and `finish` wait without any
    /// progress before they return `error.Timeout`. 0: do not wait. This does
    /// not limit the whole call: a peer that moves one byte now and then keeps
    /// it going. A server needs its own limit for a request.
    io_timeout_ms: u32 = default_io_timeout_ms,
    /// Bytes that the last `readAll` or `writeAll` moved, also when it returned
    /// an error: go on with the rest of the buffer. After an error from
    /// `readLine`, the bytes of the incomplete line, which the stream keeps.
    transferred: usize = 0,
    /// Bytes of a line that `readLine` could not complete. The next read of
    /// any kind returns them first.
    partial_line: std.ArrayList(u8) = .empty,
    /// Bytes that a failed `writeAll` did not send and no write has made up
    /// for since. While this is not 0, `close` resets the stream instead of
    /// finishing it.
    unsent: usize = 0,
    /// How the peer ended the stream, once a read has reported it.
    recv_end: RecvEnd = .open,

    fn connection(self: *QuicClientStream) QuicError!*api.QuicConnection {
        return self.quic_connection;
    }

    /// `QuicClient` has no PollSync; `api` locks the connection.
    fn insidePoll(_: *QuicClientStream) bool {
        return false;
    }
    fn enterIo(_: *QuicClientStream) QuicError!void {}
    fn leaveIo(_: *QuicClientStream) void {}

    fn waitForNetwork(self: *QuicClientStream) void {
        self.endpoint.poll(client_wait_ms) catch |err| {
            logger.warn("poll in a stream helper failed: {s}", .{@errorName(err)});
            // Do not spin on an endpoint that fails at once.
            nanosleep(std.time.ns_per_ms);
        };
    }

    /// Send what can be sent now and return how much that was; 0 or
    /// `error.WouldBlock` or `error.FlowControlBlocked` if nothing.
    pub fn write(self: *QuicClientStream, data: []const u8) !usize {
        return stream_ops.write(self, data);
    }

    /// Send all of `data`, waiting for flow control, congestion control and the
    /// handshake as needed. On an error `transferred` says how many bytes were
    /// sent; send only the rest again. Until that is done, `close` resets the
    /// stream. The bytes are on their way, not acknowledged: keep polling so
    /// that lost ones are repeated.
    pub fn writeAll(self: *QuicClientStream, data: []const u8) !void {
        return stream_ops.writeAll(self, data);
    }

    /// Read what is there now. 0 is the end of the stream;
    /// `error.StreamReset` means that the peer gave it up. If nothing has
    /// arrived, this polls once and returns `error.WouldBlock`.
    pub fn read(self: *QuicClientStream, buf: []u8) !usize {
        return stream_ops.read(self, buf) catch |err| {
            if (err == error.WouldBlock) self.waitForNetwork();
            return err;
        };
    }

    /// Read until `buf` is full or the stream ends, waiting for data as needed.
    /// Returns the bytes read; fewer than `buf.len` means that the stream
    /// ended. `error.StreamReset`: the peer gave up the stream, so data is
    /// missing. `error.StreamEndUnknown`: the stream is over, but it is not
    /// known any more whether data is missing; only possible after more than
    /// 1024 resets on the connection (see `api.readStreamResult`). On an error
    /// `buf[0..transferred]` holds what arrived.
    pub fn readAll(self: *QuicClientStream, buf: []u8) !usize {
        return stream_ops.readAll(self, buf);
    }

    /// Read a line, including its newline, of at most `max_size` bytes. The
    /// caller frees it.
    ///
    /// - `error.WouldBlock`: nothing has arrived yet. This does not wait.
    /// - `error.Timeout`: the rest of the line did not arrive in time. The
    ///   stream keeps the part that did; call again to go on.
    /// - `error.EndOfStream`: the stream ended.
    /// - `error.UnexpectedEndOfStream`: it ended within a line. `read` returns
    ///   that part.
    /// - `error.StreamReset`: the peer gave up the stream. `read` returns the
    ///   part of a line that arrived, then this error.
    /// - `error.StreamEndUnknown`: as for `readAll`.
    pub fn readLine(self: *QuicClientStream, max_size: usize) ![]u8 {
        return self.readLineWithInterrupt(max_size, null);
    }

    /// As `readLine`, but return `error.Interrupted` once `interrupt_check`
    /// returns true. The stream then keeps the incomplete line.
    pub fn readLineWithInterrupt(
        self: *QuicClientStream,
        max_size: usize,
        interrupt_check: ?*const fn () bool,
    ) ![]u8 {
        return stream_ops.readLine(self, max_size, interrupt_check) catch |err| {
            // Callers repeat the call; poll once as `read` does.
            if (err == error.WouldBlock) self.waitForNetwork();
            return err;
        };
    }

    /// Finish the stream, if that is still open, and stop using it in both
    /// directions. The peer reads the end of the stream after all data. What
    /// it sends that was not read yet is dropped, also if it arrives later: to
    /// end only our direction and still read the answer, call `finish`. If the last `writeAll`
    /// failed and the rest was not sent since, this resets the stream instead,
    /// and the peer gets an error. The reset can also drop data from earlier,
    /// successful writes that the peer has not received yet. Does not free the
    /// stream; can be repeated.
    pub fn close(self: *QuicClientStream) void {
        stream_ops.close(self);
    }

    fn free(self: *QuicClientStream) void {
        self.partial_line.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    /// Close the stream and free it. It must not be used any more. Call this
    /// before `QuicClient.deinit`, which frees the streams that are left.
    pub fn deinit(self: *QuicClientStream) void {
        self.close();
        if (self.client) |client| client.forgetStream(self);
        self.free();
    }

    /// End the stream in our direction: the peer reads the end of the stream
    /// after all data (RFC 9000 §3.1). Reading goes on. This declares the data
    /// complete, also after a failed `writeAll`.
    pub fn finish(self: *QuicClientStream) !void {
        return stream_ops.finish(self);
    }
};
