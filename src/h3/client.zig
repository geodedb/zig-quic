// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

const std = @import("std");
const api = @import("quic_api");
const h3v = @import("h3_varint");
const h3_frame = @import("h3_frame");
const qpack = @import("h3_qpack");

// Re-export for any external consumers.
pub const encodeVarint = h3v.encodeVarint;

const decodeVarint = h3v.decodeVarint;
const encodeIndexedStatic = h3v.encodeIndexedStatic;
const encPref = h3v.encPref;

/// Build a minimal QPACK header block for an HTTP/3 GET to host/path.
pub fn buildSimpleGetHeaders(host: []const u8, path: []const u8, out: []u8) ?usize {
    var k: usize = 0;
    if (out.len < 2) return null;
    out[k] = 0;
    k += 1; // RIC=0
    out[k] = 0;
    k += 1; // Base=0
    // :method GET (static idx 17)
    k += encodeIndexedStatic(17, out[k..]);
    // :scheme https (static idx 23)
    k += encodeIndexedStatic(23, out[k..]);
    // :authority host (literal with name reference to static idx 0)
    if (out.len < k + 1) return null;
    out[k] = 0b0101_0000; // 01 N T with T=1 (static name reference), 4-bit prefix for name index
    const nk = encPref(0, out[k..], 4); // static index 0 = :authority
    k += nk;
    var vb_auth: [32]u8 = .{0} ** 32;
    vb_auth[0] = 0; // H=0
    const vk_auth = encPref(host.len, vb_auth[0..], 7);
    if (out.len < k + vk_auth) return null;
    @memcpy(out[k .. k + vk_auth], vb_auth[0..vk_auth]);
    k += vk_auth;
    if (out.len < k + host.len) return null;
    @memcpy(out[k .. k + host.len], host);
    k += host.len;
    // :path "/" or literal
    if (std.mem.eql(u8, path, "/")) {
        k += encodeIndexedStatic(1, out[k..]);
    } else {
        if (out.len < k + 1) return null;
        out[k] = 0b0101_0000; // literal with static name reference
        const nk2 = encPref(1, out[k..], 4); // static index 1 = :path
        k += nk2;
        var vb: [16]u8 = .{0} ** 16;
        vb[0] = 0; // H=0
        const vk = encPref(path.len, vb[0..], 7);
        if (out.len < k + vk) return null;
        @memcpy(out[k .. k + vk], vb[0..vk]);
        k += vk;
        if (out.len < k + path.len) return null;
        @memcpy(out[k .. k + path.len], path);
        k += path.len;
    }
    return k;
}

/// Build an HTTP/3 HEADERS frame carrying a simple GET header block.
pub fn buildRequestFrame(host: []const u8, path: []const u8, out: []u8) ?usize {
    var hdrs: [512]u8 = undefined;
    const hb = buildSimpleGetHeaders(host, path, hdrs[0..]) orelse return null;
    var k: usize = 0;
    k += encodeVarint(0x01, out[k..]);
    k += encodeVarint(hb, out[k..]);
    if (out.len < k + hb) return null;
    @memcpy(out[k .. k + hb], hdrs[0..hb]);
    k += hb;
    return k;
}

/// Transport write errors that mean "retry after polling" rather than
/// a terminal stream/connection failure.
pub fn isRetryableTransportError(err: anyerror) bool {
    return switch (err) {
        error.WouldBlock, error.FlowControlBlocked, error.KeysNotReady => true,
        else => false,
    };
}

fn writeAll(ep: *api.QuicEndpoint, conn: *api.QuicConnection, sid: u64, data: []const u8) !void {
    var off: usize = 0;
    var idle_spins: usize = 0;
    while (off < data.len) {
        const n = api.writeStream(conn, sid, data[off..], false) catch |err| blk: {
            if (isRetryableTransportError(err)) break :blk 0;
            return err;
        };
        if (n == 0) {
            idle_spins += 1;
            if (idle_spins > 20_000) return error.H3WriteTimeout;
            try api.poll(ep, 1);
        } else {
            idle_spins = 0;
            off += n;
        }
    }
}

fn writeFin(ep: *api.QuicEndpoint, conn: *api.QuicConnection, sid: u64) !void {
    var spins: usize = 0;
    while (spins < 2048) : (spins += 1) {
        _ = api.writeStream(conn, sid, &[_]u8{}, true) catch |err| switch (err) {
            error.WouldBlock, error.FlowControlBlocked, error.OutOfStreams, error.KeysNotReady => {
                try api.poll(ep, 1);
                continue;
            },
            error.StreamStopped => return,
            else => return err,
        };
        return;
    }
    return error.H3WriteTimeout;
}

/// Default for `GetOptions.max_response_bytes`: far above what a caller keeps
/// in one buffer, but it ends a response that never ends.
pub const default_max_response_bytes: u64 = 64 * 1024 * 1024;

pub const GetOptions = struct {
    /// Give up with `error.H3ResponseTooLarge` once the response stream carried
    /// more than this, frame headers and ignored frames included.
    max_response_bytes: u64 = default_max_response_bytes,
    /// Give up with `error.H3ResponseTimeout` when nothing arrives for this long.
    idle_timeout_ms: u32 = 20_000,
    /// Give up with `error.H3ResponseTimeout` this long after the request was
    /// sent, even if bytes still arrive. Null: a server that sends a byte now
    /// and then can hold the caller until `max_response_bytes`. The right value
    /// depends on the size of the content and the speed of the path.
    total_timeout_ms: ?u32 = null,
};

pub const Response = struct {
    /// The final `:status`, 200 to 999.
    status: u16,
    /// The part of the caller's buffer that holds the content.
    body: []u8,

    pub fn isSuccess(self: Response) bool {
        return self.status >= 200 and self.status < 300;
    }
};

pub const ResponseError = error{
    /// More than `max_response_bytes`, or content longer than the buffer.
    H3ResponseTooLarge,
    /// The stream ended before the response was complete.
    H3ResponseIncomplete,
    /// A frame that must not appear here (RFC 9114 §4.1, §7.2).
    H3FrameUnexpected,
    /// The response is malformed (RFC 9114 §4.1.2).
    H3MessageError,
    QpackDecompressionFailed,
};

/// Reads one response from the bytes of its stream (RFC 9114 §4.1): interim
/// responses, the header section, the content and an optional trailer section.
/// It allocates nothing; the content goes to the caller's buffer.
pub const ResponseReader = struct {
    out: []u8,
    max_bytes: u64,
    parser: h3_frame.Parser = .{},
    kind: u64 = 0,
    received: u64 = 0,
    body_len: usize = 0,
    status: ?u16 = null,
    content_length: ?u64 = null,
    trailers: bool = false,
    section: [h3_frame.max_field_section_bytes]u8 = undefined,
    section_len: usize = 0,

    pub fn init(out: []u8, max_bytes: u64) ResponseReader {
        return .{ .out = out, .max_bytes = max_bytes };
    }

    /// Take the next bytes of the stream.
    pub fn feed(self: *ResponseReader, bytes: []const u8) ResponseError!void {
        self.received +|= bytes.len;
        if (self.received > self.max_bytes) return error.H3ResponseTooLarge;
        var input = bytes;
        while (self.parser.next(&input)) |event| switch (event) {
            .begin => |frame| try self.begin(frame),
            .payload => |part| switch (self.kind) {
                h3_frame.frame_type.data => append(self.out, &self.body_len, part),
                h3_frame.frame_type.headers => append(&self.section, &self.section_len, part),
                else => {},
            },
            .end => if (self.kind == h3_frame.frame_type.headers) try self.endSection(),
        };
    }

    /// The stream ended: return the response if it is complete.
    pub fn finish(self: *ResponseReader) ResponseError!Response {
        if (!self.parser.atBoundary()) return error.H3ResponseIncomplete;
        const status = self.status orelse return error.H3ResponseIncomplete;
        if (self.content_length) |length| {
            // A 304 describes content that it does not carry (RFC 9110 §8.6).
            const absent = status == 304 and self.body_len == 0;
            if (self.body_len < length and !absent) return error.H3ResponseIncomplete;
            if (self.body_len > length) return error.H3MessageError;
        }
        return .{ .status = status, .body = self.out[0..self.body_len] };
    }

    /// `begin` has checked that `part` fits.
    fn append(buffer: []u8, len: *usize, part: []const u8) void {
        @memcpy(buffer[len.*..][0..part.len], part);
        len.* += part.len;
    }

    fn begin(self: *ResponseReader, frame: h3_frame.Parser.Begin) ResponseError!void {
        if (h3_frame.forbiddenOnRequestStream(frame.kind)) return error.H3FrameUnexpected;
        // No need to wait for bytes that will exceed the limit.
        if (frame.len > self.max_bytes) return error.H3ResponseTooLarge;
        self.kind = frame.kind;
        switch (frame.kind) {
            h3_frame.frame_type.data => {
                if (self.status == null or self.trailers) return error.H3FrameUnexpected;
                if (frame.len > self.out.len - self.body_len) return error.H3ResponseTooLarge;
            },
            h3_frame.frame_type.headers => {
                if (self.trailers) return error.H3FrameUnexpected;
                if (frame.len > self.section.len) return error.H3ResponseTooLarge;
                self.section_len = 0;
            },
            else => {},
        }
    }

    fn endSection(self: *ResponseReader) ResponseError!void {
        const section = self.section[0..self.section_len];
        if (self.status != null) {
            self.trailers = true;
            var fields = try qpack.FieldIterator.init(section);
            while (try fields.next()) |field| {
                // Pseudo-header fields must not appear here (RFC 9114 §4.3).
                var name_buf: [1]u8 = undefined;
                if (std.mem.startsWith(u8, try field.name.decodePrefix(&name_buf), ":")) return error.H3MessageError;
            }
            return;
        }
        const head = try parseResponseHead(section);
        if (head.status == 101) return error.H3MessageError; // RFC 9114 §4.5
        if (head.status < 200) return; // interim, another section follows
        self.status = head.status;
        self.content_length = head.content_length;
    }
};

const ResponseHead = struct { status: u16, content_length: ?u64 };

fn parseResponseHead(section: []const u8) (qpack.Error || error{H3MessageError})!ResponseHead {
    var status: ?u16 = null;
    var content_length: ?u64 = null;
    var regular_seen = false;
    var fields = try qpack.FieldIterator.init(section);
    while (try fields.next()) |field| {
        // One byte more than the longest name of interest, "content-length".
        var name_buf: [15]u8 = undefined;
        const name = try field.name.decodePrefix(&name_buf);
        // 20 digits hold every 64-bit length.
        var value_buf: [20]u8 = undefined;
        if (std.mem.startsWith(u8, name, ":")) {
            // `:status` is the only one, once and first (RFC 9114 §4.3).
            if (regular_seen or status != null or !std.mem.eql(u8, name, ":status")) return error.H3MessageError;
            const digits = try decodeNumber(field.value, &value_buf);
            if (digits.len != 3 or digits[0] == '0') return error.H3MessageError;
            status = std.fmt.parseInt(u16, digits, 10) catch return error.H3MessageError;
            continue;
        }
        regular_seen = true;
        if (!std.mem.eql(u8, name, "content-length")) continue;
        const digits = try decodeNumber(field.value, &value_buf);
        const length = std.fmt.parseInt(u64, digits, 10) catch return error.H3MessageError;
        if (content_length != null and content_length != length) return error.H3MessageError;
        content_length = length;
    }
    return .{ .status = status orelse return error.H3MessageError, .content_length = content_length };
}

/// `parseInt` also takes signs and underscores, so allow digits only.
fn decodeNumber(value: qpack.String, buf: []u8) (qpack.Error || error{H3MessageError})![]const u8 {
    const text = value.decode(buf) catch |err| switch (err) {
        error.NoSpaceLeft => return error.H3MessageError,
        error.QpackDecompressionFailed => |e| return e,
    };
    if (text.len == 0) return error.H3MessageError;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.H3MessageError;
    return text;
}

/// What a client sends first on its own streams: the control stream (type
/// 0x00) with an empty SETTINGS frame, and the QPACK encoder and decoder
/// streams (RFC 9114 §6.2.1, RFC 9204 §4.2).
const own_streams = [_][]const u8{ &.{ 0x00, 0x04, 0x00 }, &.{0x02}, &.{0x03} };

/// Open the client's own streams unless an earlier request on `conn` did: a
/// second control stream is a connection error (RFC 9114 §6.2.1). They are the
/// first three unidirectional streams of the connection, so its stream state
/// tells how far an earlier call got.
fn ensureOwnStreams(ep: *api.QuicEndpoint, conn: *api.QuicConnection) !void {
    var wrote = false;
    const opened = openedUni(conn);
    for (own_streams, 0..) |preface, i| {
        // Client-initiated unidirectional streams are 2, 6, 10 (RFC 9000 §2.1).
        const id: u64 = 4 * i + 2;
        if (opened <= i and try api.openUni(conn) != id) return error.H3StreamCreationFailed;
        const sent = sentOnStream(conn, id) orelse return error.H3ClosedCriticalStream;
        if (sent >= preface.len) continue;
        try writeAll(ep, conn, id, preface[@intCast(sent)..]);
        wrote = true;
    }
    if (!wrote) return;
    // Ensure control and QPACK stream prefaces are flushed before the request stream.
    api.flush(ep, 5);
    var settle: usize = 0;
    while (settle < 32) : (settle += 1) {
        try api.poll(ep, 1);
    }
}

fn openedUni(conn: *api.QuicConnection) u64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return conn.opened_uni;
}

/// The number of bytes written to stream `id`, or null if it is closed.
fn sentOnStream(conn: *api.QuicConnection, id: u64) ?u64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    const tx = conn.stream_txs.getPtr(id) orelse return null;
    tx.canWrite() catch return null;
    return tx.off;
}

fn nowMs() i64 {
    const ns = std.Io.Clock.awake.now(std.Io.Threaded.global_single_threaded.io()).nanoseconds;
    return @intCast(@divFloor(ns, std.time.ns_per_ms));
}

/// Perform an HTTP/3 GET over an existing QUIC connection, copy the content of
/// a successful response into `out` and return its length.
///
/// `error.H3UnsuccessfulStatus` if the status is not 2xx; `h3GetResponse`
/// returns the status itself and takes limits.
///
/// There is no limit for the total time: a server that sends a byte now and
/// then can hold the caller for very long. To set one, call `h3GetResponse`
/// with `.{ .total_timeout_ms = 60_000 }`, for example.
pub fn h3Get(ep: *api.QuicEndpoint, conn: *api.QuicConnection, host: []const u8, path: []const u8, out: []u8) !usize {
    const response = try h3GetResponse(ep, conn, host, path, out, .{});
    if (!response.isSuccess()) return error.H3UnsuccessfulStatus;
    return response.body.len;
}

/// Perform an HTTP/3 GET over an existing QUIC connection and read the whole
/// response, whatever its status. The content must fit in `out`.
///
/// It can be called again on the same connection. The first three
/// unidirectional streams that the client opens belong to HTTP/3: do not open
/// others before the first call, and do not make the first call from two
/// threads at once.
///
/// The total time is not limited unless `options.total_timeout_ms` is set. The
/// limit starts when the request has been sent.
///
/// After an error the response stream stays open and unread, so the server can
/// send no more than its flow control credit. Close the connection if the
/// server is not trusted, and always after `error.H3FrameUnexpected` and
/// `error.QpackDecompressionFailed`, which are connection errors.
pub fn h3GetResponse(
    ep: *api.QuicEndpoint,
    conn: *api.QuicConnection,
    host: []const u8,
    path: []const u8,
    out: []u8,
    options: GetOptions,
) !Response {
    try ensureOwnStreams(ep, conn);

    const stream_id = try api.openStream(conn, true);
    var req: [512]u8 = undefined;
    const rn = buildRequestFrame(host, path, req[0..]) orelse return error.BuildRequestFailed;
    try writeAll(ep, conn, stream_id, req[0..rn]);
    try writeFin(ep, conn, stream_id);

    var reader = ResponseReader.init(out, options.max_response_bytes);
    var tmp: [2048]u8 = undefined;
    const began_ms = nowMs();
    var last_data_ms = began_ms;
    while (true) {
        if (options.total_timeout_ms) |limit| {
            if (nowMs() - began_ms >= limit) return error.H3ResponseTimeout;
        }
        if (api.readStream(conn, stream_id, tmp[0..])) |n| {
            // Zero bytes mark the end of the stream.
            if (n == 0) break;
            try reader.feed(tmp[0..n]);
            last_data_ms = nowMs();
            continue;
        } else |err| switch (err) {
            error.WouldBlock => {},
            else => return err,
        }
        if (api.isDrained(conn)) return error.ConnectionClosed;
        if (nowMs() - last_data_ms >= options.idle_timeout_ms) return error.H3ResponseTimeout;
        try api.poll(ep, 1);
    }
    return reader.finish();
}

test "h3 client write retry policy surfaces unexpected errors" {
    const transient = [_]anyerror{ error.WouldBlock, error.FlowControlBlocked, error.KeysNotReady };
    for (transient) |err| {
        try std.testing.expect(isRetryableTransportError(err));
    }
    try std.testing.expect(!isRetryableTransportError(error.ConnectionClosed));
}
