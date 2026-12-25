// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Handshake messages with every length field at its limits, or cut short.
//! A real endpoint must answer each with an orderly refusal, or go on, and
//! stay able to complete a handshake.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const raw = @import("raw_initial_support.zig");

const a = testing.allocator;
const Endpoint = support.api.QuicEndpoint;
const Connection = support.api.Connection;
const Hello = raw.Hello;
const RawPeer = raw.RawPeer;

/// Extension types (RFC 8446 §4.2, RFC 6066 §3, RFC 7301 §3.1, RFC 9001 §8.2).
const ext = struct {
    const server_name = 0x0000;
    const signature_algorithms = 0x000d;
    const alpn = 0x0010;
    const pre_shared_key = 0x0029;
    const supported_groups = 0x000a;
    const cookie = 0x002c;
    const key_share = 0x0033;
};

const Bytes = std.ArrayList(u8);

/// One length field of a message: where it is, and its size in bytes.
const Field = struct { at: usize, size: u8 };

fn readField(bytes: []const u8, field: Field) usize {
    var value: usize = 0;
    for (bytes[field.at..][0..field.size]) |byte| value = value << 8 | byte;
    return value;
}

fn writeField(bytes: []u8, field: Field, value: usize) void {
    for (bytes[field.at..][0..field.size], 1..) |*byte, i| byte.* = @truncate(value >> @intCast(8 * (field.size - i)));
}

/// Collects the length fields of a ClientHello (RFC 8446 §4.1.2).
const FieldList = struct {
    items: std.ArrayList(Field) = .empty,
    bytes: []const u8,

    fn add(self: *FieldList, at: usize, size: u8) !usize {
        const field = Field{ .at = at, .size = size };
        try self.items.append(a, field);
        return readField(self.bytes, field);
    }

    fn clientHello(bytes: []const u8) !FieldList {
        var self = FieldList{ .bytes = bytes };
        errdefer self.items.deinit(a);
        _ = try self.add(1, 3); // the message
        var at: usize = 4 + 2 + 32;
        at += 1 + try self.add(at, 1); // legacy_session_id
        at += 2 + try self.add(at, 2); // cipher_suites
        at += 1 + try self.add(at, 1); // legacy_compression_methods
        const end = at + 2 + try self.add(at, 2); // extensions
        at += 2;
        try testing.expectEqual(bytes.len, end);
        while (at < end) {
            const kind = std.mem.readInt(u16, bytes[at..][0..2], .big);
            const len = try self.add(at + 2, 2);
            try self.inner(kind, at + 4, at + 4 + len);
            at += 4 + len;
        }
        return self;
    }

    /// The length fields inside one extension.
    fn inner(self: *FieldList, kind: u16, start: usize, end: usize) !void {
        if (start == end) return;
        switch (kind) {
            ext.server_name => {
                _ = try self.add(start, 2);
                _ = try self.add(start + 3, 2);
            },
            10, ext.signature_algorithms, 50 => _ = try self.add(start, 2),
            43, 45 => _ = try self.add(start, 1),
            ext.alpn => {
                _ = try self.add(start, 2);
                var at = start + 2;
                while (at < end) at += 1 + try self.add(at, 1);
            },
            51 => { // key_share
                _ = try self.add(start, 2);
                var at = start + 2;
                while (at < end) at += 4 + try self.add(at + 2, 2);
            },
            0x0039 => { // each parameter: identifier, length, both short here
                var at = start;
                while (at < end) {
                    at += varintSize(self.bytes[at]);
                    const size = varintSize(self.bytes[at]);
                    const field = Field{ .at = at, .size = @intCast(size) };
                    try self.items.append(a, field);
                    at += size + (readField(self.bytes, field) & ((@as(usize, 1) << @intCast(8 * size - 2)) - 1));
                }
            },
            else => {},
        }
    }

    fn varintSize(first: u8) usize {
        return @as(usize, 1) << @intCast(first >> 6);
    }
};

/// Sends messages to one server, which must survive all of them.
const Target = struct {
    id: support.Identity,
    config: support.cfg.QuicConfig,
    server: Endpoint,
    peer: RawPeer,
    sent: usize = 0,
    answers: usize = 0,

    fn start(self: *Target, hello: *const Hello) !void {
        self.id = try support.Identity.create();
        errdefer self.id.deinit();
        self.config = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = self.id.cert,
            .inline_server_priv_p256 = self.id.key,
            .enable_retry = false,
        };
        self.server = try Endpoint.init(a, "127.0.0.1:0", &self.config);
        errdefer self.server.deinit();
        self.peer = try RawPeer.initClient(&self.server, hello);
        self.sent = 0;
        self.answers = 0;
    }

    fn stop(self: *Target) void {
        self.peer.deinit();
        self.server.deinit();
        self.id.deinit();
    }

    /// Send `message` to a new connection, in `cuts.len + 1` packets.
    fn send(self: *Target, message: []const u8, cuts: []const usize) !void {
        try self.peer.newConnectionId();
        var from: usize = 0;
        for (cuts) |cut| {
            try self.peer.sendCrypto(from, message[from..cut]);
            from = cut;
        }
        if (message.len - from <= 1100) try self.peer.sendCrypto(from, message[from..]) else try self.peer.sendStream(&self.server, message);
        self.sent += 1;
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        const packets = self.peer.pn;
        while (support.nowMs() < deadline and packets > 0) {
            if ((try self.server.pollWithStats(1)).packets_processed == 0) break;
        }
        try self.forget();
    }

    /// Free what the message left behind.
    fn forget(self: *Target) !void {
        while (self.server.popAccepted()) |conn| {
            try testing.expect(!conn.peer_finished_verified);
            support.api.destroy(&self.server, conn);
        }
        var seen = raw.Seen{};
        try self.peer.drain(&seen);
        self.answers += seen.datagrams;
    }

    fn expectAlive(self: *Target) !void {
        try testing.expect(self.sent > 0 and self.answers > 0);
        const anchors = [_][]const u8{self.id.ca};
        const config: support.cfg.QuicConfig = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors };
        var client = try Endpoint.init(a, "127.0.0.1:0", &config);
        defer client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.server)});
        const conn = try support.api.connect(&client, addr, support.server_name);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline and !conn.handshake_done_seen) {
            _ = try self.server.pollWithStats(1);
            _ = try client.pollWithStats(1);
        }
        try testing.expect(conn.handshake_done_seen);
    }
};

test "a server survives every ClientHello length field at its limits" {
    try support.skipUnsupported();
    var hello = try Hello.create();
    defer hello.deinit();
    var fields = try FieldList.clientHello(hello.bytes);
    defer fields.items.deinit(a);
    var target: Target = undefined;
    try target.start(&hello);
    defer target.stop();
    for (fields.items.items) |field| {
        const correct = readField(hello.bytes, field);
        const largest = (@as(usize, 1) << @intCast(8 * field.size)) - 1;
        for ([_]usize{ 0, largest, largest - 1, correct + 1, correct -| 1 }) |value| {
            const message = try a.dupe(u8, hello.bytes);
            defer a.free(message);
            writeField(message, field, value);
            errdefer std.debug.print("field at {d}, value {d}\n", .{ field.at, value });
            try target.send(message, &.{});
            // Split inside the field that changed.
            try target.send(message, &.{field.at + field.size - 1});
        }
    }
    try target.expectAlive();
}

test "a server survives a ClientHello cut at every byte" {
    try support.skipUnsupported();
    var hello = try Hello.create();
    defer hello.deinit();
    var target: Target = undefined;
    try target.start(&hello);
    defer target.stop();
    for (4..hello.bytes.len) |len| {
        const message = try a.dupe(u8, hello.bytes[0..len]);
        defer a.free(message);
        errdefer std.debug.print("cut at {d}\n", .{len});
        // The stream ends early: the message stays incomplete.
        try target.send(message, &.{});
        // The message ends early: its own length says so.
        writeField(message, .{ .at = 1, .size = 3 }, len - 4);
        try target.send(message, &.{len / 2});
        // So do the extensions, which end where the message ends.
        const extensions = 4 + 2 + 32 + 1 + hello.bytes[38] + 2 + 2 + 2;
        if (len > extensions + 2) {
            writeField(message, .{ .at = extensions, .size = 2 }, len - extensions - 2);
            try target.send(message, &.{});
        }
    }
    try target.expectAlive();
}

/// `hello` with the extension `kind` replaced by, or extended with, `data`.
fn withExtension(hello: []const u8, kind: u16, data: []const u8) !Bytes {
    var out: Bytes = .empty;
    errdefer out.deinit(a);
    if (Hello.extension(hello, kind)) |at| {
        const old = 4 + std.mem.readInt(u16, hello[at + 2 ..][0..2], .big);
        try out.appendSlice(a, hello[0..at]);
        try out.appendSlice(a, hello[at + old ..]);
    } else |_| try out.appendSlice(a, hello);
    var header: [4]u8 = undefined;
    std.mem.writeInt(u16, header[0..2], kind, .big);
    std.mem.writeInt(u16, header[2..4], @intCast(data.len), .big);
    try out.appendSlice(a, &header);
    try out.appendSlice(a, data);
    writeField(out.items, .{ .at = 1, .size = 3 }, out.items.len - 4);
    const suites = 39 + @as(usize, out.items[38]);
    const extensions = suites + 2 + std.mem.readInt(u16, out.items[suites..][0..2], .big) + 2;
    writeField(out.items, .{ .at = extensions, .size = 2 }, out.items.len - extensions - 2);
    return out;
}

fn expectExtensionHandled(kind: u16, data: []const u8) !void {
    try support.skipUnsupported();
    var hello = try Hello.create();
    defer hello.deinit();
    var message = try withExtension(hello.bytes, kind, data);
    defer message.deinit(a);
    var target: Target = undefined;
    try target.start(&hello);
    defer target.stop();
    try target.send(message.items, &.{});
    try target.send(message.items, &.{message.items.len - 1});
    try target.expectAlive();
}

// One test per input: a stopped process then names the input.
//
// TLS v0.1.32 reads a server_name with a wrong name length as no server_name,
// and an ALPN with a wrong list length in EncryptedExtensions as no ALPN. Both
// may become a decode_error (RFC 8446 §6.2); these tests accept either.
test "a server survives server_name with name length fffb" {
    try expectExtensionHandled(ext.server_name, &.{ 0, 3, 0, 0xff, 0xfb });
}
test "a server survives server_name with name length fffc" {
    try expectExtensionHandled(ext.server_name, &.{ 0, 3, 0, 0xff, 0xfc });
}
test "a server survives server_name with name length fffd" {
    try expectExtensionHandled(ext.server_name, &.{ 0, 3, 0, 0xff, 0xfd });
}
test "a server survives server_name with name length fffe" {
    try expectExtensionHandled(ext.server_name, &.{ 0, 3, 0, 0xff, 0xfe });
}
test "a server survives server_name with name length ffff" {
    try expectExtensionHandled(ext.server_name, &.{ 0, 3, 0, 0xff, 0xff });
}
test "a server survives signature_algorithms with list length fffe" {
    try expectExtensionHandled(ext.signature_algorithms, &.{ 0xff, 0xfe });
}
test "a server survives signature_algorithms with list length ffff" {
    try expectExtensionHandled(ext.signature_algorithms, &.{ 0xff, 0xff });
}
test "a server survives ALPN with list length fffe" {
    try expectExtensionHandled(ext.alpn, &.{ 0xff, 0xfe });
}
test "a server survives ALPN with list length ffff" {
    try expectExtensionHandled(ext.alpn, &.{ 0xff, 0xff });
}
test "a server survives pre_shared_key with identities length fffe" {
    try expectExtensionHandled(ext.pre_shared_key, &.{ 0xff, 0xfe });
}
test "a server survives pre_shared_key with identities length ffff" {
    try expectExtensionHandled(ext.pre_shared_key, &.{ 0xff, 0xff });
}

/// A ClientHello that offers a secp256r1 key share alone, but supports x25519
/// as well (RFC 8446 §4.1.4).
fn helloWithOtherShare(hello: []const u8) !Bytes {
    var groups = try withExtension(hello, ext.supported_groups, &.{ 0, 4, 0, 0x17, 0, 0x1d });
    defer groups.deinit(a);
    var share: [2 + 4 + 65]u8 = @splat(0xbb);
    share[0..7].* = .{ 0, 69, 0, 0x17, 0, 65, 4 };
    return withExtension(groups.items, ext.key_share, &share);
}

/// Run the exchange up to the answer to the second ClientHello, which carries
/// `cookie`. The server must send exactly one CONNECTION_CLOSE: it sends none
/// for a message that QUIC refuses before TLS reads it.
fn expectRetryCookieRefused(cookie: []const u8) !void {
    try support.skipUnsupported();
    var hello = try Hello.create();
    defer hello.deinit();
    var first = try helloWithOtherShare(hello.bytes);
    defer first.deinit(a);
    var data: Bytes = .empty;
    defer data.deinit(a);
    try data.appendSlice(a, &.{ @intCast(cookie.len >> 8), @intCast(cookie.len & 0xff) });
    try data.appendSlice(a, cookie);
    var second = try withExtension(hello.bytes, ext.cookie, data.items);
    defer second.deinit(a);
    var target: Target = undefined;
    try target.start(&hello);
    defer target.stop();
    try target.peer.newConnectionId();

    var seen = raw.Seen{};
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    try target.peer.sendCrypto(0, first.items);
    while (support.nowMs() < deadline and seen.crypto_frames == 0) {
        _ = try target.server.pollWithStats(1);
        try target.peer.drain(&seen);
    }
    // The HelloRetryRequest.
    try testing.expectEqual(@as(usize, 1), seen.crypto_frames);
    try testing.expectEqual(@as(usize, 0), seen.closes);
    try target.peer.sendCrypto(first.items.len, second.items);
    while (support.nowMs() < deadline and seen.closes == 0) {
        _ = try target.server.pollWithStats(1);
        try target.peer.drain(&seen);
    }
    errdefer std.debug.print("seen: {}\n", .{seen});
    try testing.expectEqual(@as(usize, 1), seen.closes);
    try testing.expectEqual(@as(usize, 1), seen.crypto_frames);
    target.sent = 1;
    target.answers = seen.datagrams;
    try target.expectAlive();
}

/// 32 bytes, then a time (signed, 64 bits) that is no valid one.
fn cookieWithTime(time: [8]u8) [40]u8 {
    return @as([32]u8, @splat(0x41)) ++ time;
}

test "second ClientHello: cookie with the smallest time" {
    try expectRetryCookieRefused(&cookieWithTime(.{ 0x80, 0, 0, 0, 0, 0, 0, 0 }));
}
test "second ClientHello: cookie with the largest time" {
    try expectRetryCookieRefused(&cookieWithTime(.{ 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }));
}
test "second ClientHello: short cookie" {
    try expectRetryCookieRefused(&.{0x41});
}

/// A HelloRetryRequest (RFC 8446 §4.1.4) with a cookie of `len` bytes.
fn helloRetryRequest(session_id: []const u8, len: usize) !Bytes {
    var out: Bytes = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{ 2, 0, 0, 0, 3, 3 });
    try out.appendSlice(a, &.{
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    });
    try out.append(a, @intCast(session_id.len));
    try out.appendSlice(a, session_id);
    try out.appendSlice(a, &.{ 0x13, 0x01, 0 });
    const extensions = out.items.len;
    try out.appendSlice(a, &.{ 0, 0, 0, 43, 0, 2, 3, 4, 0, 44 });
    var number: [2]u8 = undefined;
    for ([_]usize{ len + 2, len }) |value| {
        std.mem.writeInt(u16, &number, @intCast(value), .big);
        try out.appendSlice(a, &number);
    }
    try out.appendNTimes(a, 0x41, len);
    writeField(out.items, .{ .at = extensions, .size = 2 }, out.items.len - extensions - 2);
    writeField(out.items, .{ .at = 1, .size = 3 }, out.items.len - 4);
    return out;
}

fn expectCookieRefused(len: usize) !void {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    const config: support.cfg.QuicConfig = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors };
    var peer = try RawPeer.initServer();
    defer peer.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &config);
    defer client.deinit();
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&peer.ep)});
    const conn = try support.api.connect(&client, addr, support.server_name);
    try peer.acceptClient();
    const hello = conn.crypto_retx_initial.?;
    var message = try helloRetryRequest(hello[39..][0..hello[38]], len);
    defer message.deinit(a);
    try peer.sendStream(&client, message.items);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.closed) _ = try client.pollWithStats(1);
    errdefer std.debug.print("read {d} of {d}, error {?}\n", .{ conn.crypto_rx_off_initial, message.items.len, conn.last_handshake_error });
    try testing.expect(conn.closed);
    try testing.expectEqual(@as(?anyerror, error.ClientHelloTooLarge), conn.last_handshake_error);
    var seen = raw.Seen{};
    try peer.drain(&seen);
    try testing.expectEqual(@as(?u64, 0x0100 + 80), seen.code); // internal_error
}

test "HelloRetryRequest with a cookie of 65456 bytes" {
    try expectCookieRefused(65456);
}
test "HelloRetryRequest with a cookie of 65440 bytes" {
    try expectCookieRefused(65440);
}
test "HelloRetryRequest with a cookie of 65400 bytes" {
    try expectCookieRefused(65400);
}

const Flight = enum { encrypted_extensions, certificate, certificate_verify };

/// The server's flight with the message `kind` changed by `change`. The client
/// must end the connection. This does not show that it does so because of the
/// changed field: the variants of EncryptedExtensions that hold one extension
/// alone lack the transport parameters as well.
fn expectFlightRefused(kind: Flight, comptime change: fn (*Bytes) anyerror!void) !void {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    try pair.start();
    defer pair.stop();
    var fault: support.SendFault = undefined;
    fault.install(&pair.server, 0);
    defer fault.remove();
    fault.hold_handshake = true;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.hs_rx_keys == null) try pair.poll();
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    const genuine = try a.dupe(u8, s.crypto_retx_handshake.?);
    defer a.free(genuine);
    var out: Bytes = .empty;
    defer out.deinit(a);
    const types = [_]u8{ 8, support.msg.certificate, support.msg.certificate_verify };
    for (types[0..@intFromEnum(kind)]) |before| try out.appendSlice(a, try support.message(genuine, before));
    var changed: Bytes = .empty;
    defer changed.deinit(a);
    try changed.appendSlice(a, try support.message(genuine, types[@intFromEnum(kind)]));
    try change(&changed);
    writeField(changed.items, .{ .at = 1, .size = 3 }, changed.items.len - 4);
    try out.appendSlice(a, changed.items);
    // The rest of the flight: some fields are read only when it arrives.
    for ([_]u8{ 8, support.msg.certificate, support.msg.certificate_verify, support.msg.finished }) |after| {
        if (after > types[@intFromEnum(kind)]) try out.appendSlice(a, try support.message(genuine, after));
    }
    a.free(s.crypto_retx_handshake.?);
    s.crypto_retx_handshake = null;
    s.crypto_tx_off_handshake = 0;
    fault.hold_handshake = false;
    try s.sendHandshakeCrypto(out.items);
    while (support.nowMs() < deadline and !pair.conn.closed) try pair.poll();
    try testing.expect(pair.conn.closed);
    try testing.expect(!pair.conn.peer_finished_verified);
}

fn changes(comptime value: u16) type {
    const hi: u8 = value >> 8;
    const lo: u8 = value & 0xff;
    return struct {
        /// EncryptedExtensions with ALPN alone. Refused in any case, because
        /// the transport parameters are missing.
        fn alpnList(m: *Bytes) anyerror!void {
            m.shrinkRetainingCapacity(4);
            try m.appendSlice(a, &.{ 0, 6, 0, 0x10, 0, 2, hi, lo });
        }
        fn extensionLength(m: *Bytes) anyerror!void {
            m.shrinkRetainingCapacity(4);
            try m.appendSlice(a, &.{ 0, 4, 0, 0x10, hi, lo });
        }
        fn extensionsLength(m: *Bytes) anyerror!void {
            m.items[4..6].* = .{ hi, lo };
        }
        fn groups(m: *Bytes) anyerror!void {
            m.shrinkRetainingCapacity(4);
            try m.appendSlice(a, &.{ 0, 6, 0, 10, 0, 2, hi, lo });
        }
        /// The signature length, after the 2-byte scheme.
        fn signature(m: *Bytes) anyerror!void {
            m.items[6..8].* = .{ hi, lo };
        }
        fn shortSignature(m: *Bytes) anyerror!void {
            try signature(m);
            m.shrinkRetainingCapacity(8);
        }
        /// The last field of Certificate: the extensions of its only entry.
        fn entry(m: *Bytes, extension: []const u8) !void {
            m.shrinkRetainingCapacity(m.items.len - 2);
            try m.appendSlice(a, &.{ 0, @intCast(extension.len) });
            try m.appendSlice(a, extension);
            // certificate_list, after the 1-byte context length
            writeField(m.items, .{ .at = 5, .size = 3 }, m.items.len - 8);
        }
        fn sctList(m: *Bytes) anyerror!void {
            try entry(m, &.{ 0, 18, 0, 2, hi, lo });
        }
        fn sctItem(m: *Bytes) anyerror!void {
            try entry(m, &.{ 0, 18, 0, 4, 0, 2, hi, lo });
        }
        fn ocsp(m: *Bytes) anyerror!void {
            try entry(m, &.{ 0, 5, 0, 4, 1, 0xff, hi, lo });
        }
        fn entryExtension(m: *Bytes) anyerror!void {
            try entry(m, &.{ 0, 18, hi, lo });
        }
        fn entryExtensions(m: *Bytes) anyerror!void {
            m.items[m.items.len - 2 ..][0..2].* = .{ hi, lo };
        }
    };
}

test "a client survives EncryptedExtensions: ALPN list length fffe" {
    try expectFlightRefused(.encrypted_extensions, changes(0xfffe).alpnList);
}
test "a client survives EncryptedExtensions: ALPN list length ffff" {
    try expectFlightRefused(.encrypted_extensions, changes(0xffff).alpnList);
}
test "a client survives EncryptedExtensions: extension length fffc and ffff" {
    try expectFlightRefused(.encrypted_extensions, changes(0xfffc).extensionLength);
    try expectFlightRefused(.encrypted_extensions, changes(0xffff).extensionLength);
}
test "a client survives EncryptedExtensions: extensions length fffe and ffff" {
    try expectFlightRefused(.encrypted_extensions, changes(0xfffe).extensionsLength);
    try expectFlightRefused(.encrypted_extensions, changes(0xffff).extensionsLength);
}
test "a client survives EncryptedExtensions: supported_groups length fffe and ffff" {
    try expectFlightRefused(.encrypted_extensions, changes(0xfffe).groups);
    try expectFlightRefused(.encrypted_extensions, changes(0xffff).groups);
}
test "CertificateVerify: signature length fffc" {
    try expectFlightRefused(.certificate_verify, changes(0xfffc).signature);
    try expectFlightRefused(.certificate_verify, changes(0xfffc).shortSignature);
}
test "CertificateVerify: signature length ffff" {
    try expectFlightRefused(.certificate_verify, changes(0xffff).signature);
    try expectFlightRefused(.certificate_verify, changes(0xffff).shortSignature);
}
test "CertificateVerify: signature length 0" {
    try expectFlightRefused(.certificate_verify, changes(0).signature);
}
test "Certificate: SCT list length fffe" {
    try expectFlightRefused(.certificate, changes(0xfffe).sctList);
}
test "Certificate: SCT list length ffff" {
    try expectFlightRefused(.certificate, changes(0xffff).sctList);
}
test "Certificate: SCT length fffe and ffff" {
    try expectFlightRefused(.certificate, changes(0xfffe).sctItem);
    try expectFlightRefused(.certificate, changes(0xffff).sctItem);
}
test "Certificate: OCSP response length ffff" {
    try expectFlightRefused(.certificate, changes(0xffff).ocsp);
}
test "Certificate: entry extension length fffc and ffff" {
    try expectFlightRefused(.certificate, changes(0xfffc).entryExtension);
    try expectFlightRefused(.certificate, changes(0xffff).entryExtension);
}
test "Certificate: entry extensions length fffe and ffff" {
    try expectFlightRefused(.certificate, changes(0xfffe).entryExtensions);
    try expectFlightRefused(.certificate, changes(0xffff).entryExtensions);
}

/// DER, as far as the certificates below need it.
const der = struct {
    fn tlv(arena: std.mem.Allocator, tag: u8, parts: []const []const u8) ![]u8 {
        const value = try std.mem.concat(arena, u8, parts);
        const head = [_]u8{ tag, 0x82, @intCast(value.len >> 8), @intCast(value.len & 0xff) };
        return std.mem.concat(arena, u8, &.{ &head, value });
    }

    const Element = struct { tag: u8, value: []const u8, whole: []const u8, rest: []const u8 };

    fn read(bytes: []const u8) Element {
        const long: usize = if (bytes[1] & 0x80 != 0) bytes[1] & 0x7f else 0;
        var len: usize = if (long == 0) bytes[1] else 0;
        for (bytes[2..][0..long]) |byte| len = len << 8 | byte;
        const start = 2 + long;
        return .{ .tag = bytes[0], .value = bytes[start..][0..len], .whole = bytes[0 .. start + len], .rest = bytes[start + len ..] };
    }

    fn extension(arena: std.mem.Allocator, oid: []const u8, value: []const u8) ![]u8 {
        return tlv(arena, 0x30, &.{ try tlv(arena, 6, &.{oid}), try tlv(arena, 4, &.{value}) });
    }

    /// `cert` with other extensions. Its signature no longer matches.
    fn withExtensions(arena: std.mem.Allocator, cert: []const u8, extensions: []const []const u8) ![]u8 {
        const outer = read(cert);
        const tbs = read(outer.value);
        var fields: Bytes = .empty;
        var rest = tbs.value;
        while (rest.len != 0) {
            const field = read(rest);
            if (field.tag != 0xa3) try fields.appendSlice(arena, field.whole);
            rest = field.rest;
        }
        try fields.appendSlice(arena, try tlv(arena, 0xa3, &.{try tlv(arena, 0x30, extensions)}));
        return tlv(arena, 0x30, &.{ try tlv(arena, 0x30, &.{fields.items}), tbs.rest });
    }
};

const ExtensionCase = struct { id: u8, value: []const u8 };

/// One value for each certificate extension of variable size: subjectAltName,
/// nameConstraints, policyMappings, certificatePolicies, cRLDistributionPoints.
const extension_cases = [_]ExtensionCase{
    .{ .id = 0x11, .value = &.{ 0x30, 3, 0x82, 1, 'a' } },
    .{ .id = 0x1e, .value = &.{ 0x30, 7, 0xa0, 5, 0x30, 3, 0x82, 1, 'a' } },
    .{ .id = 0x21, .value = &.{ 0x30, 10, 0x30, 8, 6, 2, 0x2a, 3, 6, 2, 0x2a, 4 } },
    .{ .id = 0x20, .value = &.{ 0x30, 6, 0x30, 4, 6, 2, 0x2a, 3 } },
    .{ .id = 0x1f, .value = &.{ 0x30, 9, 0x30, 7, 0xa0, 5, 0xa0, 3, 0x86, 1, 'a' } },
};

const Role = enum { client, server };

/// Refused handshakes before the first measurement, so that tables have grown.
const warm_up_rounds = 4;
const measured_rounds = 12;

/// Complete `rounds` handshakes that `endpoint`, which stays, refuses. The
/// other side is new each time and presents `cert`.
fn refuse(id: *const support.Identity, cert: []const u8, endpoint: *Endpoint, role: Role, rounds: usize) !void {
    const anchors = [_][]const u8{id.ca};
    const config: support.cfg.QuicConfig = if (role == .client)
        .{ .alpn = &support.alpn, .inline_server_cert_der = cert, .inline_server_priv_p256 = id.key }
    else
        .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors, .inline_client_cert_der = cert, .inline_client_priv_key = id.key };
    for (0..rounds) |_| {
        var other = try Endpoint.init(a, "127.0.0.1:0", &config);
        defer other.deinit();
        const server = if (role == .server) endpoint else &other;
        const client = if (role == .server) &other else endpoint;
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(server)});
        const conn = try support.api.connect(client, addr, support.server_name);
        var accepted: ?*Connection = null;
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        const refused = while (support.nowMs() < deadline) {
            _ = try server.pollWithStats(1);
            _ = try client.pollWithStats(1);
            if (accepted == null) accepted = server.popAccepted();
            const here = if (role == .client) conn else accepted orelse continue;
            if (here.closed) break here;
        } else return error.NotRefused;
        try testing.expect(refused.last_handshake_error != null);
        try testing.expect(!refused.peer_finished_verified);
        support.api.destroy(endpoint, refused);
    }
}

fn expectNoGrowth(role: Role, config: support.cfg.QuicConfig, id: *const support.Identity) !void {
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (extension_cases) |case| {
        // Only the first identifier is the known one.
        const cert = try der.withExtensions(arena, id.cert, &.{
            try der.extension(arena, &.{ 0x55, 0x1d, case.id }, case.value),
            try der.extension(arena, &.{ 0x55, 0x1d, case.id, 1 }, case.value),
            try der.extension(arena, &.{ 0x55, 0x1d, case.id, 2 }, case.value),
        });
        // Counts the bytes in use; `a` reports what is never freed.
        var counter = testing.FailingAllocator.init(a, .{});
        var endpoint = try Endpoint.init(counter.allocator(), "127.0.0.1:0", &config);
        defer endpoint.deinit();
        try refuse(id, cert, &endpoint, role, warm_up_rounds);
        const before = counter.allocated_bytes - counter.freed_bytes;
        try refuse(id, cert, &endpoint, role, measured_rounds);
        const after = counter.allocated_bytes - counter.freed_bytes;
        errdefer std.debug.print("extension {x}: {d} bytes, then {d}\n", .{ case.id, before, after });
        try testing.expect(after <= before);
    }
}

test "a server that refuses client certificates keeps no memory" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    try expectNoGrowth(.server, .{
        .alpn = &support.alpn,
        .inline_server_cert_der = id.cert,
        .inline_server_priv_p256 = id.key,
        .require_client_cert = true,
        .inline_client_ca_der = &anchors,
    }, &id);
}

test "a client that refuses server certificates keeps no memory" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    try expectNoGrowth(.client, .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors }, &id);
}
