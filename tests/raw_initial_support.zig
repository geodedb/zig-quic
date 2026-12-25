// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A peer that speaks QUIC Initial packets by hand: the test chooses every
//! CRYPTO byte it sends to a real endpoint and reads the frames that come
//! back over loopback.

const std = @import("std");
const testing = std.testing;
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const support = @import("peer_auth_support.zig");

const a = testing.allocator;
const Endpoint = support.api.QuicEndpoint;
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
pub const quic_v1: u32 = 1;
/// RFC 9000 §14.1: datagrams with ack-eliciting Initial packets.
pub const min_datagram: usize = 1200;
/// CRYPTO bytes per packet: leaves room for the headers in `min_datagram`.
const chunk_len: usize = 1100;
/// Datagrams sent before the receiver runs, so its socket buffer never fills.
const burst: usize = 16;

/// Frames of interest in the Initial packets that an endpoint sent.
pub const Seen = struct {
    datagrams: usize = 0,
    bytes: usize = 0,
    smallest: usize = std.math.maxInt(usize),
    crypto_frames: usize = 0,
    closes: usize = 0,
    code: ?u64 = null,
};

pub const RawPeer = struct {
    /// Only its socket is used; it is never polled.
    ep: Endpoint,
    role: enum { client, server },
    /// The other side's address.
    peer: SockAddr = undefined,
    dcid: [20]u8 = undefined,
    dcid_len: usize = 0,
    scid: [20]u8 = undefined,
    scid_len: usize = 0,
    tx: packet.InitialKeys = undefined,
    rx: packet.InitialKeys = undefined,
    pn: u32 = 0,
    /// Size of the last datagram.
    last_len: usize = 0,

    const config: support.cfg.QuicConfig = .{ .alpn = &support.alpn };

    /// A client that sends `source`'s ClientHello, or a variant of it, to
    /// `server`. It uses the connection ID that the ClientHello names.
    pub fn initClient(server: *Endpoint, source: *const Hello) !RawPeer {
        var self = RawPeer{ .ep = try Endpoint.init(a, "127.0.0.1:0", &config), .role = .client };
        self.peer = SockAddr.ipv4(127, 0, 0, 1, support.api.getPort(server));
        self.scid_len = source.scid_len;
        self.scid = source.scid;
        try self.newConnectionId();
        return self;
    }

    pub fn initServer() !RawPeer {
        var self = RawPeer{ .ep = try Endpoint.init(a, "127.0.0.1:0", &config), .role = .server };
        self.scid_len = 8;
        self.scid = @splat(0x5e);
        return self;
    }

    pub fn deinit(self: *RawPeer) void {
        self.ep.deinit();
    }

    /// Start over with a new connection on the same socket.
    pub fn newConnectionId(self: *RawPeer) !void {
        self.dcid_len = 8;
        try @import("compat").secureRandomBytes(self.dcid[0..8]);
        self.setKeys(self.dcid[0..8]);
        self.pn = 0;
    }

    fn setKeys(self: *RawPeer, original_dcid: []const u8) void {
        const keys = packet.initialAeadKeys(false, self.role == .server, original_dcid);
        self.tx = keys.tx;
        self.rx = keys.rx;
    }

    /// One Initial packet in a padded datagram of its own.
    pub fn sendFrames(self: *RawPeer, frames: []const u8) !void {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(a);
        try payload.appendSlice(a, frames);
        // The header, packet number and tag add at least the missing bytes.
        if (payload.items.len < min_datagram - 30) try payload.appendNTimes(a, 0, min_datagram - 30 - payload.items.len);
        const bytes = try packet.encodeInitialProtected(a, quic_v1, self.dcid[0..self.dcid_len], self.scid[0..self.scid_len], "", self.pn, 2, payload.items, self.tx);
        defer a.free(bytes);
        self.pn += 1;
        self.last_len = bytes.len;
        try testing.expectEqual(bytes.len, try self.ep.transport.send(self.peer, bytes));
    }

    pub fn sendCrypto(self: *RawPeer, offset: u64, data: []const u8) !void {
        var frames: std.ArrayList(u8) = .empty;
        defer frames.deinit(a);
        try support.appendCrypto(&frames, offset, data);
        try self.sendFrames(frames.items);
    }

    /// Send a CRYPTO stream of any length. `to` runs in between.
    pub fn sendStream(self: *RawPeer, to: *Endpoint, data: []const u8) !void {
        var off: usize = 0;
        var sent: usize = 0;
        while (off < data.len) : (sent += 1) {
            const n = @min(chunk_len, data.len - off);
            try self.sendCrypto(off, data[off..][0..n]);
            off += n;
            if (sent % burst == burst - 1) _ = try to.pollWithStats(1);
        }
    }

    /// Read a client's first flight and answer it from now on.
    pub fn acceptClient(self: *RawPeer) !void {
        var buf: [2048]u8 = undefined;
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            const got = (try self.receive(&buf)) orelse continue;
            var r: std.Io.Reader = .fixed(got.bytes);
            r.toss(5);
            const original = try r.take(try r.takeByte());
            const client = try r.take(try r.takeByte());
            self.setKeys(original);
            self.dcid_len = client.len;
            @memcpy(self.dcid[0..client.len], client);
            self.peer = got.peer;
            return;
        }
        return error.NoClientInitial;
    }

    const Received = struct { bytes: []const u8, peer: SockAddr };

    fn receive(self: *RawPeer, buf: []u8) !?Received {
        try self.ep.transport.pollFn.?(self.ep.transport.context, 1);
        const got = self.ep.transport.recv(buf) catch |err| switch (err) {
            error.WouldBlock => return null,
            else => return err,
        };
        return .{ .bytes = buf[0..got.n], .peer = got.peer };
    }

    /// Add up what the other side has sent, and leave the socket empty.
    pub fn drain(self: *RawPeer, seen: *Seen) !void {
        var buf: [2048]u8 = undefined;
        while (try self.receive(&buf)) |got| {
            seen.datagrams += 1;
            seen.bytes += got.bytes.len;
            seen.smallest = @min(seen.smallest, got.bytes.len);
            if (got.bytes[0] & 0xf0 != 0xc0) continue;
            const initial = try support.SendFault.firstPacket(got.bytes);
            const decoded = packet.decodeInitialProtected(a, initial, self.rx) catch continue;
            defer a.free(decoded.payload);
            try countFrames(decoded.payload, seen);
        }
    }
};

pub fn countFrames(payload: []const u8, seen: *Seen) !void {
    var off: usize = 0;
    while (off < payload.len) {
        const next = try frame.decodeOne(payload[off..]);
        off += next.n;
        switch (next.f) {
            .crypto => seen.crypto_frames += 1,
            .connection_close => |close| {
                seen.closes += 1;
                seen.code = close.error_code;
            },
            else => {},
        }
    }
}

/// A ClientHello made by a real client.
pub const Hello = struct {
    bytes: []u8,
    scid: [20]u8 = undefined,
    scid_len: usize,

    pub fn create() !Hello {
        // The client sends to this socket; nobody reads it.
        var sink = try Endpoint.init(a, "127.0.0.1:0", &RawPeer.config);
        defer sink.deinit();
        var client = try Endpoint.init(a, "127.0.0.1:0", &RawPeer.config);
        defer client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&sink)});
        const conn = try support.api.connect(&client, addr, support.server_name);
        var self = Hello{
            .bytes = try a.dupe(u8, conn.crypto_retx_initial orelse return error.MissingClientHello),
            .scid_len = conn.our_scid.len,
        };
        @memcpy(self.scid[0..self.scid_len], conn.our_scid.bytes[0..self.scid_len]);
        return self;
    }

    pub fn deinit(self: Hello) void {
        a.free(self.bytes);
    }

    /// The offset of the extension `kind`: its type, length and data.
    pub fn extension(bytes: []const u8, kind: u16) !usize {
        var at: usize = 4 + 2 + 32;
        at += 1 + bytes[at]; // legacy_session_id
        at += 2 + std.mem.readInt(u16, bytes[at..][0..2], .big); // cipher_suites
        at += 1 + bytes[at]; // legacy_compression_methods
        at += 2;
        while (at + 4 <= bytes.len) {
            if (std.mem.readInt(u16, bytes[at..][0..2], .big) == kind) return at;
            at += 4 + std.mem.readInt(u16, bytes[at + 2 ..][0..2], .big);
        }
        return error.ExtensionNotFound;
    }
};
