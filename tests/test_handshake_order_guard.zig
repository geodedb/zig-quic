// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Unit tests for the TLS message order guard: every allowed flight passes
//! however it is split, every other order is refused at its first wrong
//! message, and no input makes the verdict depend on the split.

const std = @import("std");
const testing = std.testing;
const order = @import("quic_conn").handshake_order;
const Guard = order.Guard;
const a = testing.allocator;

/// One symbol per message, so that flights read as strings.
const Symbol = enum(u8) {
    client_hello = 'C',
    server_hello = 'S',
    hello_retry = 'R',
    encrypted_extensions = 'E',
    certificate_request = 'Q',
    certificate = 'A',
    empty_certificate = '0',
    certificate_verify = 'V',
    finished = 'F',
    ticket = 'T',
    key_update = 'K',
    end_of_early_data = 'D',
};
const symbols = "CSREQA0VFTKD";

fn append(out: *std.ArrayList(u8), symbol: u8) !void {
    const retry_random = blk: {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("HelloRetryRequest", &digest, .{});
        break :blk digest;
    };
    const kind: u8, const body: []const u8 = switch (@as(Symbol, @enumFromInt(symbol))) {
        .client_hello => .{ 1, "client hello body" },
        .server_hello => .{ 2, "\x03\x03" ++ "r" ** 32 ++ "rest" },
        .hello_retry => .{ 2, "\x03\x03".* ++ retry_random ++ "rest" },
        .encrypted_extensions => .{ 8, "\x00\x00" },
        .certificate_request => .{ 13, "\x00\x00\x00" },
        .certificate => .{ 11, "\x02cx\x00\x00\x08\x00\x00\x03der\x00\x00" },
        .empty_certificate => .{ 11, "\x02cx\x00\x00\x00" },
        .certificate_verify => .{ 15, "\x04\x03\x00\x02ab" },
        .finished => .{ 20, "f" ** 32 },
        .ticket => .{ 4, "ticket" },
        .key_update => .{ 24, "\x00" },
        .end_of_early_data => .{ 5, "" },
    };
    try out.appendSlice(a, &.{ kind, 0, 0, @intCast(body.len) });
    try out.appendSlice(a, body);
}

const Stream = struct {
    role: order.Role,
    space: order.Space,
    ctx: order.Context = .{},
    /// Every complete exchange; each prefix of one is allowed as well.
    allowed: []const []const u8,
    /// The last message may repeat without end.
    repeats: bool = false,

    fn permits(self: Stream, flight: []const u8) bool {
        for (self.allowed) |full| {
            const n = if (self.repeats) @min(full.len, flight.len) else flight.len;
            const tail_ok = n == flight.len or std.mem.allEqual(u8, flight[n..], full[full.len - 1]);
            if (std.mem.startsWith(u8, full, flight[0..n]) and tail_ok) return true;
        }
        return false;
    }
};

const streams = [_]Stream{
    .{ .role = .client, .space = .initial, .allowed = &.{ "S", "RS" } },
    // An empty server Certificate is wrong in content, not in order: TLS
    // refuses it.
    .{ .role = .client, .space = .handshake, .allowed = &.{ "EAVF", "EQAVF", "E0VF", "EQ0VF" } },
    .{ .role = .client, .space = .application, .allowed = &.{"TTTTTTTT"}, .repeats = true },
    .{ .role = .server, .space = .initial, .allowed = &.{"C"} },
    .{ .role = .server, .space = .initial, .ctx = .{ .hello_retry_sent = true }, .allowed = &.{"CC"} },
    .{ .role = .server, .space = .handshake, .allowed = &.{"F"} },
    .{ .role = .server, .space = .handshake, .ctx = .{ .client_cert_requested = true }, .allowed = &.{ "AVF", "0F" } },
    .{ .role = .server, .space = .application, .allowed = &.{""} },
};

fn encode(flight: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (flight) |symbol| try append(&out, symbol);
    return out.toOwnedSlice(a);
}

test "allowed flights pass at every split position" {
    for (streams) |stream| for (stream.allowed) |flight| {
        const bytes = try encode(flight);
        defer a.free(bytes);
        for (0..bytes.len + 1) |first| for (first..bytes.len + 1) |second| {
            var guard = Guard.init(stream.role, stream.space);
            try guard.feed(stream.ctx, bytes[0..first]);
            try guard.feed(stream.ctx, bytes[first..second]);
            try guard.feed(stream.ctx, bytes[second..]);
        };
        var guard = Guard.init(stream.role, stream.space);
        for (bytes) |*byte| try guard.feed(stream.ctx, byte[0..1]);
    };
}

test "any other message is refused at its first byte" {
    for (streams) |stream| for (stream.allowed) |flight| for (0..flight.len + 1) |kept| {
        const bytes = try encode(flight[0..kept]);
        defer a.free(bytes);
        for (symbols) |symbol| {
            var next: [16]u8 = undefined;
            @memcpy(next[0..kept], flight[0..kept]);
            next[kept] = symbol;
            if (stream.permits(next[0 .. kept + 1])) continue;
            var guard = Guard.init(stream.role, stream.space);
            try guard.feed(stream.ctx, bytes);
            const extra = try encode(&.{symbol});
            defer a.free(extra);
            // Messages of one type that differ in content (a second
            // HelloRetryRequest) are known only once they are complete.
            const by_type = for (symbols) |other| {
                next[kept] = other;
                if (!stream.permits(next[0 .. kept + 1])) continue;
                const same = try encode(&.{other});
                defer a.free(same);
                if (same[0] == extra[0]) break false;
            } else true;
            const seen = if (by_type) extra[0..1] else extra;
            try testing.expectError(error.UnexpectedMessage, guard.feed(stream.ctx, seen));
        }
    };
}

test "random message sequences are judged like the list of allowed flights" {
    var prng = std.Random.DefaultPrng.init(testing.random_seed);
    const random = prng.random();
    for (0..20_000) |_| {
        const stream = streams[random.uintLessThan(usize, streams.len)];
        // Start from an allowed flight often, or random ones fail at once.
        var flight: [8]u8 = undefined;
        const base = stream.allowed[random.uintLessThan(usize, stream.allowed.len)];
        const kept = random.uintAtMost(usize, @min(base.len, 6));
        @memcpy(flight[0..kept], base[0..kept]);
        const len = kept + random.uintAtMost(usize, 2);
        for (flight[kept..len]) |*symbol| symbol.* = symbols[random.uintLessThan(usize, symbols.len)];
        const bytes = try encode(flight[0..len]);
        defer a.free(bytes);
        try testing.expectEqual(stream.permits(flight[0..len]), feedRandomly(random, stream, bytes) == null);
    }
}

test "random bytes get the same verdict however they are split" {
    var prng = std.Random.DefaultPrng.init(testing.random_seed);
    const random = prng.random();
    for (0..50_000) |_| {
        const stream = streams[random.uintLessThan(usize, streams.len)];
        var buf: [96]u8 = undefined;
        const bytes = buf[0..random.uintAtMost(usize, buf.len)];
        random.bytes(bytes);
        if (bytes.len > 4 and random.boolean()) {
            // A plausible header gets past the first check.
            bytes[0] = ([_]u8{ 1, 2, 4, 8, 11, 20 })[random.uintLessThan(usize, 6)];
            bytes[1] = 0;
            bytes[2] = 0;
            bytes[3] %= 48;
        }
        var guard = Guard.init(stream.role, stream.space);
        const whole: ?order.Error = if (guard.feed(stream.ctx, bytes)) |_| null else |err| err;
        try testing.expectEqual(whole, feedRandomly(random, stream, bytes));
    }
}

fn feedRandomly(random: std.Random, stream: Stream, bytes: []const u8) ?order.Error {
    var guard = Guard.init(stream.role, stream.space);
    var rest = bytes;
    while (rest.len > 0) {
        const n = random.intRangeAtMost(usize, 1, rest.len);
        guard.feed(stream.ctx, rest[0..n]) catch |err| return err;
        rest = rest[n..];
    }
    return null;
}

test "message length is limited to what TLS can buffer" {
    var guard = Guard.init(.server, .initial);
    const largest: u24 = @intCast(order.max_message_len - 4);
    var header = [_]u8{ 1, 0, 0, 0 };
    std.mem.writeInt(u24, header[1..4], largest, .big);
    try guard.feed(.{}, &header);
    std.mem.writeInt(u24, header[1..4], largest + 1, .big);
    guard = Guard.init(.server, .initial);
    try testing.expectError(error.TooLarge, guard.feed(.{}, &header));
}
