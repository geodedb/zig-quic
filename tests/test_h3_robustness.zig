// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! HTTP/3 against hostile and unlucky peers: Huffman and QPACK decoding
//! (RFC 7541, RFC 9204) checked against the text of the RFCs, frames
//! (RFC 9114) that arrive in any pieces, and the limits of the client and the
//! server over loopback.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const h3s = @import("h3_server");
const h3c = @import("h3_client");
const h3f = @import("h3_frame");
const h3v = @import("h3_varint");
const huffman = @import("h3_huffman");
const qpack = @import("h3_qpack");
const logger = @import("quic_logger");

const api = support.api;
const Connection = api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;
const H3Server = h3s.H3Server;

/// Rounds of each test with random input. The seed is fixed, so a failure
/// repeats.
const random_rounds = 20_000;

// --- Huffman code -----------------------------------------------------------

test "the Huffman table is the one in RFC 7541 Appendix B" {
    var symbol: usize = 0;
    var rows = std.mem.tokenizeScalar(u8, @embedFile("fixtures/rfc7541_appendix_b.txt"), '\n');
    while (rows.next()) |row| : (symbol += 1) {
        errdefer std.debug.print("row: {s}\n", .{row});
        // "'a' ( 97)  |00011      3  [ 5]"; a symbol may be '(', ')' or '|'.
        const bar = std.mem.indexOf(u8, row, ")  |").?;
        const number = row[std.mem.lastIndexOfScalar(u8, row[0..bar], '(').? + 1 .. bar];
        try testing.expectEqual(symbol, try std.fmt.parseInt(usize, std.mem.trim(u8, number, " "), 10));
        var columns = std.mem.tokenizeAny(u8, row[bar + 3 ..], " []");
        var code: u32 = 0;
        var len: u8 = 0;
        for (columns.next().?) |c| {
            if (c == '|') continue;
            code = code << 1 | (c - '0');
            len += 1;
        }
        try testing.expectEqual(code, try std.fmt.parseInt(u32, columns.next().?, 16));
        try testing.expectEqual(len, try std.fmt.parseInt(u8, columns.next().?, 10));
        try testing.expectEqual(huffman.Code{ .code = code, .len = len }, huffman.codes[symbol]);
    }
    try testing.expectEqual(@as(usize, 257), symbol);
}

test "Huffman strings of RFC 7541 Appendix C" {
    const vectors = [_]struct { []const u8, []const u8 }{
        // C.4.1 to C.4.3
        .{ "f1e3c2e5f23a6ba0ab90f4ff", "www.example.com" },
        .{ "a8eb10649cbf", "no-cache" },
        .{ "25a849e95ba97d7f", "custom-key" },
        .{ "25a849e95bb8e8b4bf", "custom-value" },
        // C.6.1 to C.6.3
        .{ "6402", "302" },
        .{ "aec3771a4b", "private" },
        .{ "d07abe941054d444a8200595040b8166e082a62d1bff", "Mon, 21 Oct 2013 20:13:21 GMT" },
        .{ "9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com" },
        .{ "640eff", "307" },
        .{ "d07abe941054d444a8200595040b8166e084a62d1bff", "Mon, 21 Oct 2013 20:13:22 GMT" },
        .{ "9bd9ab", "gzip" },
        .{
            "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        },
    };
    for (vectors) |v| {
        var raw: [64]u8 = undefined;
        const encoded = try std.fmt.hexToBytes(&raw, v[0]);
        var out: [64]u8 = undefined;
        try testing.expectEqualStrings(v[1], try huffman.decode(encoded, &out));
        try testing.expectEqualSlices(u8, encoded, try huffman.encode(v[1], &out));
        // The public helpers of the server use the same code.
        const n = H3Server.hpackHuffmanDecode(encoded, &out) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(v[1], out[0..n]);
    }
}

test "every byte survives a Huffman round trip" {
    var all: [256]u8 = undefined;
    var encoded: [1024]u8 = undefined;
    var decoded: [256]u8 = undefined;
    for (&all, 0..) |*b, i| {
        b.* = @intCast(i);
        try testing.expectEqualSlices(u8, all[i..][0..1], try huffman.decode(try huffman.encode(all[i..][0..1], &encoded), &decoded));
    }
    const whole = try huffman.encode(&all, &encoded);
    try testing.expectEqual(huffman.encodedLen(&all), whole.len);
    try testing.expectEqualSlices(u8, &all, try huffman.decode(whole, &decoded));
    try testing.expectError(error.NoSpaceLeft, huffman.decode(whole, decoded[0..255]));
    try testing.expectError(error.NoSpaceLeft, huffman.encode(&all, encoded[0 .. whole.len - 1]));
}

test "invalid Huffman strings are errors" {
    var out: [64]u8 = undefined;
    // 'a' is 00011: its padding is three ones.
    try testing.expectEqualStrings("a", try huffman.decode(&.{0x1f}, &out));
    const invalid = [_][]const u8{
        &.{0x18}, // padding of zeros
        &.{0x1e}, // padding that is not all ones
        &.{ 0x1f, 0xff }, // padding longer than seven bits
        &.{0xff}, // only padding, eight bits
        &.{ 0xff, 0xff, 0xff, 0xff }, // EOS and padding
        &.{ 0x1f, 0xff, 0xff, 0xff, 0xff }, // EOS after a symbol
        &.{ 0xff, 0xff, 0xff, 0xfc }, // EOS, then zeros
        &.{ 0xff, 0xc0 }, // the start of the 13-bit code of byte 0
    };
    for (invalid) |src| {
        errdefer std.debug.print("accepted {x}\n", .{src});
        try testing.expectError(error.InvalidHuffman, huffman.decode(src, &out));
        try testing.expectEqual(null, H3Server.hpackHuffmanDecode(src, &out));
    }
    // This aborted the process: a TAB, then more bytes.
    const after_tab = [_]u8{ 0xff, 0xff, 0xea } ++ [_]u8{0} ** 10;
    try testing.expectEqualStrings("\t" ++ "0" ** 16, try huffman.decode(&after_tab, &out));
}

test "a truncated Huffman string never yields other text" {
    const text = "https://www.example.com/\x00\t\xff?q=1";
    var buf: [64]u8 = undefined;
    const encoded = try huffman.encode(text, &buf);
    var out: [64]u8 = undefined;
    for (0..encoded.len) |n| {
        const got = huffman.decode(encoded[0..n], &out) catch continue;
        try testing.expect(got.len < text.len and std.mem.startsWith(u8, text, got));
    }
}

test "random Huffman input is an error or the one encoding of its text" {
    var prng = std.Random.DefaultPrng.init(0x7541);
    const random = prng.random();
    var src_buf: [40]u8 = undefined;
    var out: [64]u8 = undefined;
    var again: [64]u8 = undefined;
    for (0..random_rounds) |_| {
        const src = src_buf[0..random.uintAtMost(usize, src_buf.len)];
        random.bytes(src);
        // Long codes start with ones, which random bytes seldom do.
        if (random.boolean()) @memset(src[0..random.uintAtMost(usize, @min(src.len, 4))], 0xff);
        const room = out[0..random.uintAtMost(usize, out.len)];
        const text = huffman.decode(src, room) catch continue;
        try testing.expectEqualSlices(u8, src, try huffman.encode(text, &again));
    }
}

// --- QPACK ------------------------------------------------------------------

/// Add the next line of a table cell. The RFC breaks long cells after a space,
/// which its layout drops, or after '/' or '-', where the text goes on.
fn appendCell(cell: *std.ArrayList(u8), line: []const u8) !void {
    const text = std.mem.trim(u8, line, " ");
    if (cell.items.len > 0 and text.len > 0 and std.mem.indexOfScalar(u8, "/-", cell.items[cell.items.len - 1]) == null) {
        try cell.append(testing.allocator, ' ');
    }
    try cell.appendSlice(testing.allocator, text);
}

test "the QPACK static table is the one in RFC 9204 Appendix A" {
    var count: usize = 0;
    var name: std.ArrayList(u8) = .empty;
    defer name.deinit(testing.allocator);
    var value: std.ArrayList(u8) = .empty;
    defer value.deinit(testing.allocator);
    var rows = std.mem.tokenizeScalar(u8, @embedFile("fixtures/rfc9204_appendix_a.txt"), '\n');
    while (true) {
        const row = rows.next();
        var cells = std.mem.splitScalar(u8, row orelse "", '|');
        _ = cells.next();
        const index = std.mem.trim(u8, cells.next() orelse "", " ");
        if (row == null or index.len > 0) {
            if (count > 0) {
                errdefer std.debug.print("entry {d}\n", .{count - 1});
                try testing.expectEqualStrings(name.items, qpack.static_table[count - 1].name);
                try testing.expectEqualStrings(value.items, qpack.static_table[count - 1].value);
            }
            if (row == null) break;
            try testing.expectEqual(count, try std.fmt.parseInt(usize, index, 10));
            count += 1;
            name.clearRetainingCapacity();
            value.clearRetainingCapacity();
        }
        try appendCell(&name, cells.next().?);
        try appendCell(&value, cells.next().?);
    }
    try testing.expectEqual(@as(usize, 99), count);
    try testing.expectEqual(count, qpack.static_table.len);
}

test "static table values that the RFC prints on two lines" {
    // Written out, so that they do not depend on how the test joins lines.
    for ([_]struct { usize, []const u8 }{
        .{ 30, "application/dns-message" },
        .{ 41, "public, max-age=31536000" },
        .{ 45, "application/javascript" },
        .{ 47, "application/x-www-form-urlencoded" },
        .{ 52, "text/html; charset=utf-8" },
        .{ 54, "text/plain;charset=utf-8" },
        .{ 58, "max-age=31536000; includesubdomains; preload" },
        .{ 85, "script-src 'none'; object-src 'none'; base-uri 'none'" },
    }) |case| try testing.expectEqualStrings(case[1], qpack.static_table[case[0]].value);
}

/// Read a whole section, decoding every string.
fn walk(section: []const u8) !usize {
    var fields = try qpack.FieldIterator.init(section);
    var buf: [256]u8 = undefined;
    var n: usize = 0;
    while (try fields.next()) |field| : (n += 1) {
        _ = try field.name.decode(&buf);
        _ = try field.value.decode(&buf);
    }
    return n;
}

test "every static table index can be written and read" {
    for (qpack.static_table, 0..) |entry, i| {
        errdefer std.debug.print("index {d}\n", .{i});
        var buf = [_]u8{0} ** 32;
        const n = 2 + h3v.encodeIndexedStatic(i, buf[2..]);
        const m = n + try qpack.encodeStaticName(i, "new", buf[n..]);
        var fields = try qpack.FieldIterator.init(buf[0..m]);
        const indexed = (try fields.next()).?;
        try testing.expectEqualStrings(entry.name, indexed.name.bytes);
        try testing.expectEqualStrings(entry.value, indexed.value.bytes);
        const named = (try fields.next()).?;
        try testing.expectEqualStrings(entry.name, named.name.bytes);
        try testing.expectEqualStrings("new", named.value.bytes);
        try testing.expectEqual(null, try fields.next());
        // Too little room writes nothing.
        try testing.expectEqual(@as(usize, 0), h3v.encodeIndexedStatic(i, buf[0 .. n - 3]));
        try testing.expectError(error.NoSpaceLeft, qpack.encodeStaticName(i, "new", buf[0 .. m - n - 1]));
    }
}

test "field sections of RFC 9204 Appendix B" {
    // B.1: literal with a static name reference.
    var out: [64]u8 = undefined;
    var rs: H3Server.ReqState = .{};
    // The example has only :path; :scheme https is added, which a request needs.
    const b1 = [_]u8{ 0x00, 0x00, 0x51, 0x0b } ++ "/index.html" ++ [_]u8{0xc0 | 23};
    try testing.expectEqualStrings("/index.html", try H3Server.parseRequest(b1, &out, &rs));
    // B.2 and B.4 refer to a dynamic table, which this side did not allow.
    for ([_][]const u8{ &.{ 0x03, 0x81, 0x10, 0x11 }, &.{ 0x05, 0x00, 0x80, 0xc1, 0x81 } }) |section| {
        try testing.expectError(error.QpackDecompressionFailed, walk(section));
    }
}

test "malformed field sections are errors" {
    const sections = [_][]const u8{
        &.{}, // no prefix
        &.{0x00}, // half a prefix
        &.{ 0x00, 0x80 }, // negative Base
        &.{ 0x00, 0x00, 0x80 }, // dynamic index
        &.{ 0x00, 0x00, 0x40, 0x00 }, // dynamic name
        &.{ 0x00, 0x00, 0x10 }, // post-base index
        &.{ 0x00, 0x00, 0x00, 0x00 }, // post-base name
        &.{ 0x00, 0x00, 0xff, 0x24 }, // static index 99
        &.{ 0x00, 0x00, 0xff }, // integer without its end
        &([_]u8{ 0x00, 0x00, 0xff } ++ [_]u8{0xff} ** 9 ++ [_]u8{0x01}), // integer over 62 bits
        &([_]u8{ 0x00, 0x00, 0x51, 0x7f } ++ [_]u8{0xff} ** 8 ++ [_]u8{0x7f}), // length of 2^63
        &.{ 0x00, 0x00, 0x51, 0x02, '/' }, // value shorter than its length
        &.{ 0x00, 0x00, 0x51 }, // no value
        &.{ 0x00, 0x00, 0x22, 'a' }, // name shorter than its length
        &.{ 0x00, 0x00, 0x51, 0x81, 0x18 }, // invalid Huffman padding
    };
    for (sections) |section| {
        errdefer std.debug.print("accepted {x}\n", .{section});
        try testing.expectError(error.QpackDecompressionFailed, walk(section));
    }
}

test "random field sections never panic" {
    var prng = std.Random.DefaultPrng.init(0x9204);
    const random = prng.random();
    var buf: [80]u8 = undefined;
    var parsed: usize = 0;
    for (0..random_rounds) |_| {
        const section = buf[0 .. 2 + random.uintAtMost(usize, buf.len - 2)];
        random.bytes(section);
        // A valid prefix, or almost nothing would get past it.
        @memset(section[0..2], 0);
        if (walk(section)) |_| parsed += 1 else |_| {}
        var path: [16]u8 = undefined;
        var rs: H3Server.ReqState = .{};
        _ = H3Server.parseRequest(section, &path, &rs) catch {};
        var body: [16]u8 = undefined;
        var reader = h3c.ResponseReader.init(&body, 1024);
        reader.feed(&.{ 0x01, @intCast(section.len & 0x3f) }) catch {};
        reader.feed(section) catch {};
        _ = reader.finish() catch {};
    }
    try testing.expect(parsed > 0);
}

/// The encoding of `fields`; names and values are Huffman coded if `coded`.
fn sectionOf(buf: []u8, fields: []const qpack.Entry, coded: bool) ![]const u8 {
    @memset(buf[0..2], 0);
    var n: usize = 2;
    for (fields) |field| {
        for ([_]struct { []const u8, u8, u8 }{ .{ field.name, 0x20, 0x07 }, .{ field.value, 0x00, 0x7f } }) |part| {
            var text_buf: [2048]u8 = undefined;
            const text = if (coded) try huffman.encode(part[0], &text_buf) else part[0];
            buf[n] = part[1] | if (coded) part[2] + 1 else 0;
            // An integer with a prefix (RFC 7541 §5.1).
            if (text.len < part[2]) {
                buf[n] |= @intCast(text.len);
                n += 1;
            } else {
                buf[n] |= part[2];
                n += 1;
                var rest = text.len - part[2];
                while (rest >= 0x80) : (rest >>= 7) {
                    buf[n] = @intCast(0x80 | (rest & 0x7f));
                    n += 1;
                }
                buf[n] = @intCast(rest);
                n += 1;
            }
            @memcpy(buf[n..][0..text.len], text);
            n += text.len;
        }
    }
    return buf[0..n];
}

test "request header sections" {
    const M = qpack.Entry{ .name = ":method", .value = "GET" };
    const P = qpack.Entry{ .name = ":path", .value = "/a?b=\xc3\xa9" };
    const A = qpack.Entry{ .name = ":authority", .value = "example.com" };
    const S = qpack.Entry{ .name = ":scheme", .value = "https" };
    const X = qpack.Entry{ .name = "x-a-header-with-a-long-name", .value = "v" };
    const Case = struct { []const qpack.Entry, H3Server.ParseError![]const u8 };
    const long = [_]u8{'a'} ** 300;
    const cases = [_]Case{
        .{ &.{ M, S, A, P, X }, P.value },
        .{ &.{ M, S, P, X, A }, error.MalformedRequest }, // a pseudo-header after a regular one
        .{ &.{ M, S, P, P }, error.MalformedRequest },
        .{ &.{ M, M, S, P }, error.MalformedRequest },
        .{ &.{ M, S, S, P }, error.MalformedRequest },
        .{ &.{ M, S, A }, error.MalformedRequest }, // no :path
        .{ &.{ M, A, P }, error.MalformedRequest }, // no :scheme
        .{ &.{ M, S, .{ .name = ":path", .value = "" } }, error.MalformedRequest },
        .{ &.{ .{ .name = ":method", .value = "" }, M, S, P }, error.MalformedRequest },
        .{ &.{ M, S, .{ .name = ":authority", .value = "" }, A, P }, error.MalformedRequest },
        .{ &.{ M, S, P, .{ .name = ":status", .value = "200" } }, error.MalformedRequest },
        .{ &.{ M, S, P, .{ .name = ":a-pseudo-header-with-a-long-name", .value = "" } }, error.MalformedRequest },
        .{ &.{ M, S, .{ .name = ":path", .value = long[0..65] } }, error.PathTooLong },
        .{ &.{ M, S, P, .{ .name = ":authority", .value = &long } }, error.FieldTooLong },
        .{ &.{ .{ .name = ":method", .value = long[0..17] }, S, P }, error.FieldTooLong },
        // A value that is not needed may have any length.
        .{ &.{ M, S, P, .{ .name = "cookie", .value = &long } }, P.value },
    };
    for (cases, 0..) |case, i| for ([_]bool{ false, true }) |coded| {
        errdefer std.debug.print("case {d} coded={}\n", .{ i, coded });
        var buf: [4096]u8 = undefined;
        const section = try sectionOf(&buf, case[0], coded);
        var out: [64]u8 = undefined;
        var rs: H3Server.ReqState = .{};
        const got = H3Server.parseRequest(section, &out, &rs);
        if (case[1]) |want| {
            try testing.expectEqualStrings(want, try got);
            try testing.expectEqualStrings("GET", rs.method);
        } else |err| try testing.expectError(err, got);
    };
}

test "invalid Huffman coding is an error in fields that nobody reads" {
    // :method GET, :scheme https, :path /
    const request = [_]u8{ 0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1 };
    const status = [_]u8{ 0x00, 0x00, 0xc0 | 25 };
    // 20 times '0', then padding of zeros: the fault is behind the part of a
    // name that is compared.
    const long_name = [_]u8{ 0x2f, 0x07 } ++ [_]u8{0} ** 13 ++ [_]u8{ 0x18, 0x01, 'v' };
    const lines = [_][]const u8{
        &.{ 0x55, 0x81, 0x18 }, // cookie
        &.{ 0x23, 'a', 'b', 'c', 0x81, 0x18 }, // a literal name
        &.{ 0x55, 0x84, 0xff, 0xff, 0xff, 0xff }, // EOS
        &long_name,
    };
    for (lines) |line| {
        errdefer std.debug.print("accepted {x}\n", .{line});
        var buf: [64]u8 = undefined;
        var out: [16]u8 = undefined;
        var rs: H3Server.ReqState = .{};
        const in_request = try std.fmt.bufPrint(&buf, "{s}{s}", .{ &request, line });
        try testing.expectError(error.QpackDecompressionFailed, H3Server.parseRequest(in_request, &out, &rs));
        // Also behind a field that makes the request malformed: this error
        // concerns the connection, that one only the stream.
        const malformed = try std.fmt.bufPrint(&buf, "{s}{s}{s}", .{ &request, &[_]u8{0xc0 | 1}, line });
        rs = .{};
        try testing.expectError(error.QpackDecompressionFailed, H3Server.parseRequest(malformed, &out, &rs));

        // In the header section of a response, then in its trailers.
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(testing.allocator);
        try frameOf(&stream, 0x01, try std.fmt.bufPrint(&buf, "{s}{s}", .{ &status, line }));
        try testing.expectError(error.QpackDecompressionFailed, readResponse(stream.items, 4, &out, 1 << 20));
        stream.clearRetainingCapacity();
        try frameOf(&stream, 0x01, &status);
        try frameOf(&stream, 0x01, try std.fmt.bufPrint(&buf, "{s}{s}", .{ &[_]u8{ 0, 0 }, line }));
        try testing.expectError(error.QpackDecompressionFailed, readResponse(stream.items, 4, &out, 1 << 20));
    }
}

// --- Responses, without a connection ----------------------------------------

/// `payload` in a frame of type `kind`.
fn frameOf(out: *std.ArrayList(u8), kind: u8, payload: []const u8) !void {
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, 0x8000_0000 | @as(u32, @intCast(payload.len)), .big);
    try out.append(testing.allocator, kind);
    try out.appendSlice(testing.allocator, &len);
    try out.appendSlice(testing.allocator, payload);
}

fn headersOf(out: *std.ArrayList(u8), fields: []const qpack.Entry) !void {
    var buf: [1024]u8 = undefined;
    try frameOf(out, 0x01, try sectionOf(&buf, fields, false));
}

fn readResponse(stream: []const u8, step: usize, out: []u8, max: u64) h3c.ResponseError!h3c.Response {
    var reader = h3c.ResponseReader.init(out, max);
    var rest = stream;
    while (rest.len > 0) {
        const n = @min(step, rest.len);
        try reader.feed(rest[0..n]);
        rest = rest[n..];
    }
    return reader.finish();
}

test "a response is the same however its bytes are split" {
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try frameOf(&stream, 0x21, "grease"); // RFC 9114 §7.2.8
    try headersOf(&stream, &.{.{ .name = ":status", .value = "103" }});
    try headersOf(&stream, &.{ .{ .name = ":status", .value = "206" }, .{ .name = "content-length", .value = "7" } });
    const head_len = stream.items.len;
    try frameOf(&stream, 0x00, "abc");
    try frameOf(&stream, 0x21, "");
    try frameOf(&stream, 0x00, "defg");
    const content_end = stream.items.len;
    try headersOf(&stream, &.{.{ .name = "x-trailer", .value = "1" }});
    var out: [7]u8 = undefined;
    for (1..stream.items.len + 1) |step| {
        const r = try readResponse(stream.items, step, &out, stream.items.len);
        try testing.expectEqual(@as(u16, 206), r.status);
        try testing.expect(r.isSuccess());
        try testing.expectEqualStrings("abcdefg", r.body);
    }
    // Cut off anywhere before the end of the content, it is an error.
    for (0..content_end) |n| {
        errdefer std.debug.print("accepted {d} of {d} bytes (head: {d})\n", .{ n, content_end, head_len });
        try testing.expectError(error.H3ResponseIncomplete, readResponse(stream.items[0..n], 5, &out, 1 << 20));
    }
    // One byte too many for either limit.
    try testing.expectError(error.H3ResponseTooLarge, readResponse(stream.items, 5, out[0..6], 1 << 20));
    try testing.expectError(error.H3ResponseTooLarge, readResponse(stream.items, 5, &out, stream.items.len - 1));
}

test "responses that break RFC 9114 are errors" {
    const ok = [_]u8{ 0x01, 0x03, 0x00, 0x00, 0xc0 | 25 };
    const cases = [_]struct { []const u8, h3c.ResponseError }{
        .{ &.{ 0x00, 0x01, 'x' }, error.H3FrameUnexpected }, // DATA before HEADERS
        .{ &.{ 0x04, 0x00 }, error.H3FrameUnexpected }, // SETTINGS
        .{ &.{ 0x05, 0x01, 0x00 }, error.H3FrameUnexpected }, // PUSH_PROMISE
        .{ &.{ 0x02, 0x00 }, error.H3FrameUnexpected }, // reserved, from HTTP/2
        .{ &(ok ++ .{ 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 'x' }), error.H3FrameUnexpected }, // DATA after trailers
        .{ &(ok ++ .{ 0x01, 0x03, 0x00, 0x00, 0xc0 | 25 }), error.H3MessageError }, // :status in trailers
        .{ &.{ 0x01, 0x02, 0x00, 0x00 }, error.H3MessageError }, // no :status
        .{ &.{ 0x01, 0x04, 0x00, 0x00, 0xc0 | 25, 0xc0 | 25 }, error.H3MessageError }, // two
        .{ &.{ 0x01, 0x03, 0x00, 0x00, 0xc0 | 17 }, error.H3MessageError }, // :method
        .{ &.{ 0x01, 0x03, 0x00, 0x00, 0x80 }, error.QpackDecompressionFailed },
        .{ &.{ 0x01, 0x80, 0x00, 0x40, 0x01 }, error.H3ResponseTooLarge }, // HEADERS of 16 KiB + 1
        .{ &(ok ++ [_]u8{0x00} ++ [_]u8{0xff} ** 8), error.H3ResponseTooLarge }, // DATA of 2^62 - 1
        .{ &(ok ++ [_]u8{0x21} ++ [_]u8{0xff} ** 8), error.H3ResponseTooLarge }, // the same, ignored type
    };
    var out: [16]u8 = undefined;
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectError(case[1], readResponse(case[0], 1, &out, 1 << 20));
        try testing.expectError(case[1], readResponse(case[0], case[0].len, &out, 1 << 20));
    }
}

test "status and content-length values" {
    const Case = struct { []const u8, []const u8, h3c.ResponseError!u16 };
    const cases = [_]Case{
        .{ "200", "2", 200 },
        .{ "404", "2", 404 },
        .{ "200", "3", error.H3ResponseIncomplete },
        .{ "200", "1", error.H3MessageError },
        .{ "20", "2", error.H3MessageError },
        .{ "2000", "2", error.H3MessageError },
        .{ "+20", "2", error.H3MessageError },
        .{ "2_0", "2", error.H3MessageError },
        .{ "099", "2", error.H3MessageError },
        .{ "101", "2", error.H3MessageError },
        .{ "", "2", error.H3MessageError },
        .{ "200", "", error.H3MessageError },
        .{ "200", "-1", error.H3MessageError },
        .{ "200", "18446744073709551616", error.H3MessageError },
        .{ "200", "000000000000000000002", error.H3MessageError },
    };
    var out: [16]u8 = undefined;
    for (cases) |case| {
        errdefer std.debug.print("status \"{s}\" length \"{s}\"\n", .{ case[0], case[1] });
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(testing.allocator);
        try headersOf(&stream, &.{ .{ .name = ":status", .value = case[0] }, .{ .name = "content-length", .value = case[1] } });
        try frameOf(&stream, 0x00, "ok");
        const got = readResponse(stream.items, 4, &out, 1 << 20);
        if (case[2]) |want| try testing.expectEqual(want, (try got).status) else |err| try testing.expectError(err, got);
    }
    // Two lengths that differ; a 304 that names the length it leaves out.
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(testing.allocator);
    const two = [_]qpack.Entry{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "2" }, .{ .name = "content-length", .value = "3" } };
    try headersOf(&stream, &two);
    try testing.expectError(error.H3MessageError, readResponse(stream.items, 4, &out, 1 << 20));
    stream.clearRetainingCapacity();
    try headersOf(&stream, &.{ .{ .name = ":status", .value = "304" }, two[1] });
    try testing.expectEqual(@as(u16, 304), (try readResponse(stream.items, 4, &out, 1 << 20)).status);
}

test "random response bytes never panic" {
    var prng = std.Random.DefaultPrng.init(0x9114);
    const random = prng.random();
    var buf: [64]u8 = undefined;
    var out: [16]u8 = undefined;
    for (0..random_rounds) |_| {
        const stream = buf[0..random.uintAtMost(usize, buf.len)];
        // Small values are frame types and lengths that lead somewhere.
        for (stream) |*b| b.* = if (random.boolean()) random.uintLessThan(u8, 10) else random.int(u8);
        const step = random.intRangeAtMost(usize, 1, buf.len);
        const r = readResponse(stream, step, &out, 48) catch continue;
        try testing.expect(r.body.len <= out.len and r.status >= 200);
    }
}

// --- Server over loopback ---------------------------------------------------

/// Counts the bytes that are allocated now and at most.
const PeakAllocator = struct {
    now: usize = 0,
    peak: usize = 0,

    fn allocator(self: *PeakAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn change(self: *PeakAllocator, old: usize, new: usize) void {
        self.now = self.now - old + new;
        self.peak = @max(self.peak, self.now);
    }

    fn from(ctx: *anyopaque) *PeakAllocator {
        return @ptrCast(@alignCast(ctx));
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p = testing.allocator.rawAlloc(len, a, ra) orelse return null;
        from(ctx).change(0, len);
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        if (!testing.allocator.rawResize(m, a, len, ra)) return false;
        from(ctx).change(m.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const p = testing.allocator.rawRemap(m, a, len, ra) orelse return null;
        from(ctx).change(m.len, len);
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, a, ra);
        from(ctx).change(m.len, 0);
    }
};

/// See `Loop.serveLimited`.
const stream_limit = 4096;

/// A connected pair whose server side runs on its own thread.
const Loop = struct {
    pair: Pair = undefined,
    thread: ?std.Thread = null,
    server: H3Server = .{ .allocator = testing.allocator },
    result: anyerror!void = {},
    done: std.atomic.Value(bool) = .init(false),

    fn connect(self: *Loop) !void {
        self.pair = limits.newPair(false, false);
        try self.pair.start();
        errdefer self.pair.stop();
        try limits.finishHandshake(&self.pair);
        for (0..20) |_| try self.pair.poll();
    }

    fn serve(self: *Loop) !void {
        try self.connect();
        try self.start();
    }

    /// Like `serve`, but the client takes only `stream_limit` bytes of a
    /// response before it is read.
    fn serveLimited(self: *Loop) !void {
        try self.connect();
        limits.applyAsPeer(self.pair.accepted.?, .{
            .initial_max_data = 1 << 24,
            .initial_max_stream_data_bidi_local = stream_limit,
            .initial_max_stream_data_uni = 100,
            .initial_max_streams_uni = 3,
        }, "") catch |err| {
            self.pair.stop();
            return err;
        };
        try self.start();
    }

    /// `request` for `serveLimited`: the client repeats the limit when the
    /// server asks for more, and raises it only when the test reads.
    fn limitedRequest(self: *Loop, bytes: []const u8, fin: bool) !u64 {
        const id = try self.pair.conn.openStream(true);
        try limits.enforceStreamLimit(self.pair.conn, id, stream_limit);
        try self.write(id, bytes, fin);
        return id;
    }

    /// Start the server on a connection made with `connect`.
    fn start(self: *Loop) !void {
        errdefer self.pair.stop();
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *Loop) void {
        self.result = self.server.serveConnection(&self.pair.server, self.pair.accepted.?);
        self.done.store(true, .release);
    }

    /// Close the connection, unless the test did, and wait for the server.
    fn stop(self: *Loop) void {
        if (self.thread) |t| {
            if (!self.pair.conn.closed) api.closeConnection(self.pair.conn, 0x100) catch |err| {
                std.debug.print("close: {s}\n", .{@errorName(err)});
            };
            t.join();
        }
        self.pair.stop();
    }

    fn awaitDone(self: *Loop) !anyerror!void {
        const deadline = nowMs() + 3 * support.exchange_timeout_ms;
        while (!self.done.load(.acquire)) {
            if (nowMs() > deadline) return error.ServerStillRuns;
            try self.pair.pollClient();
        }
        return self.result;
    }

    fn get(self: *Loop, path: []const u8, out: []u8) !h3c.Response {
        return h3c.h3GetResponse(&self.pair.client, self.pair.conn, support.server_name, path, out, .{ .idle_timeout_ms = 3 * support.exchange_timeout_ms });
    }

    /// Open a request stream and write all of `bytes`.
    fn request(self: *Loop, bytes: []const u8, fin: bool) !u64 {
        const id = try self.pair.conn.openStream(true);
        try self.write(id, bytes, fin);
        return id;
    }

    fn write(self: *Loop, id: u64, bytes: []const u8, fin: bool) !void {
        var off: usize = 0;
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (off < bytes.len) {
            if (nowMs() > deadline) return error.WriteTimeout;
            off += self.pair.conn.writeStream(id, bytes[off..], fin) catch |err| switch (err) {
                error.FlowControlBlocked, error.WouldBlock => 0,
                else => return err,
            };
            try self.pair.pollClient();
        }
    }

    /// Read the response on stream `id` to its end.
    fn response(self: *Loop, id: u64, out: []u8) !h3c.Response {
        var reader = h3c.ResponseReader.init(out, 1 << 30);
        const deadline = nowMs() + 3 * support.exchange_timeout_ms;
        while (nowMs() < deadline) {
            try self.pair.pollClient();
            var buf: [2048]u8 = undefined;
            const n = self.pair.conn.readStream(id, &buf) catch |err| switch (err) {
                error.WouldBlock, error.InvalidStream => continue,
                error.ConnectionClosed => return err,
            };
            if (n == 0) return reader.finish();
            try reader.feed(buf[0..n]);
        }
        return error.ResponseTimeout;
    }
};

/// A directory for the server, with its path.
const Root = struct {
    tmp: testing.TmpDir,
    path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined,
    path: []const u8 = "",

    fn init(self: *Root) !void {
        self.* = .{ .tmp = testing.tmpDir(.{}) };
        self.path = self.path_buf[0..try self.tmp.dir.realPath(testing.io, &self.path_buf)];
    }

    fn put(self: *Root, name: []const u8, data: []const u8) !void {
        try self.tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = data });
    }
};

/// HEADERS with a GET request for `path`, which may be of any length.
fn getFrame(out: *std.ArrayList(u8), path: []const u8) !void {
    return requestFrame(out, "GET", path);
}

fn requestFrame(out: *std.ArrayList(u8), method: []const u8, path: []const u8) !void {
    var buf: [4096]u8 = undefined;
    const fields = [_]qpack.Entry{ .{ .name = ":method", .value = method }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = path } };
    try frameOf(out, 0x01, try sectionOf(&buf, &fields, true));
}

test "files, missing files and strange paths over one connection" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("small", "<html>ok</html>");
    try root.put("empty", "");
    try root.tmp.dir.createDirPath(testing.io, "dir");
    // Over the 4 MiB that used to be the limit, and not a multiple of a chunk.
    const big = try testing.allocator.alloc(u8, 4 * 1024 * 1024 + 12_345);
    defer testing.allocator.free(big);
    var prng = std.Random.DefaultPrng.init(4);
    prng.random().bytes(big);
    try root.put("big", big);

    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serve();
    defer loop.stop();
    const out = try testing.allocator.alloc(u8, big.len);
    defer testing.allocator.free(out);

    const long = "/" ++ "a" ** 200 ++ "/b" ** 100; // NotFound
    for ([_]struct { []const u8, u16, []const u8 }{
        .{ "/small", 200, "<html>ok</html>" },
        .{ "/missing", 404, "" },
        .{ "/dir", 404, "" },
        .{ "/", 404, "" },
        .{ "/small/below", 404, "" },
        .{ long, 404, "" },
        .{ "/../../etc/passwd", 404, "" },
        .{ "/small\x00", 404, "" },
        .{ "small", 400, "" },
        .{ "/empty", 200, "" },
        .{ "/big", 200, big },
    }) |case| {
        errdefer std.debug.print("path {s}\n", .{case[0][0..@min(case[0].len, 40)]});
        const r = try loop.get(case[0], out);
        try testing.expectEqual(case[1], r.status);
        try testing.expect(std.mem.eql(u8, case[2], r.body));
    }
    // All those requests shared one control stream and one pair of QPACK
    // streams (RFC 9114 §6.2.1).
    try testing.expectEqual(@as(u64, 3), loop.pair.conn.opened_uni);

    // Paths longer than the server takes, then a normal request.
    for ([_]usize{ h3s.max_path_bytes + 1, 3000 }) |len| {
        const path = out[0..len];
        @memset(path, 'a');
        path[0] = '/';
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(testing.allocator);
        try getFrame(&frame, path);
        const id = try loop.request(frame.items, true);
        try testing.expectEqual(@as(u16, 414), (try loop.response(id, out)).status);
    }
    try testing.expectEqual(@as(u16, 200), (try loop.get("/small", out)).status);

    // The short form returns the length, or an error for another status.
    try testing.expectEqual(@as(usize, 15), try h3c.h3Get(&loop.pair.client, loop.pair.conn, "localhost", "/small", out));
    try testing.expectError(error.H3UnsuccessfulStatus, h3c.h3Get(&loop.pair.client, loop.pair.conn, "localhost", "/missing", out));
    try testing.expect(!loop.done.load(.acquire));
}

test "links and special files do not lead out of the root" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    const io = testing.io;
    try root.tmp.dir.createDirPath(io, "www/dir");
    // A sibling whose name starts like the root's.
    try root.tmp.dir.createDirPath(io, "www2");
    try root.put("www/f", "inside");
    try root.put("www2/f", "outside");
    try root.tmp.dir.symLink(io, "../f", "www/dir/inner", .{});
    try root.tmp.dir.symLink(io, "../www2/f", "www/outer", .{});
    try root.tmp.dir.symLink(io, "../www2", "www/outer-dir", .{});
    try root.tmp.dir.symLink(io, "/etc/passwd", "www/absolute", .{});
    try root.tmp.dir.symLink(io, "loop", "www/loop", .{});
    // The root itself may be a link.
    try root.tmp.dir.symLink(io, "www", "root", .{});
    const linux = std.os.linux;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(root.tmp.dir.handle, "www/fifo", linux.S.IFIFO | 0o600, 0)));

    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var loop = Loop{};
    loop.server.document_root = try std.fmt.bufPrint(&buf, "{s}/root", .{root.path});
    try loop.serve();
    defer loop.stop();
    // Release a server that waits for somebody to write to the FIFO.
    errdefer if (root.tmp.dir.openFile(io, "www/fifo", .{ .mode = .read_write })) |fifo| {
        std.Io.sleep(io, .fromMilliseconds(500), .awake) catch {};
        fifo.close(io);
    } else |_| {};
    var out: [64]u8 = undefined;
    for ([_]struct { []const u8, u16, []const u8 }{
        .{ "/f", 200, "inside" },
        .{ "//f", 200, "inside" },
        .{ "/dir/inner", 200, "inside" },
        .{ "/outer", 404, "" },
        .{ "/outer-dir/f", 404, "" },
        .{ "/absolute", 404, "" },
        .{ "//etc/passwd", 404, "" },
        .{ "/loop", 404, "" },
        .{ "/fifo", 404, "" },
    }) |case| {
        errdefer std.debug.print("path {s}\n", .{case[0]});
        const r = try h3c.h3GetResponse(&loop.pair.client, loop.pair.conn, "localhost", case[0], &out, .{ .idle_timeout_ms = support.exchange_timeout_ms });
        try testing.expectEqual(case[1], r.status);
        try testing.expectEqualStrings(case[2], r.body);
    }
}

test "which paths are below a root" {
    const below = H3Server.isPathBelow;
    for ([_]struct { []const u8, []const u8, bool }{
        .{ "/www", "/www/f", true },
        .{ "/www", "/www2/f", false },
        .{ "/www", "/www", false },
        .{ "/www", "/etc/passwd", false },
        .{ "/", "/f", true },
        // A backslash is part of a name here, so this is a sibling.
        .{ "/www", "/www\\f", false },
    }) |case| {
        errdefer std.debug.print("{s} {s}\n", .{ case[0], case[1] });
        try testing.expectEqual(case[2], below(.posix, case[0], case[1]));
    }
    for ([_]struct { []const u8, []const u8, bool }{
        .{ "C:\\www", "C:\\www\\f", true },
        .{ "C:\\www", "C:\\www\\dir\\f", true },
        .{ "C:\\www", "C:\\www/f", true },
        .{ "C:\\www", "C:\\www2\\f", false },
        .{ "C:\\", "C:\\f", true },
        .{ "C:\\", "D:\\f", false },
        .{ "\\\\host\\share", "\\\\host\\share\\f", true },
        .{ "\\\\host\\share", "\\\\host\\other\\f", false },
    }) |case| {
        errdefer std.debug.print("{s} {s}\n", .{ case[0], case[1] });
        try testing.expectEqual(case[2], below(.windows, case[0], case[1]));
    }
}

test "a file whose place cannot be checked is not served, and not silently" {
    try skipUnsupported();
    const io = testing.io;
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    // The root and the request path are short enough to be opened, but the
    // system cannot tell the path of the file, as it is too long. Without
    // /proc it cannot tell any.
    const max = std.Io.Dir.max_path_bytes;
    var deep_buf: [max]u8 = undefined;
    @memset(&deep_buf, 'd');
    for (deep_buf[0..], 0..) |*c, i| if (i % 200 == 0) {
        c.* = '/';
    };
    @memcpy(deep_buf[0..root.path.len], root.path);
    deep_buf[root.path.len] = '/';
    // End inside a name.
    const deep = deep_buf[0 .. (max - 300) / 200 * 200 + 100];
    try root.tmp.dir.createDirPath(io, std.mem.trimStart(u8, deep[root.path.len..], "/"));
    var dir = try std.Io.Dir.cwd().openDir(io, deep, .{});
    defer dir.close(io);
    const below = ("e" ** 200 ++ "/") ** 4;
    try dir.createDirPath(io, below);
    try dir.writeFile(io, .{ .sub_path = below ++ "f", .data = "unchecked" });

    var log: StderrLog = undefined;
    try log.start();
    defer log.deinit();
    {
        defer log.stop();
        var loop = Loop{};
        loop.server.document_root = deep;
        try loop.serve();
        defer loop.stop();
        const id = blk: {
            var frame: std.ArrayList(u8) = .empty;
            defer frame.deinit(testing.allocator);
            try getFrame(&frame, "/" ++ below ++ "f");
            break :blk try loop.request(frame.items, true);
        };
        var out: [16]u8 = undefined;
        const r = try loop.response(id, &out);
        try testing.expectEqual(@as(u16, 500), r.status);
        try testing.expectEqual(@as(usize, 0), r.body.len);
    }
    var buf: [64 * 1024]u8 = undefined;
    const text = try log.read(&buf);
    try testing.expect(std.mem.indexOf(u8, text, "cannot check") != null);
}

test "an empty document root serves nothing" {
    try skipUnsupported();
    var loop = Loop{};
    loop.server.document_root = "";
    try loop.serve();
    defer loop.stop();
    var out: [16 * 1024]u8 = undefined;
    try testing.expectEqual(@as(u16, 404), (try loop.get("/etc/passwd", &out)).status);
}

test "HEAD gets no content and other methods are not implemented" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "fine");
    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serve();
    defer loop.stop();
    var out: [16]u8 = undefined;
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    try requestFrame(&frame, "HEAD", "/f");
    // The length of the content that a GET would get, and no content.
    try testing.expectError(error.H3ResponseIncomplete, loop.response(try loop.request(frame.items, true), out[0..0]));
    for ([_][]const u8{ "POST", "DELETE", "get" }) |method| {
        frame.clearRetainingCapacity();
        try requestFrame(&frame, method, "/f");
        const r = try loop.response(try loop.request(frame.items, true), &out);
        try testing.expectEqual(@as(u16, 501), r.status);
        try testing.expectEqual(@as(usize, 0), r.body.len);
    }
    try testing.expectEqual(@as(usize, 0), try openFilesBelow(root.path));
}

/// How many descriptors of this process refer to files below `path`.
fn openFilesBelow(path: []const u8) !usize {
    var fds = try std.Io.Dir.cwd().openDir(testing.io, "/proc/self/fd", .{ .iterate = true });
    defer fds.close(testing.io);
    var n: usize = 0;
    var it = fds.iterate();
    while (try it.next(testing.io)) |entry| {
        var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        // The server may have closed it since.
        const len = fds.readLink(testing.io, entry.name, &buf) catch continue;
        if (len > path.len and std.mem.startsWith(u8, buf[0..len], path) and buf[path.len] == '/') n += 1;
    }
    return n;
}

/// Bytes that arrived on stream `id` and are not read yet.
fn received(conn: *Connection, id: u64) usize {
    const rx = conn.streams_rx.getPtr(id) orelse return 0;
    return rx.available();
}

fn awaitOpenFiles(loop: *Loop, path: []const u8, want: usize) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (true) {
        const got = try openFilesBelow(path);
        if (got == want) return;
        errdefer std.debug.print("{d} files open, expected {d}\n", .{ got, want });
        if (nowMs() > deadline) return error.WrongNumberOfOpenFiles;
        try loop.pair.pollClient();
    }
}

test "only so many files are open, and all requests are served" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    var data: [20_000]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(64);
    prng.random().bytes(&data);
    try root.put("f", &data);
    try root.put("small", "fine");
    var loop = Loop{};
    loop.server.document_root = root.path;
    // The server may send only a part of the file, so it keeps it open.
    try loop.serveLimited();
    defer loop.stop();
    const conn = loop.pair.conn;
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    try getFrame(&frame, "/f");

    const max = h3s.max_open_files;
    var ids: [max + 10]u64 = undefined;
    // The first eight and the last two are given up later.
    const cancelled = struct {
        fn is(i: usize) bool {
            return i < 8 or i >= max + 8;
        }
    }.is;
    for (&ids, 0..) |*id, i| {
        id.* = try loop.limitedRequest(frame.items, !cancelled(i));
        // The first `max` must be the ones that hold a file.
        if (i + 1 == max) try awaitOpenFiles(&loop, root.path, max);
    }
    const until = nowMs() + 500;
    while (nowMs() < until) {
        try loop.pair.pollClient();
        try testing.expect(try openFilesBelow(root.path) <= max);
    }
    for (ids[max..]) |id| try testing.expectEqual(@as(usize, 0), received(conn, id));

    // Clients that give up make room for those that wait.
    for (ids, 0..) |id, i| if (cancelled(i)) {
        try limits.sendFrames(conn, &.{.{ .stop_sending = .{ .stream_id = id, .error_code = 0x10c } }});
        try conn.resetStream(id, 0x10c);
        for (0..5) |_| try loop.pair.pollClient();
    };
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (received(conn, ids[max + 7]) == 0) {
        if (nowMs() > deadline) return error.StillWaiting;
        try loop.pair.pollClient();
    }
    try awaitOpenFiles(&loop, root.path, max);

    // Reading gives the server credit to finish all the others.
    var out: [data.len]u8 = undefined;
    for (ids, 0..) |id, i| if (!cancelled(i)) {
        errdefer std.debug.print("request {d}\n", .{i});
        const r = try loop.response(id, &out);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expectEqualSlices(u8, &data, r.body);
    };
    try awaitOpenFiles(&loop, root.path, 0);
    try testing.expectEqualStrings("fine", (try loop.get("/small", &out)).body);
}

/// The bytes that this process has read from files so far.
fn fileBytesRead() !u64 {
    var buf: [512]u8 = undefined;
    const text = try std.Io.Dir.cwd().readFile(testing.io, "/proc/self/io", &buf);
    const key = "rchar: ";
    const rest = text[std.mem.indexOf(u8, text, key).? + key.len ..];
    return std.fmt.parseInt(u64, rest[0..std.mem.indexOfScalar(u8, rest, '\n').?], 10);
}

test "a client that stops reading costs no further reads of the file" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "fine");
    const f = try root.tmp.dir.createFile(testing.io, "huge", .{});
    defer f.close(testing.io);
    try f.setLength(testing.io, 1 << 30);
    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serveLimited();
    defer loop.stop();
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    try getFrame(&frame, "/huge");
    const id = try loop.limitedRequest(frame.items, true);
    const deadline = nowMs() + 3 * support.exchange_timeout_ms;
    var out: [16]u8 = undefined;
    // Once the window is full, the huge file is not read again. Each small
    // response shows that the server had another turn for every stream.
    while (true) {
        if (nowMs() > deadline) return error.StillReading;
        const before = try fileBytesRead();
        for (0..8) |_| try testing.expectEqualStrings("fine", (try loop.get("/f", &out)).body);
        if (received(loop.pair.conn, id) == stream_limit and try fileBytesRead() - before < 16 * 1024) return;
    }
}

test "a file that cannot be read is answered with 500" {
    try skipUnsupported();
    var loop = Loop{};
    // Opening this file succeeds and reading address 0 fails.
    loop.server.document_root = "/proc/self";
    try loop.serve();
    defer loop.stop();
    var out: [16]u8 = undefined;
    const r = try loop.get("/mem", &out);
    try testing.expectEqual(@as(u16, 500), r.status);
    try testing.expectEqual(@as(usize, 0), r.body.len);
}

test "a file that shrinks while it is sent does not look complete" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    // Larger than the stream window, so that the server has to stop.
    const size = 24 * 1024 * 1024;
    const f = try root.tmp.dir.createFile(testing.io, "f", .{});
    defer f.close(testing.io);
    try f.setLength(testing.io, size);
    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serve();
    defer loop.stop();
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    try getFrame(&frame, "/f");
    const id = try loop.request(frame.items, true);
    // Nothing is read, so no credit is returned. Wait for the first bytes.
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (loop.pair.conn.streams_rx.getPtr(id) == null or loop.pair.conn.streams_rx.getPtr(id).?.available() == 0) {
        if (nowMs() > deadline) return error.ResponseTimeout;
        try loop.pair.pollClient();
    }
    try f.setLength(testing.io, 1);
    const out = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(out);
    try testing.expectError(error.H3ResponseIncomplete, loop.response(id, out));
}

test "a HEADERS frame split across packets is put together before it is answered" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    const name = "f" ** 120;
    try root.put(name, "right");
    try root.put("index.html", "wrong");
    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serve();
    defer loop.stop();
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    // A type that must be ignored comes first (RFC 9114 §9).
    try frameOf(&frame, 0x21, "grease" ** 20);
    const grease = frame.items.len;
    try getFrame(&frame, "/" ++ name);
    const conn = loop.pair.conn;
    // Cuts inside each frame's header and payload.
    const cuts = [_]usize{ 1, 3, grease - 1, grease, grease + 2, grease + 70, frame.items.len - 1, frame.items.len };
    const id = try conn.openStream(true);
    var from: usize = 0;
    for (cuts) |to| {
        try loop.write(id, frame.items[from..to], false);
        from = to;
        if (to == frame.items.len) break;
        // Time for the server to give a wrong answer.
        const until = nowMs() + 200;
        while (nowMs() < until) try loop.pair.pollClient();
        if (conn.streams_rx.getPtr(id)) |rx| try testing.expectEqual(@as(usize, 0), rx.available());
    }
    // The answer does not wait for the end of the request stream.
    var out: [16]u8 = undefined;
    const r = try loop.response(id, &out);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("right", r.body);
}

test "serveConnection ends on close, or with an error at its limit" {
    try skipUnsupported();
    {
        var loop = Loop{};
        try loop.serve();
        defer loop.stop();
        try api.closeConnection(loop.pair.conn, 0x100);
        try (try loop.awaitDone());
    }
    {
        var loop = Loop{};
        loop.server.idle_limit_ms = 300;
        try loop.serve();
        defer loop.stop();
        try testing.expectError(error.H3IdleTimeout, try loop.awaitDone());
    }
}

test "a request after a long pause is answered" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "late");
    var loop = Loop{};
    loop.server.document_root = root.path;
    loop.server.idle_limit_ms = null;
    try loop.serve();
    defer loop.stop();
    // The server used to stop after 4000 polls of at most 2 ms.
    const until = nowMs() + 9_000;
    while (nowMs() < until) try loop.pair.pollClient();
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("late", (try loop.get("/f", &out)).body);
}

test "a request that the client gives up does not affect the others" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "fine");
    const f = try root.tmp.dir.createFile(testing.io, "huge", .{});
    defer f.close(testing.io);
    try f.setLength(testing.io, 1 << 30);
    var loop = Loop{};
    loop.server.document_root = root.path;
    try loop.serve();
    defer loop.stop();
    var out: [16]u8 = undefined;
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(testing.allocator);
    try getFrame(&frame, "/huge");
    // One response is stopped, one is never read, one request ends before its
    // header section, one is reset in the middle of a frame.
    const stopped = try loop.request(frame.items, true);
    _ = try loop.request(frame.items, true);
    _ = try loop.request(&.{ 0x21, 0x01, 'x' }, true);
    const reset = try loop.request(frame.items[0 .. frame.items.len - 1], false);
    try loop.pair.conn.resetStream(reset, 0x10c);
    try testing.expectEqualStrings("fine", (try loop.get("/f", &out)).body);
    try limits.sendFrames(loop.pair.conn, &.{.{ .stop_sending = .{ .stream_id = stopped, .error_code = 0x10c } }});
    for (0..3) |_| try testing.expectEqualStrings("fine", (try loop.get("/f", &out)).body);
    try testing.expect(!loop.done.load(.acquire));
}

/// HEADERS with :method GET, :scheme https and :path /.
const get_root = [_]u8{ 0x01, 0x05, 0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1 };

test "protocol errors close the connection" {
    try skipUnsupported();
    for ([_]struct { []const u8, anyerror }{
        .{ &.{ 0x00, 0x01, 'x' }, error.H3FrameUnexpected },
        .{ &.{ 0x04, 0x00 }, error.H3FrameUnexpected },
        // Behind a complete request: SETTINGS, content after trailers.
        .{ &(get_root ++ .{ 0x04, 0x00 }), error.H3FrameUnexpected },
        .{ &(get_root ++ .{ 0x00, 0x01, 'x', 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 'x' }), error.H3FrameUnexpected },
        .{ &.{ 0x01, 0x03, 0x00, 0x00, 0x80 }, error.QpackDecompressionFailed },
        // The stream ends inside a frame: its header, the header section,
        // content behind a complete request.
        .{ &.{0x01}, error.H3FrameError },
        .{ get_root[0..4], error.H3FrameError },
        .{ &(get_root ++ .{ 0x00, 0x02, 'x' }), error.H3FrameError },
        // A cookie with invalid padding.
        .{ &([_]u8{ 0x01, 0x08 } ++ get_root[2..].* ++ [_]u8{ 0x55, 0x81, 0x18 }), error.QpackDecompressionFailed },
        // The value that aborted the process: a TAB, then more bytes.
        .{ &([_]u8{ 0x01, 0x13, 0x00, 0x00, 0x51, 0x8f, 0xff, 0xff, 0xea } ++ [_]u8{0xff} ** 12), error.QpackDecompressionFailed },
    }) |case| {
        var loop = Loop{};
        try loop.serve();
        defer loop.stop();
        _ = try loop.request(case[0], case[1] == error.H3FrameError);
        try testing.expectError(case[1], try loop.awaitDone());
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (!loop.pair.conn.closed and nowMs() < deadline) try loop.pair.pollClient();
        try testing.expect(loop.pair.conn.closed);
    }
}

fn resetCount(conn: *Connection, ids: []const u64) usize {
    var n: usize = 0;
    for (ids) |id| {
        const rx = conn.streams_rx.getPtr(id) orelse continue;
        if (rx.state == .ResetRead) n += 1;
    }
    return n;
}

test "unfinished requests hold a bounded amount of memory" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "fine");
    var peak = PeakAllocator{};
    var loop = Loop{};
    loop.server = .{ .allocator = peak.allocator(), .document_root = root.path };
    try loop.serve();
    {
        defer loop.stop();
        // Each announces the largest section and sends one byte of it.
        const start = [_]u8{ 0x01, 0x80, 0x00, 0x40, 0x00, 0x00 };
        const fitting = h3s.max_buffered_request_bytes / h3f.max_field_section_bytes;
        var ids: [fitting + 40]u64 = undefined;
        for (&ids) |*id| id.* = try loop.request(&start, false);
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (resetCount(loop.pair.conn, &ids) < 40 and nowMs() < deadline) try loop.pair.pollClient();
        try testing.expectEqual(@as(usize, 40), resetCount(loop.pair.conn, &ids));
        // A larger section is refused at once.
        var out: [16]u8 = undefined;
        const id = try loop.request(&.{ 0x01, 0x80, 0x00, 0x40, 0x01 }, false);
        try testing.expectEqual(@as(u16, 431), (try loop.response(id, &out)).status);
        // The memory comes back when the client gives those requests up.
        for (ids[0..2]) |held| try loop.pair.conn.resetStream(held, 0x10c);
        for (0..20) |_| try loop.pair.pollClient();
        try testing.expectEqualStrings("fine", (try loop.get("/f", &out)).body);
    }
    try testing.expect(peak.peak >= h3s.max_buffered_request_bytes);
    // The rest is the state of about a hundred streams.
    try testing.expect(peak.peak <= h3s.max_buffered_request_bytes + 256 * 1024);
    try testing.expectEqual(@as(usize, 0), peak.now);
}

test "the server survives failed allocations" {
    try skipUnsupported();
    var root: Root = undefined;
    try root.init();
    defer root.tmp.cleanup();
    try root.put("f", "fine");
    for (0..4) |fail_index| {
        errdefer std.debug.print("fail_index {d}\n", .{fail_index});
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var loop = Loop{};
        loop.server = .{ .allocator = failing.allocator(), .document_root = root.path };
        try loop.serve();
        defer loop.stop();
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(testing.allocator);
        try getFrame(&frame, "/f");
        const id = try loop.request(frame.items, true);
        var out: [16]u8 = undefined;
        // Either the server reports it, or only this request fails.
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline and !loop.done.load(.acquire) and !loop.pair.conn.isStreamFinished(id)) try loop.pair.pollClient();
        if (loop.done.load(.acquire)) {
            try testing.expectError(error.OutOfMemory, loop.result);
        } else if (loop.response(id, &out)) |r| {
            try testing.expectEqualStrings("fine", r.body);
        } else |err| try testing.expectEqual(error.H3ResponseIncomplete, err);
    }
}

/// Sends the log, from level info on, to a file instead of stderr.
const StderrLog = struct {
    tmp: testing.TmpDir,
    file: std.Io.File,
    saved: i32,
    level: @TypeOf(logger.getLevel()),

    const linux = std.os.linux;

    fn start(self: *StderrLog) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.file = try self.tmp.dir.createFile(testing.io, "log", .{ .read = true });
        self.saved = @intCast(linux.dup(2));
        _ = linux.dup2(self.file.handle, 2);
        self.level = logger.getLevel();
        logger.setLevel(.info);
    }

    fn stop(self: *StderrLog) void {
        logger.setLevel(self.level);
        _ = linux.dup2(self.saved, 2);
        _ = linux.close(self.saved);
    }

    /// What was logged between `start` and `stop`.
    fn read(self: *StderrLog, buf: []u8) ![]const u8 {
        return buf[0..try self.file.readPositionalAll(testing.io, buf, 0)];
    }

    fn deinit(self: *StderrLog) void {
        self.file.close(testing.io);
        self.tmp.cleanup();
    }
};

test "control bytes in a request path do not reach the log" {
    try skipUnsupported();
    var log: StderrLog = undefined;
    try log.start();
    defer log.deinit();
    {
        defer log.stop();
        var loop = Loop{};
        try loop.serve();
        defer loop.stop();
        var out: [16]u8 = undefined;
        for ([_][]const u8{ "/\x1b[31m\r\nfake", "/" ++ "\x1b" ** 450 }) |path| {
            try testing.expectEqual(@as(u16, 404), (try loop.get(path, &out)).status);
        }
    }
    var buf: [64 * 1024]u8 = undefined;
    const text = try log.read(&buf);
    try testing.expect(std.mem.indexOf(u8, text, "path=\"/\\x1b[31m\\r\\nfake\"") != null);
    try testing.expect(std.mem.indexOf(u8, text, "path=\"/\\x1b\\x1b") != null);
    for (text) |c| try testing.expect(c == '\n' or std.ascii.isPrint(c));
}

// --- Client over loopback ---------------------------------------------------

/// A server that answers every request with fixed bytes.
const Script = struct {
    loop: *Loop,
    reply: []const u8,
    then: enum { fin, reset, repeat, nothing, close } = .fin,

    fn run(self: *Script) void {
        self.loop.result = self.answer();
    }

    fn answer(self: *Script) !void {
        const conn = self.loop.pair.accepted.?;
        const deadline = nowMs() + 6 * support.exchange_timeout_ms;
        var answered: u64 = 0;
        while (!conn.closed) {
            if (nowMs() > deadline) return error.ClientStillOpen;
            _ = try self.loop.pair.server.pollWithStats(1);
            const id = 4 * answered;
            var buf: [512]u8 = undefined;
            const n = conn.readStream(id, &buf) catch |err| switch (err) {
                error.WouldBlock, error.InvalidStream => 0,
                error.ConnectionClosed => return err,
            };
            if (n == 0) continue;
            answered += 1;
            _ = try conn.writeStream(id, self.reply, self.then == .fin);
            switch (self.then) {
                .fin, .nothing => {},
                .reset => try conn.resetStream(id, 0x102),
                .close => return api.closeConnection(conn, 0x100),
                .repeat => while (!conn.closed) {
                    _ = conn.writeStream(id, self.reply[5..], false) catch 0;
                    _ = try self.loop.pair.server.pollWithStats(0);
                },
            }
        }
    }
};

const ok_head = [_]u8{ 0x01, 0x03, 0x00, 0x00, 0xc0 | 25 };

fn getFrom(script: Script, out: []u8, options: h3c.GetOptions) !h3c.Response {
    var s = script;
    var loop = Loop{};
    s.loop = &loop;
    try loop.connect();
    loop.thread = std.Thread.spawn(.{}, Script.run, .{&s}) catch |err| {
        loop.pair.stop();
        return err;
    };
    defer loop.stop();
    return h3c.h3GetResponse(&loop.pair.client, loop.pair.conn, "localhost", "/", out, options);
}

test "the client stops at its limit" {
    try skipUnsupported();
    try testing.expectEqual(@as(u64, 64 * 1024 * 1024), (h3c.GetOptions{}).max_response_bytes);
    const out = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(out);
    const patient = 3 * support.exchange_timeout_ms;
    // DATA frames of 1000 bytes, or frames to be ignored, without an end.
    for ([_]u8{ 0x00, 0x21 }) |kind| {
        const endless = ok_head ++ [_]u8{ kind, 0x43, 0xe8 } ++ [_]u8{'x'} ** 1000;
        const script = Script{ .loop = undefined, .reply = &endless, .then = .repeat };
        try testing.expectError(error.H3ResponseTooLarge, getFrom(script, out, .{ .max_response_bytes = 200_000, .idle_timeout_ms = patient }));
        // The caller's buffer is a limit too, and is not cut short silently.
        if (kind == 0x00) try testing.expectError(error.H3ResponseTooLarge, getFrom(script, out[0..5_500], .{ .idle_timeout_ms = patient }));
    }
}

test "a response that ends early is an error" {
    try skipUnsupported();
    var out: [64]u8 = undefined;
    const part = ok_head ++ [_]u8{ 0x00, 0x02, 'o', 'k', 0x00, 0x0a, 'x' };
    const script = Script{ .loop = undefined, .reply = &part };
    const patient = h3c.GetOptions{ .idle_timeout_ms = 3 * support.exchange_timeout_ms };
    try testing.expectError(error.H3ResponseIncomplete, getFrom(script, &out, patient));
    var other = script;
    other.then = .reset;
    try testing.expectError(error.H3ResponseIncomplete, getFrom(other, &out, patient));
    other.then = .close;
    try testing.expectError(error.ConnectionClosed, getFrom(other, &out, patient));
    other.then = .nothing;
    try testing.expectError(error.H3ResponseTimeout, getFrom(other, &out, .{ .idle_timeout_ms = 500 }));
    // Bytes that keep coming do not extend the total time.
    const drip = ok_head ++ [_]u8{ 0x21, 0x00 };
    other = .{ .loop = undefined, .reply = &drip, .then = .repeat };
    try testing.expectError(error.H3ResponseTimeout, getFrom(other, &out, .{ .max_response_bytes = 1 << 20, .total_timeout_ms = 700 }));
    // An empty stream holds no response.
    other = .{ .loop = undefined, .reply = &.{ 0x21, 0x00 } };
    try testing.expectError(error.H3ResponseIncomplete, getFrom(other, &out, patient));
}
