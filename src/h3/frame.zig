// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! HTTP/3 frames on a request stream (RFC 9114 §7), read as the bytes arrive.

const h3v = @import("h3_varint");

/// Frame types (RFC 9114 §7.2).
pub const frame_type = struct {
    pub const data: u64 = 0x00;
    pub const headers: u64 = 0x01;
    pub const cancel_push: u64 = 0x03;
    pub const settings: u64 = 0x04;
    pub const push_promise: u64 = 0x05;
    pub const goaway: u64 = 0x07;
    pub const max_push_id: u64 = 0x0d;
};

/// Error codes (RFC 9114 §8.1, RFC 9204 §6).
pub const error_code = struct {
    pub const internal: u64 = 0x0102;
    pub const frame_unexpected: u64 = 0x0105;
    pub const frame_error: u64 = 0x0106;
    pub const request_rejected: u64 = 0x010b;
    pub const request_incomplete: u64 = 0x010d;
    pub const qpack_decompression_failed: u64 = 0x0200;
};

/// The largest field section, in encoded bytes, that is kept to decode it.
/// Common HTTP servers limit a request header to 8 or 16 KiB.
pub const max_field_section_bytes = 16 * 1024;

/// True if a request stream must not carry this type: it belongs on the
/// control stream (RFC 9114 §7.2), is reserved because HTTP/2 used it
/// (§7.2.8), or is a push, which neither side enables. Other unknown types
/// are ignored (§9).
pub fn forbiddenOnRequestStream(kind: u64) bool {
    return switch (kind) {
        frame_type.cancel_push,
        frame_type.settings,
        frame_type.push_promise,
        frame_type.goaway,
        frame_type.max_push_id,
        0x02,
        0x06,
        0x08,
        0x09,
        => true,
        else => false,
    };
}

/// Splits a stream into frames. It keeps no payload, so its size is fixed.
pub const Parser = struct {
    /// Type and length, 8 bytes each at most.
    head: [16]u8 = undefined,
    head_len: usize = 0,
    in_payload: bool = false,
    remaining: u64 = 0,

    pub const Begin = struct { kind: u64, len: u64 };
    pub const Event = union(enum) {
        begin: Begin,
        /// A part of the payload of the current frame, never empty.
        payload: []const u8,
        end,
    };

    /// Take the next event from the front of `input`; null when `input` is
    /// used up.
    pub fn next(self: *Parser, input: *[]const u8) ?Event {
        if (self.in_payload) {
            if (self.remaining == 0) {
                self.in_payload = false;
                return .end;
            }
            if (input.len == 0) return null;
            const n: usize = @intCast(@min(self.remaining, input.len));
            defer input.* = input.*[n..];
            self.remaining -= n;
            return .{ .payload = input.*[0..n] };
        }
        while (input.len > 0) {
            self.head[self.head_len] = input.*[0];
            self.head_len += 1;
            input.* = input.*[1..];
            var off: usize = 0;
            const kind = h3v.decodeVarint(self.head[0..self.head_len], &off) orelse continue;
            const len = h3v.decodeVarint(self.head[0..self.head_len], &off) orelse continue;
            self.head_len = 0;
            self.in_payload = true;
            self.remaining = len;
            return .{ .begin = .{ .kind = kind, .len = len } };
        }
        return null;
    }

    /// True between two frames, the only place where a stream may end
    /// (RFC 9114 §7.1).
    pub fn atBoundary(self: *const Parser) bool {
        return self.head_len == 0 and (!self.in_payload or self.remaining == 0);
    }
};
