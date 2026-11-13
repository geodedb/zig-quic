// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Regression tests (v0.1.51 follow-up): PEM parsing leaked the DER output
// buffer when the base64 did not decode, and freed the base64 scratch copy
// of private keys without zeroing it.

const std = @import("std");
const testing = std.testing;
const pem = @import("quic_api").pem;

/// Wraps an allocator; while `checking` is set, every buffer freed must be
/// all zero bytes (no key material left in freed memory).
const ZeroCheck = struct {
    child: std.mem.Allocator,
    checking: bool = false,
    nonzero_frees: usize = 0,

    fn allocator(self: *ZeroCheck) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *ZeroCheck = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *ZeroCheck = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(mem, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *ZeroCheck = @ptrCast(@alignCast(ctx));
        // A move would drop the old bytes unzeroed: refuse while checking.
        if (self.checking) return null;
        return self.child.rawRemap(mem, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *ZeroCheck = @ptrCast(@alignCast(ctx));
        if (self.checking) {
            for (mem) |b| if (b != 0) {
                self.nonzero_frees += 1;
                break;
            };
        }
        self.child.rawFree(mem, a, ra);
    }
};

const bad_body = "\nMHcCAQEE!!!!not-base64!!!!\n";

test "malformed base64 in a certificate is an error, with nothing leaked" {
    const data = "-----BEGIN CERTIFICATE-----" ++ bad_body ++ "-----END CERTIFICATE-----\n";
    try testing.expect(std.meta.isError(pem.parseCertificate(testing.allocator, data)));
}

test "malformed base64 in an EC key is an error, with nothing leaked" {
    const data = "-----BEGIN EC PRIVATE KEY-----" ++ bad_body ++ "-----END EC PRIVATE KEY-----\n";
    try testing.expect(std.meta.isError(pem.parseECPrivateKey(testing.allocator, data)));
}

test "malformed base64 in RSA and PKCS#8 keys is an error, with nothing leaked" {
    const rsa = "-----BEGIN RSA PRIVATE KEY-----" ++ bad_body ++ "-----END RSA PRIVATE KEY-----\n";
    const p8 = "-----BEGIN PRIVATE KEY-----" ++ bad_body ++ "-----END PRIVATE KEY-----\n";
    try testing.expect(std.meta.isError(pem.parseRSAPrivateKey(testing.allocator, rsa)));
    try testing.expect(std.meta.isError(pem.parseRSAPrivateKey(testing.allocator, p8)));
    try testing.expect(std.meta.isError(pem.parsePrivateKey(testing.allocator, p8)));
}

test "key parsing zeroes every buffer it frees, valid or malformed" {
    var zc = ZeroCheck{ .child = testing.allocator };
    const a = zc.allocator();
    // A long body so the base64 scratch would have to grow.
    const good = "-----BEGIN EC PRIVATE KEY-----\n" ++ ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n" ** 8) ++ "-----END EC PRIVATE KEY-----\n";
    const bad = "-----BEGIN EC PRIVATE KEY-----\n" ++ ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n" ** 8) ++ "!!!!\n-----END EC PRIVATE KEY-----\n";

    zc.checking = true;
    const key = try pem.parseECPrivateKey(a, good);
    try testing.expect(std.meta.isError(pem.parseECPrivateKey(a, bad)));
    try testing.expect(std.meta.isError(pem.parsePrivateKey(a, "-----BEGIN PRIVATE KEY-----" ++ bad_body ++ "-----END PRIVATE KEY-----\n")));
    zc.checking = false;
    try testing.expectEqual(@as(usize, 0), zc.nonzero_frees);
    a.free(key);
}
