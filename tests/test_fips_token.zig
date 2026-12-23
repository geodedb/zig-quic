// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Pins the address-validation token HMAC across the crypto_backend seam swap.
// The token module computes HMAC-SHA256 via crypto_backend.Mac in both
// -Dfips modes; this test asserts the round-trip / tamper / wrong-secret
// behavior is byte-identical regardless of backend.
const std = @import("std");
const token = @import("quic_token");

test "token encode/verify round-trips through the crypto_backend seam" {
    const a = std.testing.allocator;
    const secret = "fips-token-secret-0123456789abcd";
    const ip = [_]u8{ 192, 0, 2, 7 };
    const dcid = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
    const binding: token.RetryBinding = .{ .ip = &ip, .port = 4433, .retry_scid = "retry-id" };
    const now_ms: u64 = 1_000_000;
    const tok = try token.encodeRetry(a, binding, &dcid, secret, now_ms, 60_000);
    defer a.free(tok);

    // Valid token: dcid round-trips through the seam HMAC.
    const got = token.checkRetry(tok, binding, secret, now_ms);
    try std.testing.expectEqualSlices(u8, &dcid, got.valid.original_dcid);

    // Wrong secret must reject.
    try std.testing.expect(token.checkRetry(tok, binding, "wrong-secret-zzzzzzzzzzzzzzzzzzz", now_ms) == .not_retry);

    // Tamper one HMAC byte -> reject.
    var bad = try a.dupe(u8, tok);
    defer a.free(bad);
    bad[bad.len - 1] ^= 0x01;
    try std.testing.expect(token.checkRetry(bad, binding, secret, now_ms) == .not_retry);
}
