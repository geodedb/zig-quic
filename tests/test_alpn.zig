const std = @import("std");
const conn_mod = @import("quic_conn");
const tls13 = @import("quic_tls13");

test "the getter returns the negotiated ALPN" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    var alloc = gpa.allocator();

    var c: conn_mod.Connection = undefined;
    c.init(&alloc, .Client, 0, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();

    // Directly set negotiated ALPN (simulating negotiated value from EncryptedExtensions)
    const alpn_copy = try alloc.dupe(u8, "h3");
    errdefer alloc.free(alpn_copy);
    c.negotiated_alpn = alpn_copy;

    const got = c.getNegotiatedAlpn() orelse return error.ExpectedAlpn;
    try std.testing.expect(std.mem.eql(u8, got, "h3"));
}
