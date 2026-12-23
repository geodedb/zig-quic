const std = @import("std");
const compat = @import("compat");
const tls13 = @import("quic_tls13");
const ks = @import("quic_tls");
const transport_params = @import("quic_transport_params");
const test_certs = @import("test_certs");
const client_hello = @import("helpers/client_hello.zig");

const default_signature_schemes = client_hello.default_signature_schemes;

var metadata_callback_count: usize = 0;
var metadata_alpn_seen: bool = false;
var metadata_tp_seen: bool = false;
var peer_finished_callback_count: usize = 0;
var handshake_complete_callback_count: usize = 0;

fn testOnMetadata(ctx: *tls13.Context, meta: tls13.HandshakeMetadata) anyerror!void {
    _ = ctx;
    metadata_callback_count += 1;
    metadata_alpn_seen = meta.alpn != null;
    metadata_tp_seen = meta.local_transport_parameters != null;
}

fn testOnPeerFinished(ctx: *tls13.Context) anyerror!void {
    _ = ctx;
    peer_finished_callback_count += 1;
}

fn testOnHandshakeComplete(ctx: *tls13.Context) anyerror!void {
    _ = ctx;
    handshake_complete_callback_count += 1;
}

fn buildServerTransportParams(alloc: std.mem.Allocator) ![]u8 {
    var params = transport_params.TransportParams{
        .max_idle_timeout = 30,
        .max_udp_payload_size = 1350,
        .initial_max_data = 65536,
        .initial_max_stream_data_bidi_local = 32768,
        .initial_max_stream_data_bidi_remote = 32768,
        .initial_max_stream_data_uni = 32768,
        .initial_max_streams_bidi = 4,
        .initial_max_streams_uni = 4,
        .active_connection_id_limit = 4,
        .disable_active_migration = true,
    };
    return try params.encode(alloc);
}

fn computeTranscriptHash(data: []const u8) [ks.H.digest_length]u8 {
    var out: [ks.H.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return out;
}

test "context parses ClientHello and stores handshake view" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const ch = try client_hello.buildStandard(alloc, null, default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    try std.testing.expectEqual(tls13.HandshakePhase.keys_installed, ctx.phase);

    const view_opt = ctx.clientHello();
    try std.testing.expect(view_opt != null);
    const view = view_opt.?;

    try std.testing.expectEqual(@as(usize, 0), view.session_id.len);
    try std.testing.expect(view.cipher_suites.len != 0);
    try std.testing.expectEqual(@as(usize, 32), view.key_share.key.len);
    try std.testing.expectEqual(@as(u16, 0x001d), @intFromEnum(view.key_share.group));
    try std.testing.expect(!view.early_data);
    try std.testing.expectEqual(@as(usize, ch.len - 4), view.raw.len);

    const expected_hash = computeTranscriptHash(ch);
    const stored_ch_hash = ctx.transcripts.client_hello_hash.get(.sha256) orelse unreachable;
    try std.testing.expectEqualSlices(u8, expected_hash[0..], stored_ch_hash.slice());
    try std.testing.expect(ctx.secrets.handshake.send.valid);

    // A second ClientHello is out of order, and ends the session.
    try std.testing.expectError(tls13.HandshakeError.UnexpectedMessage, ctx.processCrypto(.Initial, ch));
    try std.testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
}

test "context captures ClientHello ALPN list" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const client_alpn = [_][]const u8{ "h3", "hq-interop" };
    const ch = try client_hello.buildStandard(alloc, client_alpn[0..], default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    const view_opt = ctx.clientHello();
    try std.testing.expect(view_opt != null);
    const view = view_opt.?;
    try std.testing.expect(view.alpn_list != null);
    const alpn_view = view.alpn_list.?;
    try std.testing.expectEqual(@as(usize, client_alpn.len), alpn_view.len);
    for (client_alpn, alpn_view) |expected, got| {
        try std.testing.expectEqualSlices(u8, expected, got);
    }
}

test "context accepts second ClientHello after HelloRetryRequest" {
    const alloc = std.testing.allocator;

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    // The first ClientHello has a P-256 share only, but also names x25519.
    var random: [32]u8 = undefined;
    compat.randomBytes(&random);
    const p256_share = [_]u8{0x04} ++ [_]u8{0x55} ** 64;
    const first = try client_hello.build(alloc, .{ .key_share_group = 0x0017, .key_share_bytes = &p256_share, .random = random });
    defer alloc.free(first);
    try ctx.processCrypto(.Initial, first);

    const retry_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(retry_bytes);
    const retry_msg = (try tls13.parseHandshakeOne(retry_bytes)).?;
    const retry = try tls13.parseHelloRetryRequest(retry_msg.body);
    try std.testing.expectEqual(@as(u16, 0x001d), @intFromEnum(retry.selected_group));
    try std.testing.expect(!ctx.secrets.slot(.Handshake, .send).valid);

    const pk = try client_hello.x25519PublicKey();
    const second = try client_hello.build(alloc, .{ .key_share_bytes = &pk, .random = random, .cookie = retry.cookie.? });
    defer alloc.free(second);
    try ctx.processCrypto(.Initial, second);

    try std.testing.expectEqual(tls13.HandshakePhase.keys_installed, ctx.phase);
    try std.testing.expectEqualSlices(u8, &pk, ctx.clientHello().?.key_share.key);
    const hello_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(hello_bytes);
    const hello_msg = (try tls13.parseHandshakeOne(hello_bytes)).?;
    try std.testing.expectEqual(tls13.HsType.server_hello, hello_msg.typ);
    // A ServerHello this time: a HelloRetryRequest repeats a fixed random.
    try std.testing.expect(!std.mem.eql(u8, retry_msg.body[2..34], hello_msg.body[2..34]));
}

// RFC 9001 §8.2: without the extension the handshake must not go on.
test "server refuses a ClientHello without QUIC transport parameters" {
    const alloc = std.testing.allocator;

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const pk = try client_hello.x25519PublicKey();
    const ch = try client_hello.build(alloc, .{ .key_share_bytes = &pk, .with_transport_params = false });
    defer alloc.free(ch);

    try std.testing.expectError(tls13.HandshakeError.MissingTransportParameters, ctx.processCrypto(.Initial, ch));
    try std.testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
}

test "context captures pre_shared_key offer" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const psk_identity = "ticket-123";
    const ch = try client_hello.buildStandard(alloc, null, default_signature_schemes[0..], psk_identity);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    const view_opt = ctx.clientHello();
    try std.testing.expect(view_opt != null);
    const view = view_opt.?;

    try std.testing.expect(view.pre_shared_key != null);
    const psk = view.pre_shared_key.?;
    try std.testing.expectEqual(@as(usize, 1), psk.identities.len);
    try std.testing.expectEqualSlices(u8, psk_identity, psk.identities[0].identity);
    try std.testing.expectEqual(@as(u32, 0), psk.identities[0].obfuscated_ticket_age);
    try std.testing.expectEqual(@as(usize, 1), psk.binders.len);
    try std.testing.expectEqual(@as(usize, ks.H.digest_length), psk.binders[0].len);
    try std.testing.expect(std.mem.allEqual(u8, psk.binders[0], 0));
}

test "server emits ServerHello flight with Finished" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const ch = try client_hello.buildStandard(alloc, null, default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    const initial_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(initial_bytes);
    const sh_msg = (try tls13.parseHandshakeOne(initial_bytes)).?;
    try std.testing.expectEqual(tls13.HsType.server_hello, sh_msg.typ);

    const handshake_bytes = try ctx.pollCrypto(alloc, .Handshake);
    defer alloc.free(handshake_bytes);
    var remaining = handshake_bytes;

    const ee_msg = (try tls13.parseHandshakeOne(remaining)).?;
    try std.testing.expectEqual(tls13.HsType.encrypted_extensions, ee_msg.typ);
    remaining = remaining[ee_msg.n..];

    try std.testing.expect(ee_msg.body.len >= 2);
    const ext_total_len = (@as(u16, ee_msg.body[0]) << 8) | @as(u16, ee_msg.body[1]);
    try std.testing.expectEqual(@as(usize, ext_total_len), ee_msg.body.len - 2);
    const exts = ee_msg.body[2 .. 2 + ext_total_len];
    var cursor: usize = 0;
    var found_tp = false;
    while (cursor + 4 <= exts.len) {
        const etype = (@as(u16, exts[cursor]) << 8) | @as(u16, exts[cursor + 1]);
        const elen = (@as(u16, exts[cursor + 2]) << 8) | @as(u16, exts[cursor + 3]);
        cursor += 4;
        try std.testing.expect(cursor + elen <= exts.len);
        if (etype == 0x0039) {
            found_tp = true;
            try std.testing.expectEqualSlices(u8, server_tp, exts[cursor .. cursor + elen]);
        }
        cursor += elen;
    }
    try std.testing.expectEqual(cursor, exts.len);
    try std.testing.expect(found_tp);

    // With real certs the server sends Certificate + CertificateVerify before Finished.
    // Skip any non-Finished messages until we reach Finished.
    var finished_seen = false;
    while (remaining.len > 0 and !finished_seen) {
        const msg = (try tls13.parseHandshakeOne(remaining)).?;
        remaining = remaining[msg.n..];
        if (msg.typ == tls13.HsType.finished) {
            try std.testing.expectEqual(@as(usize, ks.H.digest_length), msg.body.len);
            finished_seen = true;
        }
    }
    try std.testing.expect(finished_seen);

    try std.testing.expectEqual(@as(usize, 0), remaining.len);

    try std.testing.expect(ctx.flags.local_finished_sent);
    try std.testing.expect(ctx.transcripts.finished_hash.get(.sha256) != null);
}

test "server verifies client Finished and derives application secrets" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    metadata_callback_count = 0;
    metadata_alpn_seen = false;
    metadata_tp_seen = false;
    peer_finished_callback_count = 0;
    handshake_complete_callback_count = 0;

    const callbacks = tls13.Callbacks{
        .on_handshake_metadata = testOnMetadata,
        .on_peer_finished = testOnPeerFinished,
        .on_handshake_complete = testOnHandshakeComplete,
    };
    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const server_alpn = [_][]const u8{"hq-interop"};
    const config = tls13.Config{
        .allocator = alloc,
        .role = .Server,
        .quic_transport_parameters = server_tp,
        .alpn_protocols = server_alpn[0..],
        .server_cert_der = test_certs.server_cert_der,
        .server_key_der = test_certs.server_key_der,
        .allow_insecure = .testing_only_i_know_what_i_am_doing,
    };
    var ctx = try tls13.Context.init(config, callbacks);
    defer ctx.deinit();

    const ch = try client_hello.buildStandard(alloc, server_alpn[0..], default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    const initial_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(initial_bytes);

    const handshake_bytes = try ctx.pollCrypto(alloc, .Handshake);
    defer alloc.free(handshake_bytes);

    const recv_slot = ctx.secrets.slot(.Handshake, .recv);
    try std.testing.expect(recv_slot.valid);

    var transcript_snapshot = ctx.transcripts.handshake;
    const transcript_hash = transcript_snapshot.finalize(.sha256);
    const verify_data = tls13.deriveFinishedVerifyData(.sha256, &recv_slot.value, transcript_hash);

    const client_finished = try tls13.encodeHandshake(alloc, .finished, verify_data.slice());
    defer alloc.free(client_finished);

    try ctx.processCrypto(.Handshake, client_finished);

    try std.testing.expect(ctx.handshakeComplete());
    try std.testing.expectEqual(tls13.HandshakePhase.application_ready, ctx.phase);
    try std.testing.expect(ctx.secrets.slot(.Application, .send).valid);
    try std.testing.expect(ctx.secrets.slot(.Application, .recv).valid);
    try std.testing.expectEqual(@as(usize, 1), metadata_callback_count);
    try std.testing.expect(metadata_alpn_seen);
    try std.testing.expect(metadata_tp_seen);
    try std.testing.expectEqual(@as(usize, 1), peer_finished_callback_count);
    try std.testing.expectEqual(@as(usize, 1), handshake_complete_callback_count);

    const meta = ctx.metadataView();
    try std.testing.expect(meta.alpn != null);
    try std.testing.expect(meta.local_transport_parameters != null);
}

/// Bring `ctx`, a server, to the point where it waits for the client's
/// Finished, and deliver one. `flip` is XORed into its first byte.
fn deliverClientFinished(alloc: std.mem.Allocator, ctx: *tls13.Context, alpn: []const []const u8, flip: u8) !void {
    const ch = try client_hello.buildStandard(alloc, alpn, default_signature_schemes[0..], null);
    defer alloc.free(ch);
    try ctx.processCrypto(.Initial, ch);

    const initial_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(initial_bytes);
    const handshake_bytes = try ctx.pollCrypto(alloc, .Handshake);
    defer alloc.free(handshake_bytes);

    const recv_slot = ctx.secrets.slot(.Handshake, .recv);
    try std.testing.expect(recv_slot.valid);
    try std.testing.expectEqual(tls13.HandshakePhase.keys_installed, ctx.phase);

    var transcript_snapshot = ctx.transcripts.handshake;
    const transcript_hash = transcript_snapshot.finalize(.sha256);
    var verify_data = tls13.deriveFinishedVerifyData(.sha256, &recv_slot.value, transcript_hash);
    verify_data.sliceMut()[0] ^= flip;

    const client_finished = try tls13.encodeHandshake(alloc, .finished, verify_data.slice());
    defer alloc.free(client_finished);
    try ctx.processCrypto(.Handshake, client_finished);
}

test "server rejects tampered client Finished" {
    const alloc = std.testing.allocator;

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const server_alpn = [_][]const u8{"hq-interop"};
    const config = tls13.Config{
        .allocator = alloc,
        .role = .Server,
        .quic_transport_parameters = server_tp,
        .alpn_protocols = server_alpn[0..],
        .server_cert_der = test_certs.server_cert_der,
        .server_key_der = test_certs.server_key_der,
        .allow_insecure = .testing_only_i_know_what_i_am_doing,
    };
    const callbacks = tls13.Callbacks{
        .on_peer_finished = testOnPeerFinished,
        .on_handshake_complete = testOnHandshakeComplete,
    };

    // Control: the same steps with the Finished as it should be.
    peer_finished_callback_count = 0;
    handshake_complete_callback_count = 0;
    {
        var ctx = try tls13.Context.init(config, callbacks);
        defer ctx.deinit();
        try deliverClientFinished(alloc, &ctx, server_alpn[0..], 0);
        try std.testing.expect(ctx.handshakeComplete());
        try std.testing.expectEqual(@as(usize, 1), peer_finished_callback_count);
        try std.testing.expectEqual(@as(usize, 1), handshake_complete_callback_count);
    }

    peer_finished_callback_count = 0;
    handshake_complete_callback_count = 0;
    var ctx = try tls13.Context.init(config, callbacks);
    defer ctx.deinit();
    try std.testing.expectError(tls13.HandshakeError.FinishedVerifyFailed, deliverClientFinished(alloc, &ctx, server_alpn[0..], 0x01));

    // Every TLS error is final: the session ends and its secrets are wiped.
    try std.testing.expect(!ctx.handshakeComplete());
    try std.testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
    try std.testing.expect(!ctx.secrets.slot(.Handshake, .recv).valid);
    try std.testing.expect(!ctx.secrets.slot(.Application, .send).valid);
    try std.testing.expect(!ctx.secrets.slot(.Application, .recv).valid);
    try std.testing.expectEqual(@as(usize, 0), peer_finished_callback_count);
    try std.testing.expectEqual(@as(usize, 0), handshake_complete_callback_count);
}

test "server records negotiated signature algorithm" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const ch = try client_hello.buildStandard(alloc, null, default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);
    const scheme_opt = ctx.negotiatedSignatureScheme();
    try std.testing.expect(scheme_opt != null);
    try std.testing.expectEqual(tls13.SignatureScheme.ed25519, scheme_opt.?);
}

test "server rejects client without compatible signature algorithm" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const config = tls13.Config{ .allocator = alloc, .role = .Server, .quic_transport_parameters = server_tp, .server_cert_der = test_certs.server_cert_der, .server_key_der = test_certs.server_key_der, .allow_insecure = .testing_only_i_know_what_i_am_doing };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const incompatible_schemes = [_]u16{0x0403};
    const ch = try client_hello.buildStandard(alloc, null, incompatible_schemes[0..], null);
    defer alloc.free(ch);

    try std.testing.expectError(tls13.HandshakeError.NoSignatureScheme, ctx.processCrypto(.Initial, ch));
    try std.testing.expect(ctx.negotiatedSignatureScheme() == null);
}

test "server negotiates ALPN when offered" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const server_alpn = [_][]const u8{ "hq-interop", "h3" };
    const config = tls13.Config{
        .allocator = alloc,
        .role = .Server,
        .quic_transport_parameters = server_tp,
        .alpn_protocols = server_alpn[0..],
        .server_cert_der = test_certs.server_cert_der,
        .server_key_der = test_certs.server_key_der,
        .allow_insecure = .testing_only_i_know_what_i_am_doing,
    };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const client_alpn = [_][]const u8{ "h3", "hq-interop" };
    const ch = try client_hello.buildStandard(alloc, client_alpn[0..], default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try ctx.processCrypto(.Initial, ch);

    const initial_bytes = try ctx.pollCrypto(alloc, .Initial);
    defer alloc.free(initial_bytes);
    const sh_msg = (try tls13.parseHandshakeOne(initial_bytes)).?;
    try std.testing.expectEqual(tls13.HsType.server_hello, sh_msg.typ);

    const handshake_bytes = try ctx.pollCrypto(alloc, .Handshake);
    defer alloc.free(handshake_bytes);
    var remaining = handshake_bytes;

    const ee_msg = (try tls13.parseHandshakeOne(remaining)).?;
    try std.testing.expectEqual(tls13.HsType.encrypted_extensions, ee_msg.typ);
    remaining = remaining[ee_msg.n..];

    const exts = blk: {
        try std.testing.expect(ee_msg.body.len >= 2);
        const ext_total_len = (@as(u16, ee_msg.body[0]) << 8) | @as(u16, ee_msg.body[1]);
        try std.testing.expectEqual(@as(usize, ext_total_len), ee_msg.body.len - 2);
        break :blk ee_msg.body[2 .. 2 + ext_total_len];
    };

    var cursor: usize = 0;
    var found_tp = false;
    var found_alpn = false;
    while (cursor + 4 <= exts.len) {
        const etype = (@as(u16, exts[cursor]) << 8) | @as(u16, exts[cursor + 1]);
        const elen = (@as(u16, exts[cursor + 2]) << 8) | @as(u16, exts[cursor + 3]);
        cursor += 4;
        try std.testing.expect(cursor + elen <= exts.len);
        const edata = exts[cursor .. cursor + elen];
        switch (etype) {
            0x0039 => {
                found_tp = true;
                try std.testing.expectEqualSlices(u8, server_tp, edata);
            },
            0x0010 => {
                try std.testing.expect(elen >= 3);
                const list_len = (@as(u16, edata[0]) << 8) | @as(u16, edata[1]);
                try std.testing.expectEqual(@as(usize, list_len + 2), edata.len);
                const name_len = edata[2];
                try std.testing.expectEqual(@as(usize, name_len + 1), list_len);
                const proto = edata[3 .. 3 + name_len];
                try std.testing.expectEqualSlices(u8, server_alpn[0], proto);
                found_alpn = true;
            },
            else => {},
        }
        cursor += elen;
    }
    try std.testing.expectEqual(cursor, exts.len);
    try std.testing.expect(found_tp);
    try std.testing.expect(found_alpn);

    try std.testing.expect(ctx.negotiatedAlpn() != null);
    const negotiated = ctx.negotiatedAlpn().?;
    try std.testing.expectEqualSlices(u8, server_alpn[0], negotiated);

    // With real certs the server sends Certificate + CertificateVerify before Finished.
    // Skip any non-Finished messages until we reach Finished.
    var finished_seen = false;
    while (remaining.len > 0 and !finished_seen) {
        const msg = (try tls13.parseHandshakeOne(remaining)).?;
        remaining = remaining[msg.n..];
        if (msg.typ == tls13.HsType.finished) {
            try std.testing.expectEqual(@as(usize, ks.H.digest_length), msg.body.len);
            finished_seen = true;
        }
    }
    try std.testing.expect(finished_seen);
    try std.testing.expectEqual(@as(usize, 0), remaining.len);
}

test "server errors when ALPN required but absent" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    const server_tp = try buildServerTransportParams(alloc);
    defer alloc.free(server_tp);

    const server_alpn = [_][]const u8{"hq-interop"};
    const config = tls13.Config{
        .allocator = alloc,
        .role = .Server,
        .quic_transport_parameters = server_tp,
        .alpn_protocols = server_alpn[0..],
        .server_cert_der = test_certs.server_cert_der,
        .server_key_der = test_certs.server_key_der,
        .allow_insecure = .testing_only_i_know_what_i_am_doing,
    };
    var ctx = try tls13.Context.init(config, .{});
    defer ctx.deinit();

    const ch = try client_hello.buildStandard(alloc, null, default_signature_schemes[0..], null);
    defer alloc.free(ch);

    try std.testing.expectError(tls13.HandshakeError.AlpnNegotiationFailed, ctx.processCrypto(.Initial, ch));
    try std.testing.expect(ctx.negotiatedAlpn() == null);
}
