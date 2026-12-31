// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Client connection establishment (RFC 9000 §7).
//!
//! This module provides the client-side connection establishment interface including:
//! - Connection object creation and initialization
//! - Initial Connection ID generation (RFC 9000 §5.1.1)
//! - Initial packet generation with ClientHello
//! - Transport parameter encoding
//! - Version negotiation (RFC 9000 §6)
//!
//! RFC References:
//! - RFC 9000 §7: Cryptographic and Transport Handshake
//! - RFC 9000 §7.2: Negotiating Connection IDs
//! - RFC 9000 §5.1.1: Issuing Connection IDs (Client chooses initial DCID)
//! - RFC 9000 §14.1: Initial Datagram Size (minimum 1200 bytes)
//! - RFC 9001 §4: Carrying TLS Messages
//! - RFC 9001 §5: Packet Protection (Initial secrets)

const std = @import("std");
const logger = @import("quic_logger");
const conn_mod = @import("quic_conn");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const ks = @import("quic_tls");
const tls13 = @import("quic_tls13");
const types = @import("types");
const handshake_integration = @import("handshake_integration");

/// Convert socket_t to isize for Connection struct (inline to avoid module dependency).
/// On POSIX systems, socket_t is an integer (fd).
/// On Windows, socket_t is a pointer (SOCKET handle).
fn sockToIsize(sock: std.posix.socket_t) isize {
    if (comptime @import("builtin").os.tag == .windows) {
        // Use bitCast to preserve bit pattern (handles invalid socket ~0 correctly)
        return @bitCast(@intFromPtr(sock));
    } else {
        return @as(isize, @intCast(sock));
    }
}

/// Client context for connection establishment.
/// Similar to HandshakeContext, provides focused state passing.
pub const ClientContext = struct {
    allocator: *std.mem.Allocator,
    conn: *conn_mod.Connection,
    sender_ctx: ?*anyopaque,
    send_fn: *const fn (sender_ctx: ?*anyopaque, peer: conn_mod.SockAddr, data: []const u8) anyerror!usize,
    peer: conn_mod.SockAddr,
};

/// Helper: Generate a random Connection ID from the OS CSPRNG, failing closed.
/// RFC 9000 §5.1.1: "A client MUST choose a value for the Destination Connection ID field."
/// Fails (QC-04) rather than emit a predictable CID when entropy is unavailable.
pub fn generateRandomCid(bytes: []u8) !void {
    try @import("compat").secureRandomBytes(bytes);
}

/// Create basic connection struct (not fully initialized).
/// Returns a Connection value (not pointer) configured for client role.
/// RFC 9000 §7: Client initiates connection to server.
///
/// NOTE: This creates a minimal Connection struct. For fully initialized connections,
/// use createClientConnection instead.
pub fn connectTo(peer: conn_mod.SockAddr, sock_fd: std.posix.socket_t) conn_mod.Connection {
    return .{
        .id = 0,
        .role = .Client,
        .sock_fd = sockToIsize(sock_fd),
        .peer = peer,
        .tls_inbox = .empty,
    };
}

/// Create and fully initialize client Connection.
///
/// This function:
/// 1. Allocates Connection struct
/// 2. Initializes with client role
/// 3. Applies configuration (congestion control, pacing, ALPN)
/// 4. Generates random DCIDs and SCIDs (RFC 9000 §5.1.1)
/// 5. Sets up AEAD usage limits
/// 6. Registers connection in lookup tables
///
/// Parameters:
/// - allocator: Memory allocator
/// - peer: Remote endpoint address
/// - sock_fd: Socket file descriptor
/// - cfg: QUIC configuration
/// - version: QUIC version to use (v1 or v2)
/// - conns_map: Connection lookup table (will be registered with both DCID and SCID)
/// - local_cids: Where short-header packets find the connection by its IDs
/// - peer_hash: Hash of peer address
///
/// Returns:
/// - Pointer to allocated and initialized Connection
///
/// RFC 9000 §5.1.1: "A client MUST choose a value for the Destination Connection ID field."
pub fn createClientConnection(
    allocator: *std.mem.Allocator,
    peer: conn_mod.SockAddr,
    sock_fd: std.posix.socket_t,
    cfg: anytype,
    version: u32,
    conns_map: anytype,
    local_cids: *conn_mod.LocalCidIndex,
    peer_hash: u64,
) !*conn_mod.Connection {
    const c = try allocator.*.create(conn_mod.Connection);
    c.init(allocator, .Client, sockToIsize(sock_fd), peer);
    // Every failure below happens before or while registering: free the
    // connection (it used to leak if CID generation failed).
    errdefer {
        c.deinit();
        allocator.*.destroy(c);
    }

    // Apply config flags
    c.setUseCubic(cfg.cc == .cubic);
    // NOTE: allow_insecure is now handled via TLS Context configuration during creation
    c.allowed_alpns = cfg.alpn;
    c.setReceiveWindows(cfg.max_data, cfg.max_stream_data);

    // Enable optional pacing, localhost exemption, and set CC max_datagram_size
    c.enable_pacing = cfg.enable_pacing;
    c.exempt_localhost = cfg.exempt_localhost;
    c.disable_active_migration_advertised = cfg.disable_active_migration;
    c.rec.setMds(@intCast(cfg.max_datagram_size));
    c.rec.setInitialCongestionWindowPackets(cfg.initial_congestion_window_packets);

    // Apply AEAD usage limit overrides
    c.setAeadUsageLimits(cfg.aead_confidentiality_limit_override, cfg.aead_integrity_limit_override);

    // Set version
    c.version = version;
    c.version_v2 = (c.version == packet.QUIC_V2);
    c.initial_version = c.version;

    // Client chooses DCID and SCID (RFC 9000 §5.1.1) prior to deriving Initial secrets.
    var dcid: [8]u8 = undefined;
    try generateRandomCid(&dcid);
    c.peer_initial_dcid.len = @intCast(dcid.len);
    @memcpy(c.peer_initial_dcid.bytes[0..dcid.len], &dcid);

    // Preserve original DCID separately for Initial secret derivation (never changes).
    c.original_dcid.len = c.peer_initial_dcid.len;
    if (c.original_dcid.len > 0) {
        @memcpy(c.original_dcid.bytes[0..c.original_dcid.len], c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]);
    }

    logger.debugPrint("[createClientConnection] Generated DCID len={} bytes: ", .{c.peer_initial_dcid.len});
    for (c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]) |b| {
        logger.debugPrint("{X:0>2} ", .{b});
    }
    logger.debugPrint("\n", .{});

    c.our_scid.len = 8;
    try generateRandomCid(c.our_scid.bytes[0..c.our_scid.len]);
    c.installInitialLocalCid();

    try c.registerLocalCids(local_cids);

    // Map by both dcid and scid to find VN/HS
    const key_d = types.Key{
        .peer_hash = peer_hash,
        .dcid_hash = hashBytes(c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]),
    };
    const key_s = types.Key{
        .peer_hash = peer_hash,
        .dcid_hash = hashBytes(c.our_scid.bytes[0..c.our_scid.len]),
    };
    c.handshake_dcid_hashes = .{ key_d.dcid_hash, key_s.dcid_hash };
    conns_map.put(key_d, c) catch return error.OutOfMemory;
    conns_map.put(key_s, c) catch {
        _ = conns_map.remove(key_d);
        return error.OutOfMemory;
    };

    logger.debugPrint("Client connection registered:\n", .{});
    logger.debugPrint("  peer_hash={X:0>16}\n", .{peer_hash});
    logger.debugPrint("  By DCID hash={X:0>16} (peer_initial_dcid)\n", .{hashBytes(c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len])});
    logger.debugPrint("  By SCID hash={X:0>16} (our_scid)\n", .{hashBytes(c.our_scid.bytes[0..c.our_scid.len])});

    // Initialize TLS Context for modular TLS 1.3 (Phase 21.2)
    // Client doesn't need certificates (server auth only)
    var ctx_value: ?tls13.Context = handshake_integration.createTlsContext(
        allocator.*,
        .Client,
        cfg.alpn,
        &[_]u8{}, // Transport params set separately before handshake
        null, // No server cert for client
        null, // No server key for client
        cfg.allow_insecure,
        false, // Client doesn't request client certs
        cfg.inline_client_cert_der,
        cfg.inline_client_priv_key,
        cfg.inline_ca_chain_der, // GAP-0838: CA trust anchors for server-cert validation
    ) catch |err| blk: {
        logger.debugPrint("createClientConnection: Failed to create TLS Context: {}\n", .{err});
        break :blk null;
    };

    if (ctx_value) |*ctx_val| {
        const tls_ctx = allocator.create(@TypeOf(ctx_val.*)) catch {
            // QUAL-04: don't drop ctx_val on OOM — deinit it so its cert/ALPN/
            // transport-param buffers aren't leaked. The connection proceeds
            // without a TLS context and fails cleanly later with NoTlsContext.
            ctx_val.deinit();
            return c;
        };
        tls_ctx.* = ctx_val.*;
        c.tls_context = tls_ctx;
    }

    return c;
}

/// Send Initial packet with ClientHello to start QUIC handshake.
///
/// RFC 9000 §7: "A client initiates a QUIC connection by sending an Initial packet."
///
/// This function:
/// 1. Derives Initial secrets from DCID (RFC 9001 §5.2)
/// 2. Sets up client transport parameters
/// 3. Generates ClientHello via TLS
/// 4. Builds CRYPTO frame with ClientHello
/// 5. Pads to 1200 bytes minimum (RFC 9000 §14.1)
/// 6. Protects packet with Initial keys
/// 7. Sends via UDP and arms Initial PTO timer
///
/// Parameters:
/// - ctx: ClientContext with connection, allocator, send_fn, and peer address
///
/// Returns:
/// - error.OutOfMemory if allocation fails
/// - error.* from packet encoding or sending
///
/// RFC 9000 §14.1: "A client MUST expand the payload of all UDP datagrams carrying
/// Initial packets to at least 1200 bytes."
///
/// The caller holds the connection's endpoint_rx_serial_mu, so an ACK that
/// another poll thread reads waits until the packet is counted.
pub fn sendInitialProbe(ctx: *ClientContext) !void {
    const c = ctx.conn;

    // Defensive: also wrap here -- not only at Endpoint.clientSendInitialProbe --
    // so this public entry point is self-protecting if a future caller invokes
    // it directly without going through the Endpoint wrapper. Initial-level
    // onSecretAvailable callbacks are no-ops today (RFC 9001 §5.2: Initial keys
    // are derived by the QUIC layer, not TLS), but 0-RTT or HelloRetryRequest
    // work could install secrets via the TLS callback path. Idempotent under
    // the outer wrap (sets/clears the same connection pointer).
    handshake_integration.setCurrentConnection(c);
    defer handshake_integration.clearCurrentConnection();

    const v2 = (c.version == packet.QUIC_V2);

    // RFC 9001 §5.2: derive Initial secrets from the Destination Connection ID
    // in the Initial packet being sent by the client. This changes after Retry.
    const dcid_for_secret = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];

    const initial = ks.deriveInitialSecret(v2, dcid_for_secret);
    const pair = ks.deriveClientServerInitial(initial);

    logger.debugPrint("client: deriving Initial keys with dcid len={}: ", .{c.peer_initial_dcid.len});
    for (c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]) |b| {
        logger.debugPrint("{X:0>2} ", .{b});
    }
    logger.debugPrint("\n", .{});

    const tx_keys: packet.InitialKeys = if (v2) blk: {
        const t = ks.deriveKeyIvHpV2(pair.client);
        break :blk .{ .key = t.key, .iv = t.iv, .hp = t.hp };
    } else blk: {
        const t = ks.deriveKeyIvHp(pair.client);
        break :blk .{ .key = t.key, .iv = t.iv, .hp = t.hp };
    };

    logger.debugPrint("[Client TX] Initial keys derived\n", .{});

    // Build CRYPTO frames carrying ClientHello
    // Note: Transport parameters must be set up by caller before calling sendInitialProbe

    const tls_ctx = c.tls_context orelse {
        logger.debugPrint("sendInitialProbe: TLS Context not initialized\n", .{});
        return error.NoTlsContext;
    };

    const crypto_data = blk: {
        c.tls_context_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer c.tls_context_mu.unlock(std.Io.Threaded.global_single_threaded.io());

        // Set transport parameters on TLS Context.
        if (c.local_transport_params_raw) |tp_bytes| {
            try tls_ctx.setTransportParameters(tp_bytes);
        }

        // Start client handshake (generates ClientHello). No effect once it
        // has started; an error is final, so a later probe cannot succeed.
        try tls_ctx.startClientHandshake();

        // Poll for the generated ClientHello.
        break :blk c.pollTlsCrypto(ctx.allocator.*, .Initial) catch |err| err_blk: {
            logger.debugPrint("sendInitialProbe: Context pollCrypto error: {}\n", .{err});
            break :err_blk null;
        };
    };

    const data = crypto_data orelse {
        var ping: [1]u8 = .{@intFromEnum(frame.FrameType.PING)};
        _ = try sendInitialFrames(ctx, &ping, tx_keys);
        return;
    };
    // Kept before it is sent: a probe timeout sends what is missing.
    c.adoptFlight(.Initial, data);
    var from: u64 = 0;
    var sent_any = false;
    while (c.unsentCrypto(.Initial, from, c.maxCryptoChunk(.Initial))) |unsent| {
        from = unsent.offset + unsent.data.len;
        // #163: stack buffer for frame assembly; no heap churn per send.
        var frame_buf: [conn_mod.handshake_datagram_size]u8 = undefined;
        var fbs = @import("compat").fixedBufWriter(&frame_buf);
        _ = try (frame.Frame{ .crypto = .{ .offset = unsent.offset, .data = unsent.data } }).write(fbs.writer());
        const pn = sendInitialFrames(ctx, fbs.getWritten(), tx_keys) catch |err| {
            if (!sent_any) return err;
            // The server has a part of the ClientHello. The rest counts as
            // lost, and the next probe timeout sends it.
            logger.warn("ClientHello sent in part: {s}", .{@errorName(err)});
            return;
        };
        c.noteCryptoSent(.Initial, pn, unsent.offset, unsent.data.len);
        sent_any = true;
    }
}

/// Send `frames` in an Initial packet, padded so that its datagram has exactly
/// 1200 bytes (RFC 9000 §14.1). Returns the packet number.
fn sendInitialFrames(ctx: *ClientContext, frames: []const u8, tx_keys: packet.InitialKeys) !u64 {
    const c = ctx.conn;
    var payload: [conn_mod.handshake_datagram_size]u8 = @splat(@intFromEnum(frame.FrameType.PADDING));
    @memcpy(payload[0..frames.len], frames);
    const pkt = try packet.encodeInitialProtected(
        ctx.allocator.*,
        c.version,
        // Client Initial: DCID = our chosen dcid; SCID = our scid
        // After a Retry, peer_initial_dcid is updated to the SCID from the Retry per RFC 9000 §17.2.5.
        c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len],
        c.our_scid.bytes[0..c.our_scid.len],
        c.initial_token.items, // of a Retry, if there was one
        @as(u32, @truncate(c.pn_initial_tx)),
        2,
        payload[0..@max(frames.len, conn_mod.handshake_datagram_size -| c.packetOverhead(.Initial))],
        tx_keys,
    );
    defer ctx.allocator.free(pkt);
    // After a failed send the number is skipped (RFC 9000 §12.3 permits it).
    const pn = c.pn_initial_tx;
    c.pn_initial_tx +%= 1;
    const sent = try c.sendThrough(ctx.sender_ctx, ctx.send_fn, ctx.peer, pkt);
    c.onPacketSent(.Initial, pn, sent, true);
    return pn;
}

/// What a Retry replaces in a connection (RFC 9000 §17.2.5.3).
pub const RetryRestart = struct {
    tls: tls13.Context,
    client_hello: []u8,
    token: std.ArrayList(u8),
};

/// Build a TLS context with its ClientHello, and copy the token. The
/// connection does not change, so its handshake can continue after an error.
/// The caller holds the connection's endpoint_rx_serial_mu.
pub fn prepareRetry(allocator: std.mem.Allocator, c: *conn_mod.Connection, cfg: anytype, token: []const u8) !RetryRestart {
    if (c.tls_context == null) return error.NoTlsContext;
    var token_copy: std.ArrayList(u8) = .empty;
    errdefer token_copy.deinit(allocator);
    try token_copy.appendSlice(allocator, token);

    var fresh = try handshake_integration.createTlsContext(
        allocator,
        .Client,
        cfg.alpn,
        &.{}, // set below: the context keeps its own copy
        null,
        null,
        cfg.allow_insecure,
        false,
        cfg.inline_client_cert_der,
        cfg.inline_client_priv_key,
        cfg.inline_ca_chain_der, // GAP-0838: CA trust anchors
    );
    errdefer fresh.deinit();
    if (c.server_name) |name| fresh.config.server_name = name;
    if (c.local_transport_params_raw) |params| try fresh.setTransportParameters(params);
    handshake_integration.setCurrentConnection(c);
    defer handshake_integration.clearCurrentConnection();
    try fresh.startClientHandshake();
    // Before the copy of `fresh`, because it empties a buffer in there.
    const client_hello = try fresh.pollCrypto(allocator, .Initial);
    return .{ .tls = fresh, .client_hello = client_hello, .token = token_copy };
}

/// Helper function to hash bytes (for connection lookup).
fn hashBytes(bytes: []const u8) u64 {
    var h = std.hash.Wyhash.init(0); // fips-exempt: non-security — Wyhash connection-ID map key, not a FIPS algorithm.
    h.update(bytes);
    return h.final();
}

/// Placeholder struct for ClientHandshake (Phase 13).
/// This struct satisfies unit tests while full implementation is being developed.
pub const ClientHandshake = struct {
    pub fn init() ClientHandshake {
        return .{};
    }
};
