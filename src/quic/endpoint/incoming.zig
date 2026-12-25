// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Incoming packet processing pipeline (RFC 9000 §12-17).
//!
//! This module handles the complete packet ingress path including:
//! - UDP datagram reception (poll loop)
//! - Version negotiation (RFC 9000 §6)
//! - Long header packet processing (Initial, Handshake, 0-RTT)
//! - Short header packet processing (1-RTT Application Data)
//! - Frame dispatching
//! - ECN processing (RFC 3168)
//! - ICMP error handling (PMTUD)
//! - Connection routing and lookup
//! - Coalesced packet handling (RFC 9000 §12.2)
//!
//! RFC References:
//! - RFC 9000 §6: Version Negotiation
//! - RFC 9000 §12: Packets and Frames
//! - RFC 9000 §12.2: Coalescing Packets
//! - RFC 9000 §13: Packetization and Reliability
//! - RFC 9000 §17: Packet Formats
//! - RFC 9001 §5: Packet Protection
//! - RFC 3168: Explicit Congestion Notification (ECN)

const std = @import("std");
const compat = @import("compat");
const logger = @import("quic_logger");
const conn_mod = @import("quic_conn");
const packet = @import("packet");
const cfg = @import("config");
const endpoint_types = @import("types");
const posix = std.posix;

// Import TLS key schedule for key rotation
const key_schedule = @import("vendor_ztls_key_schedule");
const crypto = @import("crypto_quic");

// Import frame processing modules
const frame = @import("frame");
const frame_handler = @import("frame_handler");
const handshake_integration = @import("handshake_integration");

// Import connection lookup module (Phase 4b.5 Session 3)
const lookup = @import("lookup");

// Import varint for varint decoding (Phase 4b.5 Session 5)
const varint = @import("varint");
const incoming_shared = @import("incoming/shared.zig");
const token_mod = @import("token");

// Phase 4b.5: Modular extraction using focused context structs.
// Functions below use RxContext instead of full Endpoint pointer.

// Inline hash helpers (avoid module dependency on utils.zig)

/// Cross-platform invalid socket value (inline to avoid module dependency).
/// On POSIX systems, this is -1.
/// On Windows, this is INVALID_SOCKET (null pointer).
fn invalidSocket() posix.socket_t {
    if (comptime @import("builtin").os.tag == .windows) {
        // Windows INVALID_SOCKET is ~0 cast to SOCKET (pointer type)
        return @ptrFromInt(~@as(usize, 0));
    } else {
        return -1;
    }
}
inline fn hashBytes(b: []const u8) u64 {
    var h = std.hash.Wyhash.init(0); // fips-exempt: non-security — Wyhash connection-ID map key, not a FIPS algorithm.
    h.update(b);
    return h.final();
}

inline fn hashSockaddr(sa: *const posix.sockaddr.storage, len: u32) u64 {
    // Hash the raw bytes of the address
    const bytes = std.mem.asBytes(sa)[0..@intCast(len)];
    return hashBytes(bytes);
}

fn addDcidCandidate(len: u8, list: []u8, count: *usize, max_len: u8) void {
    if (len > max_len) return;
    var idx: usize = 0;
    while (idx < count.*) : (idx += 1) {
        if (list[idx] == len) return;
    }
    list[count.*] = len;
    count.* += 1;
}

/// Incoming packet processing functions are currently implemented in endpoint.zig
/// due to extensive dependencies on Endpoint state (socket, connections, config, etc.).
///
/// Usage from tests:
///   const incoming = @import("endpoint/incoming.zig");
///   // Then call via endpoint instance:
///   try endpoint.poll(timeout_ms);
///   endpoint.testInject(peer, packet_bytes);
///
/// The following functions are available via Endpoint methods:
///
/// **poll**(timeout_ms: i32) -> void
///   Main event loop that:
///   - Processes expired timers (PTO, PMTUD, generic)
///   - Waits for socket readability (epoll/kqueue/IOCP)
///   - Drains incoming packets from UDP socket
///   - Processes ICMP error queue (Linux only)
///   - Prunes closed connections
///   RFC 9000 §13: Endpoint drives packet I/O and timer processing.
///
/// **processIncomingDatagram**(peer: SockAddr, bytes: []const u8, ecn_bits: ?u8) -> void
///   Main packet dispatcher that:
///   1. Classifies packet as long/short header
///   2. Routes to appropriate handler:
///      - Version Negotiation (version == 0)
///      - Initial packets (server acceptance or client handshake)
///      - Handshake packets
///      - 0-RTT packets
///      - 1-RTT packets (short header)
///   3. Looks up connection by peer + DCID
///   4. Handles NAT rebinding / connection migration (RFC 9000 §9.3)
///   5. Processes ECN bits if provided
///   RFC 9000 §17: Packet format determines processing path.
///
/// **drainReadable**() -> void
///   Reads all available packets from UDP socket:
///   - Non-blocking recvfrom loop
///   - Extracts ECN bits (Linux recvmsg only)
///   - Calls processIncomingDatagram for each packet
///   - Handles WouldBlock gracefully
///
/// **drainErrorQueue**() -> void (Linux only)
///   Processes ICMP error messages from MSG_ERRQUEUE:
///   - ICMP Packet Too Big (PTB) for PMTUD
///   - Matches quoted packet to connection by DCID
///   - Calls connection's onIcmpPacketTooBig handler
///   RFC 8899 (DPLPMTUD): Path MTU discovery via ICMP feedback.
///
/// **handleIcmpPtb**(peer: SockAddr, quoted_payload: []const u8, reported_mtu: u16) -> void
///   Matches ICMP PTB message to connection:
///   - Scans quoted UDP payload for DCID match
///   - Verifies peer address matches
///   - Updates connection's PMTUD state with new MTU
///   Prevents ICMP spoofing by requiring DCID match.
///
/// **poll_epoll_backend**(timeout_ms: i32) -> void (Linux)
///   Linux-specific event loop using epoll:
///   - epoll_wait for socket readability
///   - Handles EPOLLIN and EPOLLERR events
///   - Falls back to sleep+drain on non-Linux
///
/// **poll_kqueue_backend**(timeout_ms: i32) -> void (BSD/macOS)
///   BSD-specific event loop using kqueue:
///   - kevent for socket readability
///   - Falls back to sleep+drain on non-BSD
///
/// **poll_iocp_backend**(timeout_ms: i32) -> void (Windows)
///   Windows-specific event loop using IOCP:
///   - GetQueuedCompletionStatus for I/O completion
///   - Falls back to sleep+drain on non-Windows
///
/// Version Negotiation (RFC 9000 §6):
///   When a packet arrives with version == 0, it's a Version Negotiation
///   packet from the server. The client:
///   1. Validates the packet is acceptable (shouldAcceptVersionNegotiation)
///   2. Selects a compatible version (v1 or v2)
///   3. Updates connection's version field
///   4. Retransmits Initial packet with new version
///
/// Connection Routing:
///   Short header packets are routed by:
///   1. Peer address hash + DCID hash (normal case)
///   2. Fallback to DCID-only match (NAT rebinding / migration)
///   3. Prefer connections with both RX and TX app keys installed
///   4. Tie-break on longer DCID length
///   RFC 9000 §5.2: "Servers route packets to connections using the DCID."
///
/// Coalesced Packets (RFC 9000 §12.2):
///   Multiple QUIC packets may be coalesced in a single UDP datagram.
///   processIncomingDatagram handles one packet; endpoint must loop
///   to process remaining bytes if datagram contains multiple packets.
///
/// ECN Processing (RFC 3168):
///   If ECN bits are available (via recvmsg on Linux):
///   - Extract 2-bit ECN field from IP TOS/Traffic Class
///   - 0b00: Non-ECT (not capable)
///   - 0b01: ECT(1)
///   - 0b10: ECT(0)
///   - 0b11: CE (Congestion Experienced)
///   Pass to connection for congestion control response.
///
/// Test Helpers:
///   - **testInject**(peer, bytes): Inject packet without ECN
///   - **testInjectWithEcn**(peer, bytes, ecn_bits): Inject with ECN
///   - **testInjectIcmpPtb**(peer, quoted_payload, mtu): Inject ICMP PTB
///
/// Example usage:
/// ```zig
/// var endpoint = Endpoint.init(allocator, config);
/// defer endpoint.deinit();
///
/// // Main event loop
/// while (!shutdown) {
///     try endpoint.poll(100); // Wait up to 100ms
///     // Process accepted connections
///     while (endpoint.popAccepted()) |conn| {
///         handleNewConnection(conn);
///     }
/// }
/// ```
/// Module marker for Phase 4a modular structure.
/// Full implementation extraction is Phase 4b (future work).
pub const extracted = false; // Set to true when implementations are fully extracted

/// For documentation and test organization, these function signatures represent
/// the interface that will eventually be extracted. Currently implemented in endpoint.zig.
pub const Interface = struct {
    /// Main event loop
    pub const PollSignature = fn (timeout_ms: i32) anyerror!void;

    /// Process single incoming datagram
    pub const ProcessIncomingDatagramSignature = fn (peer: @import("quic_conn").SockAddr, bytes: []const u8, ecn_bits: ?u8) void;

    /// Drain all readable packets from socket
    pub const DrainReadableSignature = fn () void;

    /// Process ICMP error queue (Linux only)
    pub const DrainErrorQueueSignature = fn () void;

    /// Handle ICMP Packet Too Big
    pub const HandleIcmpPtbSignature = fn (peer: conn_mod.SockAddr, quoted_payload: []const u8, reported_mtu: u16) void;
};

/// Helper: Check if a packet byte indicates a long header.
/// RFC 9000 §17: "The Header Form bit (0x80) is set to 1 for long headers."
pub fn isLongHeader(first_byte: u8) bool {
    return (first_byte & 0x80) != 0;
}

/// Helper: Extract ECN bits from IP TOS/Traffic Class byte.
/// RFC 3168: ECN bits are the low 2 bits of the TOS/TC field.
pub fn extractEcnBits(tos_byte: u8) u8 {
    return tos_byte & 0x03;
}

/// Helper: ECN codepoint names for debugging.
pub const EcnCodepoint = enum(u8) {
    NotEct = 0b00, // Not ECN-Capable Transport
    Ect1 = 0b01, // ECN-Capable Transport (1)
    Ect0 = 0b10, // ECN-Capable Transport (0)
    Ce = 0b11, // Congestion Experienced
};

// =============================================================================
// Phase 4b.5: Modular RX Context and Extracted Functions
// =============================================================================

pub const SendFn = incoming_shared.SendFn;
pub const ScheduleTimerFn = incoming_shared.ScheduleTimerFn;
pub const SendInitialProbeFn = incoming_shared.SendInitialProbeFn;
pub const SetupSenderFn = incoming_shared.SetupSenderFn;
pub const RxContext = incoming_shared.RxContext;
pub const ShortHeaderTimingStats = incoming_shared.ShortHeaderTimingStats;

/// Helper: Placeholder for IncomingProcessor when needed
pub const IncomingProcessor = struct {
    pub fn init() IncomingProcessor {
        return .{};
    }
};

// =============================================================================
// Extracted RX Pipeline Functions (Phase 4b.5 Session 2 POC)
// =============================================================================

/// Process Version Negotiation packet (RFC 9000 §6).
/// Extracted from endpoint.zig lines 1062-1090 as proof-of-concept.
///
/// Client-side version negotiation:
/// 1. Decode VN packet to get list of supported versions
/// 2. Look up connection by peer hash + DCID/SCID
/// 3. Check if VN should be accepted (RFC 9000 §6.2.1)
/// 4. Select compatible version (v1 or v2)
/// 5. Update connection version and send new Initial probe
///
/// RFC 9000 §6.2: Client receiving VN MUST select a compatible version
/// RFC 9369: QUIC v2 version negotiation
///
/// Holds an RX reference to the connection, and its endpoint_rx_serial_mu while
/// it changes the version. The caller holds neither that nor Endpoint.mu.
pub fn processVersionNegotiation(
    ctx: *RxContext,
    peer: conn_mod.SockAddr,
    bytes: []const u8,
) void {
    // Arena allocator for temporary VN packet decoding
    var arena = std.heap.ArenaAllocator.init(ctx.allocator.*);
    defer arena.deinit();
    const aa = arena.allocator();

    // Decode Version Negotiation packet
    const vn = packet.decodeVersionNegotiation(aa, bytes) catch return;

    // Check if VN is enabled in config
    if (!ctx.cfg.compatible_vn) return; // Ignore VN when disabled

    // Pin the connection under the map lock, and wait for its receive state
    // only after releasing that lock (see processRetryPacket).
    const c = pinVersionNegotiationConnection(ctx, peer, vn.dcid, vn.scid) orelse return;
    defer c.releaseEndpointRxRef();
    const io = std.Io.Threaded.global_single_threaded.io();
    c.endpoint_rx_serial_mu.lockUncancelable(io);
    defer c.unlockRxSerial();
    if (c.closed or !awaitsVersionNegotiation(c)) return;

    // Validate VN packet per RFC 9000 §6.2.1
    if (!packet.shouldAcceptVersionNegotiation(c.initial_version, vn.versions)) return;

    // Select compatible version (prefer v2 over v1 if both offered)
    var chosen: u32 = 0;
    var i_sel: usize = 0;
    // First check if v2 is available
    while (i_sel < vn.versions.len) : (i_sel += 1) {
        if (vn.versions[i_sel] == packet.QUIC_V2) {
            chosen = packet.QUIC_V2;
            break;
        }
    }
    // If v2 not found, check for v1
    if (chosen == 0) {
        i_sel = 0;
        while (i_sel < vn.versions.len) : (i_sel += 1) {
            if (vn.versions[i_sel] == packet.QUIC_V1) {
                chosen = packet.QUIC_V1;
                break;
            }
        }
    }

    if (chosen == 0) return; // No compatible version found

    // Update connection to use chosen version
    c.version = chosen;
    c.version_v2 = (chosen == packet.QUIC_V2);
    c.version_negotiated = true;

    // Send new Initial packet with chosen version -- failure is non-fatal;
    // client will retransmit on PTO expiry.
    ctx.send_initial_probe_fn(c) catch |err| {
        logger.debugPrint("[INCOMING] Initial probe after VN failed: {s}\n", .{@errorName(err)});
    };
}

/// Whether nothing has come from the server yet: a client discards a Version
/// Negotiation packet after any other packet, an earlier one of its kind
/// included (RFC 9000 §6.2). Caller holds endpoint_rx_serial_mu.
fn awaitsVersionNegotiation(c: *const conn_mod.Connection) bool {
    return !c.version_negotiated and !c.retry_received and
        !c.pn_initial.have_any and !c.pn_handshake.have_any and !c.pn_app.have_any;
}

/// The client connection that a Version Negotiation packet names, pinned.
/// A server does not process these packets (RFC 9000 §6.2).
fn pinVersionNegotiationConnection(
    ctx: *RxContext,
    peer: conn_mod.SockAddr,
    dcid: []const u8,
    scid: []const u8,
) ?*conn_mod.Connection {
    const io = std.Io.Threaded.global_single_threaded.io();
    if (ctx.endpoint_mu) |mu| mu.lockUncancelable(io);
    defer if (ctx.endpoint_mu) |mu| mu.unlock(io);
    const ph = hashSockaddr(&peer.storage, peer.len);
    const c = ctx.conns.get(.{ .peer_hash = ph, .dcid_hash = hashBytes(dcid) }) orelse
        ctx.conns.get(.{ .peer_hash = ph, .dcid_hash = hashBytes(scid) }) orelse return null;
    if (c.role != .Client) return null;
    return if (c.acquireEndpointRxRef()) c else null;
}

/// DCID length enumeration result

// Extracted module slices for staged modularization (#75)
const incoming_a = @import("incoming/module_a.zig");
const incoming_b = @import("incoming/module_b.zig");
const incoming_b2 = @import("incoming/module_b2.zig");
const incoming_c = @import("incoming/module_c.zig");

pub const DcidLengthResult = incoming_a.DcidLengthResult;
pub const enumerateDcidLength = incoming_a.enumerateDcidLength;
pub const InitialHeader = incoming_a.InitialHeader;
pub const parseInitialHeader = incoming_a.parseInitialHeader;
pub const InitialKeys = incoming_a.InitialKeys;
pub const deriveInitialKeys = incoming_a.deriveInitialKeys;
pub const DecryptedInitial = incoming_a.DecryptedInitial;
pub const decryptInitialPacket = incoming_a.decryptInitialPacket;
pub const OpenedInitial = incoming_a.OpenedInitial;
pub const openFirstInitial = incoming_a.openFirstInitial;
const checkInitialFrames = incoming_a.checkInitialFrames;

pub const InitialPrepareResult = union(enum) {
    ready: *conn_mod.Connection,
    consumed,
    /// The packet could create a connection. The caller opens it with
    /// openFirstInitial, without the endpoint lock, and calls again if it
    /// authenticates.
    unauthenticated,
};

/// RFC 9000 §7.2: a client chooses at least 8 bytes at random for the
/// destination connection ID of its first Initial packet. After a Retry it
/// uses the server's ID, which has 8 bytes as well.
const min_initial_dcid_len: usize = 8;

/// Most connections of clients that have not shown yet that they receive at
/// their address (RFC 9000 §8.1). A sender that builds valid Initial packets
/// can fill this from forged addresses.
///
/// When it is full, a new client gets a Retry. An honest one answers it from
/// its address and is then admitted without counting here, one round trip
/// later. So this limit locks nobody out, and only clients that receive at
/// their address can use up the rest of `max_connections`. One client can still
/// do so: there is no limit for each address.
///
/// Each can hold 16 KiB of CRYPTO data in 256 fragments
/// (`client_initial_limits`), and their bookkeeping: two lists of at most 389
/// entries of 24 bytes. That is 34 KiB, or 18 MB for all 512, plus what the
/// allocator adds to 256 small allocations and the connections themselves.
const max_unvalidated_connections: usize = 512;

/// At most half of all connections, and of the half-open ones, so that some are
/// left for the clients that answer a Retry. With `max_connections = 1` nothing
/// is left: one client that is not validated then keeps out all others.
fn unvalidatedLimit(max_connections: usize, max_half_open: usize) usize {
    var limit = max_unvalidated_connections;
    if (max_connections != 0) limit = @min(limit, @max(1, max_connections / 2));
    // 0 for a limit of one half-open connection: then every client gets a Retry.
    if (max_half_open != 0) limit = @min(limit, max_half_open / 2);
    return limit;
}

fn needsRetry(ctx: *const RxContext) bool {
    if (ctx.cfg.enable_retry) return true;
    const count = ctx.unvalidated_count orelse return false;
    return count.load(.acquire) >= unvalidatedLimit(ctx.max_connections, ctx.cfg.max_half_open_connections);
}

// CANARY: REQ=REQ-QUIC-HC-065; FEATURE="QUIC High-Concurrency Requests"; ASPECT=InitialAdmissionLockSplit; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
// Prepare only the endpoint-wide connection-table side of Initial processing.
// Callers that own Endpoint.mu can create/register the connection here, then
// release the endpoint lock and drive the expensive TLS ClientHello/server-flight
// work through processInitialResolved() under the connection-local RX mutex.
//
// A connection is created only when `authenticated` says that the packet was
// decrypted. That stops garbage and damaged packets, which would otherwise
// hold a connection each. It does not identify the sender: anyone can compute
// Initial keys from the packet (RFC 9001 §5.2). A sender that builds valid
// packets is bounded by unvalidatedLimit, and by max_connections if it receives
// at its address.
pub fn prepareInitialConnection(
    ctx: *RxContext,
    peer: conn_mod.SockAddr,
    header: InitialHeader,
    token_bytes: []const u8,
    version: u32,
    authenticated: bool,
) InitialPrepareResult {
    // Look up connection by peer hash + client DCID
    const ph = hashSockaddr(&peer.storage, peer.len);
    const key = endpoint_types.Key{ .peer_hash = ph, .dcid_hash = hashBytes(header.dcid) };

    const conn: *conn_mod.Connection = blk: {
        // Check if connection already exists
        if (ctx.conns.getPtr(key)) |p| {
            // Found existing connection
            if (p.*.role == .Server) {
                // Server connection exists, reuse it
                break :blk p.*;
            }
            // Client connection exists - check if we need server twin
            const dcid_is_client_initial = p.*.peer_initial_dcid.len > 0 and
                std.mem.eql(u8, header.dcid, p.*.peer_initial_dcid.bytes[0..p.*.peer_initial_dcid.len]);
            const dcid_is_our_scid = p.*.our_scid.len > 0 and
                std.mem.eql(u8, header.dcid, p.*.our_scid.bytes[0..p.*.our_scid.len]);

            if (dcid_is_client_initial and !dcid_is_our_scid) {
                // Need to create server twin for single-endpoint test scenario
                // Fall through to connection creation
            } else {
                // Reuse existing client connection
                break :blk p.*;
            }
        }

        // No suitable connection exists - create new server connection
        // Only server endpoints should create server connections
        if (ctx.endpoint_role == .Client) {
            return .consumed; // Client endpoints don't create server connections
        }
        if (header.dcid.len < min_initial_dcid_len) return .consumed;

        const now_ms = tokenClockMs();
        const retry_token: ?token_mod.RetryToken = switch (checkRetryToken(ctx, &peer, header.dcid, token_bytes, now_ms)) {
            .valid => |t| t,
            .not_retry => null,
            .refused => {
                closeWithInvalidToken(ctx, peer, header, version);
                return .consumed;
            },
        };

        if (retry_token == null and needsRetry(ctx)) {
            var retry_scid: [8]u8 = undefined;
            // Fail closed (QC-04): on entropy failure, drop rather than send a
            // Retry with a predictable SCID. The client will retransmit its
            // Initial and the Retry can be issued once entropy is available.
            @import("compat").secureRandomBytes(&retry_scid) catch return .consumed;

            const retry_tok = issueRetryToken(ctx, &peer, &retry_scid, header.dcid) catch return .consumed;
            defer ctx.allocator.free(retry_tok);

            const retry_bytes = packet.encodeRetry(
                ctx.allocator.*,
                version,
                header.scid, // Retry DCID = client's SCID
                retry_scid[0..], // Retry SCID = server-selected CID
                header.dcid, // ODCID for integrity tag and token recovery
                retry_tok,
            ) catch return .consumed;
            defer ctx.allocator.free(retry_bytes);

            ctx.stateless_reply_sent = true;
            _ = ctx.send_fn(peer, retry_bytes) catch |err| {
                logger.debugPrint("[INCOMING] stateless Retry send failed: {s}\n", .{@errorName(err)});
            };
            return .consumed;
        }

        // CWE-400 mitigation: Enforce connection limit before creating new connections.
        // RFC 9000 §8.1 recommends servers implement rate-limiting to prevent DoS.
        // When at capacity, silently drop the Initial packet (do not send error to avoid amplification).
        const open_count = ctx.open_count orelse return .consumed;
        // Closed connections that the endpoint has not freed yet count too:
        // they hold the same memory.
        const unfreed = if (ctx.unowned_retired) |n| n.* else 0;
        if (ctx.max_connections > 0 and open_count.load(.acquire) + unfreed >= ctx.max_connections) {
            logger.debugPrint("processInitial: Connection limit reached ({}), dropping Initial packet\n", .{ctx.max_connections});
            return .consumed; // Drop packet - do not create connection
        }
        const half_open_limit = ctx.cfg.max_half_open_connections;
        if (ctx.half_open_count) |count| if (half_open_limit != 0 and count.load(.acquire) >= half_open_limit) {
            logger.debugPrint("processInitial: {d} half-open connections, dropping Initial packet\n", .{half_open_limit});
            return .consumed;
        };
        // After the checks that cost less, and before anything that lasts.
        if (!authenticated) return .unauthenticated;

        // Create server connection using Session 5 API
        const server_mod = @import("server.zig");

        // Debug: Log client SCID from header
        logger.debugPrint("processInitial: Parsed Initial header - client_scid.len={}\n", .{header.scid.len});
        if (header.scid.len >= 4) {
            logger.debugPrint("  client_scid[0..4]: {X:0>2}{X:0>2}{X:0>2}{X:0>2}\n", .{ header.scid[0], header.scid[1], header.scid[2], header.scid[3] });
        }

        const config = server_mod.ServerConnectionConfig{
            .version = version,
            .client_dcid = header.dcid,
            .client_scid = header.scid,
            .original_dcid_override = if (retry_token) |t| t.original_dcid else null,
            .server_scid_override = if (retry_token != null) header.dcid else null,
            .retry_validated = retry_token != null,
            .server_cert_der = ctx.cfg.inline_server_cert_der,
            .server_priv_key_der = ctx.cfg.inline_server_priv_p256,
            .transport_params = null, // Will be set by setupServerTransportParams
            .use_cubic = (ctx.cfg.cc == .cubic),
            .allow_insecure = ctx.cfg.allow_insecure,
            .allowed_alpns = ctx.cfg.alpn,
            .max_data = ctx.cfg.max_data,
            .max_stream_data = ctx.cfg.max_stream_data,
            .enable_pacing = ctx.cfg.enable_pacing,
            .max_datagram_size = ctx.cfg.max_datagram_size,
            .initial_congestion_window_packets = ctx.cfg.initial_congestion_window_packets,
            .aead_confidentiality_limit = ctx.cfg.aead_confidentiality_limit_override,
            .aead_integrity_limit = ctx.cfg.aead_integrity_limit_override,
            .require_client_cert = ctx.cfg.require_client_cert,
            .client_ca_der = ctx.cfg.inline_client_ca_der,
            .exempt_localhost = ctx.cfg.exempt_localhost,
        };

        // While its connection exists, a Retry token leads to that connection
        // above. So one that was used before belongs to a connection that is
        // gone. The client repeats its token when no connection comes of it
        // here, so the token stays usable then.
        var registered = false;
        if (retry_token) |t| if (!claimRetryToken(ctx, t, now_ms)) {
            closeWithInvalidToken(ctx, peer, header, version);
            return .consumed;
        };
        defer if (!registered) if (retry_token) |t| if (ctx.retry_token_cache) |cache| cache.release(t.id);

        // Create and initialize server connection
        const c_new = server_mod.createServerConnection(
            ctx.allocator,
            invalidSocket(), // sock_fd will be set by endpoint
            peer,
            config,
        ) catch return .consumed;

        // Wire the shared anti-replay cache to the new server connection
        // so that accept0RTT() can detect replayed 0-RTT data (RFC 8446 S8).
        c_new.anti_replay_cache = ctx.anti_replay_cache;

        // Debug: Check peer_initial_dcid after server connection creation
        logger.debugPrint("processInitial: Server conn created, peer_initial_dcid len={}\n", .{c_new.peer_initial_dcid.len});
        if (c_new.peer_initial_dcid.len > 0) {
            logger.debugPrint("  peer_initial_dcid[0..4]: {X:0>2}{X:0>2}{X:0>2}{X:0>2}\n", .{ c_new.peer_initial_dcid.bytes[0], c_new.peer_initial_dcid.bytes[1], c_new.peer_initial_dcid.bytes[2], c_new.peer_initial_dcid.bytes[3] });
        }

        // Set up transport parameters for server (RFC 9000 §18.2)
        // IMPORTANT: Must be done AFTER connection creation but BEFORE TLS processing
        handshake_integration.setupServerTransportParams(c_new, ctx.cfg, ctx.allocator.*) catch |err| {
            logger.debugPrint("[INCOMING] setupServerTransportParams failed: {s} -- dropping connection\n", .{@errorName(err)});
            c_new.deinit();
            ctx.allocator.destroy(c_new);
            return .consumed;
        };

        // First, because deinit undoes it if a later step fails.
        c_new.registerLocalCids(ctx.local_cids) catch |err| {
            logger.warn("connection refused: its ID cannot be registered: {s}", .{@errorName(err)});
            c_new.deinit();
            ctx.allocator.destroy(c_new);
            return .consumed;
        };

        const our_key = endpoint_types.Key{ .peer_hash = ph, .dcid_hash = hashBytes(c_new.our_scid.bytes[0..c_new.our_scid.len]) };
        c_new.handshake_dcid_hashes = .{ key.dcid_hash, our_key.dcid_hash };

        // Register connection in map by peer + client DCID (reusing ph and key from outer scope)
        _ = ctx.conns.put(key, c_new) catch {
            c_new.deinit();
            ctx.allocator.destroy(c_new);
            return .consumed;
        };

        // Also register by peer + server SCID for Handshake packet lookup
        _ = ctx.conns.put(our_key, c_new) catch {
            // Remove the first registration so the connection is not left half-registered.
            _ = ctx.conns.remove(key);
            c_new.deinit();
            ctx.allocator.destroy(c_new);
            return .consumed;
        };

        logger.debugPrint("processInitial: Registered new server conn={*}\n", .{c_new});
        logger.debugPrint("  By client DCID hash={X:0>16}\n", .{hashBytes(header.dcid)});
        logger.debugPrint("  By server SCID hash={X:0>16}\n", .{hashBytes(c_new.our_scid.bytes[0..c_new.our_scid.len])});

        if (!ctx.cfg.defer_accept_until_stream) {
            // Add newly created server connection to accepted list for accept() API.
            // High-fanout applications can opt into deferring this until the
            // first peer STREAM frame arrives so handlers are only admitted for
            // application-ready connections.
            _ = ctx.accepted.append(ctx.allocator.*, c_new) catch {
                // Remove both map registrations so the connection is not orphaned.
                _ = ctx.conns.remove(key);
                _ = ctx.conns.remove(our_key);
                c_new.deinit();
                ctx.allocator.destroy(c_new);
                return .consumed;
            };
            c_new.accepted_enqueued = true;
        }

        registered = true;
        if (ctx.half_open_count) |count| {
            _ = count.fetchAdd(1, .acq_rel);
            c_new.half_open_slot.store(count, .release);
        }
        _ = open_count.fetchAdd(1, .acq_rel);
        c_new.open_slot.store(open_count, .release);
        if (!c_new.address_validated) if (ctx.unvalidated_count) |count| {
            _ = count.fetchAdd(1, .acq_rel);
            c_new.unvalidated_slot.store(count, .release);
        };
        // Set up sender callback so connection can send packets. This also puts
        // it into the endpoint's PTO-dirty set, which the failure paths above
        // do not clear, so it comes last.
        ctx.setup_sender_fn(c_new);
        ctx.accept_queued = c_new.accepted_enqueued;

        break :blk c_new;
    };

    return .{ .ready = conn };
}

/// Take the peer's connection ID, and on a server the version, from an Initial
/// packet that passed every check. Returns whether the packet may be processed.
///
/// Keep peer_initial_dcid unchanged: it tracks the client's current Initial
/// destination CID and is used for Initial key derivation (RFC 9001 §5.2).
///
/// Anyone who saw the first Initial can build such a packet, so these values
/// count only until another packet brings the hello message that TLS accepts.
/// From then on, RFC 9000 §7.2 applies: a packet with a different source
/// connection ID is discarded.
///
/// This does not make the handshake safe from such an observer. A valid packet
/// with a huge packet number, with a hello message that TLS refuses, or with an
/// ACK for a flight that was lost can still stall or end it. QUIC accepts that
/// (RFC 9000 §21.2).
fn adoptPeerCid(conn: *conn_mod.Connection, scid: []const u8, version: u32) bool {
    if (scid.len > conn.peer_initial_scid.bytes.len) return false;
    if (conn.hs_rx_keys != null and conn.peer_initial_scid_set) {
        return std.mem.eql(u8, scid, conn.peer_initial_scid.bytes[0..conn.peer_initial_scid.len]);
    }
    conn.peer_initial_scid.len = @intCast(scid.len);
    @memcpy(conn.peer_initial_scid.bytes[0..scid.len], scid);
    conn.peer_initial_scid_set = true;
    conn.expected_rx_dcid_len = null;
    if (version != conn.version) {
        // Only a server gets here, see versionAllowed.
        conn.version = version;
        conn.version_v2 = (version == packet.QUIC_V2);
        conn.initial_version = version;
        conn.initial_rx_keys = null;
        conn.initial_tx_keys = null;
    }
    return true;
}

/// The clock that token lifetimes are measured with. Servers that share a
/// token secret compare each other's times, so it is not the monotonic one.
fn tokenClockMs() u64 {
    return @intCast(@max(0, compat.milliTimestamp()));
}

/// The user's secret, or the random one that the endpoint made for itself.
fn tokenSecret(ctx: *const RxContext) []const u8 {
    return ctx.cfg.token_secret orelse ctx.generated_token_secret;
}

fn issueRetryToken(ctx: *RxContext, peer: *const conn_mod.SockAddr, retry_scid: []const u8, original_dcid: []const u8) ![]u8 {
    const binding: token_mod.RetryBinding = .{ .ip = peer.getIpBytes(), .port = peer.getPort(), .retry_scid = retry_scid };
    return token_mod.encodeRetry(ctx.allocator.*, binding, original_dcid, tokenSecret(ctx), tokenClockMs(), ctx.cfg.token_expiry_ms);
}

fn checkRetryToken(ctx: *const RxContext, peer: *const conn_mod.SockAddr, dcid: []const u8, token: []const u8, now_ms: u64) token_mod.RetryCheck {
    if (token.len == 0) return .not_retry;
    const binding: token_mod.RetryBinding = .{ .ip = peer.getIpBytes(), .port = peer.getPort(), .retry_scid = dcid };
    return token_mod.checkRetry(token, binding, tokenSecret(ctx), now_ms);
}

/// Record the use of a valid Retry token. Returns false if it was used before,
/// or if there is no record to tell: every server endpoint has one.
fn claimRetryToken(ctx: *RxContext, t: token_mod.RetryToken, now_ms: u64) bool {
    const cache = ctx.retry_token_cache orelse return false;
    return cache.claim(t.id, t.expiry_ms, now_ms);
}

/// Answer a Retry token that is not valid (any more). The client accepts no
/// second Retry, so without this it would have to time out (RFC 9000 §8.1.2).
/// The answer is shorter than the token's packet, and keeps no state.
fn closeWithInvalidToken(ctx: *RxContext, peer: conn_mod.SockAddr, header: InitialHeader, version: u32) void {
    sendInvalidToken(ctx, peer, header, version) catch |err| {
        // The client then times out.
        logger.debugPrint("[INCOMING] INVALID_TOKEN close not sent: {s}\n", .{@errorName(err)});
    };
}

const invalid_token_error: u64 = 0x0b; // INVALID_TOKEN, RFC 9000 §20.1

fn sendInvalidToken(ctx: *RxContext, peer: conn_mod.SockAddr, header: InitialHeader, version: u32) !void {
    var buf: [16]u8 = undefined;
    var stream = compat.fixedBufferStream(&buf);
    const close: frame.Frame = .{ .connection_close = .{ .error_code = invalid_token_error } };
    _ = try close.write(stream.writer());
    const keys = packet.initialAeadKeys(version == packet.QUIC_V2, true, header.dcid).tx;
    const bytes = try packet.encodeInitialProtected(ctx.allocator.*, version, header.scid, header.dcid, "", 0, 2, stream.getWritten(), keys);
    defer ctx.allocator.free(bytes);
    ctx.stateless_reply_sent = true;
    _ = try ctx.send_fn(peer, bytes);
}

/// The client chose the version. A server learns it from the ClientHello that
/// TLS accepts: what created the connection may be another packet.
fn versionAllowed(conn: *const conn_mod.Connection, version: u32) bool {
    return version == conn.version or (conn.role == .Server and conn.hs_rx_keys == null);
}

/// The peer ended the handshake in an Initial packet. Caller holds
/// endpoint_rx_serial_mu, but not Connection.mu.
fn closeOnInitial(conn: *conn_mod.Connection, peer_code: u64) void {
    conn.lockForEndpoint();
    defer conn.mu.unlock(std.Io.Threaded.global_single_threaded.io());
    conn.peer_close_code = peer_code;
    conn.last_handshake_error = error.ConnectionClosedByPeer;
    conn.markClosedBecause(.closed_by_peer);
}

/// `opened` is this packet, if it was decrypted already. It stays the caller's.
pub fn processInitialResolved(
    ctx: *RxContext,
    peer: conn_mod.SockAddr,
    bytes: []const u8,
    version: u32,
    header: InitialHeader,
    token_bytes: []const u8,
    conn: *conn_mod.Connection,
    opened: ?OpenedInitial,
) void {
    // RFC 9000 §10.2: a closed connection takes no more input.
    if (conn.closed) return;

    // RFC 9001 §4.9.1: Once Initial keys are discarded, endpoints MUST drop
    // all Initial packets. Never re-derive Initial keys after key discard.
    if (conn.initial_keys_dropped) {
        logger.debugPrint("processInitial: Initial keys already dropped for conn={*}; discarding packet\n", .{conn});
        return;
    }
    if (!versionAllowed(conn, version)) return;

    // Address validation via token (RFC 9000 §8.1.2). The token takes effect
    // only below, when its packet has authenticated. A connection that
    // prepareInitialConnection created for a token is validated already.
    var retry_token: ?token_mod.RetryToken = null;
    const now_ms = tokenClockMs();
    if (conn.role == .Server and !conn.address_validated) {
        switch (checkRetryToken(ctx, &peer, header.dcid, token_bytes, now_ms)) {
            .valid => |t| retry_token = t,
            .refused, .not_retry => {},
        }
    }

    // PHASE 42 PART 7 FIX: Auto-validate localhost addresses to avoid unnecessary amplification limits
    // RFC 9000 §8.1 allows servers to skip address validation for trusted addresses
    const is_localhost = conn.isLocalhost();
    logger.debugPrint("[PHASE42] processInitial: role={s} address_validated={} isLocalhost={} enable_retry={}\n", .{
        if (conn.role == .Server) "Server" else "Client",
        conn.address_validated,
        is_localhost,
        ctx.cfg.enable_retry,
    });
    // Skip localhost auto-validation if retry is explicitly enabled (allows testing retry mechanism)
    // Gate behind exempt_localhost config flag (#124) so operators can enforce strict
    // RFC 9000 §8.1 amplification limits on loopback for conformance testing.
    if (conn.role == .Server and !conn.address_validated and is_localhost and !ctx.cfg.enable_retry and ctx.cfg.exempt_localhost) {
        logger.debugPrint("[LOCALHOST] Auto-validating localhost address - bypassing amplification limits\n", .{});
        conn.address_validated = true;
        conn.releaseUnvalidatedSlot();
        conn.bytes_rx_unvalidated = 0;
        conn.bytes_tx_unvalidated = 0;
    }

    // If address still not validated, consider issuing Retry (RFC 9000 §8.1.1)
    if (conn.role == .Server and !conn.address_validated and retry_token == null and ctx.cfg.enable_retry) {
        const retry_tok = issueRetryToken(ctx, &peer, conn.our_scid.bytes[0..conn.our_scid.len], header.dcid) catch return;
        defer ctx.allocator.free(retry_tok);

        // Encode and send Retry packet
        const retry_bytes = packet.encodeRetry(
            ctx.allocator.*,
            version,
            header.scid, // Retry DCID = client's SCID
            conn.our_scid.bytes[0..conn.our_scid.len], // Retry SCID = server's SCID
            header.dcid, // ODCID for integrity tag
            retry_tok,
        ) catch return;
        defer ctx.allocator.free(retry_bytes);

        // Mark Retry usage and refresh server transport parameters so the
        // eventual handshake includes retry_source_connection_id (RFC 9000 §7.4.1).
        conn.retry_sent = true;
        handshake_integration.setupServerTransportParams(conn, ctx.cfg, ctx.allocator.*) catch |err| {
            logger.debugPrint("[INCOMING] setupServerTransportParams (retry) failed: {s}\n", .{@errorName(err)});
            // Non-fatal on retry path: connection continues with previous transport params.
        };
        if (conn.tls_context) |tls_ctx| {
            if (conn.local_transport_params_raw) |tp_bytes| {
                tls_ctx.setTransportParameters(tp_bytes) catch |tp_err| {
                    logger.debugPrint("[INCOMING] setTransportParameters failed: {s}\n", .{@errorName(tp_err)});
                };
            }
        }

        // Send Retry packet -- fire-and-forget: UDP send failures are
        // non-fatal; the client will retransmit its Initial.
        ctx.stateless_reply_sent = true;
        _ = ctx.send_fn(peer, retry_bytes) catch |err| {
            logger.debugPrint("[INCOMING] Retry send failed: {s}\n", .{@errorName(err)});
        };

        // Don't continue processing this Initial
        return;
    }

    // ==========================================================================
    // Phase 4b.5 Session 6: Key Derivation and Packet Decryption
    // ==========================================================================

    // Derive Initial keys for this connection
    const keys_result = if (opened) |o| o.keys else deriveInitialKeys(conn, header.dcid, version, retry_token != null);

    // Runs also when this packet turns out to be invalid: an earlier packet of
    // the datagram may have left its answer to this one. So it takes the
    // connection's version, not the one that this packet claims.
    defer if (!ctx.more_initials) answerInitials(ctx, peer, conn, conn.version);

    // Decrypt Initial packet
    // RFC 9000 §12.3: expected_pn is largest received in this packet number
    // space plus one (or zero when no packet was received yet).
    const largest_pn = if (conn.pn_initial.have_any) conn.pn_initial.max + 1 else 0;
    logger.debugPrint("[processInitial] Before decrypt: largest_pn_for_expansion={}\n", .{largest_pn});
    const decrypted = if (opened) |o| o.packet else decryptInitialPacket(
        ctx.allocator.*,
        bytes,
        header.offset,
        keys_result.rx_keys,
        largest_pn,
    ) catch |err| {
        // Decryption failed - return
        logger.debugPrint("[Server] Initial decrypt failed: {} (dcid len={})\n", .{ err, header.dcid.len });
        return;
    };
    defer if (opened == null) ctx.allocator.free(decrypted.payload);
    logger.debugPrint("[processInitial] After decrypt: expanded packet_number={}\n", .{decrypted.packet_number});

    // Set connection context for TLS Context callbacks (Phase 21.2)
    handshake_integration.setCurrentConnection(if (@TypeOf(conn) == **conn_mod.Connection) conn.* else conn);
    defer handshake_integration.clearCurrentConnection();

    if (retry_token) |t| if (claimRetryToken(ctx, t, now_ms)) {
        conn.address_validated = true;
        conn.releaseUnvalidatedSlot();
    } else if (ctx.cfg.enable_retry) {
        // Used before, and this server requires a valid one.
        return;
    };

    // Track bytes received from unvalidated address (anti-amplification)
    if (conn.role == .Server and !conn.address_validated) {
        const credit = if (ctx.datagram_credit) |left| left.* else bytes.len;
        if (ctx.datagram_credit) |left| left.* = 0;
        conn.addRxUnvalidated(credit);
    }

    // A packet that is dropped here was not processed: no frame takes effect,
    // and it is not acknowledged and not recorded (RFC 9000 §13.1).
    checkInitialFrames(conn, decrypted.payload) catch |err| {
        logger.debugPrint("processInitial: dropping a malformed packet: {}\n", .{err});
        return;
    };
    if (!adoptPeerCid(conn, header.scid, version)) return;
    // The packet is authentic, so its keys are the connection's.
    if (conn.initial_rx_keys == null) conn.initial_rx_keys = .{
        .key = keys_result.rx_keys.key,
        .iv = keys_result.rx_keys.iv,
        .hp = keys_result.rx_keys.hp,
    };
    if (conn.initial_tx_keys == null) conn.initial_tx_keys = .{
        .key = keys_result.tx_keys.key,
        .iv = keys_result.tx_keys.iv,
        .hp = keys_result.tx_keys.hp,
    };

    // Parse frames from decrypted payload
    var offset: usize = 0;
    var saw_crypto: bool = false;
    var saw_ack_eliciting: bool = false;
    const now_ns: u64 = @intCast(compat.nanoTimestamp());

    logger.debugPrint("[processInitial] Decrypted payload length: {} bytes\n", .{decrypted.payload.len});

    while (offset < decrypted.payload.len) {
        logger.debugPrint("[processInitial] Decoding frame at offset {}/{}\n", .{ offset, decrypted.payload.len });
        var fr = frame.decodeOne(decrypted.payload[offset..]) catch |err| {
            // checkInitialFrames has decoded the same bytes.
            logger.err("processInitial: frame at offset {} not decoded: {}", .{ offset, err });
            return;
        };
        // ACK ranges into this copy, not decodeOne's dead stack frame (SONNY-6673).
        fr.anchor();
        logger.debugPrint("[processInitial] Decoded frame type: {}\n", .{std.meta.activeTag(fr.f)});
        offset += fr.n;

        switch (fr.f) {
            .crypto => |cr| {
                // Process CRYPTO frame to advance TLS handshake
                logger.debugPrint("{s}: Received Initial CRYPTO frame with {} bytes at offset {} (expected {})\n", .{
                    if (conn.role == .Server) "Server" else "Client",
                    cr.data.len,
                    cr.offset,
                    conn.crypto_rx_off_initial,
                });
                const ack_needed = conn.handleInitialCrypto(
                    ctx.allocator,
                    cr.offset,
                    cr.data,
                ) catch |err| {
                    if (conn.handshake_failed) {
                        // TLS is gone, so nothing can complete this handshake.
                        failInitial(ctx, conn, peer, err);
                        return;
                    }
                    // TLS has not seen it. Anyone who saw the first Initial can
                    // forge this packet (RFC 9001 §5.2), so it must not end the
                    // connection: go no further, and do not acknowledge it.
                    // Frames in front of this one keep their effect; each of
                    // them could have come alone.
                    logger.debugPrint("processInitial: handleInitialCrypto error, dropping the packet: {}\n", .{err});
                    conn.last_handshake_error = err;
                    return;
                };

                if (ack_needed) {
                    saw_crypto = true;
                    saw_ack_eliciting = true;

                    // Check if app keys are now ready (handshake complete)
                    if (conn.app_rx_keys != null and conn.app_tx_keys != null) {
                        logger.debugPrint("processInitial: App keys ready - handshake complete\n", .{});
                        // Endpoint will handle closeStaleConnectionsForPeer via callback
                    }
                }
            },
            .ack => |a| {
                // Process ACK frame for PTO cancellation
                conn.onAckReceivedSpace(.Initial, a.largest, a.first_range, a.ranges, a.ecn) catch |err| {
                    // checkInitialFrames has accepted this ACK.
                    logger.err("processInitial: ACK refused: {}", .{err});
                    return;
                };

                // Cancel Initial PTO timer
                conn.pto_initial_count = 0;
                // Note: Actual timer cancellation requires endpoint access - handled by caller
            },
            .padding => {},
            .ping => {
                // PING frames are ack-eliciting
                saw_ack_eliciting = true;
            },
            .connection_close => |close| if (conn.role == .Client and conn.hs_rx_keys == null) {
                // The server refused our ClientHello and has no other keys to
                // say so (RFC 9000 §10.2.3). Once there are Handshake keys, it
                // uses those, and this packet may be forged. A server ignores
                // it: a client that refused ServerHello has no other keys
                // either, but the handshake limit ends such a connection.
                closeOnInitial(conn, close.error_code);
                return;
            },
            else => unreachable, // refused by checkInitialFrames
        }
    }

    // Update packet number tracking (RFC 9000 §13.2), only now: a packet
    // dropped above must not be acknowledged.
    // MUST use trackRecvPnInitial() to properly update the bitmap window
    logger.debugPrint("[processInitial] Tracking received packet number: {}\n", .{decrypted.packet_number});
    conn.trackRecvPnInitial(decrypted.packet_number);
    logger.debugPrint("[processInitial] After tracking - pn_initial.max={}, have_any={}\n", .{
        conn.pn_initial.max,
        conn.pn_initial.have_any,
    });

    // Record ack-eliciting reception for ACK generation
    if (saw_ack_eliciting) {
        conn.recordAckElicitingRx(.Initial, now_ns);
    }

    // Also for a packet without CRYPTO, such as a probe (RFC 9000 §13.2.1).
    if (saw_ack_eliciting) conn.initial_ack_owed = true;
    // Try after each CRYPTO frame in case ClientHello is fragmented
    if (conn.role == .Server and saw_crypto) conn.initial_flight_owed = true;
}

/// Answer the Initial packets of a datagram: once, however many there are, so
/// that a datagram of small packets does not draw one datagram for each.
fn answerInitials(ctx: *RxContext, peer: conn_mod.SockAddr, conn: *conn_mod.Connection, version: u32) void {
    if (conn.closed) return;
    // Acknowledge the client's Initial before sending the ServerHello
    // flight. The client drops its Initial keys once that flight gives
    // it Handshake keys, so an ACK sent after the flight arrived too late
    // to be read, and the client confirmed the handshake without an RTT
    // sample: its first application PTO then used the 333 ms initial RTT,
    // about 1 s (RFC 9002 §5.1, §6.2.2; RFC 9000 §13.2.1 asks for the
    // acknowledgement to be sent promptly). SONNY-6522, NEWGAP-11.
    const asked = conn.initial_ack_owed;
    sendOwedInitialAck(ctx, peer, conn, version);
    if (conn.role != .Server) return;

    var hs_ctx = handshake_integration.HandshakeContext{
        .conn = conn,
        .peer = peer,
        .allocator = ctx.allocator,
        .send_fn = ctx.send_fn,
        .cfg = ctx.cfg,
    };
    // A client that still asks in Initial packets, and has not acknowledged
    // ServerHello, probably lost it. It cannot read the rest of the flight
    // without it, so ServerHello gets the new credit first (RFC 9002 §6.2.3).
    if (asked and conn.amplification_blocked.load(.acquire) and !conn.handshakeProbeBlocked()) conn.repeatServerHello();
    if (conn.initial_flight_owed) {
        conn.initial_flight_owed = false;
        conn.amplification_blocked.store(false, .release);
        handshake_integration.flushServerFlight(&hs_ctx);
    } else if (!conn.handshakeProbeBlocked()) {
        handshake_integration.resumeBlockedFlight(&hs_ctx);
    }
    // A failed send is tried again by the poll loop.
    if (conn.pending_hs_send.load(.acquire)) {
        if (ctx.mark_pending_hs_send_fn) |mark_pending| mark_pending(conn);
    }
    // A waiting ServerHello owns the next packet number, so the ACK could not
    // go out before it.
    sendOwedInitialAck(ctx, peer, conn, version);
}

/// Send the ACK that is owed, if any. It stays owed while the limit blocks it.
fn sendOwedInitialAck(ctx: *RxContext, peer: conn_mod.SockAddr, conn: *conn_mod.Connection, version: u32) void {
    if (!conn.initial_ack_owed or conn.pending_initial_packet != null or !conn.canSendUnderAmplification()) return;
    conn.initial_ack_owed = false;
    sendInitialAck(ctx, peer, conn, version);
}

fn failInitial(ctx: *RxContext, conn: *conn_mod.Connection, peer: conn_mod.SockAddr, err: anyerror) void {
    logger.debugPrint("processInitial: the handshake failed: {}\n", .{err});
    var hs_ctx = handshake_integration.HandshakeContext{
        .conn = conn,
        .peer = peer,
        .allocator = ctx.allocator,
        .send_fn = ctx.send_fn,
        .cfg = ctx.cfg,
    };
    handshake_integration.failInitial(&hs_ctx, err, incoming_b.cryptoErrorCode(conn.role, err));
}

/// Acknowledge the peer's Initial packets in a standalone Initial packet.
fn sendInitialAck(ctx: *RxContext, peer: conn_mod.SockAddr, conn: anytype, version: u32) void {
    if (conn.initial_tx_keys) |tx_keys| {
        // Build ACK frame
        var frames_buf: [4096]u8 = undefined;
        var frames_stream = @import("compat").fixedBufWriter(&frames_buf);
        const w = frames_stream.writer();

        const ack_desc = conn.buildAckInitial();
        logger.debugPrint("[processInitial] Building ACK: largest={}, first_range={}, ranges_len={}\n", .{
            ack_desc.largest,
            ack_desc.first_range,
            ack_desc.ranges.len,
        });
        logger.debugPrint("[processInitial] pn_initial: max={}, have_any={}\n", .{
            conn.pn_initial.max,
            conn.pn_initial.have_any,
        });
        const ack_frame = frame.Frame{ .ack = .{
            .largest = ack_desc.largest,
            .ack_delay = 0,
            .first_range = ack_desc.first_range,
            .ranges = ack_desc.ranges,
        } };
        _ = ack_frame.write(w) catch 0;
        const frames_data = frames_stream.getWritten();

        // Debug: Print ACK frame bytes
        logger.debugPrint("[processInitial] ACK frame bytes ({} bytes): ", .{frames_data.len});
        for (frames_data) |b| {
            logger.debugPrint("{X:0>2} ", .{b});
        }
        logger.debugPrint("\n", .{});

        // Use peer's SCID as DCID
        const initial_dcid = conn.peer_initial_scid.bytes[0..conn.peer_initial_scid.len];

        // RFC 9000 §14.1: client Initial datagrams MUST be at least 1200 bytes.
        // RFC 9000 §8.1.2: client must echo Retry token on subsequent Initial packets.
        const token = if (conn.role == .Client) conn.initial_token.items else &[_]u8{};
        var ack_payload: std.ArrayList(u8) = .empty;
        defer ack_payload.deinit(ctx.allocator.*);
        ack_payload.appendSlice(ctx.allocator.*, frames_data) catch |err| {
            logger.debugPrint("[INCOMING] ACK payload append failed: {s}\n", .{@errorName(err)});
            return;
        };

        var pkt = packet.encodeInitialProtected(
            ctx.allocator.*,
            version,
            initial_dcid,
            conn.our_scid.bytes[0..conn.our_scid.len],
            token,
            @as(u32, @truncate(conn.pn_initial_tx)),
            2,
            ack_payload.items,
            tx_keys,
        ) catch null;

        if (pkt) |bytes_out_initial| {
            var bytes_out = bytes_out_initial;
            if (conn.role == .Client and bytes_out.len < 1200) {
                // Padding makes the Length field two bytes long. It has one
                // byte while the number, frames and tag have less than 64.
                const length_growth: usize = if (2 + ack_payload.items.len + 16 < 64) 1 else 0;
                const pad_needed = 1200 -| (bytes_out.len + length_growth);
                ctx.allocator.free(bytes_out);
                ack_payload.appendNTimes(ctx.allocator.*, @intFromEnum(frame.FrameType.PADDING), pad_needed) catch |err| {
                    logger.debugPrint("[INCOMING] PADDING append failed: {s}\n", .{@errorName(err)});
                    return;
                };
                pkt = packet.encodeInitialProtected(
                    ctx.allocator.*,
                    version,
                    initial_dcid,
                    conn.our_scid.bytes[0..conn.our_scid.len],
                    token,
                    @as(u32, @truncate(conn.pn_initial_tx)),
                    2,
                    ack_payload.items,
                    tx_keys,
                ) catch null;
                if (pkt) |retry_out| {
                    bytes_out = retry_out;
                } else {
                    return;
                }
            }
            defer ctx.allocator.free(bytes_out);
            // Fire-and-forget: UDP send may fail transiently; loss recovery retransmits.
            _ = conn.sendDirect(ctx.send_fn, peer, bytes_out) catch |err| {
                if (err == error.AmplificationLimited) {
                    conn.initial_ack_owed = true;
                    return;
                }
                logger.debugPrint("[INCOMING] ACK send failed: {s}\n", .{@errorName(err)});
            };
            conn.onPacketSent(.Initial, conn.pn_initial_tx, bytes_out.len, false);
            conn.pn_initial_tx +%= 1;
        }
    }
}
// =============================================================================
// Phase 4b.5 Session 8: RX Handshake Packet Processing
// =============================================================================

/// Process Handshake packet (RFC 9000 §17.2.2, RFC 9001 §5.2).
/// Extracted from endpoint.zig lines 2900-3296 (Phase 4b.5 Session 8).
///
/// RFC 9001 §5.2: "Handshake packets are used to carry cryptographic handshake
/// messages and acknowledgments for handshake packets. They are encrypted using
/// the Handshake packet protection keys."
///
/// This function:
/// 1. Looks up existing connection by peer + DCID
/// 2. Decrypts using Handshake keys (hs_rx_keys)
/// 3. Processes CRYPTO frames to advance TLS state machine
/// 4. Processes ACK frames to cancel PTO timers
/// 5. Validates client address (server-side only)
/// 6. Sends CRYPTO and ACK responses
///
/// Parameters:
/// - ctx: RxContext with endpoint state, allocator, send_fn
/// - peer: Peer socket address
/// - bytes: Raw UDP datagram bytes
/// - version: QUIC version
/// - ecn_bits: Optional ECN bits from IP header
/// - send_fn: Function to send UDP datagrams
///
/// RFC 9000 §8.1: "Successfully processing any message encrypted with Handshake
/// keys confirms that the peer successfully processed an Initial packet."
pub const processHandshake = incoming_b.processHandshake;
pub const processHandshakeResolved = incoming_b.processHandshakeResolved;
pub const HandshakeHeader = incoming_b.HandshakeHeader;
pub const parseHandshakeHeader = incoming_b.parseHandshakeHeader;
const decryptHandshakePacket = incoming_b.decryptHandshakePacket;
pub const ShortDecryptResult = incoming_b.ShortDecryptResult;
pub const decryptShortHeaderWithKeyRotation = incoming_b.decryptShortHeaderWithKeyRotation;
pub const promoteToNextKeys = incoming_b.promoteToNextKeys;
pub const discardPrevRxKeys = incoming_b.discardPrevRxKeys;
pub const FrameProcessResult = incoming_b2.FrameProcessResult;
pub const processFrames = incoming_b2.processFrames;
pub const AckContext = incoming_b2.AckContext;
pub const generateAndSendAck = incoming_b2.generateAndSendAck;

pub const processShortHeader = incoming_c.processShortHeader;
pub const processShortHeaderResolved = incoming_c.processShortHeaderResolved;
pub const session_3_complete = incoming_c.session_3_complete;
pub const session_3_version = incoming_c.session_3_version;
pub const InitialHeaderInfo = incoming_c.InitialHeaderInfo;
pub const parseCompleteInitialHeader = incoming_c.parseCompleteInitialHeader;
pub const session_5_initial_header_parsing = incoming_c.session_5_initial_header_parsing;
pub const processInitialSkeleton = incoming_c.processInitialSkeleton;
pub const session_5_process_initial_skeleton = incoming_c.session_5_process_initial_skeleton;
