// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! QUIC connection orchestration and socket helpers (thread-safe).
//!
//! GAP-0200: This module now supports concurrent access from multiple threads.
//! Each Connection has a mutex (mu) protecting its internal state. The endpoint
//! should hold the endpoint mutex when looking up connections, then acquire the
//! connection mutex for operations on that connection.
//!
//! This module owns the end-to-end connection state machine defined by RFC 9000
//! (§§2–7), integrates TLS 1.3 per RFC 9001 §4, and drives loss detection per
//! RFC 9002 §5. Inline comments call out the specific sections where behaviour
//! matches normative spec requirements (e.g., packet number handling, ACK logic).
// QUIC connection handle and socket address utils
const std = @import("std");
const posix = std.posix;
const tls13 = @import("quic_tls13");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const recovery = @import("quic_recovery");
const ks = @import("quic_tls");
// Observability seam (otel). When `-Dwith_otel=false` the seam's `Span`
// is a zero-sized empty struct, so the `obs_span` Connection field
// below is comptime-elided from the layout. See src/observability.zig.
const observability = @import("observability");
// Import transport parameters module (registered as quic_transport_params in build.zig)
const tparams = @import("quic_transport_params");
const logger = @import("quic_logger");
const byteorder = @import("byteorder");
const reset_token = @import("connection/reset_token.zig");
const anti_replay = @import("anti_replay.zig");
const pmtud_mod = @import("connection/pmtud.zig");
pub const idle_mod = @import("connection/idle.zig");
const CryptoBuffer = @import("connection/crypto_buffer.zig").CryptoBuffer;
pub const handshake_order = @import("endpoint/handshake_order.zig");

pub const AckRange = frame.AckRange;
pub const AckError = @import("connection/methods_b.zig").AckError;
pub const ackErrorCloseCode = @import("connection/methods_b.zig").ackErrorCloseCode;
pub const PmtudState = pmtud_mod.PmtudState;
pub const LocalCidIndex = @import("connection/local_cid_index.zig").LocalCidIndex(Connection);

/// PATH_CHALLENGE frames for one path: one per PTO within the time limit of
/// three PTOs (RFC 9000 §8.2.4).
pub const max_path_challenges = 3;

/// An address of the peer, and the hash of the connection ID in the map entry
/// that a change to it added.
pub const PeerPath = struct { peer: SockAddr, dcid_hash: ?u64 };

pub const ResetTokenEntry = struct {
    sequence: u64,
    token: [16]u8,
};

// Connection ID (RFC-9000):  An identifier that is used to identify a QUIC
//     connection at an endpoint.  Each endpoint selects one or more
//     connection IDs for its peer to include in packets sent towards the
//     endpoint.  This value is opaque to the peer.
//
// This is tracked in the code as a `cid` `dcid` and `scid`
// cid = Connection ID
// dcid = Destination Connection ID
// scid = Source Connection ID
//
// Stream (RFC-9000):  A unidirectional or bidirectional channel of ordered bytes
//     within a QUIC connection.  A QUIC connection can carry multiple
//     simultaneous streams.

/// Role of this endpoint for a connection.
pub const Role = enum { Client, Server };

/// Why a connection ended.
pub const CloseReason = enum(u8) {
    /// The peer sent CONNECTION_CLOSE or a stateless reset.
    closed_by_peer,
    /// The application closed it, or this endpoint did because of an error; an
    /// error in the handshake is in `Connection.last_handshake_error`.
    closed_locally,
    /// Nothing from the peer for the idle timeout (RFC 9000 §10.1).
    idle_timeout,
    /// The handshake took longer than `QuicConfig.handshake_timeout_ms`.
    handshake_timeout,
    /// Nothing from the peer for `QuicConfig.dead_conn_reap_ms`.
    peer_silent,
};

/// Portable socket address wrapper used by endpoint/connection.
pub const SockAddr = struct {
    storage: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage), // CRITICAL FIX: Zero-initialize to avoid undefined behavior
    len: u32 = 0,

    /// Initialize from a POSIX addrinfo entry.
    /// Initialize a SockAddr from a POSIX addrinfo entry (copies raw bytes).
    pub fn setFrom(ai: *const posix.addrinfo) SockAddr {
        var s: SockAddr = .{};
        const src = ai.addr.?.*;
        @memcpy(@as([*]u8, @ptrCast(&s.storage))[0..ai.addrlen], @as([*]const u8, @ptrCast(&src))[0..ai.addrlen]);
        s.len = @intCast(ai.addrlen);
        return s;
    }

    /// Return address family (AF.INET/AF.INET6).
    /// Return address family (AF.INET or AF.INET6).
    pub fn family(self: *const SockAddr) u16 {
        return self.storage.family;
    }

    /// Compare two socket addresses for byte-wise equality.
    /// Compare two SockAddr values for byte-wise equality.
    pub fn eq(a: *const SockAddr, b: *const SockAddr) bool {
        if (a.len != b.len) return false;
        if (a.storage.family != b.storage.family) return false;
        const pa = @as([*]const u8, @ptrCast(&a.storage))[0..a.len];
        const pb = @as([*]const u8, @ptrCast(&b.storage))[0..b.len];
        return std.mem.eql(u8, pa, pb);
    }

    /// Helper to build an IPv4 sockaddr for tests.
    /// Build an IPv4 SockAddr from octets and host-order port (test helper).
    pub fn ipv4(a: u8, b: u8, c: u8, d: u8, port_host: u16) SockAddr {
        var s: SockAddr = .{};
        // CRITICAL FIX: Zero-initialize the entire storage first to avoid garbage data
        s.storage = std.mem.zeroes(posix.sockaddr.storage);
        var sin: posix.sockaddr.in = .{
            .family = posix.AF.INET,
            .port = byteorder.toEndian(u16, .big, port_host),
            .addr = byteorder.toEndian(u32, .big, (@as(u32, a) << 24) | (@as(u32, b) << 16) | (@as(u32, c) << 8) | @as(u32, d)),
            .zero = .{0} ** 8,
        };
        s.len = @intCast(@sizeOf(posix.sockaddr.in));
        @memcpy(@as([*]u8, @ptrCast(&s.storage))[0..s.len], @as([*]const u8, @ptrCast(&sin))[0..s.len]);
        return s;
    }

    /// Extract IP address bytes for token validation (RFC 9000 §8.1).
    /// Returns a slice pointing to the IP address portion of the sockaddr structure.
    /// For IPv4: 4 bytes, For IPv6: 16 bytes.
    pub fn getIpBytes(self: *const SockAddr) []const u8 {
        const storage_bytes = @as([*]const u8, @ptrCast(&self.storage));
        if (self.family() == posix.AF.INET) {
            // IPv4: addr is at offset 4 (after family:u16 + port:u16)
            return storage_bytes[4..8];
        } else if (self.family() == posix.AF.INET6) {
            // IPv6: addr is at offset 8 (after family:u16 + port:u16 + flowinfo:u32)
            return storage_bytes[8..24];
        }
        return &[_]u8{};
    }

    /// The UDP port, or 0 when the address family has none.
    pub fn getPort(self: *const SockAddr) u16 {
        if (self.family() != posix.AF.INET and self.family() != posix.AF.INET6) return 0;
        // Both families have it at offset 2, after family:u16.
        return std.mem.readInt(u16, std.mem.asBytes(&self.storage)[2..4], .big);
    }
};

/// Fixed-size Connection ID used in tests/internals.
pub const Cid = struct {
    len: u8 = 0,
    bytes: [20]u8 = [_]u8{0} ** 20, // Initialize to zeros to avoid undefined behavior
};

/// Re-export AntiReplayCache so endpoint modules can reference it via quic_conn.
pub const AntiReplayCache = anti_replay.AntiReplayCache;

/// Sender callback used by Endpoint to provide paced sending.
pub const SendFn = *const fn (ctx: *anyopaque, c: *Connection, data: []const u8) anyerror!usize;

/// Optional application callback fired when endpoint polling delivers readable
/// STREAM data or FIN to a connection.  This lets embedders drive bounded,
/// ready-queue based stream schedulers instead of parking one thread per live
/// connection.
pub const RxReadyFn = *const fn (ctx: *anyopaque, c: *Connection) void;

/// Sliding ACK tracking window constrained to the most recent 256 packet
/// numbers. RFC 9000 §13.2 recommends maintaining acknowledgement state per
/// packet number space, while §19.3 defines how ACK ranges are encoded. This
/// helper maps received packet numbers into the limited ACK range encoding
/// window used by the connection object.
const PnWindow = struct {
    max: u64 = 0,
    have_any: bool = false,
    win: std.bit_set.IntegerBitSet(256) = std.bit_set.IntegerBitSet(256).initEmpty(),

    /// Whether `pn` was not received before. False when it is too old to tell
    /// (RFC 9000 §12.3).
    fn isNew(this: *const PnWindow, pn: u64) bool {
        if (!this.have_any or pn > this.max) return true;
        const span: u64 = 256;
        const base: u64 = if (this.max + 1 >= span) this.max + 1 - span else 0;
        return pn >= base and !this.win.isSet(@intCast(pn - base));
    }

    fn track(this: *PnWindow, pn: u64) void {
        const span: u64 = 256;
        const had_any = this.have_any;
        const prev_max = this.max;
        const prev_base: u64 = if (had_any and prev_max + 1 >= span) prev_max + 1 - span else 0;

        if (!had_any or pn > this.max) {
            this.max = pn;
            this.have_any = true;
        }

        const new_max = this.max;
        const new_base: u64 = if (this.have_any and new_max + 1 >= span) new_max + 1 - span else 0;

        if (!had_any) {
            this.win = std.bit_set.IntegerBitSet(256).initEmpty();
        } else if (new_base != prev_base) {
            var new_win = std.bit_set.IntegerBitSet(256).initEmpty();
            var idx: usize = 0;
            while (idx < span) : (idx += 1) {
                if (this.win.isSet(@intCast(idx))) {
                    const pn_val: u64 = prev_base + idx;
                    if (pn_val >= new_base) {
                        const shifted: u64 = pn_val - new_base;
                        if (shifted < span) {
                            new_win.set(@intCast(shifted));
                        }
                    }
                }
            }
            this.win = new_win;
        }

        if (pn < new_base) {
            // RFC 9000 §13.2 allows omitting acknowledgements that fall outside
            // the tracked ranges; we simply drop packet numbers that are older
            // than the sliding window permits.
            return;
        }

        const offset: u64 = pn - new_base;
        if (offset >= span) return;
        const idx: u8 = @intCast(offset);
        this.win.set(idx);
    }

    fn buildAckRanges(this: *const PnWindow, out_buf: []frame.AckRange) struct { first_range: u64, ranges_len: usize } {
        if (!this.have_any) return .{ .first_range = 0, .ranges_len = 0 };
        const largest: u64 = this.max;
        const span: u64 = 256;
        const base: u64 = if (largest + 1 >= span) largest + 1 - span else 0;
        const largest_idx: usize = @intCast(largest - base);
        // RFC 9000 §19.3: first_range encodes the number of contiguous packet
        // numbers (minus one) acknowledged up to Largest Acknowledged.
        var first_len: u64 = 0;
        var i_desc: i64 = @intCast(largest_idx);
        while (i_desc >= 0) : (i_desc -= 1) {
            if (this.win.isSet(@intCast(i_desc))) first_len += 1 else break;
        }
        const first_range: u64 = if (first_len == 0) 0 else (first_len - 1);
        var out_len: usize = 0;
        var pos: i64 = i_desc;
        while (pos >= 0 and out_len < out_buf.len) {
            var zeros: u64 = 0;
            while (pos >= 0 and !this.win.isSet(@intCast(pos))) : (pos -= 1) zeros += 1;
            if (pos < 0) break;
            var ones: u64 = 0;
            while (pos >= 0 and this.win.isSet(@intCast(pos))) : (pos -= 1) ones += 1;
            // RFC 9000 §19.3: gap encodes the number of missing packet numbers
            // between ACK ranges minus one, and len encodes the size of the
            // following contiguous ACK range minus one.
            const gap_val: u64 = if (zeros == 0) 0 else (zeros - 1);
            const len_val: u64 = if (ones == 0) 0 else (ones - 1);
            out_buf[out_len] = .{ .gap = gap_val, .len = len_val };
            out_len += 1;
        }
        return .{ .first_range = first_range, .ranges_len = out_len };
    }
};

fn expandTruncatedPn(trunc_val: u64, pn_len: u3, expected: u64) u64 {
    // RFC 9000 §12.3. Avoid under/overflow for edge cases.
    const nbits: u6 = @as(u6, pn_len) * 8;
    const pn_win: u64 = @as(u64, 1) << nbits;
    const pn_hwin: u64 = pn_win / 2;
    const pn_mask: u64 = pn_win - 1;
    var candidate: u64 = (expected & ~pn_mask) | trunc_val;

    // If no history, return truncation as-is (expected == 0), matching first-packet semantics.
    if (expected == 0) return trunc_val;

    // Compare using thresholds to avoid overflow in candidate + pn_hwin and expected + pn_hwin
    var threshold_low: u64 = 0;
    const em1: u64 = expected - 1; // safe because expected > 0 here
    if (em1 >= pn_hwin) {
        threshold_low = em1 - pn_hwin;
    } else {
        threshold_low = 0;
    }

    if (candidate <= threshold_low) {
        candidate += pn_win;
    } else {
        const max_u64: u64 = std.math.maxInt(u64);
        const threshold_high: u64 = if (expected > max_u64 - pn_hwin) max_u64 else expected + pn_hwin;
        if (candidate > threshold_high) {
            candidate -= pn_win;
        }
    }
    return candidate;
}

const AckDesc = struct { largest: u64, first_range: u64, ranges: []const frame.AckRange };

// Reassembly support – canonical definitions live in connection/stream.zig
const stream_mod = @import("connection/stream.zig");
const ctrl_retx_mod = @import("connection/ctrl_retx.zig");
const recv_credit_mod = @import("connection/recv_credit.zig");
const stream_end_mod = @import("connection/stream_end.zig");
const segment_limit_mod = @import("connection/segment_limit.zig");
pub const crypto_retx = @import("connection/crypto_retx.zig");
const stream_retire = @import("connection/stream_retire.zig");
const stream_discard = @import("connection/stream_discard.zig");
pub const max_remembered_ends = stream_retire.max_remembered_ends;
pub const StreamRead = @import("connection/stream.zig").StreamRead;
/// The size of a full handshake datagram, see crypto_retx.zig.
pub const handshake_datagram_size = crypto_retx.datagram_size;
pub const max_retry_token = crypto_retx.max_retry_token;
pub const retx_diag = @import("connection/retx_diag.zig");
const Segment = stream_mod.Segment;
pub const StreamRx = stream_mod.StreamRx;
pub const StreamReceiveState = stream_mod.ReceiveState;

// Per-space ECN counters for ACK_ECN emission
const EcnCounter = struct {
    ect0: u64 = 0,
    ect1: u64 = 0,
    ce: u64 = 0,
    seen_any: bool = false,
};

/// Compile-time toggle for verbose connection-level tracing. Set to `true`
/// and rebuild (`zig build`) to emit detailed debug prints via `logger.debugPrint`
/// for packet processing, flow control, and state transitions. Requires
/// recompilation; has no effect at runtime.
const trace_enabled = false;
inline fn trace(comptime fmt: []const u8, args: anytype) void {
    if (trace_enabled) logger.debugPrint(fmt, args);
}

// Per-stream transmit bookkeeping – canonical definition in connection/stream.zig
pub const StreamTx = stream_mod.StreamTx;
pub const StreamSendState = stream_mod.SendState;

pub const StreamTxPacket = struct {
    stream_id: u64,
    offset: u64,
    fin: bool,
    data: []u8,
    retransmit_count: u16 = 0,
};

const PacketBufferPool = struct {
    // #167 closure: per-connection pool size reduced from 16 → 8 slots.
    //
    // Memory model:
    //   Before: 16 × 4096 B = 64 KB per connection → 640 MB at 10K conns
    //   After:    8 × 4096 B = 32 KB per connection → 320 MB at 10K conns (2x reduction)
    //
    // Rationale: each checkout-release pair is wrapped in `defer`, so the
    // buffer is returned to the pool the moment the calling function returns.
    // Per-connection peak concurrent in-flight buffers is bounded by call
    // depth on a single Connection during handshake coalescing (Initial +
    // Handshake + retransmission backup); 8 slots gives 2× the typical
    // depth as headroom while still cutting per-conn footprint in half.
    //
    // If this turns out to be too tight in a future workload, the next
    // step is a shared slab (single global hashmap of slabs keyed by
    // worker thread, with atomic free-list per slab) so memory scales
    // with active sender count, not connection count. The interface
    // here is intentionally compatible with that migration: `checkout`
    // returns a slot and `release` returns it; nothing leaks the pool
    // identity to callers.
    const slot_count: usize = 8;
    const slot_size: usize = 4096;

    slots: [slot_count][slot_size]u8 = undefined,
    in_use: [slot_count]bool = [_]bool{false} ** slot_count,
    next_slot: usize = 0,

    pub fn checkout(self: *PacketBufferPool) error{PoolExhausted}![]u8 {
        var i: usize = 0;
        while (i < slot_count) : (i += 1) {
            const idx = (self.next_slot + i) % slot_count;
            if (!self.in_use[idx]) {
                self.in_use[idx] = true;
                self.next_slot = (idx + 1) % slot_count;
                return self.slots[idx][0..];
            }
        }
        return error.PoolExhausted;
    }

    pub fn release(self: *PacketBufferPool, buf: []u8) void {
        if (buf.len != slot_size) return;

        const base = @intFromPtr(&self.slots[0][0]);
        const end = base + slot_count * slot_size;
        const ptr = @intFromPtr(buf.ptr);
        if (ptr < base or ptr >= end) return;

        const offset = ptr - base;
        if (offset % slot_size != 0) return;

        const idx = offset / slot_size;
        self.in_use[idx] = false;
    }
};

test "PacketBufferPool release maps checked-out slot directly" {
    var pool: PacketBufferPool = .{};

    const first = try pool.checkout();
    const second = try pool.checkout();
    try std.testing.expect(pool.in_use[0]);
    try std.testing.expect(pool.in_use[1]);

    pool.release(first[1..]);
    try std.testing.expect(pool.in_use[0]);

    pool.release(first);
    try std.testing.expect(!pool.in_use[0]);
    try std.testing.expect(pool.in_use[1]);

    pool.release(second);
    try std.testing.expect(!pool.in_use[1]);
}

test "stateless reset tokens retire by sequence without ordered removal" {
    var allocator = std.testing.allocator;
    var c: Connection = undefined;
    c.init(&allocator, .Client, -1, SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();

    const tok0: [16]u8 = .{ 0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const tok1: [16]u8 = .{ 0xA1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const tok2: [16]u8 = .{ 0xA2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const tok3: [16]u8 = .{ 0xA3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    try c.onNewConnectionId(0, 0, &[_]u8{}, tok0);
    try c.onNewConnectionId(1, 0, &[_]u8{}, tok1);
    try c.onNewConnectionId(2, 0, &[_]u8{}, tok2);
    try c.onNewConnectionId(3, 2, &[_]u8{}, tok3);

    var pkt: [37]u8 = [_]u8{0x11} ** 37;
    pkt[0] = 0x40;

    @memcpy(pkt[pkt.len - 16 ..][0..16], &tok0);
    try std.testing.expect(!c.looksLikeStatelessReset(&pkt));
    @memcpy(pkt[pkt.len - 16 ..][0..16], &tok1);
    try std.testing.expect(!c.looksLikeStatelessReset(&pkt));
    @memcpy(pkt[pkt.len - 16 ..][0..16], &tok2);
    try std.testing.expect(c.looksLikeStatelessReset(&pkt));
    @memcpy(pkt[pkt.len - 16 ..][0..16], &tok3);
    try std.testing.expect(c.looksLikeStatelessReset(&pkt));
}

test "connection init resets default-backed runtime fields from allocator fill bytes" {
    var allocator = std.testing.allocator;
    var c: Connection = undefined;
    @memset(std.mem.asBytes(&c), 0xaa);

    c.init(&allocator, .Client, -1, SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();
    try std.testing.expectEqual(@as(u32, 0), c.rx_data_generation.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), c.endpoint_rx_refs.load(.acquire));
    try std.testing.expect(!c.endpoint_destroying.load(.acquire));
    {
        const state_ptr: *const u32 = @ptrCast(&c.endpoint_rx_serial_mu.state.raw);
        try std.testing.expectEqual(@as(u32, 0), @atomicLoad(u32, state_ptr, .monotonic));
    }
    try std.testing.expectEqual(@as(u64, 0), c.rtt_initial.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 0), c.rtt_handshake.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(u64, 0), c.rtt_app.smoothed_rtt_ns);
    try std.testing.expect(c.zero_rtt_keys == null);
    try std.testing.expect(!c.zero_rtt_enabled);
    try std.testing.expect(!c.handshake_done_seen);
    try std.testing.expect(!c.pending_hs_send.load(.acquire));
    try std.testing.expect(!c.packet_pool.in_use[0]);
}

test "connection endpoint rx lifetime guard rejects refs after destroy begins" {
    var allocator = std.testing.allocator;
    var c: Connection = undefined;
    c.init(&allocator, .Server, -1, SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer c.deinit();

    try std.testing.expect(c.acquireEndpointRxRef());
    try std.testing.expectEqual(@as(u32, 1), c.endpoint_rx_refs.load(.acquire));
    try std.testing.expect(c.acquireEndpointRxRef());
    try std.testing.expectEqual(@as(u32, 2), c.endpoint_rx_refs.load(.acquire));
    c.releaseEndpointRxRef();
    try std.testing.expectEqual(@as(u32, 1), c.endpoint_rx_refs.load(.acquire));
    c.releaseEndpointRxRef();
    try std.testing.expectEqual(@as(u32, 0), c.endpoint_rx_refs.load(.acquire));

    c.beginEndpointDestroy();
    try std.testing.expect(c.endpoint_destroying.load(.acquire));
    try std.testing.expect(!c.acquireEndpointRxRef());
    try std.testing.expectEqual(@as(u32, 0), c.endpoint_rx_refs.load(.acquire));
}

/// Connection state and helpers for QUIC handshake, recovery, and 1-RTT.
/// GAP-0200: Thread-safe - each connection has its own mutex for concurrent access.
pub const Connection = struct {
    // GAP-0200: Per-connection mutex for thread-safe access to connection state
    // This protects all mutable state in this connection: streams, keys, flow control, etc.
    // Lock ordering: endpoint.mu -> connection.mu (never reverse);
    // endpoint_rx_serial_mu -> tls_context_mu -> connection.mu: the step that
    // completes the handshake sends 1-RTT packets under connection.mu while
    // TLS holds tls_context_mu (SONNY-6654), so nothing that holds
    // connection.mu may wait for tls_context_mu or endpoint_rx_serial_mu
    // (the timers of the handshake only try the latter).
    mu: std.Io.Mutex = std.Io.Mutex.init,
    /// Endpoint threads waiting in `lockForEndpoint` (SONNY-6673).
    mu_endpoint_waiters: std.atomic.Value(u32) = .init(0),
    // CANARY: REQ=REQ-QUIC-HC-134; FEATURE="High-Concurrency Requests"; ASPECT=SentPacketLegacyMapLock; STATUS=TESTED; TEST=onPacketSent legacy sent maps tolerate concurrent PTO accounting; OWNER=transport; UPDATED=2026-05-28
    // Protects legacy sent_time/sent_sizes maps updated by onPacketSent from
    // endpoint poll workers and PTO retransmission paths.
    sent_history_mu: std.Io.Mutex = std.Io.Mutex.init,
    // CANARY: REQ=REQ-QUIC-HC-053; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PerConnectionShortHeaderRxSerialization; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    /// Serializes short-header packet processing for a single connection after
    /// the endpoint-global map lock has been released. This keeps legacy
    /// connection-local frame handlers single-threaded without letting one
    /// active connection hold Endpoint.mu and block unrelated peers.
    /// Release it with `unlockRxSerial`.
    endpoint_rx_serial_mu: std.Io.Mutex = std.Io.Mutex.init,
    /// The application closed the connection and the peer may not be able to
    /// read 1-RTT packets yet. Whoever holds `endpoint_rx_serial_mu` sends the
    /// CONNECTION_CLOSE (see `flushEarlyClose`).
    early_close_requested: std.atomic.Value(bool) = .init(false),
    // CANARY: REQ=REQ-QUIC-HC-137; FEATURE="High-Concurrency Handshake"; ASPECT=TlsContextSerialization; STATUS=TESTED; TEST=pending_hs_send_retry_waits_for_rx_serial_mutex; OWNER=transport; UPDATED=2026-05-28
    /// Serializes access to the vendor TLS Context. The TLS Context documents
    /// processCrypto/pollCrypto as single-threaded and its outbound CRYPTO
    /// queues are ArrayLists drained by ownership transfer, so QUIC must not
    /// let concurrent poll workers drive the same connection's TLS state.
    tls_context_mu: std.Io.Mutex = std.Io.Mutex.init,

    id: u64,
    role: Role,
    sock_fd: isize,
    peer: SockAddr,
    tls_inbox: std.ArrayList(u8),
    /// TLS 1.3 Context for QUIC handshake and encryption (vendor/ztls)
    /// Optional to allow tests that don't need TLS; production code should always initialize via client/server modules
    tls_context: ?*tls13.Context = null,
    allocator: *std.mem.Allocator,
    // Allowed ALPNs configured on endpoint
    allowed_alpns: []const []const u8 = &[_][]const u8{},
    /// Negotiated ALPN cached for outer layers (owned slice, may be null prior to EncryptedExtensions)
    negotiated_alpn: ?[]u8 = null,
    /// Server name (SNI) expected by the client for certificate validation (owned slice).
    server_name: ?[]u8 = null,
    /// Locally advertised QUIC transport parameters (encoded) cached for reuse.
    local_transport_params_raw: ?[]u8 = null,
    /// Peer-provided QUIC transport parameters (encoded) cached after validation.
    peer_transport_params_raw: ?[]u8 = null,
    /// The peer's leaf certificate (DER), set when the peer's Finished has
    /// proven it. Null in test mode, which verifies nothing. Written before
    /// peer_finished_verified, and unchanged after it: another thread reads it
    /// only after it saw that flag under `mu`.
    peer_leaf_cert: ?[]u8 = null,
    // Optional pacing flag (from endpoint cfg)
    enable_pacing: bool = false,
    // Exempt localhost from anti-amplification / address validation (from endpoint cfg, #124)
    exempt_localhost: bool = true,
    // Optional sender callback (set by Endpoint) for paced sending
    sender_ctx: ?*anyopaque = null,
    sender_fn: ?SendFn = null,
    // Optional PTO-dirty notification (set by Endpoint, #182 closure). Invoked
    // by `markPtoDirty()` so the endpoint can maintain an O(dirty) iteration
    // set instead of scanning every active connection per poll cycle.
    pto_dirty_notify_ctx: ?*anyopaque = null,
    pto_dirty_notify_fn: ?*const fn (ctx: *anyopaque, conn: *Connection) void = null,
    // Optional RX-ready notification for embedders that multiplex many
    // application streams over a bounded worker set.
    rx_ready_notify_ctx: ?*anyopaque = null,
    rx_ready_notify_fn: ?RxReadyFn = null,
    // Optional close notification (set by Endpoint). Invoked when the
    // connection transitions to closed so the endpoint can prune only closed
    // connections instead of scanning every active connection per poll.
    close_notify_ctx: ?*anyopaque = null,
    close_notify_fn: ?*const fn (ctx: *anyopaque, conn: *Connection) void = null,
    // Derived handshake traffic secrets (once both hellos present)
    hs_client: ?ks.Secret = null,
    hs_server: ?ks.Secret = null,
    // Cached QUIC Handshake keys for RX/TX once derived
    hs_rx_keys: ?packet.InitialKeys = null,
    hs_tx_keys: ?packet.InitialKeys = null,
    // 1-RTT application keys. The send keys, their secret and key phase change
    // under `mu`, and senders look at them only after peer_finished_verified.
    app_rx_keys: ?packet.AeadKeys = null,
    app_tx_keys: ?packet.AeadKeys = null,
    // Track current TLS application traffic secrets for RX/TX to support Key Update
    app_rx_secret: ?ks.Secret = null,
    app_tx_secret: ?ks.Secret = null,
    // Optional NSS-style keylog state (used by interop test harnesses via SSLKEYLOGFILE).
    keylog_handshake_logged: bool = false,
    keylog_app_logged: bool = false,
    keylog_client_traffic_epoch: u32 = 0,
    keylog_server_traffic_epoch: u32 = 0,
    // PHASE 57 Part 5: Pre-derived NEXT generation keys (RFC 9001 §6)
    // These are derived when CURRENT keys are installed and updated when keys are promoted
    // This avoids per-packet derivation and maintains the one-generation-ahead invariant
    app_rx_next_secret: ?ks.Secret = null,
    app_rx_next_keys: ?packet.AeadKeys = null,
    // Short header key phase tracking (false = phase 0, true = phase 1)
    rx_key_phase: bool = false,
    tx_key_phase: bool = false,
    // RX dual-phase support during transition
    rx_prev_keys: ?packet.AeadKeys = null,
    /// Monotonic time (ns) after which rx_prev_keys are discarded: three PTOs
    /// after the first packet opened with the current keys (RFC 9001 §6.5).
    rx_prev_discard_ns: u64 = 0,
    // TX update in-progress bookkeeping
    tx_prev_keys: ?packet.AeadKeys = null,
    tx_update_in_progress: bool = false,
    tx_update_start_pn: u64 = 0,
    // Key generations (RFC 9001 §6): how many times the send keys and the
    // receive keys have been updated since the 1-RTT keys were installed.
    // The key phase bit is the low bit of each; the counts keep a response
    // to a peer's update (syncTxKeysAfterRxUpdate) from updating the send
    // keys when they are already ahead.
    tx_key_gen: u64 = 0,
    rx_key_gen: u64 = 0,
    /// Packet number of the first packet decrypted with the current receive
    /// keys (0 before any key update). A packet with the other key phase
    /// and a smaller packet number was protected with the previous keys,
    /// otherwise with the next keys (RFC 9001 §6.3, §6.5).
    rx_key_gen_start_pn: u64 = 0,
    /// Whether an acknowledgment went out since the current receive keys were
    /// installed. Until then the peer may not update again (RFC 9001 §6.2).
    rx_key_gen_acked: bool = false,
    tx_sent_packets_since_key: u64 = 0,
    // Disable automatic key update (replaces QUIC_DISABLE_AUTO_KEY_UPDATE env var)
    disable_auto_key_update: bool = false,
    /// Coalesce sustained *_BLOCKED noise: remember last advertised limits we signaled
    last_stream_data_blocked_limit: u64 = 0,
    last_data_blocked_limit: u64 = 0,
    last_stream_data_blocked_at_ns: i128 = 0,
    last_data_blocked_at_ns: i128 = 0,
    /// Pace MAX_* emission: remember last maxima we sent
    last_sent_max_stream_data: u64 = 0,
    last_sent_max_data: u64 = 0,
    tx_sent_bytes_since_key: u64 = 0,
    // Lifecycle flags
    handshake_done_sent: bool = false,
    handshake_done_seen: bool = false,
    /// Server: packet number of the latest 1-RTT packet that carried
    /// HANDSHAKE_DONE, until an ACK covers it. RFC 9000 §13.3: "The
    /// HANDSHAKE_DONE frame MUST be retransmitted until it is acknowledged."
    handshake_done_pn: ?u64 = null,
    /// Last non-retryable handshake/path setup error observed by connection processing.
    last_handshake_error: ?anyerror = null,
    /// Installing packet protection keys from a TLS secret failed. TLS has
    /// consumed the message by then, so the handshake cannot continue.
    key_install_error: ?anyerror = null,
    /// TLS, or what QUIC does with its results, has failed for good: the
    /// handshake cannot continue. Unlike `last_handshake_error`, not set for
    /// input that QUIC refuses before TLS sees it.
    handshake_failed: bool = false,
    /// Code of the CONNECTION_CLOSE with which the peer ended the handshake.
    peer_close_code: ?u64 = null,
    /// Deferred handshake output. A client sets it while its Finished waits in
    /// pending_hs_messages, a server while HANDSHAKE_DONE could not be sent.
    /// On the server, also set when `flushServerFlight` could not send the
    /// flight because the socket or an allocator was short of buffers. The
    /// endpoint poll loop then tries again on each poll, and sleeps for a few
    /// milliseconds at most meanwhile. So it is not set for a connection that
    /// waits for the peer.
    ///
    /// Written under endpoint_rx_serial_mu, and set by an expired HandshakeSend
    /// timer, which holds Connection.mu instead. An atomic is enough: the timer
    /// can only lose its `true` to a flush that runs at the same moment, and
    /// that flush sends the output or defers it again itself.
    pending_hs_send: std.atomic.Value(bool) = .init(false),
    /// A lasting socket error held back handshake output, which waits for its
    /// timer. See `deferHandshakeSend`.
    hs_send_deferred: std.atomic.Value(bool) = .init(false),
    /// How many of these timers expired since such output last went out.
    hs_send_timeouts: std.atomic.Value(u32) = .init(0),
    /// The timer for it runs. Guarded by Connection.mu.
    hs_send_timer_armed: bool = false,
    // Temporary demo flag: whether server auto-echo response on stream 0 was sent
    app_echo_sent: bool = false,
    /// Tracks when the TLS engine has verified the peer's Finished, enabling short-header traffic.
    /// Set under `mu` with a release store, after the 1-RTT keys and
    /// peer_leaf_cert. Another thread that sees it under `mu`, or with an
    /// acquire load, also sees what was written before it.
    peer_finished_verified: bool = false,
    server_hello_sent: bool = false,
    /// Track whether we've sent at least one Handshake packet (for key drop timing)
    handshake_packet_sent: bool = false,
    session_ticket_sent: bool = false,
    // 0-RTT state
    zero_rtt_keys: ?struct { key: [16]u8, iv: [12]u8, hp: [16]u8 } = null,
    zero_rtt_enabled: bool = false,
    zero_rtt_accepted: bool = false,
    // Server-side 0-RTT anti-replay cache (RFC 8446 §8, RFC 9001 §9.2).
    // Shared across connections on the same endpoint; set by the server
    // endpoint when zero_rtt_anti_replay is enabled in QuicConfig.
    // The cache is owned by the endpoint, not the connection.
    anti_replay_cache: ?*anti_replay.AntiReplayCache = null,
    // Session resumption
    session_ticket: ?[]const u8 = null,
    resumption_secret: ?[32]u8 = null,
    // Connection close state
    closed: bool = false,
    /// Set before `closed`, and only once: what follows a close is not its
    /// reason. See `closeReason`.
    close_reason: std.atomic.Value(u8) = .init(no_close_reason),
    /// Read by the endpoint's connection sweep: handshake deadline, idle
    /// timeout (RFC 9000 §10.1) and QuicConfig.dead_conn_reap_ms.
    idle: idle_mod.IdleTimer = .{},
    /// Once-per-connection latch: with dead_conn_reap_ms, a freshly
    /// established server connection closes older connections of the same
    /// peer address exactly once (a churned pod on a recycled IP).
    stale_swept: bool = false,
    /// The application holds a pointer (from accept or connect) and frees the
    /// connection with api.destroy. Otherwise the endpoint frees it.
    /// Protected by Endpoint.mu.
    app_owned: bool = false,
    /// In Endpoint.retired. Protected by Endpoint.mu.
    retired: bool = false,
    /// The endpoint's count of half-open connections, while this one is
    /// counted in it; see `releaseHalfOpenSlot`.
    half_open_slot: std.atomic.Value(?*std.atomic.Value(u32)) = .init(null),
    // Server-side: whether this connection has been enqueued for accept()
    accepted_enqueued: bool = false,
    /// The endpoint's count of connections with an unvalidated address, while
    /// this one is counted in it; see `releaseUnvalidatedSlot`.
    unvalidated_slot: std.atomic.Value(?*std.atomic.Value(u32)) = .init(null),
    /// The endpoint's count of open server connections, while this one is
    /// counted in it. A closed one is not: see `releaseOpenSlot`.
    open_slot: std.atomic.Value(?*std.atomic.Value(u32)) = .init(null),
    /// Set when the endpoint's route cache stored this connection, so that
    /// destroying one that it never stored need not search the cache.
    in_route_cache: std.atomic.Value(bool) = .init(false),
    // Guard flag to keep deinit idempotent across layered cleanup paths.
    deinit_called: bool = false,
    // Observability span tracking the connection lifetime. When
    // `-Dwith_otel=false` this is a zero-sized struct (no codegen
    // change). When otel is enabled, api.zig populates this on
    // `connect()` / `accept()` and api.zig / sendConnectionClose end
    // it. Telemetry is non-fatal — every emit is `catch {}`-discarded.
    obs_span: observability.Span = .{},
    // Tracks whether `obs_span` is an active span that still needs
    // ending. When `enabled = false` this field is `false` forever
    // (the optimizer drops the read/write of a never-true bool).
    obs_span_active: bool = false,

    // --- Missing transport/runtime state used by endpoint/tests ---
    // Packet number spaces: next PN to send in each space (RFC 9000 §12.3: MUST start at 0)
    pn_initial_tx: u64 = 0,
    initial_debug_alloc: ?[]u8 = null,
    pn_handshake_tx: u64 = 0,
    pn_app_tx: u64 = 0,
    // Version negotiation/bookkeeping
    version: u32 = 0,
    version_v2: bool = false,
    initial_version: u32 = 0,
    initial_keys_dropped: bool = false,
    // Cached Initial AEAD keys (derived once, reused for all Initial packets)
    initial_rx_keys: ?packet.InitialKeys = null,
    initial_tx_keys: ?packet.InitialKeys = null,
    // Connection IDs used during Initial/transport
    peer_initial_dcid: Cid = .{},
    // Original Destination Connection ID chosen by client (ODCID).
    // Used for Retry integrity validation/TP signaling (RFC 9001 §5.8, RFC 9000 §18.2).
    original_dcid: Cid = .{},
    peer_initial_scid: Cid = .{},
    /// True once peer_initial_scid has been latched from the peer's Initial.
    /// This is separate from len because zero-length SCIDs are valid.
    peer_initial_scid_set: bool = false,
    our_scid: Cid = .{},
    // Expected DCID length in incoming 1-RTT packets (learned from negotiation)
    // Initially matches our_scid.len, but may be updated based on successful decryption
    expected_rx_dcid_len: ?u8 = null,
    // Received PN tracking windows for ACK generation
    pn_initial: PnWindow = .{},
    pn_handshake: PnWindow = .{},
    pn_app: PnWindow = .{},
    // Recovery integration: RFC 9002 RTT/loss/CC/PTO
    rec: recovery.Recovery = undefined,
    // Legacy send-time/size tracking (kept for backward-compat; no longer used for loss)
    // Note: HashMaps need explicit init() before use - tracked via _init flags
    sent_time: std.AutoHashMap(u64, i128) = undefined,
    sent_time_init: bool = false,
    sent_sizes: std.AutoHashMap(u64, u16) = undefined,
    sent_sizes_init: bool = false,
    largest_acked: u64 = 0,
    // RTT estimators per space (deprecated by rec.rtt for App)
    rtt_initial: recovery.RttState = .{},
    rtt_handshake: recovery.RttState = .{},
    rtt_app: recovery.RttState = .{},
    // PTO state
    timer_granularity_ns: u64 = std.time.ns_per_ms,
    // The fields of the Initial and Handshake timers change under
    // endpoint_rx_serial_mu, as the keys and the credit that decide about them.
    pto_initial_active: bool = false,
    pto_handshake_active: bool = false,
    /// The timer expired while another thread held endpoint_rx_serial_mu.
    pto_initial_missed: std.atomic.Value(bool) = .init(false),
    pto_handshake_missed: std.atomic.Value(bool) = .init(false),
    /// The keys and the recovery state of both handshake spaces are gone for
    /// good: their timers need no further look, and no endpoint_rx_serial_mu.
    handshake_spaces_discarded: std.atomic.Value(bool) = .init(false),
    pto_app_active: bool = false,
    /// Dirty bit for event-driven PTO arming. Set by packet send/ACK/timer
    /// progress so the endpoint poll loop can skip clean connections.
    pto_dirty: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    pto_initial_id: u64 = 0,
    pto_handshake_id: u64 = 0,
    pto_app_id: u64 = 0,
    loss_timer_id: u64 = 0,
    loss_timer_deadline_ns: ?u64 = null,
    pto_initial_count: u32 = 0,
    pto_handshake_count: u32 = 0,
    pto_app_count: u32 = 0,
    // DATAGRAM inbox - use .empty for safe default (Zig 0.15 ArrayListUnmanaged)
    dgram_inbox: std.ArrayList([]u8) = .empty,
    // Streams RX map and simple stream-0 TX counters
    // Note: HashMaps need explicit init() before use - tracked via _init flags
    streams_rx: std.AutoHashMap(u64, StreamRx) = undefined,
    streams_rx_init: bool = false,
    stream_opened: bool = false,
    stream_send_off: u64 = 0,
    // Multi-stream TX state map (extended): track offset/flags per stream id
    stream_txs: std.AutoHashMap(u64, StreamTx) = undefined,
    stream_txs_init: bool = false,
    // STREAM frames tracked by packet number for loss-triggered retransmission.
    app_stream_retx: std.AutoHashMap(u64, StreamTxPacket) = undefined,
    app_stream_retx_init: bool = false,
    /// Packet numbers of `app_stream_retx` entries in ascending order,
    /// starting at `app_stream_retx_head` (SONNY-6434). Every tracked packet
    /// number appears exactly once; numbers whose entry has since been
    /// removed may linger until pruned. Lets ACK processing walk only the
    /// entries an ACK can affect instead of the whole map.
    app_stream_retx_order: std.ArrayList(u64) = .empty,
    app_stream_retx_head: usize = 0,
    /// Earlier packet numbers of re-sent STREAM data: old pn -> the pn it was
    /// re-sent as. An ACK for the original packet acknowledges the data
    /// even after it was re-keyed (SONNY-6478 follow-up).
    app_stream_retx_alias: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// Diagnostic counter (SONNY-6434): cumulative STREAM retransmission
    /// tracking entries examined while processing app-space ACK frames.
    /// Lets tests bound the per-ACK work of the retransmission path.
    ack_retx_entries_visited: u64 = 0,
    /// Diagnostic counter (SONNY-6478): cumulative packets sent to
    /// retransmit tracked STREAM data (ACK-driven loss recovery and PTO
    /// probes). Lets tests assert that delivered data is not resent.
    stream_retx_packets: u64 = 0,
    /// Opt-in diagnostic (off by default): counts retransmissions of STREAM
    /// data the peer had already acknowledged (connection/retx_diag.zig).
    retx_diag: retx_diag.Ledger = .{},
    // Queue of incoming peer-initiated streams waiting to be accepted
    incoming_stream_queue: std.ArrayList(u64) = .empty,
    // CANARY: REQ=REQ-QUIC-HC-037; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PerConnectionRxWake; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    /// Incremented whenever endpoint polling delivers STREAM data or FIN to
    /// this connection. Application readers can futex-wait on the generation
    /// after a WouldBlock instead of joining the endpoint-wide poll wake herd.
    rx_data_generation: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    // CANARY: REQ=REQ-QUIC-HC-087; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PerConnectionTxCreditWake; STATUS=TESTED; TEST=tx_credit_generation_advances_for_handshake_space_ack_credit; OWNER=transport; UPDATED=2026-05-28
    /// Incremented whenever ACK processing frees congestion credit in any
    /// packet-number space. High-fanout writers can futex-wait on this
    /// per-connection word after congestion-window zero returns instead of
    /// retrying on unrelated endpoint poll cycles.
    tx_credit_generation: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    // CANARY: REQ=REQ-QUIC-HC-051; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderRxLifetime; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    /// Number of endpoint poll workers that hold a lifetime pin while they
    /// process or wait to process a short-header datagram for this connection
    /// outside the endpoint-global mutex.
    endpoint_rx_refs: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// Set before endpoint destroy removes map entries and frees the
    /// connection. New short-header workers refuse to acquire a ref once set.
    endpoint_destroying: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    // Streams needing MAX_STREAM_DATA emission; avoids full-map scans on ACK assembly.
    pending_fc_streams: std.ArrayList(u64) = .empty,
    // QUIC-H3-004: Streams that became writable after MAX_STREAM_DATA, MAX_DATA or MAX_STREAMS
    // unblocked them, and those that still wait (connection/writable.zig).
    writable_streams: std.ArrayList(u64) = .empty,
    blocked_streams: std.ArrayList(u64) = .empty,
    // Track highest peer-initiated stream ID seen (for each type)
    highest_peer_bidi_stream: ?u64 = null,
    highest_peer_uni_stream: ?u64 = null,
    // Stream state flags (stream 0 in this slice)
    stream_send_state: StreamSendState = .Ready,
    stream_recv_state: StreamReceiveState = .Recv,
    stream_send_aborted: bool = false,
    stream_send_fin_sent: bool = false,
    stream_recv_aborted: bool = false,
    stream_recv_fin: bool = false,
    // Flow-control windows (connection and per-stream).
    // 2026-04-28: bumped from 2 MiB stream / 10 MiB conn to 16 MiB stream /
    // 256 MiB conn.  The previous 10 MiB connection-level window stalled
    // realistic batch-ingest workloads that send many KB-size statements
    // back-to-back: a 1000-statement chunk averaging ~10 KiB on the wire is
    // ~9.5 MiB and routinely tripped the 10 MiB ceiling, surfacing as
    // "driver: bad connection" or "transport read_length: NO_ERROR
    // (remote)" once the peer's MAX_DATA frame couldn't catch up to the
    // sender.  16 MiB / 256 MiB matches quic-go / quinn defaults and is
    // wire-compatible with all RFC 9000 clients.
    local_max_stream_data: u64 = 16 * 1024 * 1024,
    /// The peer's limit for stream 0. Until the peer's transport parameters
    /// are applied, also the provisional limit of every other stream.
    peer_max_stream_data: u64 = 16 * 1024 * 1024,
    /// The peer's initial limits by stream type; null until its transport
    /// parameters are applied (see initialPeerStreamLimit).
    peer_stream_limits: ?tparams.StreamDataLimits = null,
    /// The limit the peer has to keep to. It rises in steps, and each new
    /// value is sent (connection/recv_credit.zig).
    local_max_data: u64 = 256 * 1024 * 1024,
    /// QuicConfig.max_data: received bytes not consumed yet stay below it.
    conn_receive_window: u64 = 256 * 1024 * 1024,
    peer_max_data: u64 = 256 * 1024 * 1024,
    peer_max_streams_bidi: u64 = 4096,
    peer_max_streams_uni: u64 = 4096,
    opened_bidi: u64 = 0,
    local_max_streams_bidi: u64 = 1000,
    local_max_streams_uni: u64 = 1000,
    last_sent_max_streams_bidi: u64 = 0,
    last_sent_max_streams_uni: u64 = 0,
    opened_uni: u64 = 0,
    /// Stream retirement (SONNY-6478, see connection/stream_retire.zig).
    /// Per direction (bidi, uni): one past the highest peer-initiated stream
    /// number seen, and peer-initiated streams retired so far.
    peer_stream_next: [2]u64 = .{ 0, 0 },
    peer_streams_retired: [2]u64 = .{ 0, 0 },
    /// Peer-initiated stream ids opened implicitly (RFC 9000 §3.2) by a
    /// higher-numbered stream and not used yet.
    peer_stream_gaps: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// How the retired streams ended, for a reader that asks late.
    stream_ends: stream_retire.EndMemory = .{},
    /// Diagnostic counter: streams whose state has been released.
    streams_retired: u64 = 0,
    /// Control frames (MAX_*, RESET_STREAM) in flight by packet number, for
    /// retransmission when lost (SONNY-6486, connection/ctrl_retx.zig).
    ctrl_retx: std.AutoHashMapUnmanaged(u64, ctrl_retx_mod.Entry) = .empty,
    conn_send_off: u64 = 0,
    // RFC 9000 §4.1 connection-level receive flow control (QC-01): running sum
    // of the highest received offset across all streams. Enforced against
    // local_max_data so a peer cannot pin unbounded buffered data connection-wide.
    conn_recv_highest_total: u64 = 0,
    /// Bytes of conn_recv_highest_total that need no buffer any more: read by
    /// the application or discarded. MAX_DATA is this plus the window
    /// (connection/recv_credit.zig).
    conn_consumed_total: u64 = 0,
    /// Torn down streams on which the peer may still send.
    aborted_recv: std.AutoHashMapUnmanaged(u64, recv_credit_mod.AbortedRecv) = .empty,
    /// How many of them we opened.
    aborted_local: usize = 0,
    /// Out-of-order segments of all streams (connection/segment_limit.zig).
    buffered_segments: usize = 0,
    /// Packets dropped because they would have added too many.
    segment_refusals: u64 = 0,
    /// Ends of streams that the peer could not be told yet
    /// (connection/stream_end.zig).
    pending_stream_ends: std.ArrayList(stream_end_mod.StreamEnd) = .empty,
    /// When DATA_BLOCKED was last answered.
    data_blocked_answered_ns: i128 = 0,
    // Address validation / anti-amplification
    address_validated: bool = false,
    bytes_rx_unvalidated: u64 = 0,
    bytes_tx_unvalidated: u64 = 0,
    /// The anti-amplification limit held back a datagram. The next datagram
    /// from the client sends what is missing. Atomic: a sender may hold
    /// Connection.mu or endpoint_rx_serial_mu.
    amplification_blocked: std.atomic.Value(bool) = .init(false),
    /// Initial packets still to be answered, once per datagram: with an ACK,
    /// and on a server with its flight. endpoint_rx_serial_mu.
    initial_ack_owed: bool = false,
    initial_flight_owed: bool = false,
    // Retry token buffer - use .empty for safe default (Zig 0.15 ArrayListUnmanaged)
    initial_token: std.ArrayList(u8) = .empty,
    // Retry tracking (RFC 9000 §7.4.1 / RFC 9001 §5.8).
    retry_sent: bool = false,
    retry_received: bool = false,
    /// Client: a Version Negotiation packet has chosen the version.
    version_negotiated: bool = false,
    retry_packets_observed: u32 = 0,
    retry_apply_count: u32 = 0,
    retry_reject_integrity: u32 = 0,
    retry_reject_post_handshake: u32 = 0,
    retry_reject_duplicate: u32 = 0,
    /// Own destination connection ID, or another version.
    retry_reject_invalid: u32 = 0,
    // Simple path validation & tokens
    /// PATH_CHALLENGE validation state per RFC 9000 §9; true until a matching
    /// PATH_RESPONSE arrives for the outstanding challenge data.
    path_validation_pending: bool = false,
    /// True when this endpoint advertised disable_active_migration to the peer.
    disable_active_migration_advertised: bool = false,
    /// True when the peer advertised disable_active_migration to this endpoint.
    peer_disable_active_migration: bool = false,
    /// Last PATH_CHALLENGE payload issued (8 bytes, §19.17).
    path_challenge_data: [8]u8 = .{0} ** 8,
    /// All challenges sent for the current path. A response to any of them
    /// validates it (RFC 9000 §8.2.3); the first path_validation_attempts
    /// entries are in use.
    path_challenges: [max_path_challenges][8]u8 = .{.{0} ** 8} ** max_path_challenges,
    /// Number of PATH_CHALLENGE probes sent for the current validation attempt.
    path_validation_attempts: u8 = 0,
    /// Maximum PATH_CHALLENGE probes, at most max_path_challenges.
    path_validation_max_attempts: u8 = max_path_challenges,
    /// Absolute retry/failure deadline in nanoseconds for the outstanding challenge.
    path_validation_deadline_ns: u64 = 0,
    /// When validation of the current path fails, whatever was sent.
    path_validation_limit_ns: u64 = 0,
    /// The endpoint's timer for path_validation_deadline_ns, or 0.
    path_validation_timer_id: u64 = 0,
    /// True after retries are exhausted without a matching PATH_RESPONSE.
    path_validation_failed: bool = false,
    /// Hashes of the connection IDs in the map entries that the endpoint made
    /// together with the connection. The IDs themselves can change later.
    handshake_dcid_hashes: [2]?u64 = .{ null, null },
    /// Hash of the connection ID in the map entry that the last address
    /// change added for `peer`; null while `peer` is the first address.
    peer_dcid_hash: ?u64 = null,
    /// The address to return to while `peer` is not validated (RFC 9000
    /// §9.3.2). Written like `peer`: under endpoint_rx_serial_mu, Endpoint.mu
    /// and `mu`.
    last_validated_path: ?PeerPath = null,
    // Stateless reset tokens advertised by peer via NEW_CONNECTION_ID
    /// Peer-advertised stateless reset tokens (RFC 9000 §10.3, §19.15).
    reset_tokens: std.ArrayList(ResetTokenEntry) = .empty,
    // Congestion controller selection flag; Recovery.cc is authoritative.
    use_cubic: bool = false,

    // Temporary buffer for building ACK ranges
    ack_ranges_buf: [32]frame.AckRange = undefined,
    // Reusable packet assembly buffers for hot-path send operations.
    packet_pool: PacketBufferPool = .{},

    // --- ECN accounting (per packet number space) ---
    ecn_initial: EcnCounter = .{},
    ecn_handshake: EcnCounter = .{},
    ecn_app: EcnCounter = .{},
    // Pending ACK_ECN emission hint for Application space
    ecn_app_ack_pending: bool = false,

    // --- CRYPTO stream offsets (Initial and Handshake) ---
    crypto_tx_off_initial: u64 = 0,
    crypto_tx_off_handshake: u64 = 0,
    crypto_rx_off_initial: u64 = 0,
    crypto_rx_off_handshake: u64 = 0,
    crypto_rx_off_app: u64 = 0,
    crypto_retx_initial: ?[]u8 = null,
    crypto_retx_initial_off: u64 = 0,
    crypto_retx_handshake: ?[]u8 = null,
    crypto_retx_handshake_off: u64 = 0,
    /// Which bytes of these flights are in flight or acknowledged.
    crypto_recovery: crypto_retx.State = .{},

    // Client: Handshake-level TLS messages popped from TLS but not sent yet
    // (waiting for keys or send capacity). A server keeps its flight in
    // crypto_retx_initial and crypto_retx_handshake from the start.
    pending_hs_messages: ?[]u8 = null,
    /// How many bytes of `pending_hs_messages` have been sent.
    pending_hs_sent: usize = 0,

    // Pending Initial packet for coalescing with Handshake packet (RFC 9000 §12.2)
    pending_initial_packet: ?[]u8 = null,

    // CRYPTO frame reassembly buffers for out-of-order frames
    crypto_buffer_initial: CryptoBuffer = .{},
    crypto_buffer_handshake: CryptoBuffer = .{},
    crypto_buffer_app: CryptoBuffer = .{},
    /// Message order in each CRYPTO stream. Reset with the TLS context.
    crypto_order: handshake_order.Guards = .init(.client),

    // --- DPLPMTUD (RFC 9000 §14.2–§14.4) minimal state ---
    /// Current believed path MTU (UDP payload size), never below 1200. RFC 9000
    /// §14.1 mandates a minimum of 1200 bytes for Initials and recommends
    /// probing larger sizes via DPLPMTUD.
    /// PHASE 57 PART 17: Increased from 1200 to 1500 (Ethernet MTU) to fix slow flush rate
    path_mtu: u16 = 1500,
    /// Pending probe PN (Application space) awaiting ACK to validate path MTU
    /// per RFC 9000 §14.3.
    probe_pending_pn: ?u64 = null,
    /// Target size of the pending probe (UDP payload size).
    probe_pending_size: u16 = 0,
    /// DPLPMTUD phase and timer (RFC 9000 §14.4, RFC 8899).
    pmtud_state: PmtudState = .Disabled,
    pmtud_timer_active: bool = false,
    pmtud_timer_id: u64 = 0,

    // --- AEAD usage limits (RFC 9001 §6.6) ---
    /// 1-RTT packets encrypted with the current send keys; restarts with
    /// each key update (RFC 9001 §6.6 confidentiality limit).
    aead_tx_encrypted_count: u64 = 0,
    /// Received packets that failed authentication, across all keys; never
    /// restarts (RFC 9001 §6.6 integrity limit).
    aead_rx_invalid_count: u64 = 0,
    /// 1-RTT packet protection removals attempted (header protection removal
    /// plus AEAD open, one per key set tried), successful or not. A received
    /// packet needs exactly one (RFC 9001 §5.4, §6.3); more per packet is
    /// work an off-path sender can cause with undecryptable packets.
    rx_short_decrypt_attempts: std.atomic.Value(u64) = .init(0),
    /// Applied limits (derived from cipher suite and optionally overridden by config).
    aead_confidentiality_limit: u64 = aes_gcm_confidentiality_limit,
    aead_integrity_limit: u64 = aes_gcm_integrity_limit,

    // --- Negotiated transport parameters (peer provided) ---
    transport_params_applied: bool = false,
    ack_delay_exponent: u8 = 3, // RFC 9000 default when absent
    max_ack_delay_ms: u16 = 25, // RFC 9000 default (25 ms)
    /// Our own ACK Delay exponent and maximum ACK delay (RFC 9000 §18.2),
    /// advertised when not the defaults. `ack_delay_exponent` and
    /// `max_ack_delay_ms` above are the PEER's values (SONNY-6486: our ACK
    /// Delay used to be encoded with the peer's exponent).
    local_ack_delay_exponent: u8 = 3,
    local_max_ack_delay_ms: u16 = 25,
    peer_max_udp_payload_size: u16 = 1200, // enforce <= path_mtu
    /// Largest DATAGRAM frame each side accepts; 0 without the extension
    /// (RFC 9221 §3). The local value is what we advertised.
    local_max_datagram_frame_size: u64 = 0,
    peer_max_datagram_frame_size: u64 = 0,
    active_connection_id_limit: u64 = 2, // minimum permitted (RFC 9000 §18.2)
    // Count of locally issued connection IDs (includes initial our_scid as 1)
    issued_cids: u64 = 1,
    /// Active locally issued Connection IDs currently valid for use by peer (sequence space starts at 0).
    /// Index 0 corresponds to the original Source Connection ID (our_scid) used in Initial.
    local_cids: [8]LocalCid = [_]LocalCid{.{}} ** 8,
    /// Where the endpoint finds this connection by its `local_cids`, while they
    /// are registered there. Protected by `mu`, as they are.
    local_cid_index: ?*LocalCidIndex = null,
    /// Peer-advertised destination Connection IDs received via NEW_CONNECTION_ID.
    peer_cids: [8]PeerCid = [_]PeerCid{.{}} ** 8,
    /// Number of entries in local_cids that are considered active (<= active_connection_id_limit, <= local_cids.len).
    active_local_cids: u8 = 1,
    /// Sequence number of currently preferred peer CID for short-header packets.
    active_peer_cid_sequence: ?u64 = null,
    /// Next sequence number to allocate when issuing a new CID (monotonic, may exceed local_cids.len — older entries retired first).
    next_cid_sequence: u64 = 1,
    /// Pending NEW_CONNECTION_ID indices (into local_cids) waiting to be sent to peer.
    pending_new_cid: std.bit_set.IntegerBitSet(8) = std.bit_set.IntegerBitSet(8).initEmpty(),
    /// Secret used to derive stateless reset tokens (HKDF extraction of initial secret, set during handshake). Placeholder until integrated.
    stateless_reset_base: [32]u8 = [_]u8{0} ** 32,
    /// Highest retire_prior_to value we have advertised (monotonic). Used when emitting NEW_CONNECTION_ID.
    retired_prior_to: u64 = 0,
    /// Largest Retire Prior To the peer sent (RFC 9000 §5.1.2): its
    /// connection IDs numbered below it are retired.
    peer_retire_prior_to: u64 = 0,
    /// The peer's initial connection ID (sequence 0, `peer_initial_scid`) is
    /// retired; short headers use a connection ID from NEW_CONNECTION_ID.
    peer_initial_cid_retired: bool = false,
    /// Sequence numbers of peer connection IDs retired whose
    /// RETIRE_CONNECTION_ID is not sent yet (SONNY-6655). Twice our
    /// active_connection_id_limit (peer_cids.len), as RFC 9000 §5.1.2
    /// suggests; more is a CONNECTION_ID_LIMIT_ERROR.
    pending_retire_cids: [16]u64 = undefined,
    pending_retire_len: u8 = 0,

    // --- ACK delay measurement (per space) ---
    last_ack_eliciting_rx_initial_ns: u64 = 0,
    last_ack_eliciting_rx_handshake_ns: u64 = 0,
    last_ack_eliciting_rx_app_ns: u64 = 0,
    // CANARY: REQ=REQ-QUIC-HC-149; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ServerDelayedAppAck; STATUS=TESTED; TEST=server_stream_ack_policy_defers_first_stream_ack_and_acks_second; OWNER=transport; UPDATED=2026-05-29
    /// Number of Application ack-eliciting packets received since this
    /// endpoint last transmitted an ACK for the application packet-number space.
    app_ack_eliciting_since_ack: u16 = 0,
    /// Endpoint timer id for the delayed Application ACK fallback. A stale
    /// timer is harmless because the callback re-checks app_ack_eliciting_since_ack.
    app_ack_delay_timer_id: u64 = 0,

    /// recordAckElicitingRx: Timestamp most recent ack-eliciting RX in the given PN space.
    /// RFC 9000 §13.2.1 defines ack-eliciting packets and requires endpoints to
    /// track time since such packets to schedule ACKs and encode ACK Delay.
    pub fn recordAckElicitingRx(self: *Connection, space: recovery.PacketNumberSpace, now_ns: u64) void {
        switch (space) {
            .Initial => self.last_ack_eliciting_rx_initial_ns = now_ns,
            .Handshake => self.last_ack_eliciting_rx_handshake_ns = now_ns,
            .Application => self.last_ack_eliciting_rx_app_ns = now_ns,
        }
    }

    /// Record Application ack-eliciting RX and update delayed-ACK accounting.
    pub fn recordAppAckElicitingRx(self: *Connection, now_ns: u64) void {
        self.recordAckElicitingRx(.Application, now_ns);
        if (self.app_ack_eliciting_since_ack < std.math.maxInt(u16)) {
            self.app_ack_eliciting_since_ack += 1;
        }
    }

    /// Mark Application ACK state clean after transmitting either a standalone
    /// ACK or a STREAM packet carrying a piggybacked ACK.
    pub fn markAppAckSent(self: *Connection) void {
        self.app_ack_eliciting_since_ack = 0;
        // The ACK covers the packet that started the current receive keys,
        // and the send keys were updated before it (RFC 9001 §6.2).
        self.rx_key_gen_acked = true;
    }

    /// RFC 9000 §13.2.1 says an endpoint SHOULD ACK after at least two
    /// ack-eliciting packets and MUST ACK within max_ack_delay. For server
    /// request/response traffic, the first STREAM packet is normally followed
    /// by a response packet that already piggybacks the ACK in writeStream().
    /// Deferring that first standalone ACK removes a large fan-in hotspot
    /// without delaying ECN/control ACKs or large uploads.
    pub fn shouldSendImmediateAppAck(
        self: *const Connection,
        saw_stream: bool,
        saw_non_stream_ack_eliciting: bool,
        ecn_present_or_pending: bool,
    ) bool {
        if (ecn_present_or_pending) return true;
        if (self.role != .Server) return true;
        if (!saw_stream) return true;
        if (saw_non_stream_ack_eliciting) return true;
        return self.app_ack_eliciting_since_ack >= 2;
    }

    /// getAckDelayEncoded: Encode ACK delay per RFC 9000 §19.3 using ack_delay_exponent and max_ack_delay cap.
    /// The ACK Delay field stores the delay in microseconds divided by
    /// 2^ack_delay_exponent (§18.2) and clamped to peer-advertised
    /// max_ack_delay.
    pub fn getAckDelayEncoded(self: *const Connection, space: recovery.PacketNumberSpace, now_ns: u64) u64 {
        const origin_ns: u64 = switch (space) {
            .Initial => self.last_ack_eliciting_rx_initial_ns,
            .Handshake => self.last_ack_eliciting_rx_handshake_ns,
            .Application => self.last_ack_eliciting_rx_app_ns,
        };
        if (origin_ns == 0 or now_ns <= origin_ns) return 0;
        const delta_ns: u64 = now_ns - origin_ns;
        var delay_us: u64 = delta_ns / 1000;
        const max_us: u64 = @as(u64, self.local_max_ack_delay_ms) * 1000;
        if (delay_us > max_us) delay_us = max_us;
        // The peer decodes with the exponent WE advertise.
        const shift: u6 = @intCast(@min(self.local_ack_delay_exponent, 20));
        return delay_us >> shift;
    }

    /// Expand truncated Initial-space packet number using expected next PN (RFC 9000 §12.3).
    pub fn expandPnInitial(self: *const Connection, trunc_val: u64, pn_len: u3) u64 {
        const expected: u64 = if (self.pn_initial.have_any) self.pn_initial.max + 1 else 0;
        return expandTruncatedPn(trunc_val, pn_len, expected);
    }
    /// Expand truncated Handshake-space packet number using expected next PN.
    pub fn expandPnHandshake(self: *const Connection, trunc_val: u64, pn_len: u3) u64 {
        const expected: u64 = if (self.pn_handshake.have_any) self.pn_handshake.max + 1 else 0;
        return expandTruncatedPn(trunc_val, pn_len, expected);
    }
    /// Expand truncated Application-space packet number using expected next PN.
    pub fn expandPnApp(self: *const Connection, trunc_val: u64, pn_len: u3) u64 {
        const expected: u64 = if (self.pn_app.have_any) self.pn_app.max + 1 else 0;
        return expandTruncatedPn(trunc_val, pn_len, expected);
    }

    /// Track a received PN in Initial space for ACK generation.
    /// RFC 9000 §13.2 requires endpoints to maintain separate ACK tracking for
    /// each packet number space; this feeds the Initial-space ACK encoder.
    pub fn trackRecvPnInitial(self: *Connection, pn_full: u64) void {
        self.trackRecvPn(&self.pn_initial, pn_full);
    }
    /// Track a received PN in Handshake space for ACK generation. See RFC 9000
    /// §13.2 for per-space ACK maintenance rules.
    pub fn trackRecvPnHandshake(self: *Connection, pn_full: u64) void {
        self.trackRecvPn(&self.pn_handshake, pn_full);
    }
    /// Whether this 1-RTT packet number is received for the first time.
    pub fn isNewPnApp(self: *const Connection, pn_full: u64) bool {
        return self.pn_app.isNew(pn_full);
    }
    /// Track a received PN in App space for ACK generation. RFC 9000 §13.2
    /// requires independent ACK state for the Application packet number space.
    pub fn trackRecvPnApp(self: *Connection, pn_full: u64) void {
        self.trackRecvPn(&self.pn_app, pn_full);
    }

    /// The callers have authenticated the packet. A replayed one proves
    /// nothing about the peer, so it does not restart the idle timer.
    fn trackRecvPn(self: *Connection, window: *PnWindow, pn_full: u64) void {
        if (window.isNew(pn_full)) self.idle.onReceive(idle_mod.nowNs());
        window.track(pn_full);
    }

    /// Build ACK descriptor (largest + ranges) for Initial space using sliding window.
    pub fn buildAckInitial(self: *Connection) AckDesc {
        const d = self.pn_initial.buildAckRanges(self.ack_ranges_buf[0..]);
        return .{ .largest = self.pn_initial.max, .first_range = d.first_range, .ranges = self.ack_ranges_buf[0..d.ranges_len] };
    }
    /// Build ACK descriptor for Handshake space per RFC 9000 §19.3.
    pub fn buildAckHandshake(self: *Connection) AckDesc {
        const d = self.pn_handshake.buildAckRanges(self.ack_ranges_buf[0..]);
        return .{ .largest = self.pn_handshake.max, .first_range = d.first_range, .ranges = self.ack_ranges_buf[0..d.ranges_len] };
    }
    /// Build ACK descriptor for Application (1-RTT) space per RFC 9000 §19.3.
    pub fn buildAckApp(self: *Connection) AckDesc {
        const d = self.pn_app.buildAckRanges(self.ack_ranges_buf[0..]);
        return .{ .largest = self.pn_app.max, .first_range = d.first_range, .ranges = self.ack_ranges_buf[0..d.ranges_len] };
    }

    /// Return true when the receive side of the stream has reached FIN.
    /// The caller holds `mu`.
    pub fn isStreamFinished(self: *Connection, id: u64) bool {
        if (self.streams_rx_init) {
            if (self.streams_rx.getPtr(id)) |rx| return rx.isFinished();
        }
        // A retired stream was read to its end (SONNY-6478).
        return self.isStreamRetired(id);
    }

    /// Mark stream for deferred MAX_STREAM_DATA emission without scanning all streams.
    pub fn markStreamFlowControlDirty(self: *Connection, stream_id: u64) void {
        if (!self.streams_rx_init) return;
        // The peer must not see this ID yet; advertiseInitialFlowControl sends
        // the limit once MAX_STREAMS allows the stream.
        if (self.exceedsPeerStreamCount(stream_id)) return;
        if (self.streams_rx.getPtr(stream_id)) |stream| {
            if (stream.fc_dirty) return;
            stream.fc_dirty = true;
            self.pending_fc_streams.append(self.allocator.*, stream_id) catch {
                stream.fc_dirty = false;
            };
        }
    }

    /// Append MAX_STREAM_DATA frames for dirty streams only.
    /// Returns the number of stream-level FC frames appended.
    pub fn appendDirtyMaxStreamDataFrames(self: *Connection, w: anytype, max_frames: usize) u32 {
        var sent: u32 = 0;
        while (self.pending_fc_streams.items.len > 0 and sent < max_frames) {
            const stream_id = self.pending_fc_streams.swapRemove(self.pending_fc_streams.items.len - 1);
            if (!self.streams_rx_init) continue;
            if (self.streams_rx.getPtr(stream_id)) |stream| {
                if (!stream.fc_dirty) continue;
                if (stream.local_max_stream_data > stream.last_sent_max_stream_data) {
                    _ = (frame.Frame{
                        .max_stream_data = .{
                            .stream_id = stream_id,
                            .max = stream.local_max_stream_data,
                        },
                    }).write(w) catch {
                        // No room in current packet; keep dirty for next attempt.
                        self.pending_fc_streams.append(self.allocator.*, stream_id) catch |oom| {
                            logger.err("pending_fc_streams.append failed (OOM): {s}", .{@errorName(oom)});
                        };
                        break;
                    };
                    stream.last_sent_max_stream_data = stream.local_max_stream_data;
                    sent += 1;
                }
                stream.fc_dirty = false;
            }
        }
        return sent;
    }

    /// Initialize connection object with allocator, role, socket fd, and peer address; sets defaults.
    pub fn init(self: *Connection, alloc: *std.mem.Allocator, role: Role, sock_fd: isize, peer: SockAddr) void {
        // CRITICAL (GitLab #745): Initialize the mutex explicitly.
        // The struct-level default `mu: std.Io.Mutex = std.Io.Mutex.init` is only
        // applied under struct-literal construction; `allocator.create(Connection)`
        // + per-field init() bypasses it, leaving `mu.state.raw` holding whatever
        // bytes the allocator returned. If those bytes decode to `State.contended`
        // (0x02), the first `lockUncancelable` call enters `futexWait(expect=contended)`
        // with no thread ever posting a wake -- classic handshake deadlock.
        self.mu = std.Io.Mutex.init;
        self.mu_endpoint_waiters = .init(0);
        self.sent_history_mu = std.Io.Mutex.init;
        self.endpoint_rx_serial_mu = std.Io.Mutex.init;
        self.early_close_requested = .init(false);
        self.tls_context_mu = std.Io.Mutex.init;
        self.id = 0;
        self.role = role;
        self.sock_fd = sock_fd;
        self.peer = peer;
        self.tls_inbox = .empty;
        // NOTE: tls_context must be initialized by caller (client/server modules)
        // Connection.init() no longer manages TLS initialization
        self.tls_context = null;
        self.allocator = alloc;
        self.allowed_alpns = &[_][]const u8{};
        self.negotiated_alpn = null;
        self.server_name = null;
        self.local_transport_params_raw = null;
        self.peer_transport_params_raw = null;
        self.peer_leaf_cert = null;
        self.enable_pacing = false;
        self.exempt_localhost = true;
        self.sender_ctx = null;
        self.sender_fn = null;
        self.pto_dirty_notify_ctx = null;
        self.pto_dirty_notify_fn = null;
        self.rx_ready_notify_ctx = null;
        self.rx_ready_notify_fn = null;
        self.close_notify_ctx = null;
        self.close_notify_fn = null;
        self.hs_client = null;
        self.hs_server = null;
        self.hs_rx_keys = null;
        self.hs_tx_keys = null;
        self.app_rx_keys = null;
        self.app_tx_keys = null;
        self.app_rx_secret = null;
        self.app_tx_secret = null;
        self.app_rx_next_secret = null;
        self.app_rx_next_keys = null;
        self.disable_auto_key_update = false;
        self.pn_initial_tx = 0;
        self.initial_debug_alloc = null;
        self.pn_handshake_tx = 0;
        self.pn_app_tx = 0;
        self.peer_initial_dcid = .{};
        self.peer_initial_scid = .{};
        self.peer_initial_scid_set = false;
        // Explicitly zero original_dcid (was left uninitialized when reusing a Connection object
        // before this field was added, leading to bogus large lengths and panics when slicing).
        self.original_dcid = .{};
        self.our_scid = .{};
        self.expected_rx_dcid_len = null;
        self.version = 0;
        self.version_v2 = false;
        self.initial_version = 0;
        self.initial_keys_dropped = false;
        // CRITICAL: Initialize cached Initial key fields to null
        // Without this, allocator.create() leaves them as undefined memory (0xAA pattern)
        self.initial_rx_keys = null;
        self.initial_tx_keys = null;
        self.pn_initial = .{};
        self.pn_handshake = .{};
        self.pn_app = .{};
        self.rec = recovery.Recovery.init(alloc.*);
        self.sent_time = std.AutoHashMap(u64, i128).init(alloc.*);
        self.sent_time_init = true;
        self.sent_sizes = std.AutoHashMap(u64, u16).init(alloc.*);
        self.sent_sizes_init = true;
        self.largest_acked = 0;
        self.rtt_initial = .{};
        self.rtt_handshake = .{};
        self.rtt_app = .{};
        // Initialize PTO state deterministically
        self.pto_initial_active = false;
        self.pto_handshake_active = false;
        self.pto_initial_missed = .init(false);
        self.pto_handshake_missed = .init(false);
        self.handshake_spaces_discarded = .init(false);
        self.pto_app_active = false;
        self.pto_dirty = std.atomic.Value(bool).init(true);
        self.pto_initial_id = 0;
        self.pto_handshake_id = 0;
        self.pto_app_id = 0;
        self.loss_timer_id = 0;
        self.loss_timer_deadline_ns = null;
        self.pto_initial_count = 0;
        self.pto_handshake_count = 0;
        self.pto_app_count = 0;
        self.timer_granularity_ns = std.time.ns_per_ms;
        // Init DATAGRAM inbox - use .empty for Zig 0.15 ArrayListUnmanaged
        self.dgram_inbox = .empty;
        // Init streams map
        self.streams_rx = std.AutoHashMap(u64, StreamRx).init(alloc.*);
        self.streams_rx_init = true;
        self.stream_opened = false;
        self.stream_send_off = 0;
        self.stream_txs = std.AutoHashMap(u64, StreamTx).init(alloc.*);
        self.stream_txs_init = true;
        self.app_stream_retx = std.AutoHashMap(u64, StreamTxPacket).init(alloc.*);
        self.app_stream_retx_init = true;
        self.app_stream_retx_order = .empty;
        self.app_stream_retx_head = 0;
        self.app_stream_retx_alias = .empty;
        self.ack_retx_entries_visited = 0;
        self.stream_retx_packets = 0;
        self.retx_diag = .{};
        self.stream_send_state = .Ready;
        self.stream_recv_state = .Recv;
        self.stream_send_aborted = false;
        self.stream_send_fin_sent = false;
        self.stream_recv_aborted = false;
        // Init incoming stream queue - use .empty for Zig 0.15 ArrayListUnmanaged
        self.incoming_stream_queue = .empty;
        // CANARY: REQ=REQ-QUIC-HC-046; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ConnectionDefaultFieldInitialization; STATUS=TESTED; TEST=connection_init_resets_default_backed_runtime_fields_from_allocator_fill_bytes; OWNER=transport; UPDATED=2026-05-26
        // Field defaults are not applied when callers allocate Connection as
        // undefined memory and then invoke init(); reset all wake/timer/runtime
        // fields here so high-concurrency readers never observe allocator fill.
        self.rx_data_generation = std.atomic.Value(u32).init(0);
        self.tx_credit_generation = std.atomic.Value(u32).init(0);
        self.endpoint_rx_refs = std.atomic.Value(u32).init(0);
        self.endpoint_destroying = std.atomic.Value(bool).init(false);
        self.pending_fc_streams = .empty;
        self.writable_streams = .empty;
        self.blocked_streams = .empty;
        self.highest_peer_bidi_stream = null;
        self.highest_peer_uni_stream = null;
        self.stream_recv_fin = false;
        // Initialize ECN counters
        self.ecn_initial = .{};
        self.ecn_handshake = .{};
        self.ecn_app = .{};
        self.ecn_app_ack_pending = false;
        // Flow-control connection-level defaults already set via field initializers
        self.path_validation_pending = false;
        self.disable_active_migration_advertised = false;
        self.peer_disable_active_migration = false;
        self.path_challenge_data = .{0} ** 8;
        self.path_validation_attempts = 0;
        self.path_validation_max_attempts = max_path_challenges;
        self.path_validation_deadline_ns = 0;
        self.path_validation_limit_ns = 0;
        self.path_validation_timer_id = 0;
        self.path_validation_failed = false;
        self.handshake_dcid_hashes = .{ null, null };
        self.peer_dcid_hash = null;
        self.last_validated_path = null;
        self.reset_tokens = .empty;
        // CC default to NewReno; endpoint can flip use_cubic.
        self.use_cubic = false;
        // ensure recovery knows CC mode
        self.rec.setCcMode(false);
        // Initialize retry token buffer to match deinit symmetry - use .empty for Zig 0.15
        self.initial_token = .empty;
        // Explicitly initialize crypto retransmit buffers (field defaults not applied on reuse)
        self.crypto_retx_initial = null;
        self.crypto_retx_handshake = null;
        self.crypto_recovery = .{};
        self.pending_hs_messages = null;
        self.pending_hs_sent = 0;
        self.pending_initial_packet = null;
        // Initialize ack_ranges_buf array
        self.ack_ranges_buf = undefined;
        // Initialize other fields that have defaults but might not be set
        self.keylog_handshake_logged = false;
        self.keylog_app_logged = false;
        self.keylog_client_traffic_epoch = 0;
        self.keylog_server_traffic_epoch = 0;
        self.rx_key_phase = false;
        self.tx_key_phase = false;
        self.rx_prev_keys = null;
        self.rx_prev_discard_ns = 0;
        self.tx_prev_keys = null;
        self.tx_update_in_progress = false;
        self.tx_update_start_pn = 0;
        self.tx_key_gen = 0;
        self.rx_key_gen = 0;
        self.rx_key_gen_start_pn = 0;
        self.rx_key_gen_acked = false;
        self.tx_sent_packets_since_key = 0;
        self.last_stream_data_blocked_limit = 0;
        self.last_data_blocked_limit = 0;
        self.last_stream_data_blocked_at_ns = 0;
        self.last_data_blocked_at_ns = 0;
        self.last_sent_max_stream_data = 0;
        self.last_sent_max_data = 0;
        self.last_sent_max_streams_bidi = 0;
        self.last_sent_max_streams_uni = 0;
        self.peer_stream_next = .{ 0, 0 };
        self.peer_streams_retired = .{ 0, 0 };
        self.peer_stream_gaps = .empty;
        self.stream_ends = .{};
        self.streams_retired = 0;
        self.ctrl_retx = .empty;
        self.tx_sent_bytes_since_key = 0;
        self.handshake_done_sent = false;
        self.handshake_done_pn = null;
        self.handshake_done_seen = false;
        self.pending_hs_send.store(false, .release);
        self.hs_send_deferred = .init(false);
        self.hs_send_timeouts = .init(0);
        self.hs_send_timer_armed = false;
        self.last_handshake_error = null;
        self.key_install_error = null;
        self.handshake_failed = false;
        self.peer_close_code = null;
        self.session_ticket_sent = false;
        self.zero_rtt_keys = null;
        self.zero_rtt_enabled = false;
        self.zero_rtt_accepted = false;
        self.anti_replay_cache = null;
        self.session_ticket = null;
        self.resumption_secret = null;
        self.peer_finished_verified = false;
        self.server_hello_sent = false;
        self.handshake_packet_sent = false;
        self.closed = false;
        self.close_reason = .init(no_close_reason);
        self.idle = .init(idle_mod.nowNs());
        self.stale_swept = false;
        self.app_owned = false;
        self.retired = false;
        self.half_open_slot = .init(null);
        self.accepted_enqueued = false;
        self.unvalidated_slot = .init(null);
        self.open_slot = .init(null);
        self.in_route_cache = .init(false);
        self.deinit_called = false;
        self.app_echo_sent = false;
        // Initialize connection ID management
        self.local_cids = [_]LocalCid{.{}} ** 8;
        self.local_cid_index = null;
        self.peer_cids = [_]PeerCid{.{}} ** 8;
        self.active_local_cids = 1;
        self.active_peer_cid_sequence = null;
        self.next_cid_sequence = 1;
        self.pending_new_cid = std.bit_set.IntegerBitSet(8).initEmpty();
        self.stateless_reset_base = [_]u8{0} ** 32;
        self.retired_prior_to = 0;
        self.peer_retire_prior_to = 0;
        self.peer_initial_cid_retired = false;
        self.pending_retire_len = 0;
        self.issued_cids = 1;
        // Initialize flow-control defaults.
        // 2026-04-28: bumped from 2 MiB / 10 MiB to 16 MiB / 256 MiB so
        // realistic batch-ingest workloads (1000-stmt chunks ≈ 9.5 MiB)
        // don't stall at the connection-level MAX_DATA window.  Matches
        // quic-go / quinn defaults; wire-compatible with all RFC 9000
        // peers.  Keep in sync with the field-level defaults above and with
        // QuicConfig, whose limits an endpoint sets with setReceiveWindows.
        self.local_max_stream_data = 16 * 1024 * 1024; // 16 MiB per stream
        self.peer_max_stream_data = 16 * 1024 * 1024;
        self.peer_stream_limits = null;
        self.local_max_data = 256 * 1024 * 1024; // 256 MiB connection-level
        self.conn_receive_window = self.local_max_data;
        self.peer_max_data = 256 * 1024 * 1024;
        self.peer_max_streams_bidi = 4096;
        self.peer_max_streams_uni = 4096;
        self.opened_bidi = 0;
        self.local_max_streams_bidi = 1000;
        self.local_max_streams_uni = 1000;
        self.opened_uni = 0;
        self.conn_send_off = 0;
        self.conn_recv_highest_total = 0;
        self.conn_consumed_total = 0;
        self.aborted_recv = .empty;
        self.aborted_local = 0;
        self.pending_stream_ends = .empty;
        self.buffered_segments = 0;
        self.segment_refusals = 0;
        self.data_blocked_answered_ns = 0;
        self.address_validated = (role == .Client); // Clients don't need address validation
        self.bytes_rx_unvalidated = 0;
        self.bytes_tx_unvalidated = 0;
        self.amplification_blocked = .init(false);
        self.initial_ack_owed = false;
        self.initial_flight_owed = false;
        self.retry_sent = false;
        self.retry_received = false;
        self.version_negotiated = false;
        self.retry_packets_observed = 0;
        self.retry_apply_count = 0;
        self.retry_reject_integrity = 0;
        self.retry_reject_post_handshake = 0;
        self.retry_reject_duplicate = 0;
        self.retry_reject_invalid = 0;
        // Initialize crypto offsets
        self.crypto_tx_off_initial = 0;
        self.crypto_tx_off_handshake = 0;
        self.crypto_rx_off_initial = 0;
        self.crypto_rx_off_handshake = 0;
        self.crypto_rx_off_app = 0;
        self.crypto_retx_initial_off = 0;
        self.crypto_retx_handshake_off = 0;
        // Initialize crypto reassembly buffers
        self.crypto_buffer_initial = .{};
        self.crypto_buffer_handshake = .{};
        self.crypto_buffer_app = .{};
        self.resetCryptoOrder();
        self.packet_pool = .{};
        // Initialize PMTUD state
        // PHASE 57 PART 17: Use 1500 (Ethernet MTU) instead of 1200 (IPv6 minimum)
        self.path_mtu = 1500;
        self.probe_pending_pn = null;
        self.probe_pending_size = 0;
        self.pmtud_state = .Disabled;
        self.pmtud_timer_active = false;
        self.pmtud_timer_id = 0;
        // Initialize AEAD limits
        self.aead_tx_encrypted_count = 0;
        self.aead_rx_invalid_count = 0;
        self.rx_short_decrypt_attempts = .init(0);
        self.aead_confidentiality_limit = aes_gcm_confidentiality_limit;
        self.aead_integrity_limit = aes_gcm_integrity_limit;
        // Initialize transport params
        self.transport_params_applied = false;
        self.ack_delay_exponent = 3;
        self.max_ack_delay_ms = 25;
        self.local_ack_delay_exponent = 3;
        self.local_max_ack_delay_ms = 25;
        self.peer_max_udp_payload_size = 1200;
        self.local_max_datagram_frame_size = 0;
        self.peer_max_datagram_frame_size = 0;
        self.active_connection_id_limit = 2;
        // Initialize ACK timing
        self.last_ack_eliciting_rx_initial_ns = 0;
        self.last_ack_eliciting_rx_handshake_ns = 0;
        self.last_ack_eliciting_rx_app_ns = 0;
        self.app_ack_eliciting_since_ack = 0;
        self.app_ack_delay_timer_id = 0;
        // Observability — start with no active span. When `-Dwith_otel=false`
        // these writes are no-ops (the field types are zero-sized /
        // `bool=false` and the comptime path elides them).
        self.obs_span = .{};
        self.obs_span_active = false;
    }

    /// Set the expected server name (SNI) for TLS certificate validation on client connections.
    /// This updates the TLS context so ClientHello includes SNI and hostname checks run.
    pub fn setServerName(self: *Connection, server_name: []const u8) !void {
        if (server_name.len == 0) return;
        // Without memory the previous name stays valid.
        const owned = try self.allocator.dupe(u8, server_name);
        const old = self.server_name;
        self.server_name = owned;
        if (self.tls_context) |tls_ctx| {
            tls_ctx.config.server_name = owned;
        }
        if (old) |name| self.allocator.free(name);
    }

    /// Release resources held by this Connection (payloads, maps, TLS state).
    /// Free dynamic resources (lists, maps, TLS engine) owned by the connection.
    pub fn deinit(self: *Connection) void {
        if (self.deinit_called) return;
        self.deinit_called = true;
        // The endpoint has done this already, unless it failed to set the
        // connection up. An entry must not outlive its connection.
        self.unregisterLocalCids();
        // Not earlier: until here a closed connection holds its memory.
        self.releaseUnvalidatedSlot();
        self.releaseOpenSlot();
        self.releaseHalfOpenSlot();

        // Observability: if a span is still active when the connection is
        // torn down without an explicit close (caller dropped on the
        // floor, abrupt teardown), end it here so it isn't leaked. When
        // `-Dwith_otel=false` this branch is dead code (the comptime
        // `enabled = false` short-circuits inside `endConnectionSpan`).
        if (self.obs_span_active) {
            observability.endConnectionSpan(self.obs_span, false, "connection deinit");
            self.obs_span_active = false;
        }

        // Security: zero all key material before releasing memory to prevent
        // residual secrets from persisting in freed heap pages.
        // Uses std.crypto.secureZero to prevent the compiler from optimizing
        // away the zeroing of sensitive data (unlike plain @memset).
        // fips-exempt: non-security — key-material zeroization, not a FIPS algorithm.
        const sz = std.crypto.secureZero;
        if (self.app_tx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.app_tx_keys = null;
        if (self.app_rx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.app_rx_keys = null;
        if (self.initial_rx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.initial_rx_keys = null;
        if (self.initial_tx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.initial_tx_keys = null;
        if (self.hs_rx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.hs_rx_keys = null;
        if (self.hs_tx_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.hs_tx_keys = null;
        if (self.zero_rtt_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.zero_rtt_keys = null;
        if (self.hs_client) |*s| {
            sz(u8, &s.bytes);
        }
        self.hs_client = null;
        if (self.hs_server) |*s| {
            sz(u8, &s.bytes);
        }
        self.hs_server = null;
        if (self.app_tx_secret) |*s| {
            sz(u8, &s.bytes);
        }
        self.app_tx_secret = null;
        if (self.app_rx_secret) |*s| {
            sz(u8, &s.bytes);
        }
        self.app_rx_secret = null;
        if (self.app_rx_next_secret) |*s| {
            sz(u8, &s.bytes);
        }
        self.app_rx_next_secret = null;
        if (self.app_rx_next_keys) |*k| {
            sz(u8, &k.key);
            sz(u8, &k.iv);
            sz(u8, &k.hp);
        }
        self.app_rx_next_keys = null;
        if (self.resumption_secret) |*s| {
            sz(u8, s);
        }
        self.resumption_secret = null;
        // session_ticket is a borrowed slice (not owned), so we cannot safely
        // zero it -- the backing memory may be read-only or already freed.
        // Simply drop the reference.
        self.session_ticket = null;
        sz(u8, &self.stateless_reset_base);

        if (self.negotiated_alpn) |alpn| self.allocator.free(alpn);
        if (self.server_name) |name| self.allocator.free(name);
        if (self.local_transport_params_raw) |tp| self.allocator.free(tp);
        if (self.peer_transport_params_raw) |tp| self.allocator.free(tp);
        if (self.peer_leaf_cert) |cert| self.allocator.free(cert);
        self.peer_leaf_cert = null;
        self.negotiated_alpn = null;
        self.local_transport_params_raw = null;
        self.peer_transport_params_raw = null;
        self.tls_inbox.deinit(self.allocator.*);
        // Free the TLS Context if present (allocated by client/server modules)
        if (self.tls_context) |tls_ctx| {
            tls_ctx.deinit(); // Clean up Context internals (ArrayLists, etc.)
            self.allocator.destroy(tls_ctx);
        }
        self.rec.deinit();
        if (self.sent_time_init) self.sent_time.deinit();
        if (self.sent_sizes_init) self.sent_sizes.deinit();
        // Free inbox payloads
        if (self.crypto_retx_initial) |b| self.allocator.free(b);
        if (self.crypto_retx_handshake) |b| self.allocator.free(b);
        self.crypto_recovery.deinit(self.allocator.*);
        if (self.pending_hs_messages) |b| self.allocator.free(b);
        if (self.pending_initial_packet) |b| self.allocator.free(b);
        while (self.dgram_inbox.items.len > 0) {
            const p = self.dgram_inbox.swapRemove(0);
            self.allocator.free(p);
        }
        self.dgram_inbox.deinit(self.allocator.*);
        // Deinit all streams (only if initialized)
        if (self.streams_rx_init) {
            var it = self.streams_rx.iterator();
            while (it.next()) |e| {
                var s = e.value_ptr.*;
                s.deinit(self.allocator);
            }
            self.streams_rx.deinit();
            self.buffered_segments = 0;
        }
        if (self.stream_txs_init) self.stream_txs.deinit();
        self.peer_stream_gaps.deinit(self.allocator.*);
        self.aborted_recv.deinit(self.allocator.*);
        self.stream_ends.deinit(self.allocator.*);
        self.pending_stream_ends.deinit(self.allocator.*);
        self.deinitControlTracking();
        self.retx_diag.deinit(self.allocator.*);
        if (self.app_stream_retx_init) {
            var retx_it = self.app_stream_retx.iterator();
            while (retx_it.next()) |entry| {
                self.allocator.free(entry.value_ptr.data);
            }
            self.app_stream_retx.deinit();
            self.app_stream_retx_order.deinit(self.allocator.*);
            self.app_stream_retx_alias.deinit(self.allocator.*);
        }
        // Free incoming stream queue
        if (self.incoming_stream_queue.capacity != 0) self.incoming_stream_queue.deinit(self.allocator.*);
        if (self.pending_fc_streams.capacity != 0) self.pending_fc_streams.deinit(self.allocator.*);
        if (self.writable_streams.capacity != 0) self.writable_streams.deinit(self.allocator.*);
        if (self.blocked_streams.capacity != 0) self.blocked_streams.deinit(self.allocator.*);
        // Free reset tokens / initial token buffers once (previous code double-deinited)
        if (self.reset_tokens.capacity != 0) self.reset_tokens.deinit(self.allocator.*);
        if (self.initial_token.capacity != 0) self.initial_token.deinit(self.allocator.*);
        // Clear CRYPTO reassembly buffers
        self.crypto_buffer_initial.clear(self.allocator.*);
        self.crypto_buffer_handshake.clear(self.allocator.*);
        self.crypto_buffer_app.clear(self.allocator.*);
    }

    /// Expect the first message of each CRYPTO stream again. Call it whenever
    /// the TLS context is created anew.
    pub fn resetCryptoOrder(self: *Connection) void {
        self.crypto_order = .init(if (self.role == .Client) .client else .server);
    }

    /// Pin the connection for a poll worker; false once a destroy has started.
    /// The caller knows from a lock that it is alive: Endpoint.mu, or the lock
    /// of a route cache slot or side set that holds it.
    ///
    /// Destroying is the reverse: set `endpoint_destroying`, then read the
    /// refs. Both sides are sequentially consistent, so at least one sees the
    /// other. With acquire and release alone, both could miss it.
    pub fn acquireEndpointRxRef(self: *Connection) bool {
        while (true) {
            if (self.endpoint_destroying.load(.acquire)) return false;
            const refs = self.endpoint_rx_refs.load(.acquire);
            if (refs == std.math.maxInt(u32)) return false;
            if (self.endpoint_rx_refs.cmpxchgWeak(refs, refs + 1, .seq_cst, .acquire)) |_| {
                continue;
            }
            if (self.endpoint_destroying.load(.seq_cst)) {
                self.releaseEndpointRxRef();
                return false;
            }
            return true;
        }
    }

    pub fn releaseEndpointRxRef(self: *Connection) void {
        const prev = self.endpoint_rx_refs.fetchSub(1, .acq_rel);
        if (prev == 1) {
            const io = std.Io.Threaded.global_single_threaded.io();
            io.futexWake(u32, &self.endpoint_rx_refs.raw, std.math.maxInt(u32));
        }
    }

    /// Mark the connection doomed and drain in-flight endpoint RX refs.
    ///
    /// Blocks until every poll worker pinning this connection has released its
    /// ref. MUST NOT be called while holding `Endpoint.mu`: a pinned worker may
    /// need `Endpoint.mu` before it can release (see the lock-order comment on
    /// `Endpoint.mu`). `Endpoint.destroyConnections` uses the split
    /// `markEndpointDestroying` + `waitEndpointRxRefsDrained` pair instead.
    pub fn beginEndpointDestroy(self: *Connection) void {
        self.markEndpointDestroying();
        self.waitEndpointRxRefsDrained();
    }

    /// Refuse new endpoint RX refs from now on. Non-blocking; safe under
    /// `Endpoint.mu`.
    pub fn markEndpointDestroying(self: *Connection) void {
        self.endpoint_destroying.store(true, .seq_cst);
    }

    /// How long `lockForSend` defers to a waiting endpoint thread: at most
    /// `send_defer_waits` waits of `send_defer_wait_ns` (SONNY-6673).
    pub const send_defer_wait_ns: u64 = 250 * std.time.ns_per_us;
    pub const send_defer_waits: u32 = 8;

    /// Take `mu` on an endpoint thread (receive path, timers, PTO, reaping).
    /// Equivalent to `mu.lockUncancelable`, but while this thread waits,
    /// application writers defer to it (`lockForSend`, SONNY-6673).
    pub fn lockForEndpoint(self: *Connection) void {
        if (self.mu.tryLock()) return;
        const io = std.Io.Threaded.global_single_threaded.io();
        _ = self.mu_endpoint_waiters.fetchAdd(1, .acq_rel);
        self.mu.lockUncancelable(io);
        if (self.mu_endpoint_waiters.fetchSub(1, .acq_rel) == 1) {
            io.futexWake(u32, &self.mu_endpoint_waiters.raw, std.math.maxInt(u32));
        }
    }

    /// Take `mu` for an application send (writeStream, sendDatagram). When
    /// an endpoint thread is waiting for `mu`, first wait until it has
    /// taken it, for at most `send_defer_waits` waits of
    /// `send_defer_wait_ns` (an endpoint thread that is not scheduled does
    /// not stall the writer for long).
    ///
    /// `mu` is not fair: an application thread that writes in a loop
    /// releases it and takes it again before the endpoint thread it woke
    /// gets to run, and the endpoint almost never gets the lock. ACKs
    /// then go unprocessed while the socket buffer overflows; the sender
    /// believes the data they acknowledge lost and sends it again
    /// (SONNY-6673: 75000 packets sent, about 40 of the peer's ACKs
    /// processed).
    pub fn lockForSend(self: *Connection) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var waiters = self.mu_endpoint_waiters.load(.acquire);
        var waits: u32 = 0;
        while (waiters != 0 and waits < send_defer_waits) : (waits += 1) {
            @branchHint(.unlikely);
            const timeout: std.Io.Timeout = .{ .duration = .{
                .raw = std.Io.Duration.fromNanoseconds(send_defer_wait_ns),
                .clock = .awake,
            } };
            io.futexWaitTimeout(u32, &self.mu_endpoint_waiters.raw, waiters, timeout) catch break;
            waiters = self.mu_endpoint_waiters.load(.acquire);
        }
        self.mu.lockUncancelable(io);
    }

    /// True while at least one poll worker still pins this connection.
    pub fn hasEndpointRxRefs(self: *const Connection) bool {
        return self.endpoint_rx_refs.load(.seq_cst) != 0;
    }

    /// Block until no poll worker pins this connection. Call only after
    /// `markEndpointDestroying` (otherwise new refs can keep arriving) and
    /// never while holding `Endpoint.mu`.
    ///
    /// The caller frees the connection next, so cancelling its task must not
    /// end the wait. The cancellation takes effect at the task's next
    /// cancelation point instead.
    pub fn waitEndpointRxRefsDrained(self: *Connection) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var canceled = false;
        defer if (canceled) io.recancel();
        while (true) {
            const refs = self.endpoint_rx_refs.load(.seq_cst);
            if (refs == 0) return;
            const timeout: std.Io.Timeout = .{ .duration = .{
                .raw = std.Io.Duration.fromNanoseconds(10 * std.time.ns_per_ms),
                .clock = .awake,
            } };
            io.futexWaitTimeout(u32, &self.endpoint_rx_refs.raw, refs, timeout) catch |err| switch (err) {
                error.Canceled => canceled = true,
            };
        }
    }

    /// Update peer address (used for NAT rebinding / migration detection).
    /// Update peer remote address (e.g., after observing NAT rebinding) without altering validation state.
    pub fn setPeer(self: *Connection, peer: SockAddr) void {
        self.peer = peer;
    }

    /// Update/reset stateless reset tokens based on NEW_CONNECTION_ID retire_prior_to.
    /// Install/retire peer-advertised stateless reset tokens based on NEW_CONNECTION_ID frame sequencing.
    ///
    /// Returns error.ConnectionIdLimitError (NEWGAP-03) when the peer would hold
    /// more concurrently active connection IDs than we advertised (RFC 9000
    /// §5.1.1: a receiver that would exceed its advertised active_connection_id_limit
    /// MUST close with CONNECTION_ID_LIMIT_ERROR). We advertise a limit equal to
    /// peer_cids.len, so a real CID that cannot fit without evicting a still-live
    /// entry is a protocol violation rather than something to silently absorb.
    ///
    /// RFC 9000 §5.1.2: peer connection IDs below an increased Retire Prior
    /// To, the initial one (sequence 0) included, are no longer used and are
    /// queued for RETIRE_CONNECTION_ID (`flushPendingRetireConnectionIds`);
    /// a connection ID that arrives below the Retire Prior To already
    /// received is retired at once. More retirements pending than
    /// `pending_retire_cids` holds is a CONNECTION_ID_LIMIT_ERROR (SONNY-6655).
    pub fn onNewConnectionId(self: *Connection, sequence: u64, retire_prior_to: u64, connection_id: []const u8, stateless_reset_token: [16]u8) error{ConnectionIdLimitError}!void {
        if (sequence < self.peer_retire_prior_to) return self.queueRetireCid(sequence);
        if (retire_prior_to > self.peer_retire_prior_to) {
            if (!self.peer_initial_cid_retired) {
                try self.queueRetireCid(0);
                self.peer_initial_cid_retired = true;
            }
            for (&self.peer_cids) |*pc| {
                if (!pc.in_use or pc.sequence >= retire_prior_to) continue;
                if (pc.sequence != 0) try self.queueRetireCid(pc.sequence);
                pc.* = .{};
            }
            self.peer_retire_prior_to = retire_prior_to;
        }
        // Retire tokens by explicit sequence; list order is not significant.
        var i: usize = 0;
        while (i < self.reset_tokens.items.len) {
            if (self.reset_tokens.items[i].sequence < retire_prior_to) {
                _ = self.reset_tokens.swapRemove(i);
                continue;
            }
            i += 1;
        }
        var token_replaced = false;
        i = 0;
        while (i < self.reset_tokens.items.len) : (i += 1) {
            if (self.reset_tokens.items[i].sequence == sequence) {
                self.reset_tokens.items[i].token = stateless_reset_token;
                token_replaced = true;
                break;
            }
        }
        if (!token_replaced) {
            self.reset_tokens.append(self.allocator.*, .{
                .sequence = sequence,
                .token = stateless_reset_token,
            }) catch |err| {
                // QUAL-11: losing this token means we can no longer recognize a
                // stateless reset for the corresponding CID (RFC 9000 §10.3).
                // Surface it rather than silently dropping the capability.
                logger.warn("failed to record stateless-reset token for seq {d}: {s}", .{ sequence, @errorName(err) });
            };
        }

        const cid_len = @min(connection_id.len, self.peer_cids[0].cid.bytes.len);
        if (cid_len > 0) {
            var slot: ?usize = null;
            var free_slot: ?usize = null;

            i = 0;
            while (i < self.peer_cids.len) : (i += 1) {
                const entry = self.peer_cids[i];
                if (entry.in_use) {
                    if (entry.sequence == sequence) {
                        slot = i;
                        break;
                    }
                } else if (free_slot == null) {
                    free_slot = i;
                }
            }

            // RFC 9000 §5.1.1 (NEWGAP-03): if this is a new sequence and there is
            // no free slot after retirement, the peer exceeded the active CID
            // limit we advertised. Close the connection rather than evicting a
            // still-active CID (which would silently absorb the violation and
            // could cause CID confusion).
            const idx = slot orelse free_slot orelse return error.ConnectionIdLimitError;
            var entry = &self.peer_cids[idx];
            entry.in_use = true;
            entry.sequence = sequence;
            entry.cid.len = @intCast(cid_len);
            @memcpy(entry.cid.bytes[0..cid_len], connection_id[0..cid_len]);
            if (cid_len < entry.cid.bytes.len) {
                @memset(entry.cid.bytes[cid_len..], 0);
            }

            if (self.active_peer_cid_sequence == null or sequence >= self.active_peer_cid_sequence.?) {
                self.active_peer_cid_sequence = sequence;
            }
        }

        // Ensure active peer CID points at a live entry; prefer highest sequence.
        if (self.active_peer_cid_sequence) |active_seq| {
            var found_active = false;
            i = 0;
            while (i < self.peer_cids.len) : (i += 1) {
                const entry = self.peer_cids[i];
                if (entry.in_use and entry.cid.len > 0 and entry.sequence == active_seq) {
                    found_active = true;
                    break;
                }
            }
            if (!found_active) self.active_peer_cid_sequence = null;
        }

        if (self.active_peer_cid_sequence == null) {
            var best_seq: u64 = 0;
            var have_best = false;
            i = 0;
            while (i < self.peer_cids.len) : (i += 1) {
                const entry = self.peer_cids[i];
                if (!entry.in_use or entry.cid.len == 0) continue;
                if (!have_best or entry.sequence > best_seq) {
                    best_seq = entry.sequence;
                    have_best = true;
                }
            }
            if (have_best) self.active_peer_cid_sequence = best_seq;
        }
    }

    /// Queue a RETIRE_CONNECTION_ID for the peer's connection ID `sequence`.
    fn queueRetireCid(self: *Connection, sequence: u64) error{ConnectionIdLimitError}!void {
        for (self.pending_retire_cids[0..self.pending_retire_len]) |s| {
            if (s == sequence) return;
        }
        if (self.pending_retire_len == self.pending_retire_cids.len) return error.ConnectionIdLimitError;
        self.pending_retire_cids[self.pending_retire_len] = sequence;
        self.pending_retire_len += 1;
    }

    /// Returns the currently active peer-provided CID (NEW_CONNECTION_ID) if available.
    pub fn activePeerCid(self: *const Connection) ?[]const u8 {
        if (self.active_peer_cid_sequence) |seq| {
            var i: usize = 0;
            while (i < self.peer_cids.len) : (i += 1) {
                // By pointer: the slice returned must point into the
                // connection, not into a copy of the entry on this stack
                // frame, which is gone when the caller reads it (seen once
                // short headers used it, SONNY-6655).
                const entry = &self.peer_cids[i];
                if (entry.in_use and entry.sequence == seq and entry.cid.len > 0) {
                    return entry.cid.bytes[0..entry.cid.len];
                }
            }
        }
        return null;
    }

    /// Record the Initial Source Connection ID as local CID sequence 0.
    ///
    /// Peers can later retire sequence 0 and switch to CIDs we advertise with
    /// NEW_CONNECTION_ID. Keeping sequence 0 in the same inventory as later
    /// local CIDs lets lookup and lifecycle code reason over one active set.
    ///
    /// Call it before `registerLocalCids`.
    pub fn installInitialLocalCid(self: *Connection) void {
        std.debug.assert(self.local_cid_index == null);
        self.local_cids[0] = .{};
        self.local_cids[0].in_use = true;
        self.local_cids[0].sequence = 0;
        self.local_cids[0].cid.len = self.our_scid.len;
        if (self.our_scid.len > 0) {
            @memcpy(
                self.local_cids[0].cid.bytes[0..self.our_scid.len],
                self.our_scid.bytes[0..self.our_scid.len],
            );
        }
        self.active_local_cids = @max(self.active_local_cids, 1);
        self.next_cid_sequence = @max(self.next_cid_sequence, 1);
        self.issued_cids = @max(self.issued_cids, 1);
    }

    /// Let `index` lead to this connection by each of its connection IDs, those
    /// that it issues later included. On failure none of them is registered.
    /// Caller holds `mu`, or nobody else has the connection yet.
    pub fn registerLocalCids(self: *Connection, index: *LocalCidIndex) !void {
        std.debug.assert(self.local_cid_index == null);
        for (&self.local_cids, 0..) |*local, i| {
            if (!local.in_use) continue;
            index.add(local.cid.bytes[0..local.cid.len], self) catch |err| {
                for (self.local_cids[0..i]) |*added| {
                    if (added.in_use) index.remove(added.cid.bytes[0..added.cid.len], self);
                }
                return err;
            };
        }
        self.local_cid_index = index;
    }

    /// Undo `registerLocalCids`. IDs that are issued from now on are not
    /// registered either. Repeatable; caller as there.
    pub fn unregisterLocalCids(self: *Connection) void {
        const index = self.local_cid_index orelse return;
        self.local_cid_index = null;
        for (&self.local_cids) |*local| {
            if (local.in_use) index.remove(local.cid.bytes[0..local.cid.len], self);
        }
    }

    /// Return the DCID length if a short-header packet targets any active local
    /// CID: the original SCID or a later CID advertised via NEW_CONNECTION_ID.
    /// Zero-length CID matching is valid only when the caller has already
    /// matched the peer address tuple.
    pub fn localDcidMatchLen(
        self: *const Connection,
        packet_bytes: []const u8,
        allow_zero_length: bool,
    ) ?usize {
        if (packet_bytes.len == 0) return null;

        var best_len: ?usize = null;

        const initial_len: usize = self.our_scid.len;
        if ((initial_len != 0 or allow_zero_length) and 1 + initial_len <= packet_bytes.len) {
            if (initial_len == 0 or std.mem.eql(u8, self.our_scid.bytes[0..initial_len], packet_bytes[1 .. 1 + initial_len])) {
                best_len = initial_len;
            }
        }

        var i: usize = 0;
        while (i < self.local_cids.len) : (i += 1) {
            const lc = self.local_cids[i];
            if (!lc.in_use) continue;

            const cid_len: usize = lc.cid.len;
            if (cid_len == 0 and !allow_zero_length) continue;
            if (1 + cid_len > packet_bytes.len) continue;
            if (cid_len != 0 and !std.mem.eql(u8, lc.cid.bytes[0..cid_len], packet_bytes[1 .. 1 + cid_len])) continue;

            if (best_len == null or cid_len > best_len.?) {
                best_len = cid_len;
            }
        }

        return best_len;
    }

    /// Check if a trailing 16-byte token matches any known stateless reset token.
    /// Heuristic detection of stateless reset (short header random body + 16-byte trailing token).
    pub fn looksLikeStatelessReset(self: *const Connection, pkt: []const u8) bool {
        if (pkt.len < 5 + 16) return false; // need at least short header + token
        // Per RFC 9000 §10.3, stateless reset is short header with random looking body and 16-byte token at end
        const tail = pkt[pkt.len - 16 ..];
        var i: usize = 0;
        while (i < self.reset_tokens.items.len) : (i += 1) {
            // fips-exempt: non-security — constant-time compare, not a FIPS algorithm.
            if (std.crypto.timing_safe.eql([16]u8, self.reset_tokens.items[i].token, tail[0..16].*)) return true;
        }
        return false;
    }

    /// Record an ECN mark observed on an incoming datagram for the given PN space.
    /// ecn_bits: least-significant two bits of the IP ECN field (00=Not-ECT, 10=ECT(0), 01=ECT(1), 11=CE).
    /// Incorporate observed ECN bits for a received datagram into per-space counters for ACK_ECN emission.
    pub fn onEcnMark(self: *Connection, space: recovery.PacketNumberSpace, ecn_bits: u8) void {
        const b: u8 = ecn_bits & 0x03;
        var ctr: *EcnCounter = switch (space) {
            .Initial => &self.ecn_initial,
            .Handshake => &self.ecn_handshake,
            .Application => &self.ecn_app,
        };
        switch (b) {
            0x01 => ctr.ect1 +%= 1, // ECT(1)
            0x02 => ctr.ect0 +%= 1, // ECT(0)
            0x03 => ctr.ce +%= 1, // CE
            else => {},
        }
        if (b != 0) ctr.seen_any = true;
        // The counts ride in the next ACK this endpoint owes. A mark alone
        // does not owe an ACK: almost every datagram is ECT-marked, including
        // ACK-only ones, and answering those with an ACK made two endpoints
        // exchange ACKs forever (RFC 9000 §13.2.1: a non-ack-eliciting packet
        // MUST NOT be sent in response to a non-ack-eliciting packet;
        // SONNY-6478). `ecn_app_ack_pending` is only set when an ACK owed for
        // an ack-eliciting packet could not be sent.
    }

    /// Return ECN counts for ACK_ECN emission in the given PN space if any ECN
    /// marks were observed; otherwise return null to emit a plain ACK.
    /// Retrieve ECN counters for given PN space or null if none observed (emit ACK vs ACK_ECN).
    pub fn getAckEcn(self: *const Connection, space: recovery.PacketNumberSpace) ?frame.EcnCounts {
        const ctr: *const EcnCounter = switch (space) {
            .Initial => &self.ecn_initial,
            .Handshake => &self.ecn_handshake,
            .Application => &self.ecn_app,
        };
        // Emit ACK_ECN only when at least one ECN mark was observed in this space.
        // Use counters directly to avoid relying on the seen_any latch in edge-ordering cases.
        if (ctr.ect0 == 0 and ctr.ect1 == 0 and ctr.ce == 0) return null;
        return .{ .ect0 = ctr.ect0, .ect1 = ctr.ect1, .ce = ctr.ce };
    }

    /// Install sender callback (paced) used by endpoint for actual datagram emission.
    pub fn setSender(self: *Connection, ctx: *anyopaque, f: SendFn) void {
        self.sender_ctx = ctx;
        self.sender_fn = f;
    }

    /// Install PTO-dirty notification callback (#182). The endpoint sets this
    /// so it can maintain an O(dirty) set of connections needing PTO arming
    /// instead of scanning all active connections every poll cycle. The
    /// callback is invoked by `markPtoDirty()` and should be cheap (insert
    /// into the endpoint's dirty set under its leaf mutex).
    pub fn setPtoDirtyNotifier(
        self: *Connection,
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque, conn: *Connection) void,
    ) void {
        self.pto_dirty_notify_ctx = ctx;
        self.pto_dirty_notify_fn = f;
        if (self.pto_dirty.load(.acquire)) f(ctx, self);
    }

    /// Mark the connection as needing PTO timer recomputation. This is the
    /// canonical setter for `pto_dirty`: it sets the flag and notifies the
    /// endpoint via `pto_dirty_notify_fn` so the dirty-set is kept current.
    /// All `pto_dirty = true` assignments in the codebase route through here.
    pub fn markPtoDirty(self: *Connection) void {
        // Setter-side memoization: only notify on the false→true transition.
        // Repeated calls while already dirty are a no-op, which is what the
        // hashset-based dirty list expects. Atomic exchange pairs with the
        // endpoint poll loop's clear-before-compute so concurrent send progress
        // cannot be lost while the poll thread is re-arming timers.
        if (self.pto_dirty.swap(true, .acq_rel)) return;
        if (self.pto_dirty_notify_fn) |f| {
            if (self.pto_dirty_notify_ctx) |ctx| f(ctx, self);
        }
    }

    /// Install an optional readable-stream callback. The callback is invoked
    /// after `pushStreamFrame()` releases `Connection.mu`, so it can enqueue
    /// application work without participating in QUIC's connection lock order.
    ///
    /// It runs inside a poll, on a thread that holds a reference to the
    /// connection: only hand over the work. It must not connect, destroy a
    /// connection or poll on the same endpoint: that can wait for this thread
    /// itself. The server objects of `transport.zig` wait for polls and return
    /// `error.CalledFromPoll` here. `ctx` must outlive the connection, because
    /// clearRxReadyNotifier does not wait for a callback that is running.
    pub fn setRxReadyNotifier(
        self: *Connection,
        ctx: *anyopaque,
        f: RxReadyFn,
    ) void {
        self.rx_ready_notify_ctx = ctx;
        self.rx_ready_notify_fn = f;
    }

    pub fn clearRxReadyNotifier(self: *Connection) void {
        self.rx_ready_notify_ctx = null;
        self.rx_ready_notify_fn = null;
    }

    pub fn notifyRxReady(self: *Connection) void {
        const f = self.rx_ready_notify_fn orelse return;
        const ctx = self.rx_ready_notify_ctx orelse return;
        f(ctx, self);
    }

    pub fn setCloseNotifier(
        self: *Connection,
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque, conn: *Connection) void,
    ) void {
        self.close_notify_ctx = ctx;
        self.close_notify_fn = f;
        if (self.closed) self.notifyClosed();
    }

    /// Stop counting this connection as one with an unvalidated address. Any
    /// thread, repeatable.
    pub fn releaseUnvalidatedSlot(self: *Connection) void {
        const count = self.unvalidated_slot.swap(null, .acq_rel) orelse return;
        _ = count.fetchSub(1, .acq_rel);
    }

    /// Stop counting this connection for `max_connections`. Any thread,
    /// repeatable.
    ///
    /// This happens when it closes, not when it is freed: the application
    /// frees connections in its own time, and must not lock out new clients by
    /// that. The application bounds the memory of those it holds by destroying
    /// them; the others count as `Endpoint.unowned_retired`.
    fn releaseOpenSlot(self: *Connection) void {
        const count = self.open_slot.swap(null, .acq_rel) orelse return;
        _ = count.fetchSub(1, .acq_rel);
    }

    /// Stop counting this connection as half open. Any thread, repeatable.
    pub fn releaseHalfOpenSlot(self: *Connection) void {
        const count = self.half_open_slot.swap(null, .acq_rel) orelse return;
        _ = count.fetchSub(1, .acq_rel);
    }

    /// The error for a read that finds nothing. Caller holds `mu` since it
    /// looked, so that nothing was delivered in between.
    ///
    /// ConnectionClosed is final. A poll worker may have taken a packet before
    /// the close and deliver its frames after it, but it holds an RX reference
    /// until then; workers that come later drop their packet. So the answer is
    /// WouldBlock while there are references. The add of 0 orders this check
    /// before the next worker's reference and its look at `closed`.
    pub fn nothingReceived(self: *Connection) error{ WouldBlock, ConnectionClosed } {
        if (!self.closed or self.endpoint_rx_refs.fetchAdd(0, .acq_rel) != 0) return error.WouldBlock;
        return error.ConnectionClosed;
    }

    const no_close_reason = std.math.maxInt(u8);

    /// Why the connection ended, null while it is open.
    pub fn closeReason(self: *const Connection) ?CloseReason {
        if (!self.closed) return null;
        const reason = self.close_reason.load(.acquire);
        return if (reason == no_close_reason) .closed_locally else @enumFromInt(reason);
    }

    /// For a caller that closes right after it.
    pub fn setCloseReason(self: *Connection, reason: CloseReason) void {
        _ = self.close_reason.cmpxchgStrong(no_close_reason, @intFromEnum(reason), .acq_rel, .monotonic);
    }

    pub fn markClosed(self: *Connection) void {
        self.markClosedBecause(.closed_locally);
    }

    pub fn markClosedBecause(self: *Connection, reason: CloseReason) void {
        self.setCloseReason(reason);
        self.closed = true;
        self.releaseOpenSlot();
        self.notifyClosed();
    }

    fn notifyClosed(self: *Connection) void {
        const f = self.close_notify_fn orelse return;
        const ctx = self.close_notify_ctx orelse return;
        f(ctx, self);
    }

    /// AEAD_AES_128_GCM and AEAD_AES_256_GCM limits for packets of any size
    /// (RFC 9001 §6.6, Appendix B.1): packets encrypted with one key, and
    /// packets that fail authentication in one connection.
    pub const aes_gcm_confidentiality_limit: u64 = 1 << 23;
    pub const aes_gcm_integrity_limit: u64 = 1 << 52;
    /// Transport error codes for key updates and AEAD limits (RFC 9000 §20.1).
    pub const key_update_error_code: u64 = 0x0e;
    pub const aead_limit_reached_code: u64 = 0x0f;

    /// Configure optional AEAD usage limits overriding cipher defaults (tests / policy tuning).
    pub fn setAeadUsageLimits(self: *Connection, conf_limit: ?u64, integ_limit: ?u64) void {
        if (conf_limit) |v| self.aead_confidentiality_limit = v;
        if (integ_limit) |v| self.aead_integrity_limit = v;
    }

    /// Bytes that may still be sent to an address that is not validated: three
    /// times the bytes received from it, less those sent (RFC 9000 §8.1). No
    /// limit applies after validation, nor on loopback while
    /// `exempt_localhost` is set (QuicConfig.exempt_localhost, default true).
    fn amplificationCredit(self: *const Connection) u64 {
        if (self.address_validated or (self.exempt_localhost and self.isLocalhost())) return std.math.maxInt(u64);
        const limit = @as(u128, self.bytes_rx_unvalidated) * 3;
        return @intCast(@min(limit -| self.bytes_tx_unvalidated, std.math.maxInt(u64)));
    }

    /// Whether a datagram of `len` bytes stays within the anti-amplification
    /// limit. Every send checks this in `transmit` (methods_a.zig).
    pub fn withinAmplification(self: *const Connection, len: usize) bool {
        return len <= self.amplificationCredit();
    }

    /// Whether the anti-amplification limit leaves room for any byte. A packet
    /// may still be too large, so `send` can refuse it nevertheless.
    pub fn canSendUnderAmplification(self: *const Connection) bool {
        return self.withinAmplification(1);
    }

    /// Length in bytes of the packet number field of 1-RTT packet `pn`.
    /// RFC 9000 §17.1: "the sender MUST use a packet number size able to
    /// represent more than twice as large a range as the difference between
    /// the largest acknowledged packet number and the packet number being
    /// sent." Appendix A.2: the smallest length b with
    /// num_unacked <= 2^(8b-1). At least 2 bytes, as before, so that the
    /// common case does not change; the peer decodes any length (A.3).
    pub fn appPacketNumberLen(self: *const Connection, pn: u64) u3 {
        // largest_acked 0 also means none acknowledged yet (A.2 then uses
        // pn + 1); counting one more unacknowledged packet errs long.
        const num_unacked: u64 = if (self.largest_acked == 0)
            pn +| 1
        else if (pn > self.largest_acked)
            pn - self.largest_acked
        else
            1;
        if (num_unacked <= (1 << 15)) return 2;
        if (num_unacked <= (1 << 23)) return 3;
        return 4;
    }

    /// Check if the peer address is localhost (127.0.0.1 or ::1)
    pub fn isLocalhost(self: *const Connection) bool {
        // Check IPv4 localhost (127.0.0.1)
        if (self.peer.storage.family == posix.AF.INET) {
            const addr_bytes = @as([*]const u8, @ptrCast(&self.peer.storage));
            // IPv4 sockaddr_in structure: family(2) + port(2) + addr(4)
            // Check if address bytes are 127.0.0.1
            if (self.peer.len >= 8) {
                const is_127 = addr_bytes[4] == 127 and addr_bytes[5] == 0 and
                    addr_bytes[6] == 0 and addr_bytes[7] == 1;
                logger.debugPrint("[LOCALHOST] IPv4 check: {}.{}.{}.{} -> {}\n", .{
                    addr_bytes[4],
                    addr_bytes[5],
                    addr_bytes[6],
                    addr_bytes[7],
                    is_127,
                });
                return is_127;
            }
        }

        // Check IPv6 localhost (::1)
        if (self.peer.storage.family == posix.AF.INET6) {
            const addr_bytes = @as([*]const u8, @ptrCast(&self.peer.storage));
            // IPv6 sockaddr_in6 structure: family(2) + port(2) + flowinfo(4) + addr(16) + scope_id(4)
            // Check if address is ::1 (all zeros except last byte = 1)
            if (self.peer.len >= 24) {
                // Address starts at offset 8
                var i: usize = 8;
                while (i < 23) : (i += 1) {
                    if (addr_bytes[i] != 0) return false;
                }
                return addr_bytes[23] == 1;
            }
        }

        return false;
    }

    /// Whether the anti-amplification limit is used up.
    pub fn overAmplification(self: *const Connection) bool {
        return !self.canSendUnderAmplification();
    }

    /// Saturating add to RX unvalidated counter to avoid wrap.
    /// RFC 9000 §8.1 requires accurate accounting of unvalidated bytes; we
    /// saturate to stay within u64 bounds.
    /// Saturating add to unvalidated RX byte counter (pre-validation address accounting).
    pub fn addRxUnvalidated(self: *Connection, n: usize) void {
        if (self.address_validated or n == 0) return;
        const max = std.math.maxInt(u64);
        const add: u64 = @intCast(n);
        // Handshake recovery waits while the credit is too small for a probe.
        defer self.markPtoDirty();
        if (self.bytes_rx_unvalidated > max - add) {
            self.bytes_rx_unvalidated = max;
        } else {
            self.bytes_rx_unvalidated += add;
        }
    }

    /// Saturating add to TX unvalidated counter to avoid wrap.
    /// RFC 9000 §8.1 likewise constrains transmission prior to validation, so
    /// we track unvalidated TX with saturation.
    /// Saturating add to unvalidated TX byte counter used for amplification gating.
    pub fn addTxUnvalidated(self: *Connection, n: usize) void {
        if (self.address_validated or n == 0) return;
        const max = std.math.maxInt(u64);
        const add: u64 = @intCast(n);
        if (self.bytes_tx_unvalidated > max - add) {
            self.bytes_tx_unvalidated = max;
        } else {
            self.bytes_tx_unvalidated += add;
        }
    }

    // Extracted method groups for staged modularization (#75)
    const methods_a = @import("connection/methods_a.zig").bind(@This());
    const methods_b = @import("connection/methods_b.zig").bind(@This());
    const methods_c = @import("connection/methods_c.zig").bind(@This());
    const methods_retire = stream_retire.bind(@This());
    const methods_discard = stream_discard.bind(@This());
    const methods_writable = @import("connection/writable.zig").bind(@This());
    const methods_credit = recv_credit_mod.bind(@This());
    const methods_stream_end = stream_end_mod.bind(@This());
    const methods_segments = segment_limit_mod.bind(@This());
    const methods_ctrl = ctrl_retx_mod.bind(@This());
    const methods_crypto = crypto_retx.bind(@This());

    pub const storeNegotiatedAlpn = methods_a.storeNegotiatedAlpn;
    pub const storePeerTransportParams = methods_a.storePeerTransportParams;
    pub const storeLocalTransportParams = methods_a.storeLocalTransportParams;
    pub const cacheNegotiatedAlpn = methods_a.cacheNegotiatedAlpn;
    pub const cachePeerTransportParams = methods_a.cachePeerTransportParams;
    pub const setLocalTransportParameters = methods_a.setLocalTransportParameters;
    pub const hasConfirmedAppTxKeys = methods_a.hasConfirmedAppTxKeys;
    pub const sendHandshakeDoneControl = methods_a.sendHandshakeDoneControl;
    pub const storePeerLeafCertificate = methods_a.storePeerLeafCertificate;
    pub const send = methods_a.send;
    pub const maxCryptoChunk = methods_crypto.maxCryptoChunk;
    pub const packetOverhead = methods_crypto.packetOverhead;
    pub const sendInitialCrypto = methods_a.sendInitialCrypto;
    pub const sendHandshakeCrypto = methods_a.sendHandshakeCrypto;
    pub const flushClientHandshakeCrypto = methods_a.flushClientHandshakeCrypto;
    pub const pushCrypto = methods_a.pushCrypto;
    pub const SendRetry = methods_a.SendRetry;
    pub const sendRetry = methods_a.sendRetry;
    pub const classifiedSendError = methods_a.classifiedSendError;
    pub const deferHandshakeSend = methods_a.deferHandshakeSend;
    pub const armHandshakeSendTimer = methods_a.armHandshakeSendTimer;
    pub const handshakeSendTimerExpired = methods_a.handshakeSendTimerExpired;
    pub const noteHandshakeSent = methods_a.noteHandshakeSent;
    pub const dropHandshakeKeysAfterDone = methods_a.dropHandshakeKeysAfterDone;
    pub const acceptPeerTransportParameters = methods_a.acceptPeerTransportParameters;
    pub const handleInitialCrypto = methods_a.handleInitialCrypto;
    pub const handleHandshakeCrypto = methods_a.handleHandshakeCrypto;
    pub const receiveAppCrypto = methods_a.receiveAppCrypto;
    pub const checkAppCrypto = methods_a.checkAppCrypto;
    pub const maybeDeriveAppKeysAfterFlush = methods_a.maybeDeriveAppKeysAfterFlush;
    pub const getNegotiatedAlpn = methods_a.getNegotiatedAlpn;
    pub const getPeerTransportParams = methods_a.getPeerTransportParams;
    pub const getLocalTransportParams = methods_a.getLocalTransportParams;
    pub const setUseCubic = methods_a.setUseCubic;
    pub const ccOnPacketSent = methods_a.ccOnPacketSent;
    pub const ccOnAck = methods_a.ccOnAck;
    pub const ccOnLoss = methods_a.ccOnLoss;
    pub const setPeerInitialCids = methods_a.setPeerInitialCids;
    pub const pushStreamFrame = methods_a.pushStreamFrame;
    pub const pushDatagram = methods_a.pushDatagram;
    pub const popDatagram = methods_a.popDatagram;
    pub const scheduleConnPto = methods_a.scheduleConnPto;
    pub const setPtoExpiredInitial = methods_a.setPtoExpiredInitial;
    pub const setPtoExpiredHandshake = methods_a.setPtoExpiredHandshake;
    pub const setPtoExpiredApp = methods_a.setPtoExpiredApp;
    pub const sendDirect = methods_a.sendDirect;
    pub const sendThrough = methods_a.sendThrough;
    pub const sendPathChallenge = methods_a.sendPathChallenge;
    pub const sendPathChallengeAt = methods_a.sendPathChallengeAt;
    pub const onPathValidationTimeout = methods_a.onPathValidationTimeout;
    pub const onPathResponse = methods_a.onPathResponse;
    pub const resetPathValidation = methods_a.resetPathValidation;
    pub const probePathBeingLeft = methods_a.probePathBeingLeft;
    pub const sendControlFrames = methods_a.sendControlFrames;
    pub const enable0RTT = methods_a.enable0RTT;
    pub const accept0RTT = methods_a.accept0RTT;
    pub const advertiseInitialFlowControl = methods_a.advertiseInitialFlowControl;
    pub const maybeEmitHandshakeKeyLog = methods_a.maybeEmitHandshakeKeyLog;
    pub const maybeEmitApplicationKeyLog = methods_a.maybeEmitApplicationKeyLog;
    pub const maybeEmitTxKeyUpdateLog = methods_a.maybeEmitTxKeyUpdateLog;
    pub const maybeEmitRxKeyUpdateLog = methods_a.maybeEmitRxKeyUpdateLog;

    pub const checkDatagramSize = methods_b.checkDatagramSize;
    pub const maxDatagramPayload = methods_b.maxDatagramPayload;
    pub const sendDatagram = methods_b.sendDatagram;
    pub const openStream = methods_b.openStream;
    pub const openStreamUnlocked = methods_b.openStreamUnlocked;
    pub const writeStream = methods_b.writeStream;
    pub const writeStreamUnlocked = methods_b.writeStreamUnlocked;
    pub const readStream = methods_b.readStream;
    pub const readStreamUnlocked = methods_b.readStreamUnlocked;
    pub const closeStream = methods_b.closeStream;
    pub const resetStream = methods_b.resetStream;
    pub const handleStopSending = methods_b.handleStopSending;
    pub const handleResetStream = methods_b.handleResetStream;
    pub const teardownStream = methods_b.teardownStream;
    pub const onAckReceived = methods_b.onAckReceived;
    pub const onAckReceivedSpace = methods_b.onAckReceivedSpace;
    pub const checkAck = methods_b.checkAck;
    pub const trackedPacketLost = methods_b.trackedPacketLost;
    pub const resetPtoBackoffInitial = methods_b.resetPtoBackoffInitial;
    pub const resetPtoBackoffHandshake = methods_b.resetPtoBackoffHandshake;
    pub const resetPtoBackoffApp = methods_b.resetPtoBackoffApp;
    pub const cancelPtoInitial = methods_b.cancelPtoInitial;
    pub const cancelPtoHandshake = methods_b.cancelPtoHandshake;
    pub const cancelPtoApp = methods_b.cancelPtoApp;
    pub const discardSpaceRecovery = methods_b.discardSpaceRecovery;
    pub const handshakePtoDue = methods_b.handshakePtoDue;
    pub const armRecoveryTimers = methods_b.armRecoveryTimers;
    pub const onLossTimerExpired = methods_b.onLossTimerExpired;
    pub const computeAndMaybeArmPto = methods_b.computeAndMaybeArmPto;
    pub const appPtoDue = methods_b.appPtoDue;
    pub const pmtudStart = methods_b.pmtudStart;
    pub const pmtudArm = methods_b.pmtudArm;
    pub const pmtudOnTimer = methods_b.pmtudOnTimer;
    pub const pmtudOnAckProgress = methods_b.pmtudOnAckProgress;
    pub const computeAndMaybeArmPtoInitial = methods_b.computeAndMaybeArmPtoInitial;
    pub const computeAndMaybeArmPtoHandshake = methods_b.computeAndMaybeArmPtoHandshake;
    pub const sendPtoProbeInitial = methods_crypto.sendPtoProbeInitial;
    pub const sendPtoProbeHandshake = methods_crypto.sendPtoProbeHandshake;
    pub const canSendCrypto = methods_crypto.canSendCrypto;
    pub const flushEarlyClose = methods_crypto.flushEarlyClose;
    pub const unlockRxSerial = methods_crypto.unlockRxSerial;
    pub const handshakeProbeBlocked = methods_crypto.handshakeProbeBlocked;
    pub const handshakePtoDeadlineNs = methods_crypto.handshakePtoDeadlineNs;
    pub const handshakePtoDeadlineLazy = methods_crypto.handshakePtoDeadlineLazy;
    pub const noteCryptoSent = methods_crypto.noteCryptoSent;
    pub const adoptFlight = methods_crypto.adoptFlight;
    pub const unsentCrypto = methods_crypto.unsentCrypto;
    pub const repeatServerHello = methods_crypto.repeatServerHello;
    pub const hasUnsentFlight = methods_crypto.hasUnsentFlight;
    pub const notePendingInitialSent = methods_crypto.notePendingInitialSent;
    pub const onAckCrypto = methods_crypto.onAckCrypto;
    pub const pollTlsCrypto = methods_crypto.pollTlsCrypto;
    pub const resendLostCrypto = methods_crypto.resendLostCrypto;
    pub const sendInitialFlight = methods_crypto.sendInitialFlight;
    pub const resetCryptoRecovery = methods_crypto.resetCryptoRecovery;
    pub const sendPtoProbeApp = methods_b.sendPtoProbeApp;
    pub const sendConnectionClose = methods_b.sendConnectionClose;
    pub const closeByApplication = methods_b.closeByApplication;
    pub const readStreamResult = methods_b.readStreamResult;
    pub const deriveHandshakeKeys = methods_b.deriveHandshakeKeys;
    pub const deriveAppKeys = methods_b.deriveAppKeys;
    pub const shortHeaderDcid = methods_b.shortHeaderDcid;
    pub const zeroKeys = methods_b.zeroKeys;
    pub const maybeTriggerKeyUpdateOnSend = methods_b.maybeTriggerKeyUpdateOnSend;
    pub const maybeFinalizeKeyUpdateOnAck = methods_b.maybeFinalizeKeyUpdateOnAck;
    pub const syncTxKeysAfterRxUpdate = methods_b.syncTxKeysAfterRxUpdate;
    pub const peerKeyUpdateAllowed = methods_b.peerKeyUpdateAllowed;
    pub const enforceConfidentialityLimit = methods_b.enforceConfidentialityLimit;

    pub const readAnyStream = methods_c.readAnyStream;
    pub const onShortHeaderPacketSent = methods_c.onShortHeaderPacketSent;
    pub const sendPmtudProbe = methods_c.sendPmtudProbe;
    pub const onIcmpPacketTooBig = methods_c.onIcmpPacketTooBig;
    pub const onAeadAuthFailure = methods_c.onAeadAuthFailure;
    pub const countAeadAuthFailure = methods_c.countAeadAuthFailure;
    pub const onPacketSent = methods_c.onPacketSent;
    pub const ensureStreamTxInit = methods_c.ensureStreamTxInit;
    pub const ensureStreamRx = methods_c.ensureStreamRx;
    pub const isPeerInitiatedStream = methods_c.isPeerInitiatedStream;
    pub const validatePeerStreamLimit = methods_c.validatePeerStreamLimit;
    pub const validateRecvStream = methods_c.validateRecvStream;
    pub const validateSendStream = methods_c.validateSendStream;
    pub const isStreamKnown = methods_c.isStreamKnown;
    pub const queueIncomingStream = methods_c.queueIncomingStream;
    pub const acceptStream = methods_c.acceptStream;
    pub const acceptNewStream = methods_c.acceptNewStream;
    pub const unqueueIncomingStream = methods_c.unqueueIncomingStream;
    pub const discardStream = methods_discard.discardStream;
    pub const creditDropped = methods_discard.creditDropped;
    pub const hasIncomingStreams = methods_c.hasIncomingStreams;
    pub const getFirstStream = methods_c.getFirstStream;
    pub const initialPeerStreamLimit = methods_c.initialPeerStreamLimit;
    pub const exceedsPeerStreamCount = methods_c.exceedsPeerStreamCount;
    pub const applyPeerTransportParameters = methods_c.applyPeerTransportParameters;
    pub const canIssueNewConnectionId = methods_c.canIssueNewConnectionId;
    pub const onIssuedNewConnectionId = methods_c.onIssuedNewConnectionId;
    pub const issueNewConnectionId = methods_c.issueNewConnectionId;
    pub const ensureLocalConnectionIdSupply = methods_c.ensureLocalConnectionIdSupply;
    pub const flushPendingNewConnectionIds = methods_c.flushPendingNewConnectionIds;
    pub const markPendingNewCid = methods_c.markPendingNewCid;
    pub const writePendingNewConnectionIds = methods_c.writePendingNewConnectionIds;
    pub const onRetireConnectionId = methods_c.onRetireConnectionId;
    pub const acquireLocalCid = methods_c.acquireLocalCid;
    pub const issueNewConnectionIdRotating = methods_c.issueNewConnectionIdRotating;

    pub const hasStreamState = methods_retire.hasStreamState;
    pub const retireResetStream = methods_retire.retireResetStream;
    pub const isStreamRetired = methods_retire.isStreamRetired;
    pub const admitStream = methods_retire.admitStream;
    pub const maybeRetireStream = methods_retire.maybeRetireStream;
    pub const returnStreamSlot = methods_retire.returnStreamSlot;
    pub const releaseStreamState = methods_retire.releaseStreamState;
    pub const retiredStreamEnd = methods_retire.retiredStreamEnd;
    pub const noteStreamPacketTracked = methods_retire.noteStreamPacketTracked;
    pub const noteStreamPacketReleased = methods_retire.noteStreamPacketReleased;
    pub const maybeSendMaxStreams = methods_retire.maybeSendMaxStreams;
    pub const setReceiveWindows = methods_credit.setReceiveWindows;
    pub const creditConnection = methods_credit.creditConnection;
    pub const creditDiscarded = methods_credit.creditDiscarded;
    pub const flushMaxData = methods_credit.flushMaxData;
    pub const onDataBlocked = methods_credit.onDataBlocked;
    pub const max_aborted_local_streams = recv_credit_mod.max_aborted_local_streams;
    pub const noteStreamAborted = methods_credit.noteStreamAborted;
    pub const tooManyAbortedStreams = methods_credit.tooManyAbortedStreams;
    pub const dropRetiredData = methods_credit.dropRetiredData;
    pub const max_buffered_segments = segment_limit_mod.max_buffered_segments;
    pub const countSegments = methods_segments.countSegments;
    pub const refusesForSegments = methods_segments.refusesForSegments;
    pub const unendedSendSize = methods_stream_end.unendedSendSize;
    pub const endStreamAtPeer = methods_stream_end.endStreamAtPeer;
    pub const flushStreamEnds = methods_stream_end.flushStreamEnds;
    pub const requirePeerStreamCredit = methods_writable.requirePeerStreamCredit;
    pub const waitForCredit = methods_writable.waitForCredit;
    pub const wakeStream = methods_writable.wakeStream;
    pub const wakeStreams = methods_writable.wakeStreams;
    pub const popWritableStream = methods_writable.popWritableStream;
    pub const forgetWaitingStream = methods_writable.forgetWaitingStream;
    pub const noteControlPacket = methods_ctrl.noteControlPacket;
    pub const onAckControlFrames = methods_ctrl.onAckControlFrames;
    pub const flushPendingRetireConnectionIds = methods_ctrl.flushPendingRetireConnectionIds;
    pub const deinitControlTracking = methods_ctrl.deinitControlTracking;
    pub const onStreamDataBlocked = methods_ctrl.onStreamDataBlocked;
};

/// Local CID entry (minimal for now). Will be expanded with expiration/retire markers.
const LocalCid = struct {
    in_use: bool = false,
    sequence: u64 = 0,
    cid: Cid = .{},
    reset_token: [16]u8 = [_]u8{0} ** 16,
};

const PeerCid = struct {
    in_use: bool = false,
    sequence: u64 = 0,
    cid: Cid = .{},
};

const deriveStatelessResetToken = reset_token.deriveStatelessResetToken;
pub const testDeriveStatelessResetToken = reset_token.testDeriveStatelessResetToken;
