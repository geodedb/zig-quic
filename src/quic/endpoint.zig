// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Endpoint skeleton with UDP send/recv (thread-safe for multi-connection handling).
//!
//! ## Threading Model (CWE-366 Mitigation)
//!
//! **IMPORTANT**: This implementation uses the following threading model:
//!
//! 1. **I/O Thread**: A single thread should call `poll()` and process incoming packets.
//!    This thread handles packet decryption, frame parsing, and state updates.
//!
//! 2. **Application Threads**: Multiple threads may safely call:
//!    - `accept()` - Accept new incoming connections
//!    - `Connection.readStream()` - Read data from streams
//!    - `Connection.writeStream()` - Write data to streams
//!    - `Connection.acceptStream()` - Accept peer-initiated streams
//!
//! **Thread Safety Implementation**:
//! - `current_io_endpoint` is `threadlocal` to support multiple endpoints in separate threads
//! - Each `Connection` has a `mu: std.Io.Mutex` protecting internal state
//! - Stream maps (`streams_rx`, `stream_txs`) are protected by the connection mutex
//! - All public stream APIs acquire the connection mutex before accessing state
//!
//! **Lock Ordering**: Always acquire endpoint lock before connection lock to prevent deadlocks.
//!
//! Implements the endpoint responsibilities from RFC 9000 (§§5–9, §14) including
//! packet processing, path validation, and PMTUD timers, plus recovery plumbing
//! from RFC 9002 (§6). TLS credential loading follows RFC 9001 §4 requirements.

const std = @import("std");
const compat = @import("compat");
const cfg = @import("config.zig");
const lb = @import("loop_backend.zig");
const conn_mod = @import("quic_conn");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const ks = @import("quic_tls");
const sig = @import("sig");
const x509 = @import("x509");
const crypto = @import("quic_crypto");
const crypto_backend = @import("crypto_backend");
const varint = @import("quic_varint");
const token_mod = @import("quic_token");
const recovery = @import("quic_recovery");
// Import transport parameters via dedicated module to avoid duplicate root file compilation
const tp = @import("quic_transport_params");
const logger = @import("quic_logger");
const byteorder = @import("byteorder");
const utils = @import("endpoint/utils.zig");
const lookup = @import("endpoint/lookup.zig");
const incoming = @import("endpoint/incoming.zig");
const frame_handler = @import("endpoint/frame_handler.zig");
const handshake_integration = @import("endpoint/handshake_integration.zig");
const client_mod = @import("endpoint/client.zig");
const io_mod = @import("endpoint/io.zig");
const lifecycle_mod = @import("endpoint/lifecycle.zig");
const ep_types = @import("types");
const transport_mod = @import("endpoint/transport.zig");
const udp_transport_mod = @import("endpoint/udp_transport.zig");
const build_options = @import("quic_build_options");

// Parallel batch operations (used by recovery.zig for loss detection;
// batch crypto in endpoint.zig disabled pending pre-decrypted fast path)
// const parallel = @import("parallel");

const posix = std.posix;
const builtin = @import("builtin");

// CANARY: REQ=REQ-QUIC-HC-033; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PollCycleFairnessBudget; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
// Do not let one endpoint poll call drain an unbounded UDP burst before
// returning to Geode's poll wrapper. The wrapper wakes parked stream readers
// after every pollWithStats() return; without this budget a high fan-out HELLO
// storm can keep the I/O thread inside Phase 4 while handlers wait on
// already-arrived stream data. Keep the cap to one UDP batch: 1024-way app
// traffic showed 100+ packet cycles monopolizing short-header processing long
// enough to push response recovery into client retry deadlines.
const client_max_packets_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap;

// CANARY: REQ=REQ-QUIC-HC-142; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ServerBurstReceiveBudget; STATUS=TESTED; TEST=endpoint_server_poll_budget_drains_multiple_udp_batches; OWNER=transport; UPDATED=2026-05-28
// Servers are the fan-in side of Geode's high-parallel workloads. With 1000s of
// clients, a single 64-packet drain leaves request and retransmit datagrams in
// the kernel FIFO long enough that clients enter PTO despite the query engine
// being idle. Keep clients at one batch for fast app wakeups, but let servers
// drain a bounded four-batch slice per poll call so the receive queue does not
// become the loss source during synchronized request bursts.
const server_poll_receive_batches: usize = 4;
const server_max_packets_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap * server_poll_receive_batches;
const server_short_header_receive_batches: usize = server_poll_receive_batches;
const server_max_short_header_packets_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap * server_short_header_receive_batches;

// CANARY: REQ=REQ-QUIC-HC-150; FEATURE="QUIC High-Concurrency Requests"; ASPECT=SocketDrainCapVsProcessingBudget; STATUS=TESTED; TEST=endpoint_socket_drain_cap_exceeds_initial_processing_budget; OWNER=transport; UPDATED=2026-06-14
// Acceptor-wedge RC-A: the per-cycle socket DRAIN cap must be strictly larger
// than the Initial PROCESSING budget. pollWithStats processes up to
// `server_max_packets_per_poll_cycle` expensive new-connection Initials per
// cycle and SHEDS (cheaply discards; client PTO retransmits) any beyond that —
// but only while it is still allowed to keep READING from the socket. When the
// master read cap equalled the Initial processing budget, the loop stopped
// reading at the same point it stopped processing, so the shed path never ran
// and a connection-kill / reconnect storm let the kernel `:PORT` UDP rx_queue
// back up to the geode acceptor-watchdog threshold (8 MiB) -> exit(70)
// (geode docs/bugs/2026-06-03-acceptor-wedge-connection-burst-new-conns-refused.md
// and 2026-06-04-cluster-raft-no-stable-quorum-writes-time-out.md). Draining a
// much larger slice per cycle — cheap shedding of surplus Initials — keeps the
// kernel buffer bounded INDEPENDENT of how much expensive processing the cycle
// can afford. Sized to drain a full 16 MiB SO_RCVBUF of ~1.4 KB datagrams in a
// couple of cycles; runtime-tunable for k8s churn validation without a rebuild
// (see setServerSocketDrainPackets / geode GEODE_QUIC_DRAIN_PACKETS).
// Sized to drain a full 16 MiB SO_RCVBUF of ~1.4 KB datagrams in ONE cycle
// (≈11.7k packets) so a single poll cycle empties the kernel buffer rather than
// leaving a tail that the next storm-burst tops back up (acceptor-wedge RC-A
// iteration 2, 2026-06-15: v0.1.28's 4-batch drain cap cut wedge frequency but
// did NOT keep the kernel rx_queue under the 8 MiB watchdog threshold at k8s
// scale — same ~11.4 MB magnitude — because draining was still gated behind the
// 256-Initial ep.mu-serialized processing budget below).
const server_socket_drain_batches: usize = 256;
const server_max_socket_drain_packets_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap * server_socket_drain_batches;

// CANARY: REQ=REQ-QUIC-HC-151; FEATURE="QUIC High-Concurrency Requests"; ASPECT=InitialProcessingBudgetBackpressure; STATUS=TESTED; TEST=acceptor_drain_budget; OWNER=transport; UPDATED=2026-06-15
// Per-poll-cycle server NEW-CONNECTION (Initial) PROCESSING budget — DECOUPLED
// from server_max_packets_per_poll_cycle (acceptor-wedge RC-A iteration 2).
// Processing an Initial creates TLS+connection state under the global endpoint
// mutex; with 16 poll workers the per-cycle Initial budget is the dominant ep.mu
// contention source. v0.1.28 left this at 256 (== the old master cap), so each
// worker ground through 256 ep.mu-serialized Initial processings BEFORE it
// reached the cheap lock-free shed phase — 16 workers all blocked on ep.mu meant
// almost none were draining the socket, and the kernel rx_queue still wedged.
// Drop it to ONE UDP batch: a worker processes ≤64 new Initials then SHEDS the
// rest (read-and-discard, lock-free; client PTO retransmits) for the remainder
// of the socket-drain cap. This is load-shedding backpressure under a reconnect
// storm: the server accepts new connections at a steady bounded rate while the
// lock-free shed keeps the kernel buffer drained. Normal load is unaffected (the
// budget is only hit when Initials exceed one batch/cycle). Runtime-tunable for
// k8s churn validation without a rebuild (setServerInitialProcessingBudget /
// geode GEODE_QUIC_INITIAL_BUDGET).
const server_initial_processing_budget_default: usize = udp_transport_mod.UdpBatchCap;

// Runtime override of the server socket-drain cap. Set once at startup
// (single-threaded) before poll workers start; read on the poll hot path. 0
// restores the compiled default. Mirrors geode's GEODE_QUIC_DESTROY_BATCH knob.
var server_socket_drain_packets_runtime: usize = server_max_socket_drain_packets_per_poll_cycle;

// Runtime override of the server Initial-processing budget (see above). 0
// restores the compiled default. Startup write; poll-hot-path read.
var server_initial_processing_runtime: usize = server_initial_processing_budget_default;

/// Override the per-cycle server socket-drain cap (0 = compiled default). Must
/// stay strictly above the Initial/short-header processing budgets, or the
/// rx-queue shed path in pollWithStats is defeated (see the const comment above).
pub fn setServerSocketDrainPackets(n: usize) void {
    server_socket_drain_packets_runtime = if (n == 0) server_max_socket_drain_packets_per_poll_cycle else n;
}

/// Current server socket-drain cap (datagrams READ per poll cycle).
/// For observability / tests.
pub fn serverSocketDrainPackets() usize {
    return server_socket_drain_packets_runtime;
}

/// Override the per-cycle server Initial (new-connection) PROCESSING budget
/// (0 = compiled default = one UDP batch). Surplus Initials beyond it are shed
/// (lock-free; client PTO retransmits) so the socket-drain stays cheap under a
/// reconnect storm. Must stay BELOW the socket-drain cap or the shed never runs.
pub fn setServerInitialProcessingBudget(n: usize) void {
    server_initial_processing_runtime = if (n == 0) server_initial_processing_budget_default else n;
}

/// Per-poll-cycle server Initial PROCESSING budget (expensive new-connection
/// work). Surplus Initials beyond this are shed; the socket-drain cap must stay
/// strictly above it (acceptor-wedge RC-A). For observability / tests.
pub fn serverInitialProcessingBudget() usize {
    return maxInitialPacketsPerPollCycleForRole(.Server);
}

/// Master per-poll-cycle cap on datagrams READ from the socket (distinct from
/// the per-class PROCESSING budgets). Clients keep the one-batch fairness budget
/// (unchanged); servers drain a large slice so a reconnect storm cannot back the
/// kernel rx_queue up while expensive processing stays bounded by the
/// Initial/short-header budgets.
fn maxSocketDrainPacketsForRole(role: EndpointRole) usize {
    return switch (role) {
        // Clients are not the fan-in side; keep the one-batch fairness budget so
        // app wakeups stay prompt (unchanged behaviour).
        .Client => client_max_packets_per_poll_cycle,
        // Servers drain a large slice so a reconnect storm cannot back up the
        // kernel rx_queue; expensive processing stays bounded by the separate
        // per-class processing budgets (Initial/short-header), beyond which
        // surplus Initials are shed instead of stalling the drain.
        .Server => server_socket_drain_packets_runtime,
    };
}

pub const generic_long_header_dispatch_serializes_tls_for_test = true;

fn maxPacketsPerPollCycleForRole(role: EndpointRole) usize {
    return switch (role) {
        .Client => client_max_packets_per_poll_cycle,
        .Server => server_max_packets_per_poll_cycle,
    };
}

// CANARY: REQ=REQ-QUIC-HC-123; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderPollBudget; STATUS=TESTED; TEST=endpoint_short_header_poll_budget; OWNER=transport; UPDATED=2026-05-28
// Application packets run decrypt, STREAM delivery, ACK/recovery, and ACK
// generation on the endpoint receive path. Keep clients at the one-batch
// fairness budget, but let servers use the bounded multi-batch drain so
// synchronized request bursts do not remain in the kernel FIFO long enough to
// enter PTO. Same-connection contention is shed inside the short-header handler.
fn maxShortHeaderPacketsPerPollCycleForRole(role: EndpointRole) usize {
    return switch (role) {
        .Client => maxPacketsPerPollCycleForRole(role),
        .Server => server_max_short_header_packets_per_poll_cycle,
    };
}

// CANARY: REQ=REQ-QUIC-HC-059; FEATURE="QUIC High-Concurrency Requests"; ASPECT=LongHeaderPollBudget; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
// Long-header Initial packets create new TLS state and are the slowest packet
// class in a fan-in storm. Cap *new Initial* processing at the same bounded
// packet-cycle budget as the rest of receive processing. The Initial and
// Handshake paths now split endpoint-map admission from per-connection crypto,
// so keeping the full cycle avoids forcing the connection-tail into PTO backoff
// while still returning to the embedding poll wrapper at a predictable cadence.
fn maxInitialPacketsPerPollCycleForRole(role: EndpointRole) usize {
    return switch (role) {
        // Client keeps the one-batch fairness budget (unchanged).
        .Client => client_max_packets_per_poll_cycle,
        // Server: small, decoupled new-connection processing budget so the
        // lock-free shed-drain engages almost immediately and keeps the kernel
        // rx_queue bounded under a reconnect storm (acceptor-wedge RC-A it. 2).
        .Server => server_initial_processing_runtime,
    };
}

// CANARY: REQ=REQ-QUIC-HC-058; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PendingHandshakeRetryBudget; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
// Retry deferred server Handshake flights in bounded batches. Under 128+
// simultaneous clients, one poll tick can accumulate every connection in
// pending_hs_send_set; retrying all of them before returning to Geode's poll
// wrapper creates multi-second poll cycles and strands already-readable stream
// data. Keep this aligned with the UDP batch size so handshake catch-up remains
// progressive without monopolizing the poll loop.
const max_pending_hs_send_retries_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap;

/// The longest wait of a poll while handshake output, or a connection whose
/// timers are not armed yet, waits for the next one. Not 0: another thread may
/// hold the mutex that they wait for.
const pending_work_wait_ms: i32 = 10;

// CANARY: REQ=REQ-QUIC-HC-090; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PtoDirtyPollBudget; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
// ACK processing can mark hundreds of active connections PTO-dirty at once.
// Recomputing every dirty connection in a single endpoint poll call creates
// multi-hundred-ms poll cycles that delay RX delivery for unrelated streams.
// Keep the dirty set as the durable queue and drain a bounded slice per tick.
const max_pto_dirty_recomputes_per_poll_cycle: usize = udp_transport_mod.UdpBatchCap;

// Endpoint (RFC-9000):  An entity that can participate in a QUIC connection by
//       generating, receiving, and processing QUIC packets.  There are
//       only two types of endpoints in QUIC: client and server.

// TEST-ONLY: outbound capture entry (peer + owned bytes)
const OutCaptured = struct { peer: conn_mod.SockAddr, bytes: []u8 };

// Thread-local variable to allow callbacks to access endpoint
// Must be threadlocal to support multiple endpoints in different threads
threadlocal var current_io_endpoint: ?*Endpoint = null;

// Note: Byte order conversion functions moved to utils module
inline fn portFromNetwork(value: u16) u16 {
    return utils.portFromNetwork(value);
}

inline fn portToNetwork(value: u16) u16 {
    return utils.portToNetwork(value);
}

inline fn addrToNetwork(value: u32) u32 {
    return utils.addrToNetwork(value);
}

fn nowNsMonotonic() i128 {
    // Keep the wall-clock domain used by the connection and recovery deadlines.
    return compat.nanoTimestamp();
}

/// Delay before a path validation timer tries again when a receive worker is
/// busy with the connection: the timer resolution, as that takes far less.
const path_validation_busy_retry_ms: u32 = 1;

fn elapsedNsSince(start_ns: i128) u64 {
    const end_ns = nowNsMonotonic();
    if (end_ns <= start_ns) return 0;
    return @intCast(end_ns - start_ns);
}

fn nowMsMonotonic() i64 {
    const ms: i128 = @divTrunc(nowNsMonotonic(), std.time.ns_per_ms);
    return @as(i64, @intCast(ms));
}

/// Returns true if a timer with the given (deadline_ms, deadline_ns_extra) has
/// expired relative to (now_ms, now_ns). Sub-millisecond precision used by
/// schedulePacedNs (#158).
fn timerExpired(deadline_ms: i64, deadline_ns_extra: u32, now_ms: i64, now_ns: i128) bool {
    if (deadline_ns_extra == 0) return deadline_ms <= now_ms;
    const deadline_ns: i128 = @as(i128, deadline_ms) * std.time.ns_per_ms + @as(i128, deadline_ns_extra);
    return deadline_ns <= now_ns;
}

fn encodeVersionNegotiationPacket(
    dcid: []const u8,
    scid: []const u8,
    supported_versions: []const u32,
    out_buf: []u8,
) ![]u8 {
    const min_len = 1 + 4 + 1 + dcid.len + 1 + scid.len + (supported_versions.len * 4);
    if (out_buf.len < min_len) return error.BufferTooSmall;

    var i: usize = 0;
    // Long header with random type-specific bits. Decorative for Version
    // Negotiation (RFC 9000 §17.2.1); a 0 fallback on entropy failure is fine.
    out_buf[i] = 0b10000000 | @as(u8, @truncate(blk: {
        var seed: [1]u8 = .{0};
        @import("compat").secureRandomBytes(&seed) catch {};
        break :blk seed[0];
    } & 0x3F));
    i += 1;
    // Version = 0x00000000 (Version Negotiation packet)
    std.mem.writeInt(u32, out_buf[i..][0..4], 0, .big);
    i += 4;
    out_buf[i] = @intCast(dcid.len);
    i += 1;
    @memcpy(out_buf[i..][0..dcid.len], dcid);
    i += dcid.len;
    out_buf[i] = @intCast(scid.len);
    i += 1;
    @memcpy(out_buf[i..][0..scid.len], scid);
    i += scid.len;
    for (supported_versions) |v| {
        std.mem.writeInt(u32, out_buf[i..][0..4], v, .big);
        i += 4;
    }
    return out_buf[0..i];
}

// Use canonical Timer and TimerKind from endpoint/types.zig (imported as ep_types)
const Timer = ep_types.Timer;
const TimerKind = ep_types.TimerKind;

fn timerBefore(a: Timer, b: Timer) bool {
    if (a.deadline_ms != b.deadline_ms) return a.deadline_ms < b.deadline_ms;
    if (a.deadline_ns_extra != b.deadline_ns_extra) return a.deadline_ns_extra < b.deadline_ns_extra;
    return a.id < b.id;
}

fn timerIndexSetExisting(timer_index: *std.AutoHashMap(u64, usize), id: u64, idx: usize) void {
    if (timer_index.getPtr(id)) |entry| {
        entry.* = idx;
    } else {
        timer_index.put(id, idx) catch |err| {
            logger.debugPrint("[ENDPOINT] timer_index put failed for id={d}: {s}\n", .{ id, @errorName(err) });
        };
    }
}

fn timerSwapIndexed(timers: *std.ArrayList(Timer), timer_index: *std.AutoHashMap(u64, usize), a: usize, b: usize) void {
    if (a == b) return;
    std.mem.swap(Timer, &timers.items[a], &timers.items[b]);
    timerIndexSetExisting(timer_index, timers.items[a].id, a);
    timerIndexSetExisting(timer_index, timers.items[b].id, b);
}

fn timerBubbleUp(timers: *std.ArrayList(Timer), timer_index: *std.AutoHashMap(u64, usize), start_idx: usize) void {
    var idx = start_idx;
    while (idx > 0) {
        const parent = (idx - 1) / 2;
        if (!timerBefore(timers.items[idx], timers.items[parent])) break;
        timerSwapIndexed(timers, timer_index, idx, parent);
        idx = parent;
    }
}

fn timerHeapifyDown(timers: *std.ArrayList(Timer), timer_index: *std.AutoHashMap(u64, usize), start_idx: usize) void {
    var idx = start_idx;
    while (true) {
        const len = timers.items.len;
        const left = 2 * idx + 1;
        const right = left + 1;
        var smallest = idx;

        if (left < len and timerBefore(timers.items[left], timers.items[smallest])) smallest = left;
        if (right < len and timerBefore(timers.items[right], timers.items[smallest])) smallest = right;
        if (smallest == idx) break;

        timerSwapIndexed(timers, timer_index, idx, smallest);
        idx = smallest;
    }
}

fn timerFixAt(timers: *std.ArrayList(Timer), timer_index: *std.AutoHashMap(u64, usize), idx: usize) void {
    if (idx >= timers.items.len) return;
    if (idx > 0) {
        const parent = (idx - 1) / 2;
        if (timerBefore(timers.items[idx], timers.items[parent])) {
            timerBubbleUp(timers, timer_index, idx);
            return;
        }
    }
    timerHeapifyDown(timers, timer_index, idx);
}

fn timerHeapifyAll(timers: *std.ArrayList(Timer), timer_index: *std.AutoHashMap(u64, usize)) void {
    if (timers.items.len <= 1) return;
    var idx = timers.items.len / 2;
    while (idx > 0) {
        idx -= 1;
        timerHeapifyDown(timers, timer_index, idx);
    }
}

fn timerPushIndexed(
    timers: *std.ArrayList(Timer),
    timer_index: *std.AutoHashMap(u64, usize),
    allocator: std.mem.Allocator,
    timer: Timer,
) !void {
    // CANARY: REQ=REQ-QUIC-HC-045; FEATURE="QUIC High-Concurrency Requests"; ASPECT=IndexedEndpointTimers; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    // High fan-out handshakes constantly cancel and re-arm PTO timers. A
    // linear cancel scan over the endpoint heap turns 100s of concurrent
    // connections into poll-loop O(n^2) work. Keep an id->heap-index map so
    // cancellation stays O(log n) and packet delivery remains bounded.
    try timer_index.ensureTotalCapacity(@intCast(timer_index.count() + 1));
    try timers.append(allocator, timer);
    timer_index.putAssumeCapacityNoClobber(timer.id, timers.items.len - 1);
    timerBubbleUp(timers, timer_index, timers.items.len - 1);
}

fn timerRemoveAtIndexed(
    timers: *std.ArrayList(Timer),
    timer_index: *std.AutoHashMap(u64, usize),
    idx: usize,
) Timer {
    const removed = timers.items[idx];
    _ = timer_index.remove(removed.id);

    const last_idx = timers.items.len - 1;
    if (idx == last_idx) {
        _ = timers.pop();
        return removed;
    }

    timers.items[idx] = timers.items[last_idx];
    _ = timers.pop();
    timerIndexSetExisting(timer_index, timers.items[idx].id, idx);
    timerFixAt(timers, timer_index, idx);
    return removed;
}

/// Remove the timers of every connection that `doomed.contains`, with their
/// paced payloads, in one pass. Removing them one by one while walking the heap
/// misses some: `timerRemoveAtIndexed` fills the gap with the last timer, which
/// can move up, to a place in front of the walk.
fn timersRemoveConns(
    timers: *std.ArrayList(Timer),
    timer_index: *std.AutoHashMap(u64, usize),
    allocator: std.mem.Allocator,
    doomed: anytype,
) void {
    var kept: usize = 0;
    for (0..timers.items.len) |i| {
        const timer = timers.items[i];
        if (timer.conn != null and doomed.contains(timer.conn.?)) {
            if (timer.paced) if (timer.payload) |payload| allocator.free(payload);
            _ = timer_index.remove(timer.id);
            continue;
        }
        if (kept != i) {
            timers.items[kept] = timer;
            timerIndexSetExisting(timer_index, timer.id, kept);
        }
        kept += 1;
    }
    if (kept == timers.items.len) return;
    timers.shrinkRetainingCapacity(kept);
    timerHeapifyAll(timers, timer_index);
}

/// The connections being freed, for `timersRemoveConns`.
const Destroying = struct {
    fn contains(_: Destroying, conn: *const conn_mod.Connection) bool {
        return conn.endpoint_destroying.load(.acquire);
    }
};

/// Observability for poll loops (number of datagrams drained per iteration).
pub const PollStats = struct {
    packets_processed: usize = 0,
    // CANARY: REQ=REQ-QUIC-HC-092; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PollPhaseTiming; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
    transport_poll_ns: u64 = 0,
    recv_process_ns: u64 = 0,
    // CANARY: REQ=REQ-QUIC-HC-094; FEATURE="QUIC High-Concurrency Requests"; ASPECT=RecvKindTiming; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
    recv_short_header_ns: u64 = 0,
    recv_initial_ns: u64 = 0,
    recv_handshake_ns: u64 = 0,
    recv_fallback_ns: u64 = 0,
    recv_short_endpoint_map_ns: u64 = 0,
    recv_short_rx_serial_wait_ns: u64 = 0,
    recv_short_conn_lock_wait_ns: u64 = 0,
    recv_short_decrypt_ns: u64 = 0,
    recv_short_frame_process_ns: u64 = 0,
    recv_short_ack_send_ns: u64 = 0,
    pending_hs_send_ns: u64 = 0,
    timer_process_ns: u64 = 0,
    pto_dirty_ns: u64 = 0,
};

/// Hash key combining peer address + destination CID for connection lookup.
///
/// RFC 9000 §5.1 mandates that servers route packets using tuple + DCID. We use
/// this composite hash so multipath/path validation still find the right entry.
pub const Key = ep_types.Key;

// CANARY: REQ=REQ-QUIC-HC-117; FEATURE="High-Concurrency Requests"; ASPECT=RoleSizedRouteCache; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
// Server endpoints need enough direct-mapped short-header route slots for
// tens of thousands of active CIDs without constant endpoint-map fallback.
// Client endpoints usually carry one connection and are often created by the
// thousands in fan-out tests, so keep their cache small to avoid per-client
// memory blow-up.
const short_header_route_cache_client_slots: usize = 256;
const short_header_route_cache_server_slots: usize = 65536;

const ShortHeaderRouteCacheSlot = struct {
    mu: std.Io.Mutex = std.Io.Mutex.init,
    peer_hash: u64 = 0,
    dcid_hash: u64 = 0,
    dcid_len: u8 = 0,
    conn: ?*conn_mod.Connection = null,
};

const CachedShortHeaderRoute = struct {
    conn: *conn_mod.Connection,
    lookup_result: lookup.LookupResult,
};

// Note: Utility functions moved to utils module
// Kept as inline wrappers for backward compatibility
inline fn hashBytes(b: []const u8) u64 {
    return utils.hashBytes(b);
}

inline fn routeCacheIndex(peer_hash: u64, dcid_hash: u64, slot_count: usize) usize {
    const mixed = peer_hash ^ (dcid_hash *% 0x9E37_79B9_7F4A_7C15);
    return @intCast(mixed & @as(u64, @intCast(slot_count - 1)));
}

inline fn shortHeaderRouteCacheSlotCount(role: EndpointRole) usize {
    return switch (role) {
        .Server => short_header_route_cache_server_slots,
        .Client => short_header_route_cache_client_slots,
    };
}

fn envFlag(name: [*:0]const u8) bool {
    const raw = std.c.getenv(name) orelse return false;
    const value = std.mem.span(raw);
    if (value.len == 0) return false;
    if (std.mem.eql(u8, value, "0")) return false;
    if (std.ascii.eqlIgnoreCase(value, "false")) return false;
    if (std.ascii.eqlIgnoreCase(value, "no")) return false;
    if (std.ascii.eqlIgnoreCase(value, "off")) return false;
    return true;
}

fn shortHeaderDiagnosticsEnabled() bool {
    return envFlag("GEODE_QUIC_SHORT_HEADER_DIAGNOSTICS");
}

fn peerPort(peer: conn_mod.SockAddr) u16 {
    return switch (peer.storage.family) {
        posix.AF.INET => blk: {
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&peer.storage));
            break :blk std.mem.bigToNative(u16, sin.port);
        },
        posix.AF.INET6 => blk: {
            const sin6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&peer.storage));
            break :blk std.mem.bigToNative(u16, sin6.port);
        },
        else => 0,
    };
}

fn classifyLongHeaderPacket(bytes: []const u8) ?packet.LongHeaderPacketType {
    if (bytes.len < 5 or (bytes[0] & 0x80) == 0) return null;
    const version: u32 = (@as(u32, bytes[1]) << 24) |
        (@as(u32, bytes[2]) << 16) |
        (@as(u32, bytes[3]) << 8) |
        @as(u32, bytes[4]);
    if (version == 0) return null;
    return packet.longHeaderPacketType(version, bytes[0]);
}

fn parseLongHeaderVersion(bytes: []const u8) ?u32 {
    if (bytes.len < 5 or (bytes[0] & 0x80) == 0) return null;
    return (@as(u32, bytes[1]) << 24) |
        (@as(u32, bytes[2]) << 16) |
        (@as(u32, bytes[3]) << 8) |
        @as(u32, bytes[4]);
}

/// Address-level loopback check (127.0.0.0/8 or ::1), mirroring
/// Connection.isLocalhost but operating on a bare SockAddr. Used to exempt
/// loopback from the RFC 9000 §14.1 undersized-Initial discard, consistent with
/// the anti-amplification localhost exemption.
fn isLoopbackAddr(addr: conn_mod.SockAddr) bool {
    const bytes = @as([*]const u8, @ptrCast(&addr.storage));
    if (addr.storage.family == std.posix.AF.INET) {
        if (addr.len >= 8) return bytes[4] == 127; // 127.0.0.0/8
    } else if (addr.storage.family == std.posix.AF.INET6) {
        if (addr.len >= 24) {
            var i: usize = 8;
            while (i < 23) : (i += 1) {
                if (bytes[i] != 0) return false;
            }
            return bytes[23] == 1; // ::1
        }
    }
    return false;
}

fn longHeaderPacketLength(bytes: []const u8, version: u32) ?usize {
    if (bytes.len < 7 or version == 0) return null;
    const first = bytes[0];
    if (packet.longHeaderPacketType(version, first) == .Retry) return null;

    const dcid_len: usize = bytes[5];
    if (dcid_len > 20) return null;
    if (bytes.len < 6 + dcid_len + 1) return null;

    const scid_len: usize = bytes[6 + dcid_len];
    if (scid_len > 20) return null;
    if (bytes.len < 7 + dcid_len + scid_len) return null;

    var offset: usize = 7 + dcid_len + scid_len;
    if (packet.longHeaderPacketType(version, first) == .Initial) {
        if (bytes.len <= offset) return null;
        const token_len = varint.decode(bytes[offset..]) catch return null;
        offset += token_len.n;
        const token_len_usize: usize = @intCast(token_len.value);
        if (bytes.len < offset + token_len_usize) return null;
        offset += token_len_usize;
    }

    if (bytes.len <= offset) return null;
    const len_result = varint.decode(bytes[offset..]) catch return null;
    offset += len_result.n;
    const total_len = offset + @as(usize, @intCast(len_result.value));
    if (total_len > bytes.len) return null;
    return total_len;
}

inline fn normalizeAddr(sa: *const posix.sockaddr.storage, len: u32) conn_mod.SockAddr {
    return utils.normalizeAddr(sa, len);
}

pub fn hashSockaddr(sa: *const posix.sockaddr.storage, len: u32) u64 {
    return utils.hashSockaddr(sa, len);
}

/// Endpoint role enum
pub const EndpointRole = enum {
    Client,
    Server,
};

/// single bound socket. Owns all live connections and drives send/recv plus PTO/PMTUD timers.
///
/// Covers the UDP abstraction and anti-amplification logic described in RFC 9000
/// §8, manages Retry/NEW_TOKEN (via config) per §8.1, and orchestrates timers for
/// loss recovery as recommended by RFC 9002 §6.
/// Interval between connection sweeps (expiry, keep-alive, freeing). Bounds the
/// O(conns) scan to once per second so it costs O(conns)/sec rather than
/// O(conns)/poll. Well below any sane timeout, which it can exceed by this much.
const conn_sweep_interval_ms: i64 = 1000;

/// Most closed connections freed per poll cycle, so that Endpoint.mu, which the
/// other poll workers need, is not held for long. The rest follows in the next.
const max_undelivered_frees_per_poll_cycle: usize = 64;

/// How long a closed connection waits in the accept queue when neither side has
/// an idle timeout: the default idle timeout. An open one may stay for ever
/// then, but this one can only be read, and its memory must come back.
const undelivered_timeout_ms: u64 = 30_000;

/// The shortest packet with a short header that can be read: the first byte, an
/// empty connection ID, and the sample for header protection, which starts 4
/// bytes after the ID and has 16 (RFC 9001 §5.4.2).
const min_short_header_len: usize = 1 + 4 + 16;

/// A PING frame (RFC 9000 §19.2).
const ping_frame: u8 = 0x01;

/// Most timers handled in one go while Endpoint.mu is held. The rest follows in
/// the next poll cycle.
const max_expired_timers_per_call = 64;

/// The connections that expired timers point to. Such a pointer may be stale,
/// so it is only compared until `isLive` confirms it.
const TimerConns = struct {
    /// Sorted, each once. In the caller's buffer: an array in here would be
    /// cleared in every poll, while `Endpoint.mu` is held.
    addresses: []const usize,
    live: std.StaticBitSet(max_expired_timers_per_call) = .initEmpty(),

    fn init(buf: *[max_expired_timers_per_call]usize, timers: []const Timer) TimerConns {
        var n: usize = 0;
        for (timers) |t| if (t.conn) |c| {
            buf[n] = @intFromPtr(c);
            n += 1;
        };
        std.mem.sortUnstable(usize, buf[0..n], {}, std.sort.asc(usize));
        var len: usize = 0;
        for (buf[0..n]) |address| {
            if (len > 0 and buf[len - 1] == address) continue;
            buf[len] = address;
            len += 1;
        }
        return .{ .addresses = buf[0..len] };
    }

    fn find(self: *const TimerConns, c: *const conn_mod.Connection) ?usize {
        if (self.addresses.len == 0) return null;
        const address = @intFromPtr(c);
        // Most connections are outside of the range. One comparison answers
        // that, and with a single address it is the whole search.
        const first = self.addresses[0];
        const last = self.addresses[self.addresses.len - 1];
        if (address -% first > last - first) return null;
        return std.sort.binarySearch(usize, self.addresses, address, struct {
            fn order(wanted: usize, item: usize) std.math.Order {
                return std.math.order(wanted, item);
            }
        }.order);
    }

    /// Record that `c` exists. True if it is in the set and was not marked yet.
    fn mark(self: *TimerConns, c: *const conn_mod.Connection) bool {
        const i = self.find(c) orelse return false;
        if (self.live.isSet(i)) return false;
        self.live.set(i);
        return true;
    }

    fn isLive(self: *const TimerConns, c: *const conn_mod.Connection) bool {
        return self.live.isSet(self.find(c) orelse return false);
    }
};

pub const Endpoint = struct {

    // GAP-0200: Fine-grained locking for concurrent poll + handler throughput.
    //
    // mu: Primary lock protecting connection map (conns), accepted queue, retired list.
    //     Also used by processIncomingDatagram which mutates connection state.
    //
    //     Lock order (acquire left to right, never the reverse):
    //       pto_lifetime_mu -> mu -> connection.mu -> timer_mu   (timer_mu is a
    //              leaf lock: it is released before timer callbacks run)
    //       mu -> {closed_conn_mu, pto_dirty_mu, pending_hs_send_mu,
    //              short-header route-cache slot mu}   (leaf locks)
    //       connection.mu -> local_cids.mu   (leaf lock, also taken under mu)
    //       connection.endpoint_rx_serial_mu -> mu   (onAuthenticatedPeerMoved);
    //       under mu only tryLock it, as the timers do
    //
    //     Connection.endpoint_rx_refs (the poll-worker RX pin) behaves like a
    //     lock that is taken BEFORE mu: a worker pins a connection, drops mu,
    //     and may re-acquire mu while still pinned (maybeQueueDeferredAccepted).
    //     Therefore NEVER wait for RX pins to drain -- nor join, block on, or
    //     wait for any poll worker -- while holding mu. Teardown marks the
    //     connection `endpoint_destroying` and detaches it under mu, releases
    //     mu to wait for the pins, then re-acquires mu to free it (see
    //     destroyConnections). Signalling (accept_cv, futexWake) under mu is
    //     fine; waiting is not.
    mu: std.Io.Mutex = std.Io.Mutex.init,

    // timer_mu: Separate lock for timer queue and next_timer_id.
    //     Decoupled from mu so timer scheduling (senderPaced, scheduleConnPto)
    //     doesn't contend with poll's packet processing or connection lookup.
    timer_mu: std.Io.Mutex = std.Io.Mutex.init,

    // Transport abstraction (Phase 8c: required, wraps UDP or loopback)
    // All I/O operations go through this transport interface
    transport: transport_mod.Transport,

    // Owned UDP transport (heap-allocated, null if using custom transport)
    owned_udp_transport: ?*udp_transport_mod.UdpTransport = null,

    // Event loop backend (os specific)
    loop_backend: lb.LoopBackend,

    // Memory allocator for endpoint resources
    allocator: std.mem.Allocator,

    // Timer management for the endpoint (protected by timer_mu)
    timers: std.ArrayList(Timer),
    timer_index: std.AutoHashMap(u64, usize),

    // Connection Management Map (protected by mu)
    conns: std.AutoHashMap(Key, *conn_mod.Connection),
    /// Finds a connection by any connection ID that it issued. It has its own
    /// lock, see there.
    local_cids: conn_mod.LocalCidIndex,
    // CANARY: REQ=REQ-QUIC-HC-098; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderRouteCache; STATUS=IMPL; TEST=test-quic-high-concurrency-e2e; OWNER=transport; UPDATED=2026-05-27
    //
    // Established 1-RTT packets dominate high-fanout workloads. Cache resolved
    // peer+DCID routes behind sharded slot locks so steady-state short-header
    // receive paths do not all serialize on the endpoint connection-map mutex.
    short_header_route_cache: []ShortHeaderRouteCacheSlot,
    // Detailed short-header subphase timings are diagnostic-only. Keep them
    // opt-in so high-throughput ReleaseSafe runs do not pay multiple
    // clock_gettime calls per packet.
    short_header_timing_enabled: bool = false,

    // PTO-dirty tracking (#182 closure). `pto_dirty_count` is an atomic
    // counter incremented on every false→true transition of `Connection.pto_dirty`;
    // when zero, the poll loop skips the dirty scan entirely. The hash set
    // mirrors which connections are dirty so the poll loop can iterate only
    // that subset (O(dirty)) under the dedicated leaf mutex `pto_dirty_mu`,
    // avoiding the existing endpoint.mu -> conn.mu lock order.
    pto_dirty_set: std.AutoHashMap(*conn_mod.Connection, void),
    pto_dirty_mu: std.Io.Mutex = std.Io.Mutex.init,
    pto_lifetime_mu: std.Io.Mutex = std.Io.Mutex.init,
    pto_dirty_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    // Server-side deferred Handshake packet sends. This replaces the old
    // poll-time full connection-map scan with an O(pending) set so clean polls
    // stay bounded at high connection counts.
    pending_hs_send_set: std.AutoHashMap(*conn_mod.Connection, void),
    pending_hs_send_mu: std.Io.Mutex = std.Io.Mutex.init,
    pending_hs_send_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    /// Slot of `pending_hs_send_set` where the next drain begins, so that every
    /// connection gets its turn. Guarded by `pending_hs_send_mu`.
    pending_hs_send_cursor: u32 = 0,
    /// A `HandshakeSend` timer has put a connection in `pending_hs_send_set`.
    pending_hs_send_due: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    // Closed-connection tracking. Connection.markClosed() notifies this set so
    // pruneClosed() is O(closed) instead of scanning the full connection map on
    // every poll tick.
    closed_conn_set: std.AutoHashMap(*conn_mod.Connection, void),
    closed_conn_mu: std.Io.Mutex = std.Io.Mutex.init,
    closed_conn_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    // Server connections whose client's address is not validated yet; see
    // unvalidatedLimit in incoming.zig.
    unvalidated_count: std.atomic.Value(u32) = .init(0),
    // Server connections that are not closed, for cfg.max_connections.
    open_count: std.atomic.Value(u32) = .init(0),
    // Connection sweep throttle: the poll thread that advances this time runs
    // `reapDeadConnections`, at most once per conn_sweep_interval_ms.
    last_sweep_ns: std.atomic.Value(i64) = .init(0),
    // Whether the endpoint has connections, so that poll must wake for a sweep.
    sweep_needed: std.atomic.Value(bool) = .init(false),
    // Server connections in the handshake, and those that failed in it and
    // that the endpoint has not freed yet (cfg.max_half_open_connections).
    half_open_count: std.atomic.Value(u32) = .init(0),
    // Members of `retired` that the application never got. (protected by mu)
    unowned_retired: usize = 0,
    // `freeUndelivered` has to run in this or the next poll cycle.
    undelivered_due: std.atomic.Value(bool) = .init(false),
    // How often expired timers searched the connection table. (protected by mu)
    timer_conn_searches: usize = 0,
    // How often a Retry searched the connection table. (protected by mu)
    retry_conn_searches: usize = 0,
    // How often a destroy searched the whole route cache. (protected by mu)
    route_cache_searches: usize = 0,

    // Next timer identifier for scheduleTimer (protected by timer_mu)
    next_timer_id: u64 = 1,
    // Config copy
    cfg: cfg.QuicConfig,
    // Accept queue for server (protected by mu)
    // GAP-0200: Thread-safe accept queue - poll() adds, accept() removes
    accepted: std.ArrayList(*conn_mod.Connection),
    // CANARY: REQ=REQ-QUIC-HC-106; FEATURE="High-Concurrency Connection Admission"; ASPECT=AcceptedQueueFutexWake; STATUS=TESTED; TEST=test_quic_condition_timedwait_cadence; OWNER=transport; UPDATED=2026-05-27
    // Producers bump this generation after enqueueing an accepted connection
    // so waitForAccepted() can park on a futex instead of a fixed 5ms
    // nanosleep cadence during high fan-out handshakes.
    accepted_generation: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    // Condition variable signaled when a new connection is pushed to the
    // accepted queue.  Allows callers to block efficiently in accept() instead
    // of busy-polling.  Protected by mu (waiters must hold mu).
    accept_cv: std.Io.Condition = .init,
    // TEST-ONLY: outbound capture ring (peer + owned bytes)
    captures: std.ArrayList(OutCaptured),
    // TEST-ONLY: runtime flag to enable outbound capture in tests
    test_capture_enabled: bool = false,
    /// Set while forceExpireAllTimers() runs: a forced PTO timer counts as
    /// past its deadline (see the PtoApp expiry check).
    forcing_timer_expiry: bool = false,
    // Retired (closed) connections removed from maps & timers but not yet destroyed.
    // One that the application got from accept or connect (`app_owned`) stays here
    // until explicit api.destroy() or endpoint.deinit(), allowing external code
    // (e.g., server CLI loop) holding an opaque pointer to observe closed state
    // without risking use-after-free. The sweep frees the others. (protected by mu)
    retired: std.ArrayList(*conn_mod.Connection),
    // Epoll file descriptor for Linux
    epoll_fd: ?posix.fd_t = null,
    // Endpoint role (Client or Server)
    role: EndpointRole,

    // Generated token secret for Retry/NEW_TOKEN if user doesn't provide one.
    // 32 bytes of cryptographically random data generated at endpoint init.
    // This replaces the hardcoded fallback to prevent predictable tokens.
    generated_token_secret: [32]u8 = undefined,

    // Server-side 0-RTT anti-replay cache (RFC 8446 S8, RFC 9001 S9.2).
    // Heap-allocated when role == Server and config.zero_rtt_anti_replay == true.
    // Shared across all connections on this endpoint; connections hold a pointer
    // to this cache so the endpoint must outlive its connections.
    // null when disabled or when the endpoint is a client.
    anti_replay_cache: ?*conn_mod.AntiReplayCache = null,

    // The Retry tokens that this server has accepted (RFC 9000 §8.1.4). It has
    // its own leaf mutex. null when the endpoint is a client.
    retry_token_cache: ?*token_mod.RetryTokenCache = null,

    // Note: mu_owner removed — timer ops now use separate timer_mu so
    // re-entrancy tracking is no longer needed.

    /// For a server. A client does not use the secret.
    fn checkTokenSecret(cfgp: *const cfg.QuicConfig) error{TokenSecretTooShort}!void {
        const secret = cfgp.token_secret orelse return;
        if (secret.len < cfg.min_token_secret_len) return error.TokenSecretTooShort;
    }

    /// Initialize a UDP endpoint bound to bind_addr (e.g., "127.0.0.1:0").
    ///
    /// Phase 8c: Now uses UdpTransport internally for all socket operations.
    /// The endpoint creates a UDP socket via the transport abstraction layer.
    pub fn init(alloc: std.mem.Allocator, bind_addr: []const u8, cfgp: *const cfg.QuicConfig) !Endpoint {
        // FIPS-140-3: hard-fail at endpoint construction if -Dfips=true and the
        // OpenSSL FIPS provider is absent / failed self-test. No-op under
        // -Dfips=false (comptime-folded to nothing).
        crypto_backend.assertActive();
        try handshake_integration.checkInsecureAllowed(cfgp.allow_insecure);

        // Determine role from config: servers have TLS certificates configured.
        // This replaces the previous port-number heuristic (checking :4433/:443)
        // which was fragile and incorrect for non-standard ports.
        const is_server = cfgp.cert_path != null or cfgp.inline_server_cert_der != null;
        try cfgp.checkTrustAnchors(is_server);

        // Create UDP transport (handles socket creation, binding, configuration)
        // IMPORTANT: Must heap-allocate because Transport stores a pointer to it
        const udp = try alloc.create(udp_transport_mod.UdpTransport);
        errdefer alloc.destroy(udp);

        udp.* = try udp_transport_mod.UdpTransport.init(bind_addr);
        errdefer udp.deinit();

        // Convert to generic transport interface
        const transport = udp.asTransport();

        const endpoint_role = if (is_server) EndpointRole.Server else EndpointRole.Client;
        if (is_server) try checkTokenSecret(cfgp);

        logger.debugPrint("Endpoint role determined as: {any}\n", .{endpoint_role});

        // Generate cryptographically random token secret if not provided in config.
        // This prevents using a hardcoded fallback which would be predictable.
        var generated_secret: [32]u8 = undefined;
        // Fail closed (QC-04): this secret keys the Retry/address-validation
        // token HMAC; a zero/stale fallback would make tokens forgeable.
        try @import("compat").secureRandomBytes(&generated_secret);

        // Initialize 0-RTT anti-replay cache for server endpoints (RFC 8446 S8, RFC 9001 S9.2).
        // Window: 10 seconds, max entries: 10000 -- reasonable defaults for production use.
        const arc: ?*conn_mod.AntiReplayCache = if (is_server and cfgp.zero_rtt_anti_replay) blk: {
            const cache = try alloc.create(conn_mod.AntiReplayCache);
            cache.* = conn_mod.AntiReplayCache.init(alloc, 10_000, 10_000_000_000);
            break :blk cache;
        } else null;
        errdefer if (arc) |c| {
            c.deinit();
            alloc.destroy(c);
        };

        const retry_tokens: ?*token_mod.RetryTokenCache = if (is_server) blk: {
            const cache = try alloc.create(token_mod.RetryTokenCache);
            cache.* = .{};
            break :blk cache;
        } else null;
        errdefer if (retry_tokens) |c| alloc.destroy(c);

        const short_route_cache = try alloc.alloc(ShortHeaderRouteCacheSlot, shortHeaderRouteCacheSlotCount(endpoint_role));
        errdefer alloc.free(short_route_cache);
        for (short_route_cache) |*slot| slot.* = .{};

        return Endpoint{
            .transport = transport,
            .owned_udp_transport = udp,
            .loop_backend = lb.defaultLoopBackend(),
            .allocator = alloc,
            .timers = .empty,
            .timer_index = std.AutoHashMap(u64, usize).init(alloc),
            .conns = std.AutoHashMap(Key, *conn_mod.Connection).init(alloc),
            .local_cids = .init(alloc),
            .short_header_route_cache = short_route_cache,
            .short_header_timing_enabled = envFlag("GEODE_QUIC_SHORT_HEADER_TIMING"),
            .pto_dirty_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc),
            .pending_hs_send_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc),
            .closed_conn_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc),
            .next_timer_id = 1,
            .cfg = cfgp.*,
            .accepted = .empty,
            .captures = .empty,
            .test_capture_enabled = false,
            .retired = .empty,
            .epoll_fd = null, // Not used with transport abstraction
            .role = endpoint_role,
            .generated_token_secret = generated_secret,
            .anti_replay_cache = arc,
            .retry_token_cache = retry_tokens,
        };
    }

    /// Initialize endpoint with custom transport (Phase 8c: for loopback testing).
    /// This method allows creating an endpoint with a pluggable transport backend
    /// (e.g., loopback for testing) instead of a real UDP socket.
    pub fn initWithTransport(
        alloc: *std.mem.Allocator,
        transport: transport_mod.Transport,
        cfgp: *const cfg.QuicConfig,
        endpoint_role: EndpointRole,
    ) !Endpoint {
        // Role now passed as parameter instead of hardcoded

        // FIPS-140-3: hard-fail if -Dfips=true and the provider is absent.
        // No-op under -Dfips=false.
        crypto_backend.assertActive();
        try handshake_integration.checkInsecureAllowed(cfgp.allow_insecure);
        try cfgp.checkTrustAnchors(endpoint_role == .Server);
        if (endpoint_role == .Server) try checkTokenSecret(cfgp);

        // Generate cryptographically random token secret if not provided in config.
        var generated_secret: [32]u8 = undefined;
        // Fail closed (QC-04): this secret keys the Retry/address-validation
        // token HMAC; a zero/stale fallback would make tokens forgeable.
        try @import("compat").secureRandomBytes(&generated_secret);

        // Initialize 0-RTT anti-replay cache for server endpoints (RFC 8446 S8, RFC 9001 S9.2).
        const is_server = (endpoint_role == .Server);
        const arc: ?*conn_mod.AntiReplayCache = if (is_server and cfgp.zero_rtt_anti_replay) blk: {
            const cache = try alloc.create(conn_mod.AntiReplayCache);
            cache.* = conn_mod.AntiReplayCache.init(alloc.*, 10_000, 10_000_000_000);
            break :blk cache;
        } else null;
        errdefer if (arc) |c| {
            c.deinit();
            alloc.destroy(c);
        };

        const retry_tokens: ?*token_mod.RetryTokenCache = if (is_server) blk: {
            const cache = try alloc.create(token_mod.RetryTokenCache);
            cache.* = .{};
            break :blk cache;
        } else null;
        errdefer if (retry_tokens) |c| alloc.destroy(c);

        const short_route_cache = try alloc.alloc(ShortHeaderRouteCacheSlot, shortHeaderRouteCacheSlotCount(endpoint_role));
        errdefer alloc.free(short_route_cache);
        for (short_route_cache) |*slot| slot.* = .{};

        return Endpoint{
            .transport = transport,
            .loop_backend = lb.defaultLoopBackend(),
            .allocator = alloc.*,
            .timers = .empty,
            .timer_index = std.AutoHashMap(u64, usize).init(alloc.*),
            .conns = std.AutoHashMap(Key, *conn_mod.Connection).init(alloc.*),
            .local_cids = .init(alloc.*),
            .short_header_route_cache = short_route_cache,
            .short_header_timing_enabled = envFlag("GEODE_QUIC_SHORT_HEADER_TIMING"),
            .pto_dirty_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc.*),
            .pending_hs_send_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc.*),
            .closed_conn_set = std.AutoHashMap(*conn_mod.Connection, void).init(alloc.*),
            .next_timer_id = 1,
            .cfg = cfgp.*,
            .accepted = .empty,
            .captures = .empty,
            .test_capture_enabled = false,
            .retired = .empty,
            .epoll_fd = null, // No epoll with transport abstraction
            .role = endpoint_role,
            .generated_token_secret = generated_secret,
            .anti_replay_cache = arc,
            .retry_token_cache = retry_tokens,
        };
    }

    /// Deinitialize endpoint and free all associated connection state.
    pub fn deinit(self: *Endpoint) void {
        // Skip pruneClosed() during deinit — connection pointers in the map
        // may be in an inconsistent state (partially torn down by transport
        // layer cleanup). Instead, destroy all connections directly below.
        // Instrumentation: list any remaining connection pointers (map values) before cleanup
        if (builtin.mode == .Debug) {
            var unique = std.AutoHashMap(*conn_mod.Connection, usize).init(self.allocator);
            defer unique.deinit();
            var cit = self.conns.iterator();
            while (cit.next()) |e| {
                const c = e.value_ptr.*;
                const idx = unique.get(c) orelse 0;
                _ = unique.put(c, idx + 1) catch |err| {
                    logger.debugPrint("endpoint.deinit: unique.put failed (OOM): {}\n", .{err});
                };
            }
            if (unique.count() > 0) {
                logger.debugPrint("endpoint.deinit: {d} unique conn(s) still referenced by map; dumping counts\n", .{unique.count()});
                var uit = unique.iterator();
                while (uit.next()) |ve| {
                    logger.debugPrint("  conn ptr={*} ref_count={d}\n", .{ ve.key_ptr.*, ve.value_ptr.* });
                }
                // Also dump timers referencing a connection
                var ti: usize = 0;
                var timer_conn_refs: usize = 0;
                while (ti < self.timers.items.len) : (ti += 1) {
                    const t = self.timers.items[ti];
                    if (t.conn) |tc| {
                        timer_conn_refs += 1;
                        logger.debugPrint("  timer id={d} kind={any} conn={*}\n", .{ t.id, t.kind, tc });
                    }
                }
                if (timer_conn_refs > 0) logger.debugPrint("  timers referencing connections: {d}\n", .{timer_conn_refs});
            }
        }
        // Free captured payloads
        var i: usize = 0;
        while (i < self.captures.items.len) : (i += 1) {
            const cap = self.captures.items[i];
            self.allocator.free(cap.bytes);
        }
        self.captures.deinit(self.allocator);
        // Free any pending paced payloads in timers
        var j: usize = 0;
        while (j < self.timers.items.len) : (j += 1) {
            const t = self.timers.items[j];
            if (t.paced) {
                if (t.payload) |p| self.allocator.free(p);
            }
        }
        // Collect unique connection pointers from map, then clear the map
        // before destroying any connections. This avoids iterating the map
        // while connection state may be inconsistent.
        var to_destroy: std.ArrayList(*conn_mod.Connection) = .empty;
        defer to_destroy.deinit(self.allocator);
        {
            var it = self.conns.iterator();
            while (it.next()) |e| {
                const c = e.value_ptr.*;
                // Check if already collected (multiple CIDs may map to same conn)
                var dup = false;
                for (to_destroy.items) |existing| {
                    if (existing == c) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) to_destroy.append(self.allocator, c) catch {};
            }
        }
        // Also collect retired connections
        for (self.retired.items) |c| {
            var dup = false;
            for (to_destroy.items) |existing| {
                if (existing == c) {
                    dup = true;
                    break;
                }
            }
            if (!dup) to_destroy.append(self.allocator, c) catch {};
        }
        // Destroy collected connections. Connection.deinit() has a deinit_called
        // guard so double-deinit is safe (no-op on second call). This ensures
        // TLS buffers, stream arrays, and other connection state are freed even
        // when the transport layer didn't drain them before endpoint shutdown.
        for (to_destroy.items) |c| {
            c.deinit();
            self.allocator.destroy(c);
        }
        self.retired.deinit(self.allocator);
        self.allocator.free(self.short_header_route_cache);
        self.conns.deinit();
        self.local_cids.deinit();
        self.pto_dirty_set.deinit();
        self.pending_hs_send_set.deinit();
        self.closed_conn_set.deinit();
        self.accepted.deinit(self.allocator);
        self.timer_index.deinit();
        self.timers.deinit(self.allocator);

        // Destroy the anti-replay cache (must happen after all connections are destroyed
        // because connections hold a pointer to this cache).
        if (self.anti_replay_cache) |cache| {
            cache.deinit();
            self.allocator.destroy(cache);
        }
        if (self.retry_token_cache) |cache| self.allocator.destroy(cache);

        // Phase 8c: Close transport (which closes underlying socket)
        self.transport.close();

        // Free heap-allocated UDP transport if we own it
        if (self.owned_udp_transport) |udp| {
            self.allocator.destroy(udp);
        }
    }

    /// Expire due timers without blocking on I/O (test helper).
    pub fn flushTimers(self: *Endpoint) void {
        self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer {
            self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        }
        self.processExpiredTimers(nowMsMonotonic());
    }

    /// Clear all captured outbound packets (test helper).
    pub fn captureClear(self: *Endpoint) void {
        var i: usize = 0;
        while (i < self.captures.items.len) : (i += 1) self.allocator.free(self.captures.items[i].bytes);
        self.captures.clearRetainingCapacity();
    }
    /// Return number of captured outbound packets.
    pub fn captureLen(self: *Endpoint) usize {
        return self.captures.items.len;
    }
    /// Pop most recent captured outbound packet if present.
    pub fn capturePop(self: *Endpoint) ?OutCaptured {
        if (self.captures.items.len == 0) return null;
        // PERF-P2b: O(1) removal — capture order is not significant.
        return self.captures.swapRemove(0);
    }

    /// Internal: convert socket_t to isize for Connection.sock_fd storage.
    fn sockToIsize(fd: posix.socket_t) isize {
        if (builtin.target.os.tag == .windows) {
            return @as(isize, @intCast(@intFromPtr(fd)));
        } else {
            return @as(isize, @intCast(fd));
        }
    }

    /// Send UDP datagram to peer (capturing if enabled).
    /// Send UDP datagram to peer. Supports test capture mode.
    /// Phase 8a: Uses transport abstraction if available, otherwise delegates to io_mod.
    /// Send UDP datagram to peer via transport abstraction.
    /// Phase 8c: Always uses transport (no fallback to sock_fd).
    pub fn sendTo(self: *Endpoint, peer: conn_mod.SockAddr, data: []const u8) !usize {
        // Test capture: make owned copy and enqueue without sending
        if (self.test_capture_enabled) {
            const owned = try self.allocator.alloc(u8, data.len);
            @memcpy(owned, data);
            _ = self.captures.append(self.allocator, .{ .peer = peer, .bytes = owned }) catch |err| {
                logger.warn("test capture append failed (OOM): {s}", .{@errorName(err)});
            };
        }

        // Phase 8c: Always use transport directly for sends (single-threaded event loop)
        return try self.transport.send(peer, data);
    }

    /// Receive UDP datagram via transport abstraction (non-blocking).
    /// Phase 8c: Always uses transport (no fallback to sock_fd).
    pub fn recvFrom(self: *Endpoint, buf: []u8) !struct { n: usize, peer: conn_mod.SockAddr } {
        // Phase 8c: Always use transport (transport is now required, not optional)
        const result = try self.transport.recv(buf);
        return .{ .n = result.n, .peer = result.peer };
    }

    /// Accept a server connection from initial datagram's peer address.
    /// Phase 8c: sock_fd set to -1 (I/O goes through endpoint transport)
    pub fn acceptFrom(self: *Endpoint, peer: conn_mod.SockAddr) conn_mod.Connection {
        _ = self; // unused
        return .{ .id = 0, .role = .Server, .sock_fd = -1, .peer = peer, .tls_inbox = .empty };
    }

    /// Pop next accepted server-side connection if available.
    /// GAP-0200: Thread-safe - acquires endpoint mutex.
    pub fn popAccepted(self: *Endpoint) ?*conn_mod.Connection {
        self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        if (self.accepted.items.len == 0) return null;
        return self.takeAcceptedLocked();
    }

    /// Hand the next accepted connection to the application, which owns it
    /// from here on. Caller holds `mu`; the queue is not empty.
    fn takeAcceptedLocked(self: *Endpoint) *conn_mod.Connection {
        // CANARY: REQ=REQ-QUIC-HC-107; FEATURE="High-Concurrency Connection Admission"; ASPECT=AcceptedQueueArrivalOrder; STATUS=TESTED; TEST=test_connection_admission; OWNER=transport; UPDATED=2026-12-23
        // In arrival order: taking the last one next would keep an early
        // client waiting for as long as new ones arrive. Moving the rest of
        // the queue copies 8 bytes for each connection in it.
        const conn = self.accepted.orderedRemove(0);
        if (conn.retired and !conn.app_owned) self.unowned_retired -= 1;
        conn.app_owned = true;
        if (conn.closed) {
            conn.releaseHalfOpenSlot();
            conn.releaseUnvalidatedSlot();
        }
        return conn;
    }

    /// Block until a connection is available or timeout expires.
    /// Returns the accepted connection, or null on timeout.
    /// The caller must ensure poll() is being called on another thread (or
    /// interleaved) so that incoming packets are processed and connections
    /// actually reach the accepted queue.
    pub fn waitForAccepted(self: *Endpoint, timeout_ms: u32) ?*conn_mod.Connection {
        const start_ns = nowNsMonotonic();
        const timeout_ns: u64 = @as(u64, timeout_ms) * std.time.ns_per_ms;
        const deadline_ns = start_ns + @as(i128, @intCast(timeout_ns));
        const io = std.Io.Threaded.global_single_threaded.io();

        while (true) {
            self.mu.lockUncancelable(io);
            if (self.accepted.items.len > 0) {
                const conn = self.takeAcceptedLocked();
                self.mu.unlock(io);
                return conn;
            }
            const observed = self.accepted_generation.load(.acquire);
            self.mu.unlock(io);

            const now_ns = nowNsMonotonic();
            if (now_ns >= deadline_ns) return null;
            const remaining_ns: u64 = @intCast(deadline_ns - now_ns);
            const timeout: std.Io.Timeout = .{ .duration = .{
                .raw = std.Io.Duration.fromNanoseconds(@intCast(remaining_ns)),
                .clock = .awake,
            } };
            io.futexWaitTimeout(u32, &self.accepted_generation.raw, observed, timeout) catch |err| switch (err) {
                error.Canceled => return null,
            };
        }
    }

    fn wakeAcceptedWaiter(self: *Endpoint) void {
        _ = self.accepted_generation.fetchAdd(1, .release);
        std.Io.Threaded.global_single_threaded.io().futexWake(u32, &self.accepted_generation.raw, 1);
    }

    // CANARY: REQ=REQ-QUIC-HC-063; FEATURE="QUIC High-Concurrency Requests"; ASPECT=DeferredServerAccept; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    fn maybeQueueDeferredAccepted(self: *Endpoint, c: *conn_mod.Connection) void {
        if (self.role != .Server or !self.cfg.defer_accept_until_stream) return;

        var enqueued = false;
        self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());

        // A connection being torn down must never reach the accept queue: the
        // teardown may have dropped `mu` to wait for this very worker's RX ref,
        // and an accept() caller could otherwise pop a pointer about to be freed.
        if (c.closed or c.role != .Server or c.endpoint_destroying.load(.acquire)) {
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            return;
        }

        var should_queue = false;
        c.lockForEndpoint();
        if (!c.accepted_enqueued and
            c.app_rx_keys != null and
            c.app_tx_keys != null and
            c.incoming_stream_queue.items.len > 0)
        {
            c.accepted_enqueued = true;
            should_queue = true;
        }
        c.mu.unlock(std.Io.Threaded.global_single_threaded.io());

        if (!should_queue) {
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            return;
        }

        self.accepted.append(self.allocator, c) catch |err| {
            c.lockForEndpoint();
            c.accepted_enqueued = false;
            c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            logger.debugPrint("[ENDPOINT] deferred accept append failed: {s}\n", .{@errorName(err)});
            return;
        };
        enqueued = true;
        self.accept_cv.signal(std.Io.Threaded.global_single_threaded.io());
        self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        if (enqueued) self.wakeAcceptedWaiter();
    }

    /// Inject inbound datagram into receive path (test helper, no ECN).
    pub fn testInject(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8) void {
        self.processIncomingDatagram(peer, bytes, null);
    }

    /// Inject inbound datagram with explicit ECN bits (test helper).
    pub fn testInjectWithEcn(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8, ecn_bits: u8) void {
        self.processIncomingDatagram(peer, bytes, ecn_bits);
    }

    // CANARY: REQ=REQ-QUIC-HC-065; FEATURE="QUIC High-Concurrency Requests"; ASPECT=InitialAdmissionLockSplit; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    /// Returns whether the packet drew a stateless reply, such as a Retry.
    fn processInitialDatagramConcurrent(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8, version: u32, more_initials: bool, datagram_credit: ?*usize) bool {
        if (bytes.len == 0 or (bytes[0] & 0x80) == 0) return false;

        const norm_peer = normalizeAddr(&peer.storage, peer.len);
        const header = incoming.parseInitialHeader(bytes) catch return false;
        if (self.isForNoConnection(header.dcid)) return false;
        var token_offset = header.offset;
        const tok_len_dec = varint.decode(bytes[token_offset..]) catch return false;
        token_offset += tok_len_dec.n;
        const tok_len_usize = @as(usize, @intCast(@min(tok_len_dec.value, bytes.len - token_offset)));
        if (token_offset + tok_len_usize > bytes.len) return false;
        const token_bytes = bytes[token_offset .. token_offset + tok_len_usize];

        const previous_io_endpoint = current_io_endpoint;
        current_io_endpoint = self;
        defer current_io_endpoint = previous_io_endpoint;

        const role_converted = @as(ep_types.EndpointRole, @enumFromInt(@intFromEnum(self.role)));
        var rx_ctx = incoming.RxContext{
            .allocator = &self.allocator,
            .conns = &self.conns,
            .local_cids = &self.local_cids,
            .accepted = &self.accepted,
            .cfg = &self.cfg,
            .send_fn = struct {
                fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                    const ep = current_io_endpoint.?;
                    return ep.sendTo(peer_addr, data);
                }
            }.send,
            .schedule_timer_fn = struct {
                fn schedule(conn_arg: *conn_mod.Connection, kind: ep_types.TimerKind, delay_ms: u32) anyerror!u64 {
                    const ep = current_io_endpoint.?;
                    return ep.scheduleConnPto(conn_arg, kind, delay_ms);
                }
            }.schedule,
            .send_initial_probe_fn = struct {
                fn probe(conn_arg: *conn_mod.Connection) anyerror!void {
                    const ep = current_io_endpoint.?;
                    return ep.clientSendInitialProbeSerialized(conn_arg);
                }
            }.probe,
            .setup_sender_fn = struct {
                fn setup(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    conn_arg.setSender(@ptrCast(ep), senderPaced);
                    conn_arg.setPtoDirtyNotifier(@ptrCast(ep), notifyPtoDirty);
                    conn_arg.setCloseNotifier(@ptrCast(ep), notifyConnectionClosed);
                }
            }.setup,
            .mark_pending_hs_send_fn = struct {
                fn mark(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    ep.markPendingHandshakeSend(conn_arg);
                }
            }.mark,
            .test_capture_enabled = self.test_capture_enabled,
            .endpoint_role = role_converted,
            .endpoint_ctx = self,
            .more_initials = more_initials,
            .datagram_credit = datagram_credit,
            .unvalidated_count = &self.unvalidated_count,
            .open_count = &self.open_count,
            .generated_token_secret = &self.generated_token_secret,
            .max_connections = self.cfg.max_connections,
            .half_open_count = &self.half_open_count,
            .unowned_retired = &self.unowned_retired,
            .anti_replay_cache = self.anti_replay_cache,
            .retry_token_cache = self.retry_token_cache,
        };

        var opened: ?incoming.OpenedInitial = null;
        defer if (opened) |o| o.deinit(self.allocator);
        // Two rounds at most: a packet for a new connection is decrypted
        // between them, without `mu`, so that the other poll workers do not
        // wait for it. Another worker may create the connection meanwhile.
        const conn = while (true) {
            {
                // After the unlock below: the connection is complete then.
                defer if (rx_ctx.accept_queued) {
                    self.accept_cv.signal(std.Io.Threaded.global_single_threaded.io());
                    self.wakeAcceptedWaiter();
                };
                self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
                defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());

                switch (incoming.prepareInitialConnection(&rx_ctx, norm_peer, header, token_bytes, version, opened != null)) {
                    .ready => |c| {
                        if (!c.acquireEndpointRxRef()) return false;
                        break c;
                    },
                    .consumed => return rx_ctx.stateless_reply_sent,
                    .unauthenticated => {},
                }
            }
            opened = incoming.openFirstInitial(self.allocator, bytes, header, version) catch return false;
        };
        defer conn.releaseEndpointRxRef();

        conn.endpoint_rx_serial_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer conn.unlockRxSerial();

        incoming.processInitialResolved(&rx_ctx, norm_peer, bytes, version, header, token_bytes, conn, opened);
        return rx_ctx.stateless_reply_sent;
    }

    // CANARY: REQ=REQ-QUIC-HC-066; FEATURE="QUIC High-Concurrency Requests"; ASPECT=HandshakeLockSplit; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    fn processHandshakeDatagramConcurrent(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8, version: u32, ecn_bits: ?u8) void {
        if (bytes.len == 0 or (bytes[0] & 0x80) == 0) return;

        const norm_peer = normalizeAddr(&peer.storage, peer.len);
        const header = incoming.parseHandshakeHeader(bytes) catch return;
        if (self.isForNoConnection(header.dcid)) return;

        const previous_io_endpoint = current_io_endpoint;
        current_io_endpoint = self;
        defer current_io_endpoint = previous_io_endpoint;

        const role_converted = @as(ep_types.EndpointRole, @enumFromInt(@intFromEnum(self.role)));
        var rx_ctx = incoming.RxContext{
            .allocator = &self.allocator,
            .conns = &self.conns,
            .local_cids = &self.local_cids,
            .accepted = &self.accepted,
            .cfg = &self.cfg,
            .send_fn = struct {
                fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                    const ep = current_io_endpoint.?;
                    return ep.sendTo(peer_addr, data);
                }
            }.send,
            .schedule_timer_fn = struct {
                fn schedule(conn_arg: *conn_mod.Connection, kind: ep_types.TimerKind, delay_ms: u32) anyerror!u64 {
                    const ep = current_io_endpoint.?;
                    return ep.scheduleConnPto(conn_arg, kind, delay_ms);
                }
            }.schedule,
            .send_initial_probe_fn = struct {
                fn probe(conn_arg: *conn_mod.Connection) anyerror!void {
                    const ep = current_io_endpoint.?;
                    return ep.clientSendInitialProbeSerialized(conn_arg);
                }
            }.probe,
            .setup_sender_fn = struct {
                fn setup(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    conn_arg.setSender(@ptrCast(ep), senderPaced);
                    conn_arg.setPtoDirtyNotifier(@ptrCast(ep), notifyPtoDirty);
                    conn_arg.setCloseNotifier(@ptrCast(ep), notifyConnectionClosed);
                }
            }.setup,
            .mark_pending_hs_send_fn = struct {
                fn mark(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    ep.markPendingHandshakeSend(conn_arg);
                }
            }.mark,
            .test_capture_enabled = self.test_capture_enabled,
            .endpoint_role = role_converted,
            .endpoint_ctx = self,
            .generated_token_secret = &self.generated_token_secret,
            .max_connections = self.cfg.max_connections,
            .half_open_count = &self.half_open_count,
            .unowned_retired = &self.unowned_retired,
            .anti_replay_cache = self.anti_replay_cache,
        };

        const conn = blk: {
            self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());

            const ph = hashSockaddr(&norm_peer.storage, norm_peer.len);
            const key = Key{ .peer_hash = ph, .dcid_hash = hashBytes(header.dcid) };
            var conn_opt: ?*conn_mod.Connection = null;
            if (self.conns.getPtr(key)) |entry| {
                conn_opt = entry.*;
            } else if (header.dcid.len == 0) {
                var iter = self.conns.iterator();
                while (iter.next()) |entry| {
                    if (entry.key_ptr.peer_hash == ph) {
                        conn_opt = entry.value_ptr.*;
                        break;
                    }
                }
            }

            const c = conn_opt orelse return;
            if (!c.acquireEndpointRxRef()) return;
            break :blk c;
        };
        defer conn.releaseEndpointRxRef();

        conn.endpoint_rx_serial_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer conn.unlockRxSerial();

        incoming.processHandshakeResolved(&rx_ctx, norm_peer, bytes, version, ecn_bits, rx_ctx.send_fn, conn);
    }

    fn tryShortHeaderRouteCacheLen(
        self: *Endpoint,
        norm_peer: conn_mod.SockAddr,
        bytes: []const u8,
        peer_hash: u64,
        candidate_len: usize,
    ) ?CachedShortHeaderRoute {
        if (self.short_header_route_cache.len == 0) return null;
        if (candidate_len > std.math.maxInt(u8) or 1 + candidate_len > bytes.len) return null;

        const candidate_dcid = bytes[1 .. 1 + candidate_len];
        const dcid_hash = hashBytes(candidate_dcid);
        const idx = routeCacheIndex(peer_hash, dcid_hash, self.short_header_route_cache.len);
        const slot = &self.short_header_route_cache[idx];

        slot.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer slot.mu.unlock(std.Io.Threaded.global_single_threaded.io());

        if (slot.conn == null) return null;
        if (slot.peer_hash != peer_hash or slot.dcid_hash != dcid_hash or slot.dcid_len != candidate_len) return null;

        const c = slot.conn.?;
        if (c.closed) return null;
        if (!conn_mod.SockAddr.eq(&c.peer, &norm_peer)) return null;
        const matched_len = c.localDcidMatchLen(bytes, true) orelse return null;
        if (matched_len != candidate_len) return null;
        if (!c.acquireEndpointRxRef()) return null;

        return .{
            .conn = c,
            .lookup_result = .{
                .conn = c,
                .dcid_len = matched_len,
                .nat_rebinding = false,
            },
        };
    }

    fn tryShortHeaderRouteCache(self: *Endpoint, norm_peer: conn_mod.SockAddr, bytes: []const u8, peer_hash: u64) ?CachedShortHeaderRoute {
        return self.tryShortHeaderRouteCacheLen(norm_peer, bytes, peer_hash, lookup.DEFAULT_DCID_LEN);
    }

    fn rememberShortHeaderRoute(self: *Endpoint, norm_peer: conn_mod.SockAddr, bytes: []const u8, lookup_result: lookup.LookupResult) void {
        const c = lookup_result.conn orelse return;
        if (lookup_result.nat_rebinding) return;
        if (lookup_result.dcid_len != lookup.DEFAULT_DCID_LEN) return;
        if (!conn_mod.SockAddr.eq(&c.peer, &norm_peer)) return;
        if (lookup_result.dcid_len > std.math.maxInt(u8) or 1 + lookup_result.dcid_len > bytes.len) return;
        if (self.short_header_route_cache.len == 0) return;

        const peer_hash = hashSockaddr(&norm_peer.storage, norm_peer.len);
        const candidate_dcid = bytes[1 .. 1 + lookup_result.dcid_len];
        const dcid_hash = hashBytes(candidate_dcid);
        const idx = routeCacheIndex(peer_hash, dcid_hash, self.short_header_route_cache.len);
        const slot = &self.short_header_route_cache[idx];

        slot.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer slot.mu.unlock(std.Io.Threaded.global_single_threaded.io());

        slot.peer_hash = peer_hash;
        slot.dcid_hash = dcid_hash;
        slot.dcid_len = @intCast(lookup_result.dcid_len);
        slot.conn = c;
        c.in_route_cache.store(true, .release);
    }

    /// Take every connection that is being destroyed out of the route cache, in
    /// one search: a server has 65,536 slots, and `mu` is held meanwhile. The
    /// members of `batch` are no longer pinned, so none can enter it again.
    fn dropDestroyingFromRouteCache(self: *Endpoint, batch: []const *conn_mod.Connection) void {
        for (batch) |conn| {
            if (conn.in_route_cache.load(.acquire)) break;
        } else return;
        self.route_cache_searches += 1;
        for (self.short_header_route_cache) |*slot| {
            slot.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            if (slot.conn) |c| {
                if (c.endpoint_destroying.load(.acquire)) slot.conn = null;
            }
            slot.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        }
    }

    // CANARY: REQ=REQ-QUIC-HC-099; FEATURE="QUIC High-Concurrency Requests"; ASPECT=BatchConnectionTeardown; STATUS=TESTED; TEST=tests/test_endpoint_pto_handshake_uaf_regression.zig; OWNER=transport; UPDATED=2026-06-14
    /// Tear down a *batch* of connections in a SINGLE sweep of the connection
    /// map, instead of one O(map) scan per connection (the per-conn `destroy`
    /// path). This is the acceptor-wedge fix: under sustained connection churn a
    /// server frees a backlog of connections while holding `mu`; with per-conn
    /// destroy each free re-scanned the whole `conns` map, so draining a backlog
    /// of B connections from a map of N entries cost O(B × N) under the lock,
    /// starving the poll workers that drain the listener UDP socket → the
    /// `:PORT` rx_queue backs up past the watchdog threshold → AppendEntries are
    /// dropped and a cluster node strands. This collapses the map work to a
    /// single O(N + keys) pass.
    ///
    /// Exhaustive-removal semantics are IDENTICAL to calling per-conn `destroy`
    /// on each member: every connection-map / accepted / retired / timer entry
    /// whose owner is a batch member is removed before that connection is freed,
    /// so a partially-removed connection can never leave a dangling map pointer.
    ///
    /// The caller MUST hold `self.mu` — same contract as the per-conn destroy
    /// path; `conns`/`accepted`/`retired` are not internally synchronized.
    ///
    /// LOCK ORDER: if a poll worker still pins a member (endpoint RX ref), this
    /// function RELEASES `self.mu` while it waits for the pin to drop, then
    /// re-acquires it before returning. A pinned worker may itself need
    /// `self.mu` before it can unpin (maybeQueueDeferredAccepted), so waiting
    /// with `mu` held deadlocks — the v0.1.44 hang (gdb: conn.zig
    /// beginEndpointDestroy / endpoint.zig destroyConnections). Callers must
    /// therefore not rely on `mu` staying held across this call: anything they
    /// snapshotted under `mu` before the call must be re-validated after it.
    /// Other locks the caller holds (geode: `pto_lifetime_mu`,
    /// its pending-destroy mutex) stay held, so no RX-ref holder may take
    /// those, not even in an RX-ready callback.
    pub fn destroyConnections(self: *Endpoint, batch: []const *conn_mod.Connection) void {
        if (batch.len == 0) return;
        const io = std.Io.Threaded.global_single_threaded.io();

        // Phase 1: mark every member `endpoint_destroying` so no poll worker can
        // pin it from here on (acquireEndpointRxRef refuses), and so a pinned
        // worker that reaches maybeQueueDeferredAccepted will not publish it.
        // Non-blocking: nothing waits under `mu` here.
        for (batch) |conn| conn.markEndpointDestroying();

        // Phase 2: detach — sweep the connection map ONCE, removing every key
        // whose owner is being destroyed, then drop members from the accepted +
        // retired lists (one pass each). After this no endpoint table can lead a
        // new lookup or an accept() caller to a member.
        self.detachDestroyingConnections(batch);

        // Phase 3: wait for poll workers that pinned a member BEFORE Phase 1.
        // Only drop `mu` when someone actually holds a pin (the common case is
        // no pin, which keeps the historical single-critical-section behaviour).
        var pinned = false;
        for (batch) |conn| {
            if (conn.hasEndpointRxRefs()) {
                pinned = true;
                break;
            }
        }
        if (pinned) {
            self.mu.unlock(io);
            for (batch) |conn| conn.waitEndpointRxRefsDrained();
            self.mu.lockUncancelable(io);
            // While `mu` was free a pinned worker or another poll thread could
            // have re-linked a member (pruneClosed -> retired, the deferred
            // accept path -> accepted). Detach again now that every pin is gone.
            self.detachDestroyingConnections(batch);
        }

        // Phase 4: per-member finalize. Every pin is gone, so the route cache
        // and endpoint side sets can no longer be repopulated for a member.
        // Order preserved from the per-conn destroy tail: all map/list removal
        // happens before any deinit, so no freed pointer is reachable from the
        // endpoint.
        self.dropDestroyingFromRouteCache(batch);
        self.removeTimersOfDestroying();
        for (batch) |conn| {
            self.removeConnectionFromSideSets(conn);
            if (conn.retired and !conn.app_owned) self.unowned_retired -= 1;
            conn.deinit();
            self.allocator.destroy(conn);
        }
    }

    /// Remove every map/list entry owned by a connection that is being
    /// destroyed. Caller holds `mu`.
    fn detachDestroyingConnections(self: *Endpoint, batch: []const *conn_mod.Connection) void {
        for (batch) |conn| unregisterLocalCids(conn);
        self.sweepDestroyingFromConnMap(batch);
        dropDestroyingFromConnList(&self.accepted);
        dropDestroyingFromConnList(&self.retired);
    }

    /// No connection ID leads to `conn` any more. Caller holds `mu`.
    fn unregisterLocalCids(conn: *conn_mod.Connection) void {
        conn.lockForEndpoint();
        defer conn.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        conn.unregisterLocalCids();
    }

    /// Drop `conn` from the closed / PTO-dirty / pending-handshake side sets,
    /// which hold raw connection pointers outside `conns`. A worker pinning the
    /// connection can re-insert into these after an earlier caller-side
    /// cleanup, so destroy repeats the removal once all pins are drained.
    /// Caller holds `mu`; the side-set mutexes are leaf locks under it.
    fn removeConnectionFromSideSets(self: *Endpoint, conn: *conn_mod.Connection) void {
        const io = std.Io.Threaded.global_single_threaded.io();

        self.closed_conn_mu.lockUncancelable(io);
        if (self.closed_conn_set.remove(conn)) _ = self.closed_conn_count.fetchSub(1, .acq_rel);
        self.closed_conn_mu.unlock(io);

        self.pto_dirty_mu.lockUncancelable(io);
        if (self.pto_dirty_set.remove(conn)) _ = self.pto_dirty_count.fetchSub(1, .acq_rel);
        self.pto_dirty_mu.unlock(io);

        self.pending_hs_send_mu.lockUncancelable(io);
        if (self.pending_hs_send_set.remove(conn)) _ = self.pending_hs_send_count.fetchSub(1, .acq_rel);
        self.pending_hs_send_mu.unlock(io);
    }

    /// Remove every `conns` entry whose owner is currently `endpoint_destroying`
    /// in a single O(N + keys) pass. Zig hash maps forbid remove-during-iterate,
    /// so the doomed keys are collected first. On allocation failure it falls
    /// back to the allocation-free per-conn exhaustive scan so a destroy can
    /// never be skipped under memory pressure (correctness over speed).
    /// If another destroy batch is waiting with `mu` released, its members are
    /// swept here too; that is harmless, they must leave the map anyway.
    fn sweepDestroyingFromConnMap(self: *Endpoint, batch: []const *conn_mod.Connection) void {
        var doomed: std.ArrayList(Key) = .empty;
        defer doomed.deinit(self.allocator);
        if (doomed.ensureTotalCapacity(self.allocator, self.conns.count())) |_| {
            var it = self.conns.iterator();
            while (it.next()) |entry| {
                if (entry.value_ptr.*.endpoint_destroying.load(.acquire)) {
                    doomed.appendAssumeCapacity(entry.key_ptr.*);
                }
            }
            for (doomed.items) |k| _ = self.conns.remove(k);
        } else |_| {
            for (batch) |conn| {
                while (true) {
                    var it = self.conns.iterator();
                    var removed = false;
                    while (it.next()) |entry| {
                        if (entry.value_ptr.* == conn) {
                            _ = self.conns.remove(entry.key_ptr.*);
                            removed = true;
                            break;
                        }
                    }
                    if (!removed) break;
                }
            }
        }
    }

    /// Drop every `endpoint_destroying` member from a connection list in one
    /// pass. Keeps the order: `accepted` is a queue.
    fn dropDestroyingFromConnList(list: *std.ArrayList(*conn_mod.Connection)) void {
        var kept: usize = 0;
        for (list.items) |c| {
            if (c.endpoint_destroying.load(.acquire)) continue;
            list.items[kept] = c;
            kept += 1;
        }
        list.shrinkRetainingCapacity(kept);
    }

    // CANARY: REQ=REQ-QUIC-HC-052; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderRxLifetimeGuard; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    // CANARY: REQ=REQ-QUIC-HC-054; FEATURE="QUIC High-Concurrency Requests"; ASPECT=EndpointShortHeaderLockSplit; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    // CANARY: REQ=REQ-QUIC-HC-097; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderPhaseTiming; STATUS=IMPL; TEST=test_quic_condition_timedwait_cadence; OWNER=transport; UPDATED=2026-05-27
    fn processShortHeaderDatagramConcurrent(
        self: *Endpoint,
        peer: conn_mod.SockAddr,
        bytes: []const u8,
        ecn_bits: ?u8,
    ) incoming.ShortHeaderTimingStats {
        var timing = incoming.ShortHeaderTimingStats{};
        if (bytes.len < min_short_header_len or (bytes[0] & 0x80) != 0) return timing;

        const detailed_timing = self.short_header_timing_enabled;
        const norm_peer = normalizeAddr(&peer.storage, peer.len);
        var lookup_result = lookup.LookupResult{
            .conn = null,
            .dcid_len = 0,
            .nat_rebinding = false,
        };

        const conn = blk: {
            const map_start_ns = if (detailed_timing) nowNsMonotonic() else 0;
            const peer_h = hashSockaddr(&norm_peer.storage, norm_peer.len);

            if (self.tryShortHeaderRouteCache(norm_peer, bytes, peer_h)) |cached| {
                lookup_result = cached.lookup_result;
                if (detailed_timing) timing.endpoint_map_ns += elapsedNsSince(map_start_ns);
                break :blk cached.conn;
            }

            self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());

            lookup_result = lookup.findConnectionByDcid(&self.local_cids, &self.conns, norm_peer, bytes, null);
            if (lookup_result.conn == null) {
                self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                if (shortHeaderDiagnosticsEnabled()) {
                    std.debug.print(
                        "short-header diag drop=endpoint_lookup_miss peer_port={d} bytes={d} dcid_len={d}\n",
                        .{ peerPort(norm_peer), bytes.len, lookup_result.dcid_len },
                    );
                }
                if (detailed_timing) timing.endpoint_map_ns += elapsedNsSince(map_start_ns);
                return timing;
            }

            const c = lookup_result.conn.?;
            if (!c.acquireEndpointRxRef()) {
                self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                if (shortHeaderDiagnosticsEnabled()) {
                    std.debug.print(
                        "short-header diag drop=endpoint_rx_ref peer_port={d} bytes={d} dcid_len={d}\n",
                        .{ peerPort(norm_peer), bytes.len, lookup_result.dcid_len },
                    );
                }
                if (detailed_timing) timing.endpoint_map_ns += elapsedNsSince(map_start_ns);
                return timing;
            }
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.rememberShortHeaderRoute(norm_peer, bytes, lookup_result);
            if (detailed_timing) timing.endpoint_map_ns += elapsedNsSince(map_start_ns);
            break :blk c;
        };
        defer conn.releaseEndpointRxRef();

        current_io_endpoint = self;
        defer current_io_endpoint = null;

        const role_converted = @as(ep_types.EndpointRole, @enumFromInt(@intFromEnum(self.role)));
        var rx_ctx = incoming.RxContext{
            .allocator = &self.allocator,
            .conns = &self.conns,
            .local_cids = &self.local_cids,
            .accepted = &self.accepted,
            .cfg = &self.cfg,
            .send_fn = struct {
                fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                    const ep = current_io_endpoint.?;
                    return ep.sendTo(peer_addr, data);
                }
            }.send,
            .schedule_timer_fn = struct {
                fn schedule(conn_arg: *conn_mod.Connection, kind: ep_types.TimerKind, delay_ms: u32) anyerror!u64 {
                    const ep = current_io_endpoint.?;
                    return ep.scheduleConnPto(conn_arg, kind, delay_ms);
                }
            }.schedule,
            .send_initial_probe_fn = struct {
                fn probe(conn_arg: *conn_mod.Connection) anyerror!void {
                    const ep = current_io_endpoint.?;
                    return ep.clientSendInitialProbeSerialized(conn_arg);
                }
            }.probe,
            .setup_sender_fn = struct {
                fn setup(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    conn_arg.setSender(@ptrCast(ep), senderPaced);
                    conn_arg.setPtoDirtyNotifier(@ptrCast(ep), notifyPtoDirty);
                    conn_arg.setCloseNotifier(@ptrCast(ep), notifyConnectionClosed);
                }
            }.setup,
            .mark_pending_hs_send_fn = struct {
                fn mark(conn_arg: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    ep.markPendingHandshakeSend(conn_arg);
                }
            }.mark,
            .test_capture_enabled = self.test_capture_enabled,
            .endpoint_role = role_converted,
            .endpoint_ctx = self,
            .peer_moved_fn = onAuthenticatedPeerMoved,
            .path_validated_fn = onPathValidated,
            .generated_token_secret = &self.generated_token_secret,
            .max_connections = self.cfg.max_connections,
            .half_open_count = &self.half_open_count,
            .unowned_retired = &self.unowned_retired,
            .short_header_timing = if (detailed_timing) &timing else null,
            .anti_replay_cache = self.anti_replay_cache,
        };

        incoming.processShortHeaderResolved(&rx_ctx, norm_peer, bytes, ecn_bits, rx_ctx.send_fn, lookup_result);
        self.maybeQueueDeferredAccepted(conn);
        return timing;
    }

    /// Create server-side represented connection (used by client dialing logic).
    /// Phase 8c: sock_fd set to -1 (I/O goes through endpoint transport)
    pub fn connectTo(self: *Endpoint, hostport: []const u8) !conn_mod.Connection {
        _ = self; // unused
        const peer = try utils.resolveAny(hostport, .udp);
        return .{ .id = 0, .role = .Client, .sock_fd = -1, .peer = peer, .tls_inbox = .empty };
    }

    /// Create client-side connection object referencing remote host:port.
    /// Thread-safe: acquires endpoint mutex to protect connection map mutation.
    pub fn connectClient(self: *Endpoint, hostport: []const u8) !*conn_mod.Connection {
        const resolved = try utils.resolveAny(hostport, .udp);
        // As received addresses are: the client tells by comparison whether a
        // packet comes from the server's address.
        const peer = normalizeAddr(&resolved.storage, resolved.len);
        const ph = hashSockaddr(&peer.storage, peer.len);
        const version = if (self.cfg.version == .v2) packet.QUIC_V2 else packet.QUIC_V1;

        self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());

        // Delegate to client module for connection creation
        // Phase 8c: Pass invalid socket for sock_fd (I/O now via transport abstraction)
        const c = try client_mod.createClientConnection(
            &self.allocator,
            peer,
            utils.invalidSocket(),
            self.cfg,
            version,
            &self.conns,
            &self.local_cids,
            ph,
        );

        // Install paced sender callback (requires Endpoint context)
        c.setSender(@ptrCast(self), senderPaced);
        // Install PTO-dirty notifier so markPtoDirty() updates pto_dirty_set (#182).
        c.setPtoDirtyNotifier(@ptrCast(self), notifyPtoDirty);
        c.setCloseNotifier(@ptrCast(self), notifyConnectionClosed);
        c.app_owned = true; // api.connect returns it

        return c;
    }

    /// Send the message that completes our side of the handshake again: the
    /// client's Finished or the server's HANDSHAKE_DONE. Caller holds the
    /// connection's endpoint_rx_serial_mu.
    fn retryHandshakeCompletion(self: *Endpoint, hs_ctx: *handshake_integration.HandshakeContext) void {
        const c = hs_ctx.conn;
        const result: anyerror!void = if (c.role == .Client)
            c.flushClientHandshakeCrypto()
        else if (!c.handshake_done_sent)
            c.sendHandshakeDoneControl();
        result catch |err| {
            switch (conn_mod.Connection.sendRetry(err)) {
                .next_poll => return self.markPendingHandshakeSend(c),
                .timer => {
                    c.pending_hs_send.store(false, .release);
                    return c.deferHandshakeSend();
                },
                .never => {},
            }
            // It will fail the same way every time. Without it the peer waits
            // for a handshake that never completes.
            const internal_error = 0x01; // RFC 9000 §20.1
            handshake_integration.failHandshake(hs_ctx, err, internal_error);
            c.pending_hs_send.store(false, .release);
            return;
        };
        if (c.role == .Client) {
            // WouldBlock leaves the flag set.
            if (c.pending_hs_send.load(.acquire)) self.markPendingHandshakeSend(c);
            return;
        }
        c.pending_hs_send.store(false, .release);
        c.noteHandshakeSent();
        c.dropHandshakeKeysAfterDone();
    }

    pub fn markPendingHandshakeSend(self: *Endpoint, c: *conn_mod.Connection) void {
        c.pending_hs_send.store(true, .release);
        self.pending_hs_send_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        const already_pending = self.pending_hs_send_set.contains(c);
        self.pending_hs_send_set.put(c, {}) catch |err| {
            self.pending_hs_send_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            logger.debugPrint("[ENDPOINT] pending_hs_send_set.put failed: {s}\n", .{@errorName(err)});
            return;
        };
        self.pending_hs_send_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        if (!already_pending) _ = self.pending_hs_send_count.fetchAdd(1, .release);
    }

    /// Look up a connection by the connection ID in a short-header packet.
    ///
    /// Thin public wrapper over `endpoint/lookup.findConnectionByDcid` that
    /// exposes the connection-table routing path (RFC 9000 §5.1 / §5.2) for
    /// benchmarks and observability tooling without requiring direct access
    /// to the endpoint's internal connection map.
    ///
    /// `packet_bytes` must be the raw short-header packet (the first byte is
    /// the header form; DCID starts at byte 1). Passing `null` for the NAT
    /// rebinding callback means rebinding is detected-but-not-actioned here;
    /// the real packet ingress path still drives path validation.
    ///
    /// Returns the matching Connection, or null if no entry routes. This is
    /// read-only and holds no mutex -- the caller is responsible for ensuring
    /// the connection table is stable (e.g., no concurrent connectClient /
    /// accept during the lookup window). The result is valid only until the
    /// next poll on any thread, because a poll frees closed connections that
    /// the application has not accepted. Benchmarks satisfy this implicitly
    /// by running single-threaded against a pre-populated endpoint.
    pub fn findConnectionByDcid(
        self: *Endpoint,
        peer: conn_mod.SockAddr,
        packet_bytes: []const u8,
    ) ?*conn_mod.Connection {
        return lookup.findConnectionByDcid(&self.local_cids, &self.conns, peer, packet_bytes, null).conn;
    }

    /// Transmit minimal Initial packet (PING) to elicit Version Negotiation or SH.
    /// Waits for the connection's endpoint_rx_serial_mu: the caller holds
    /// neither that, Endpoint.mu, nor Connection.mu.
    pub fn clientSendInitialProbe(self: *Endpoint, c: *conn_mod.Connection) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        defer c.unlockRxSerial();
        try self.clientSendInitialProbeSerialized(c);
    }

    fn clientSendInitialProbeSerialized(self: *Endpoint, c: *conn_mod.Connection) !void {
        // Set up client transport parameters for TLS handshake
        // Transport parameter setup is critical -- without it the handshake
        // will produce an invalid ClientHello.  Propagate the error.
        try handshake_integration.setupClientTransportParams(c, &self.cfg, self.allocator);

        // Defensive: Initial-level onSecretAvailable callbacks are no-ops today
        // (RFC 9001 §5.2 -- Initial keys are derived by the QUIC layer, not TLS),
        // but future 0-RTT or HelloRetryRequest work could install secrets via
        // the TLS callback path. Wrap here -- the outermost frame that owns the
        // connection pointer for the duration of the TLS work driven by
        // sendInitialProbe -- so callbacks always see a valid connection.
        handshake_integration.setCurrentConnection(c);
        defer handshake_integration.clearCurrentConnection();

        // Delegate to client module for Initial packet construction and sending
        var ctx = client_mod.ClientContext{
            .allocator = &self.allocator,
            .conn = c,
            .sender_ctx = @ptrCast(self),
            .send_fn = &Endpoint.sendToWrapper,
            .peer = c.peer,
        };
        try client_mod.sendInitialProbe(&ctx);

        // Arm Initial PTO (requires Endpoint context)
        c.computeAndMaybeArmPtoInitial(self);
    }

    /// Schedule generic timer firing after delay_ms.
    /// Thread-safe: acquires timer_mu to protect timer queue and next_timer_id.
    pub fn scheduleTimer(self: *Endpoint, delay_ms: u32) !u64 {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        return self.scheduleTimerLocked(delay_ms);
    }

    /// Schedule generic timer (caller must hold timer_mu).
    fn scheduleTimerLocked(self: *Endpoint, delay_ms: u32) !u64 {
        const id = self.next_timer_id;
        self.next_timer_id +%= 1;
        const now_ms: i64 = nowMsMonotonic();
        const deadline: i64 = now_ms + @as(i64, @intCast(delay_ms));
        try self.pushTimerLocked(.{ .deadline_ms = deadline, .id = id, .kind = .Generic, .conn = null });
        return id;
    }

    /// Schedule connection-owned PTO/PMTUD timer tied to a specific connection and space.
    /// Thread-safe: acquires timer_mu to protect timer queue and next_timer_id.
    pub fn scheduleConnPto(self: *Endpoint, c: *conn_mod.Connection, kind: TimerKind, delay_ms: u32) !u64 {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        return self.scheduleConnPtoLocked(c, kind, delay_ms);
    }

    /// Schedule connection PTO timer (caller must hold timer_mu).
    fn scheduleConnPtoLocked(self: *Endpoint, c: *conn_mod.Connection, kind: TimerKind, delay_ms: u32) !u64 {
        const id = self.next_timer_id;
        self.next_timer_id +%= 1;
        const now_ms: i64 = nowMsMonotonic();
        const deadline: i64 = now_ms + @as(i64, @intCast(delay_ms));
        // PTO and probe timers follow RFC 9002 §6 (loss detection) and §7 (PMTUD pacing).
        try self.pushTimerLocked(.{ .deadline_ms = deadline, .id = id, .kind = kind, .conn = c });
        return id;
    }

    fn pushTimerLocked(self: *Endpoint, timer: Timer) !void {
        try timerPushIndexed(&self.timers, &self.timer_index, self.allocator, timer);
    }

    fn removeTimerAtLocked(self: *Endpoint, idx: usize) Timer {
        return timerRemoveAtIndexed(&self.timers, &self.timer_index, idx);
    }

    /// Schedule a paced send for a connection after delay_ns.
    /// Thread-safe: acquires timer_mu to protect timer queue.
    ///
    /// Preserves nanosecond precision of `delay_ns` via `Timer.deadline_ns_extra`
    /// — see #158 closure.
    fn schedulePaced(self: *Endpoint, c: *conn_mod.Connection, delay_ns: u64, owned_bytes: []u8) !u64 {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        const id = self.next_timer_id;
        self.next_timer_id +%= 1;

        // Cap pacing delays at 100 ms to keep tests deterministic and fast.
        const max_pacing_ns: u64 = 100 * std.time.ns_per_ms;
        const clamped_delay_ns: u64 = @min(delay_ns, max_pacing_ns);

        const now_ns: i128 = nowNsMonotonic();
        const deadline_ns_total: i128 = now_ns + @as(i128, clamped_delay_ns);
        const deadline_ms_part: i64 = @intCast(@divTrunc(deadline_ns_total, std.time.ns_per_ms));
        const deadline_ns_residual: u32 = @intCast(@mod(deadline_ns_total, std.time.ns_per_ms));

        try self.pushTimerLocked(.{
            .deadline_ms = deadline_ms_part,
            .deadline_ns_extra = deadline_ns_residual,
            .id = id,
            .kind = .Generic,
            .conn = c,
            .paced = true,
            .payload = owned_bytes,
            .paced_peer = c.peer,
        });
        return id;
    }

    /// Cancel a pending timer id.
    /// Thread-safe: acquires timer_mu to protect timer queue.
    pub fn cancelTimer(self: *Endpoint, id: u64) bool {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        return self.cancelTimerLocked(id);
    }

    /// Cancel a pending timer (caller must hold timer_mu).
    fn cancelTimerLocked(self: *Endpoint, id: u64) bool {
        const idx = self.timer_index.get(id) orelse return false;
        if (idx >= self.timers.items.len or self.timers.items[idx].id != id) {
            _ = self.timer_index.remove(id);
            return false;
        }
        _ = self.removeTimerAtLocked(idx);
        return true;
    }

    /// Remove the timers of every connection that is being destroyed, in one
    /// pass. Caller holds `mu`.
    fn removeTimersOfDestroying(self: *Endpoint) void {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        timersRemoveConns(&self.timers, &self.timer_index, self.allocator, Destroying{});
    }

    /// Drive network I/O, timers, and paced send for up to timeout_ms milliseconds.
    /// Phase 8a: Uses transport abstraction if available, otherwise uses platform-specific backend.
    /// Poll for events with timeout via transport abstraction.
    /// Phase 8c: Always uses transport (no fallback to sock_fd/epoll).
    pub fn poll(self: *Endpoint, timeout_ms: i32) !void {
        _ = try self.pollWithStats(timeout_ms);
    }

    /// Variant of poll that returns the number of datagrams processed.
    /// Useful for callers that need to prioritize receives over sends.
    ///
    /// Thread-safety: Acquires endpoint mutex around shared state access
    /// (connection map, timers, accepted queue). The transport poll itself
    /// runs outside the lock to avoid blocking other threads during I/O wait.
    /// GAP-0900: per-thread receive scratch for pollWithStats (see use site).
    /// 256 KiB of static TLS per poll thread; the `= undefined` fill happens
    /// once per thread at TLS setup, not per poll cycle.
    threadlocal var poll_recv_bufs: [udp_transport_mod.UdpBatchCap][4096]u8 = undefined;

    pub fn pollWithStats(self: *Endpoint, timeout_ms: i32) !PollStats {
        var stats = PollStats{};

        // Phase 1 (removed): Timer processing consolidated into Phase 5 to
        // eliminate one mu+timer_mu acquisition per poll cycle. Phase 2 already
        // accounts for timer deadlines in the effective timeout, so expired
        // timers are caught promptly after transport.poll() returns.

        // Phase 2: Calculate effective timeout (timer_mu only - reads timer deadlines)
        var eff_timeout: i32 = undefined;
        {
            self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            const now_ms: i64 = nowMsMonotonic();
            eff_timeout = self.nextTimeoutFromTimers(now_ms, timeout_ms);
            if (eff_timeout < 0) eff_timeout = -1;
            // Neither output that waits for the socket nor a connection that
            // the last pass over the dirty ones left has a timer.
            if ((self.pending_hs_send_count.load(.acquire) > 0 or self.pto_dirty_count.load(.acquire) > 0) and
                (eff_timeout < 0 or eff_timeout > pending_work_wait_ms)) eff_timeout = pending_work_wait_ms;
        }
        eff_timeout = self.capTimeoutForSweep(eff_timeout);

        // Phase 3: Poll transport (NO lock - blocks until data available or timeout)
        const transport_poll_start_ns = nowNsMonotonic();
        try self.transport.poll(eff_timeout);
        stats.transport_poll_ns = elapsedNsSince(transport_poll_start_ns);

        // Phase 4: Drain packets - receive batch then process each datagram.
        // Lock is acquired per-batch and released between iterations so handler
        // threads (popAccepted, scheduleTimer) get fair access.
        {
            const recv_process_start_ns = nowNsMonotonic();
            defer stats.recv_process_ns = elapsedNsSince(recv_process_start_ns);
            // Master cap on datagrams READ from the socket this cycle. Decoupled
            // from the per-class PROCESSING budgets (acceptor-wedge RC-A): keep
            // draining (cheaply shedding surplus Initials) past the Initial
            // processing budget so a reconnect storm cannot back the kernel
            // rx_queue up to the geode acceptor watchdog. Expensive work stays
            // bounded by max_{initial,short_header}_packets_this_poll below.
            const max_packets_this_poll = maxSocketDrainPacketsForRole(self.role);
            const max_short_header_packets_this_poll = maxShortHeaderPacketsPerPollCycleForRole(self.role);
            const max_initial_packets_this_poll = maxInitialPacketsPerPollCycleForRole(self.role);
            // GAP-0900: use a per-thread persistent scratch buffer instead of a
            // 256 KiB stack `= undefined`. In ReleaseSafe (the shipped build)
            // `= undefined` on a stack local is filled with the 0xAA sentinel on
            // every call, so each poll cycle memset 256 KiB that recvBatch then
            // immediately overwrites — profiling showed this single memset as
            // ~31% of poll-loop CPU. Release builds run 16 poll worker threads
            // polling the same endpoint concurrently, so the buffer must be
            // per-thread (a shared buffer races and corrupts received packets).
            // `threadlocal` static storage gives each poll thread its own buffer
            // and pays the undefined-fill once per thread instead of per poll.
            const recv_bufs = &poll_recv_bufs;
            var recv_slots: [udp_transport_mod.UdpBatchCap]transport_mod.RecvBatchSlot = undefined;
            for (&recv_slots, 0..) |*slot, i| {
                slot.* = .{
                    .buf = recv_bufs[i][0..],
                    .n = 0,
                    .peer = .{},
                    .ecn = null,
                };
            }
            var initial_packets_processed: usize = 0;
            var short_header_packets_processed: usize = 0;
            drain_loop: while (true) {
                if (stats.packets_processed >= max_packets_this_poll) break :drain_loop;
                const packet_budget_left = max_packets_this_poll - stats.packets_processed;
                // A short-header quota can stop processing within a mixed
                // receive batch. Never read more slots than can be consumed
                // even if every packet is short; the tail then stays owned by
                // the transport for the next poll instead of being abandoned.
                const short_header_budget_left = max_short_header_packets_this_poll - short_header_packets_processed;
                const recv_limit = @min(recv_slots.len, @min(packet_budget_left, short_header_budget_left));

                // 4a: Receive batch (no lock needed for transport recv)
                const batch_n = self.transport.recvBatch(recv_slots[0..recv_limit]) catch |err| {
                    if (err == error.WouldBlock) break;
                    return err;
                };
                if (batch_n == 0) break;

                // 4b: Process each datagram with a narrow endpoint lock. Do not
                // hold the global mutex across the whole received batch; a slow
                // packet path should not serialize unrelated accepts/timers for
                // every datagram already drained from the socket.
                // NOTE: PAR-002/003 batch HP removal + AEAD decrypt was removed
                // because it corrupted packet buffers — the batch path unmasked
                // headers in-place, then the sequential fallthrough did HP removal
                // again (double XOR = re-masked = AEAD auth failure = EOF).
                // Batch crypto requires a pre-decrypted fast path in
                // processShortHeader before it can be re-enabled.
                var i: usize = 0;
                while (i < batch_n) : (i += 1) {
                    const slot = recv_slots[i];
                    const datagram = slot.buf[0..slot.n];
                    var processed_short_header = false;
                    if (datagram.len > 0 and (datagram[0] & 0x80) == 0) {
                        const short_header_start_ns = nowNsMonotonic();
                        const short_timing = self.processShortHeaderDatagramConcurrent(slot.peer, datagram, slot.ecn);
                        stats.recv_short_header_ns += elapsedNsSince(short_header_start_ns);
                        stats.recv_short_endpoint_map_ns += short_timing.endpoint_map_ns;
                        stats.recv_short_rx_serial_wait_ns += short_timing.rx_serial_wait_ns;
                        stats.recv_short_conn_lock_wait_ns += short_timing.conn_lock_wait_ns;
                        stats.recv_short_decrypt_ns += short_timing.decrypt_ns;
                        stats.recv_short_frame_process_ns += short_timing.frame_process_ns;
                        stats.recv_short_ack_send_ns += short_timing.ack_send_ns;
                        short_header_packets_processed += 1;
                        processed_short_header = true;
                    } else {
                        const long_kind = classifyLongHeaderPacket(datagram);
                        const long_version = parseLongHeaderVersion(datagram) orelse 0;
                        // CANARY: REQ=REQ-QUIC-HC-064; FEATURE="QUIC High-Concurrency Requests"; ASPECT=InitialBurstBackpressure; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
                        // A simultaneous connection wave places every client
                        // Initial in the UDP FIFO before any client Handshake
                        // response can arrive. If the poller stops reading
                        // after a small Initial budget, those follow-up
                        // Handshake packets remain stuck behind unprocessed
                        // new-connection work and early clients time out even
                        // though the server already sent their first flight.
                        // Keep draining the socket, but shed surplus Initials
                        // in this cycle; client PTO retransmits them later.
                        if (long_kind == .Initial and initial_packets_processed >= max_initial_packets_this_poll) {
                            stats.packets_processed += 1;
                            continue;
                        }
                        if (self.role == .Server and
                            long_kind == .Initial and
                            (long_version == packet.QUIC_V1 or long_version == packet.QUIC_V2) and
                            // RFC 9000 §14.1 (NEW-GAP-10): only the fast concurrent
                            // path admits Initials >=1200 bytes; an undersized
                            // Initial falls through to processIncomingDatagram,
                            // which discards it (anti-amplification).
                            datagram.len >= 1200 and
                            (longHeaderPacketLength(datagram, long_version) orelse 0) == datagram.len)
                        {
                            const initial_start_ns = nowNsMonotonic();
                            _ = self.processInitialDatagramConcurrent(slot.peer, datagram, long_version, false, null);
                            stats.recv_initial_ns += elapsedNsSince(initial_start_ns);
                        } else if (long_kind == .Handshake and
                            (long_version == packet.QUIC_V1 or long_version == packet.QUIC_V2) and
                            (longHeaderPacketLength(datagram, long_version) orelse 0) == datagram.len)
                        {
                            const handshake_start_ns = nowNsMonotonic();
                            self.processHandshakeDatagramConcurrent(slot.peer, datagram, long_version, slot.ecn);
                            stats.recv_handshake_ns += elapsedNsSince(handshake_start_ns);
                        } else {
                            const fallback_start_ns = nowNsMonotonic();
                            self.processIncomingDatagram(slot.peer, datagram, slot.ecn);
                            stats.recv_fallback_ns += elapsedNsSince(fallback_start_ns);
                        }
                        if (long_kind == .Initial) initial_packets_processed += 1;
                    }
                    stats.packets_processed += 1;
                    if (processed_short_header and short_header_packets_processed >= max_short_header_packets_this_poll) break :drain_loop;
                }
                // mu released between datagrams — handler threads get a chance to run.

                if (batch_n < recv_limit) break;
                if (stats.packets_processed >= max_packets_this_poll) break :drain_loop;
            }
        }

        // Phase 4.5: Drain `pending_hs_send` retries: handshake output that the
        // socket did not take. Each poll tries again until it is out.
        //
        // The pending set snapshots connections with the flag set,
        // then retries outside the lock so a slow per-connection TLS poll
        // doesn't serialize unrelated handlers. The retry uses the same
        // sendToWrapper-style closure (current_io_endpoint thread-local)
        // that processIncomingDatagram and clientSendInitialProbe already
        // rely on, so no new lock-order surface is introduced.
        //
        // Lifetime: the retry runs without `mu`, so each snapshotted
        // connection is pinned with an endpoint RX ref while it is still
        // in `pending_hs_send_set` (destroy removes it from that set under
        // `pending_hs_send_mu` before freeing, so membership under the lock
        // proves it is alive). destroyConnections then waits for the pin
        // before freeing, exactly as for an RX poll worker, and a connection
        // already marked `endpoint_destroying` is refused and dropped here.
        // Without the pin, a concurrent api.destroy/destroyBatch could free
        // a snapshotted connection while this loop still used it, and the
        // re-mark below would re-insert the freed pointer.
        {
            const pending_hs_start_ns = nowNsMonotonic();
            defer stats.pending_hs_send_ns = elapsedNsSince(pending_hs_start_ns);
            try self.drainPendingHandshakeSends();
        }

        // Phase 5: Process expired timers under mu+timer_mu, then arm PTO
        // timers outside mu (PAR-006: reduces mu contention).
        // processExpiredTimers releases/reacquires timer_mu internally for callbacks.
        //
        // #182 closure: drain the dirty subset only, not every active connection.
        // `pto_dirty_set` is maintained by `markPtoDirty()` under the dedicated
        // `pto_dirty_mu` leaf mutex (no lock-order conflict with `mu` or
        // `conn.mu`). Iteration cost is O(dirty), not O(active).
        {
            const timer_start_ns = nowNsMonotonic();
            defer stats.timer_process_ns = elapsedNsSince(timer_start_ns);
            self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            self.processExpiredTimers(nowMsMonotonic());
            // timer_mu is held on return from processExpiredTimers
            self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.sweep_needed.store(self.conns.count() + self.unowned_retired > 0, .release);
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        }

        // Output that waited for its timer goes out now, not after the next wait.
        if (self.pending_hs_send_due.swap(false, .acq_rel)) try self.drainPendingHandshakeSends();

        // Phase 5.5: expire, keep alive and free connections. Throttled to one
        // sweep per conn_sweep_interval_ms, on one of the poll threads.
        {
            const sweep_ns = conn_mod.idle_mod.nowNs();
            const last_ns = self.last_sweep_ns.load(.acquire);
            if (sweep_ns - last_ns >= conn_sweep_interval_ms * std.time.ns_per_ms and
                self.last_sweep_ns.cmpxchgStrong(last_ns, sweep_ns, .acq_rel, .monotonic) == null)
            {
                self.reapDeadConnections(sweep_ns);
                self.undelivered_due.store(true, .release);
            }
            if (self.undelivered_due.swap(false, .acq_rel)) self.freeUndelivered(sweep_ns);
        }

        // CANARY: REQ=REQ-QUIC-HC-035; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PtoDirtyDestroySerialization; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
        // Drain and recompute PTO-dirty connections under pto_lifetime_mu.
        // Geode's deferred-destroy path takes the same mutex around
        // api.destroy(); this prevents a destroy racing a snapshotted pointer
        // without holding pto_dirty_mu during recovery/timer recompute.
        {
            const pto_dirty_start_ns = nowNsMonotonic();
            defer stats.pto_dirty_ns = elapsedNsSince(pto_dirty_start_ns);
            self.pto_lifetime_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.pto_lifetime_mu.unlock(std.Io.Threaded.global_single_threaded.io());

            var pto_dirty_snapshot: std.ArrayList(*conn_mod.Connection) = .empty;
            defer pto_dirty_snapshot.deinit(self.allocator);
            var stale_pto_dirty_snapshot: std.ArrayList(*conn_mod.Connection) = .empty;
            defer stale_pto_dirty_snapshot.deinit(self.allocator);
            if (self.pto_dirty_count.load(.acquire) > 0) {
                self.pto_dirty_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
                const pto_dirty_budget = @min(self.pto_dirty_set.count(), max_pto_dirty_recomputes_per_poll_cycle);
                pto_dirty_snapshot.ensureTotalCapacity(self.allocator, pto_dirty_budget) catch |err| {
                    self.pto_dirty_mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    return err;
                };
                stale_pto_dirty_snapshot.ensureTotalCapacity(self.allocator, pto_dirty_budget) catch |err| {
                    self.pto_dirty_mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    return err;
                };
                var dit = self.pto_dirty_set.iterator();
                while (dit.next()) |entry| {
                    const c = entry.key_ptr.*;
                    if (pto_dirty_snapshot.items.len + stale_pto_dirty_snapshot.items.len >= pto_dirty_budget) break;
                    if (!c.closed) {
                        c.pto_dirty.store(false, .release);
                        pto_dirty_snapshot.appendAssumeCapacity(c);
                    } else {
                        stale_pto_dirty_snapshot.appendAssumeCapacity(c);
                    }
                }
                // Drain the entries we snapshotted; connections past the budget
                // remain in pto_dirty_set with pto_dirty=true, preserving their
                // queued recompute for the next poll cycle.
                for (pto_dirty_snapshot.items) |c| {
                    _ = self.pto_dirty_set.remove(c);
                }
                for (stale_pto_dirty_snapshot.items) |c| {
                    _ = self.pto_dirty_set.remove(c);
                }
                self.pto_dirty_count.store(self.pto_dirty_set.count(), .release);
                self.pto_dirty_mu.unlock(std.Io.Threaded.global_single_threaded.io());

                for (pto_dirty_snapshot.items) |c| {
                    // CANARY: REQ=REQ-QUIC-HC-136; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PtoRecomputeConnectionMutex; STATUS=TESTED; TEST=pto_dirty_recompute_waits_for_connection_mutex; OWNER=transport; UPDATED=2026-05-28
                    //
                    // PTO recompute mutates per-connection active/id fields and
                    // reads Recovery in-flight state. Geode response workers can
                    // concurrently write STREAM frames for the same connection,
                    // so serialize dirty recompute with writeStream(), ACK
                    // handling, and PTO expiry on the connection mutex.
                    c.lockForEndpoint();
                    if (!c.closed) c.armRecoveryTimers(self);
                    c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                }
            }
        }

        return stats;
    }

    /// Send handshake output again for a bounded number of the connections in
    /// `pending_hs_send_set`.
    fn drainPendingHandshakeSends(self: *Endpoint) !void {
        var pending_hs_send_snapshot: std.ArrayList(*conn_mod.Connection) = .empty;
        defer pending_hs_send_snapshot.deinit(self.allocator);
        var stale_hs_send_snapshot: std.ArrayList(*conn_mod.Connection) = .empty;
        defer stale_hs_send_snapshot.deinit(self.allocator);

        if (self.pending_hs_send_count.load(.acquire) > 0) {
            self.pending_hs_send_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            const pending_budget = @min(self.pending_hs_send_set.count(), max_pending_hs_send_retries_per_poll_cycle);
            pending_hs_send_snapshot.ensureTotalCapacity(self.allocator, pending_budget) catch |err| {
                self.pending_hs_send_mu.unlock(std.Io.Threaded.global_single_threaded.io());
                return err;
            };
            stale_hs_send_snapshot.ensureTotalCapacity(self.allocator, pending_budget) catch |err| {
                self.pending_hs_send_mu.unlock(std.Io.Threaded.global_single_threaded.io());
                return err;
            };
            // Go on after the slot where the last drain stopped.
            const waiting = self.pending_hs_send_set.count();
            var it = self.pending_hs_send_set.iterator();
            it.index = if (self.pending_hs_send_cursor < self.pending_hs_send_set.capacity()) self.pending_hs_send_cursor else 0;
            var visited: u32 = 0;
            while (visited < waiting and pending_hs_send_snapshot.items.len < max_pending_hs_send_retries_per_poll_cycle) : (visited += 1) {
                const entry = it.next() orelse wrap: {
                    it.index = 0;
                    break :wrap it.next() orelse break;
                };
                const c = entry.key_ptr.*;
                if (!c.closed and c.pending_hs_send.load(.acquire)) {
                    // Pin while membership still proves the connection is
                    // alive; released after its retry below. Refused once
                    // a destroy has started: drop it from the set instead.
                    if (c.acquireEndpointRxRef()) {
                        pending_hs_send_snapshot.appendAssumeCapacity(c);
                    } else if (stale_hs_send_snapshot.items.len < pending_budget) {
                        stale_hs_send_snapshot.appendAssumeCapacity(c);
                    }
                } else if (stale_hs_send_snapshot.items.len < pending_budget) {
                    stale_hs_send_snapshot.appendAssumeCapacity(c);
                }
            }
            self.pending_hs_send_cursor = it.index;
            for (pending_hs_send_snapshot.items) |c| {
                _ = self.pending_hs_send_set.remove(c);
            }
            for (stale_hs_send_snapshot.items) |c| {
                _ = self.pending_hs_send_set.remove(c);
            }
            self.pending_hs_send_count.store(self.pending_hs_send_set.count(), .release);
            self.pending_hs_send_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        }

        if (pending_hs_send_snapshot.items.len > 0) {
            current_io_endpoint = self;
            defer current_io_endpoint = null;

            const RetrySend = struct {
                fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                    const ep = current_io_endpoint.?;
                    return ep.sendTo(peer_addr, data);
                }
            };

            for (pending_hs_send_snapshot.items) |c| {
                // Pinned in the snapshot above; a pending destroy waits
                // for this release before it frees `c`.
                defer c.releaseEndpointRxRef();

                // CANARY: REQ=REQ-QUIC-HC-137; FEATURE="High-Concurrency Handshake"; ASPECT=PendingHandshakeSendSerialization; STATUS=TESTED; TEST=pending_hs_send_retry_waits_for_rx_serial_mutex; OWNER=transport; UPDATED=2026-05-28
                //
                // The normal Initial/Handshake receive paths hold this
                // per-connection serial mutex while driving TLS
                // processCrypto/pollCrypto. The deferred retry path must
                // join that same serialization; otherwise one poll worker
                // can drain pollCrypto while another worker is appending
                // to the same TLS outbound CRYPTO ArrayList.
                c.endpoint_rx_serial_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
                defer c.unlockRxSerial();

                if (c.closed) continue;

                // The TLS callback path (onSecretAvailable) reads the
                // current connection from a thread-local; install it
                // before calling sendHandshakePackets so a Handshake-
                // level secret derivation triggered by pollCrypto lands
                // on this connection's hs_tx_keys / hs_rx_keys.
                handshake_integration.setCurrentConnection(c);
                defer handshake_integration.clearCurrentConnection();

                var hs_ctx = handshake_integration.HandshakeContext{
                    .conn = c,
                    .peer = c.peer,
                    .allocator = &self.allocator,
                    .send_fn = RetrySend.send,
                    .cfg = &self.cfg,
                };
                if (c.role == .Client or c.peer_finished_verified) {
                    self.retryHandshakeCompletion(&hs_ctx);
                    continue;
                }
                // The send failed again: next tick.
                handshake_integration.flushServerFlight(&hs_ctx);
                if (c.pending_hs_send.load(.acquire)) self.markPendingHandshakeSend(c);
            }
        }
    }

    fn drainReadable(self: *Endpoint) void {
        // Delegate to io module - but we need self for callbacks
        // Simple solution: use thread-local for now
        // TODO: Better solution would be to make IoContext accept an opaque user_data pointer
        const previous_io_endpoint = current_io_endpoint;
        current_io_endpoint = self;
        defer current_io_endpoint = previous_io_endpoint;

        const ProcessWrapper = struct {
            fn process(peer: conn_mod.SockAddr, data: []const u8, ecn_bits: ?u8) void {
                if (current_io_endpoint) |ep| {
                    ep.processIncomingDatagram(peer, data, ecn_bits);
                }
            }
        };

        const IcmpWrapper = struct {
            fn handle(peer: conn_mod.SockAddr, quoted: []const u8, mtu: u16) void {
                if (current_io_endpoint) |ep| {
                    ep.handleIcmpPtb(peer, quoted, mtu);
                }
            }
        };

        // Phase 8c: Legacy IO path - pass -1 for sock_fd (I/O now via transport)
        const ctx = io_mod.IoContext{
            .sock_fd = -1,
            .process_fn = ProcessWrapper.process,
            .icmp_ptb_fn = IcmpWrapper.handle,
            .epoll_fd = self.epoll_fd,
        };
        io_mod.drainReadable(&ctx);
    }

    /// Linux-only: drain MSG_ERRQUEUE to handle ICMP PTB and apply DPLPMTUD clamps.
    fn drainErrorQueue(self: *Endpoint) void {
        // Delegate to io module using thread-local for self reference
        current_io_endpoint = self;

        const IcmpWrapper = struct {
            fn handle(peer: conn_mod.SockAddr, quoted: []const u8, mtu: u16) void {
                if (current_io_endpoint) |ep| {
                    ep.handleIcmpPtb(peer, quoted, mtu);
                }
            }
        };

        const ProcessWrapper = struct {
            fn process(_: conn_mod.SockAddr, _: []const u8, _: ?u8) void {
                // Not used for error queue
            }
        };

        // Phase 8c: Legacy IO path - pass -1 for sock_fd (I/O now via transport)
        const ctx = io_mod.IoContext{
            .sock_fd = -1,
            .process_fn = ProcessWrapper.process,
            .icmp_ptb_fn = IcmpWrapper.handle,
            .epoll_fd = self.epoll_fd,
        };
        io_mod.drainErrorQueue(&ctx);
        current_io_endpoint = null;
    }

    /// Lower the MTU of the connection to `peer` whose ID appears after a byte
    /// that can start a short header, near the start of `quoted_udp_payload`.
    /// Takes `mu`, so that no connection is freed meanwhile.
    fn handleIcmpPtb(self: *Endpoint, peer: conn_mod.SockAddr, quoted_udp_payload: []const u8, reported_mtu: u16) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        // The quote may begin with IP headers.
        const quoted = quoted_udp_payload[0..@min(quoted_udp_payload.len, 64)];
        for (quoted, 1..) |first, dcid_off| {
            if ((first & 0x80) != 0) continue; // not short header
            const c = (self.local_cids.find(quoted[dcid_off..]) orelse continue).conn;
            if (conn_mod.SockAddr.eq(&c.peer, &peer)) return c.onIcmpPacketTooBig(reported_mtu);
        }
    }

    /// TEST-ONLY: inject a synthetic ICMP PTB quote for a given peer and UDP payload.
    pub fn testInjectIcmpPtb(self: *Endpoint, peer: conn_mod.SockAddr, quoted_udp_payload: []const u8, reported_mtu: u16) void {
        self.handleIcmpPtb(peer, quoted_udp_payload, reported_mtu);
    }

    /// Helper: Create IoContext and call platform-specific poll backend.
    fn callPollBackend(self: *Endpoint, backend: lb.LoopBackend, timeout_ms: i32) !void {
        const previous_io_endpoint = current_io_endpoint;
        current_io_endpoint = self;
        defer current_io_endpoint = previous_io_endpoint;

        const ProcessWrapper = struct {
            fn process(peer: conn_mod.SockAddr, data: []const u8, ecn_bits: ?u8) void {
                if (current_io_endpoint) |ep| {
                    ep.processIncomingDatagram(peer, data, ecn_bits);
                }
            }
        };

        const IcmpWrapper = struct {
            fn handle(peer: conn_mod.SockAddr, quoted: []const u8, mtu: u16) void {
                if (current_io_endpoint) |ep| {
                    ep.handleIcmpPtb(peer, quoted, mtu);
                }
            }
        };

        // Phase 8c: Legacy IO path - pass -1 for sock_fd (I/O now via transport)
        const ctx = io_mod.IoContext{
            .sock_fd = -1,
            .process_fn = ProcessWrapper.process,
            .icmp_ptb_fn = IcmpWrapper.handle,
            .epoll_fd = if (backend == .epoll) self.epoll_fd else null,
        };

        switch (backend) {
            .epoll => try io_mod.pollEpollBackend(&ctx, timeout_ms),
            .kqueue => try io_mod.pollKqueueBackend(&ctx, timeout_ms),
            .iocp => try io_mod.pollIocpBackend(&ctx, timeout_ms),
        }
    }

    // Helper: Wrapper for sendTo to match incoming.SendFn signature
    fn sendToWrapper(ctx: ?*anyopaque, peer: conn_mod.SockAddr, data: []const u8) anyerror!usize {
        const self: *Endpoint = @ptrCast(@alignCast(ctx.?));
        return self.sendTo(peer, data);
    }

    // Helper: Wrapper for scheduleTimer to match incoming.ScheduleTimerFn signature
    fn scheduleTimerWrapper(ctx: ?*anyopaque, conn: *conn_mod.Connection, kind: ep_types.TimerKind, delay_ms: u32) anyerror!u64 {
        const self: *Endpoint = @ptrCast(@alignCast(ctx.?));
        return self.scheduleTimer(conn, kind, delay_ms);
    }

    // Helper: Wrapper for clientSendInitialProbe to match incoming.SendInitialProbeFn signature
    fn clientSendInitialProbeWrapper(ctx: ?*anyopaque, conn: *conn_mod.Connection) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx.?));
        return self.clientSendInitialProbe(conn);
    }

    // Helper: Process Retry packet (RFC 9000 §17.2.5, RFC 9001 §5.8)
    fn processRetryPacket(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8, version: u32) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        // Parse Retry header
        var i: usize = 5;
        if (i >= bytes.len) return;
        const dcid_len = bytes[i];
        i += 1;
        if (i + dcid_len > bytes.len) return;
        const retry_dcid = bytes[i .. i + dcid_len];
        i += dcid_len;
        if (i >= bytes.len) return;
        const scid_len = bytes[i];
        i += 1;
        if (i + scid_len > bytes.len) return;
        const scid = bytes[i .. i + scid_len];
        i += scid_len;
        if (bytes.len < 16 or i >= bytes.len - 16) return; // Need room for integrity tag
        const token_bytes = bytes[i .. bytes.len - 16];

        // endpoint_rx_serial_mu comes before Endpoint.mu in the lock order. Pin
        // the connection under the map lock, and wait only after releasing it.
        const c = blk: {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            const found = self.findRetryConnection(peer, retry_dcid) orelse return;
            if (!found.acquireEndpointRxRef()) return;
            break :blk found;
        };
        defer c.releaseEndpointRxRef();
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        defer c.unlockRxSerial();
        if (c.closed) return;
        self.applyRetry(c, bytes, version, scid, token_bytes);
    }

    /// The client connection whose Initial packets carried `retry_dcid` as
    /// source connection ID. A connection that this endpoint accepted never
    /// matches: only servers send Retry (RFC 9000 §17.2.5). Caller holds `mu`.
    fn findRetryConnection(self: *Endpoint, peer: conn_mod.SockAddr, retry_dcid: []const u8) ?*conn_mod.Connection {
        const matches = struct {
            fn matches(candidate: *const conn_mod.Connection, dcid: []const u8) bool {
                return candidate.role == .Client and
                    std.mem.eql(u8, candidate.our_scid.bytes[0..candidate.our_scid.len], dcid);
            }
        }.matches;
        // Client connections are keyed by peer+our_scid when created, so
        // normal Retry routing is one hash lookup even during very large
        // fan-out.
        const ph = hashSockaddr(&peer.storage, peer.len);
        if (retry_dcid.len > 0) {
            if (self.conns.get(.{ .peer_hash = ph, .dcid_hash = hashBytes(retry_dcid) })) |candidate| {
                if (matches(candidate, retry_dcid)) return candidate;
            }
        }
        // A server may have opened connections too, but connectClient registers
        // each under its ID. Anybody can send a Retry with an unknown ID, so
        // that must not search the connections of all clients.
        if (self.role == .Server) return null;
        // Fallback to same-peer candidates if an older or test-only path failed
        // to register the client's SCID key.
        self.retry_conn_searches += 1;
        var it = self.conns.iterator();
        while (it.next()) |e| {
            if (e.key_ptr.peer_hash == ph and matches(e.value_ptr.*, retry_dcid)) return e.value_ptr.*;
        }
        return null;
    }

    /// Restart the handshake with the server's token. Caller holds
    /// endpoint_rx_serial_mu, which owns the state that is replaced here.
    fn applyRetry(self: *Endpoint, c: *conn_mod.Connection, bytes: []const u8, version: u32, scid: []const u8, token_bytes: []const u8) void {
        if (c.closed) return;
        c.retry_packets_observed +%= 1;

        // Verify Retry integrity using ODCID from current or original client Initial epoch.
        // Security: always enforce integrity verification regardless of allow_insecure;
        // that flag only governs certificate validation, not Retry integrity or CID matching.
        const current = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
        const original = c.original_dcid.bytes[0..c.original_dcid.len];
        if (!(current.len > 0 and packet.verifyRetry(current, bytes)) and
            !(original.len > 0 and packet.verifyRetry(original, bytes)))
        {
            c.retry_reject_integrity +%= 1;
            return;
        }
        // RFC 9000 §17.2.5.2: once the client has processed a packet from the
        // server, it discards every Retry. crypto_rx_off_initial also covers a
        // packet that was dropped after TLS had accepted a part of it.
        if (c.handshake_done_seen or c.pn_initial.have_any or c.crypto_rx_off_initial > 0 or c.hs_rx_keys != null) {
            c.retry_reject_post_handshake +%= 1;
            return;
        }
        // RFC 9000 §17.2.5: A client accepts at most one Retry for a connection.
        // Once processed, all subsequent Retry packets are discarded.
        if (c.retry_received) {
            c.retry_reject_duplicate +%= 1;
            return;
        }

        // RFC 9000 §17.2.5.1: the server must choose another connection ID than
        // the client did. §17.2.5.2: a Retry does not change the version.
        if (version != c.version or std.mem.eql(u8, scid, current)) {
            c.retry_reject_invalid +%= 1;
            return;
        }
        if (token_bytes.len > conn_mod.max_retry_token) {
            logger.warn("Retry ignored: a token of {d} bytes leaves no room for the ClientHello", .{token_bytes.len});
            return;
        }

        // Everything that can fail comes first: without memory the Retry has
        // no effect, and the server repeats it when the client probes.
        var restart = self.prepareRetry(c, token_bytes) catch |err| {
            logger.warn("Retry not applied: {s}", .{@errorName(err)});
            return;
        };
        restartWithRetry(c, &restart, version, scid);

        // A send that fails is repeated by the probe timeout.
        c.sendInitialFlight();
        c.computeAndMaybeArmPtoInitial(self);
    }

    fn prepareRetry(self: *Endpoint, c: *conn_mod.Connection, token: []const u8) !client_mod.RetryRestart {
        if (c.local_transport_params_raw == null) {
            try handshake_integration.setupClientTransportParams(c, &self.cfg, self.allocator);
        }
        return client_mod.prepareRetry(self.allocator, c, &self.cfg, token);
    }

    /// Take over what prepareRetry built. Nothing here can fail. The caller
    /// holds endpoint_rx_serial_mu. Application threads read the send keys
    /// under Connection.mu, so the state changes under it as well.
    /// tls_context_mu comes before Connection.mu, see there.
    fn restartWithRetry(c: *conn_mod.Connection, restart: *const client_mod.RetryRestart, version: u32, scid: []const u8) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        c.tls_context_mu.lockUncancelable(io);
        defer c.tls_context_mu.unlock(io);
        c.lockForEndpoint();
        defer c.mu.unlock(io);

        c.initial_token.deinit(c.allocator.*);
        c.initial_token = restart.token;
        c.retry_received = true;
        c.retry_apply_count +%= 1;
        c.version = version;
        c.version_v2 = (version == packet.QUIC_V2);
        c.initial_version = version;
        c.peer_initial_dcid.len = @intCast(@min(scid.len, c.peer_initial_dcid.bytes.len));
        if (c.peer_initial_dcid.len > 0) @memcpy(c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len], scid[0..c.peer_initial_dcid.len]);

        // RFC 9000 §17.2.5: Client restarts Initial-space handshake state after Retry.
        // Keep transmit PN monotonic for interop trace checkers that enforce non-reset PN.
        // No packet from the server was processed, so there are no other keys.
        c.initial_rx_keys = null;
        c.initial_tx_keys = null;
        c.app_rx_keys = null;
        c.app_tx_keys = null;
        c.app_rx_secret = null;
        c.app_tx_secret = null;
        c.tls_inbox.clearRetainingCapacity();
        @atomicStore(bool, &c.peer_finished_verified, false, .release);

        c.resetCryptoRecovery();
        if (c.crypto_retx_initial) |old| c.allocator.free(old);
        c.crypto_retx_initial = restart.client_hello;
        c.crypto_retx_initial_off = 0;
        c.crypto_tx_off_initial = restart.client_hello.len;
        // The server starts its CRYPTO stream again as well.
        c.crypto_buffer_initial.clear(c.allocator.*);
        c.resetCryptoOrder();

        const tls_ctx = c.tls_context.?; // prepareRetry checked it
        tls_ctx.deinit();
        tls_ctx.* = restart.tls;
    }

    fn longHeaderDcid(bytes: []const u8) ?[]const u8 {
        if (bytes.len < 6 or bytes.len < 6 + @as(usize, bytes[5])) return null;
        return bytes[6..][0..bytes[5]];
    }

    /// Whether a long header with the destination connection ID `dcid` cannot
    /// belong to any connection of this endpoint. A server never has an empty
    /// ID: it chooses 8 bytes, or keeps the ID of its Retry. The connections
    /// that it opens itself have 8 bytes too (createClientConnection), and the
    /// ID that a client chooses for its first packet has at least 8 (RFC 9000
    /// §7.2). So an empty one is not worth a look at the connection table: that
    /// costs `mu`, and a datagram has room for more than 100 such packets. An
    /// endpoint that is only a client may get an empty ID one day.
    fn isForNoConnection(self: *const Endpoint, dcid: []const u8) bool {
        return self.role == .Server and dcid.len == 0;
    }

    /// Whether a packet has the form of an Initial packet of a version that
    /// this endpoint does not know. A server answers it with Version
    /// Negotiation, without a look at the connection table. Another version
    /// may have other rules for connection IDs (RFC 8999 §5.1).
    fn asksForVersion(bytes: []const u8, version: u32) bool {
        return version != 0 and version != packet.QUIC_V1 and version != packet.QUIC_V2 and
            packet.longHeaderPacketType(version, bytes[0]) == .Initial;
    }

    /// Whether the packet of `packet_len` bytes at the start of `rest` is
    /// followed by a well-formed Initial packet for the same connection.
    fn followedByInitial(rest: []const u8, packet_len: usize, version: u32) bool {
        const cid_end = 6 + @as(usize, rest[5]);
        var next = rest[packet_len..];
        while (parseLongHeaderVersion(next) == version) {
            const len = longHeaderPacketLength(next, version) orelse return false;
            if (packet.longHeaderPacketType(version, next[0]) == .Initial and next.len >= cid_end and
                std.mem.eql(u8, next[5..cid_end], rest[5..cid_end])) return true;
            next = next[len..];
        }
        return false;
    }

    fn processIncomingDatagram(self: *Endpoint, peer: conn_mod.SockAddr, bytes: []const u8, ecn_bits: ?u8) void {
        const norm_peer = normalizeAddr(&peer.storage, peer.len);

        // RFC 9000 §14.1 (NEW-GAP-10): a server MUST discard an Initial packet
        // carried in a UDP datagram smaller than 1200 bytes. A conformant client
        // pads such datagrams to >=1200; admitting an undersized Initial lets a
        // spoofed packet elicit a larger handshake/Retry flight (amplification).
        // Scope to supported versions so the unknown-version Version-Negotiation
        // probe path (a bounded, non-amplifying VN reply) is unaffected, and
        // exempt loopback when cfg.exempt_localhost is set — mirroring the
        // anti-amplification localhost exemption (overAmplification/isLocalhost).
        const too_small_for_initial = self.role == .Server and bytes.len < 1200 and
            !(self.cfg.exempt_localhost and isLoopbackAddr(norm_peer));

        // Process all packets in the datagram (may be coalesced)
        // RFC 9000 §12.2: "Senders can coalesce multiple QUIC packets into one UDP datagram"
        var remaining = bytes;
        var datagram_credit = bytes.len;
        var first_dcid: ?[]const u8 = null;

        // Temporarily set global endpoint pointer for callbacks
        const previous_io_endpoint = current_io_endpoint;
        current_io_endpoint = self;
        defer current_io_endpoint = previous_io_endpoint;

        // Create RxContext for delegation to incoming.zig modules
        const role_converted = @as(ep_types.EndpointRole, @enumFromInt(@intFromEnum(self.role)));

        var rx_ctx = incoming.RxContext{
            .allocator = &self.allocator,
            .conns = &self.conns,
            .local_cids = &self.local_cids,
            .accepted = &self.accepted,
            .cfg = &self.cfg,
            .send_fn = struct {
                fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                    const ep = current_io_endpoint.?;
                    return ep.sendTo(peer_addr, data);
                }
            }.send,
            .schedule_timer_fn = struct {
                fn schedule(conn: *conn_mod.Connection, kind: ep_types.TimerKind, delay_ms: u32) anyerror!u64 {
                    const ep = current_io_endpoint.?;
                    return ep.scheduleConnPto(conn, kind, delay_ms);
                }
            }.schedule,
            .send_initial_probe_fn = struct {
                fn probe(conn: *conn_mod.Connection) anyerror!void {
                    const ep = current_io_endpoint.?;
                    return ep.clientSendInitialProbeSerialized(conn);
                }
            }.probe,
            .setup_sender_fn = struct {
                fn setup(conn: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    conn.setSender(@ptrCast(ep), senderPaced);
                    conn.setPtoDirtyNotifier(@ptrCast(ep), notifyPtoDirty);
                    conn.setCloseNotifier(@ptrCast(ep), notifyConnectionClosed);
                }
            }.setup,
            .mark_pending_hs_send_fn = struct {
                fn mark(conn: *conn_mod.Connection) void {
                    const ep = current_io_endpoint.?;
                    ep.markPendingHandshakeSend(conn);
                }
            }.mark,
            .test_capture_enabled = self.test_capture_enabled,
            .endpoint_role = role_converted,
            .endpoint_ctx = self,
            .endpoint_mu = &self.mu,
            .generated_token_secret = &self.generated_token_secret,
            .max_connections = self.cfg.max_connections,
            .half_open_count = &self.half_open_count,
            .unowned_retired = &self.unowned_retired,
            .anti_replay_cache = self.anti_replay_cache,
        };

        // Process packets until we've consumed all bytes
        while (remaining.len > 0) {
            if (remaining.len < 1) break;

            const first = remaining[0];
            const is_long = (first & 0x80) != 0;

            // Short header: Process and consume entire remaining buffer
            if (!is_long) {
                // RFC 9000 §12.2: ignore a packet whose destination connection
                // ID differs from that of the first packet in the datagram.
                if (first_dcid) |dcid| if (!std.mem.startsWith(u8, remaining[1..], dcid)) break;
                // Looks the connection up under `mu` and holds an RX reference:
                // another poll worker may close and free it meanwhile.
                _ = self.processShortHeaderDatagramConcurrent(norm_peer, remaining, ecn_bits);
                break; // Short header packet consumes rest of datagram
            }

            // Long header: Need to determine packet length to know how much to consume
            if (remaining.len < 5) break;
            const version: u32 = (@as(u32, remaining[1]) << 24) | (@as(u32, remaining[2]) << 16) | (@as(u32, remaining[3]) << 8) | @as(u32, remaining[4]);

            // Try to determine packet length to know how much to consume
            var packet_len: usize = remaining.len; // Default to entire remaining buffer

            // For long header packets, we need to parse the header to find the packet length
            // The packet length is encoded after the connection IDs
            if (remaining.len >= 7) {
                // Skip to DCID length at byte 5
                const dcid_len: usize = remaining[5];
                if (dcid_len > 20) break;
                if (remaining.len >= 6 + dcid_len + 1) {
                    // Skip DCID and get SCID length
                    const scid_len: usize = remaining[6 + dcid_len];
                    if (scid_len > 20) break;
                    if (remaining.len >= 7 + dcid_len + scid_len) {
                        // Now we're at the variable-length integer for packet length
                        var offset: usize = 7 + dcid_len + scid_len;

                        // Version Negotiation packets don't have length field
                        if (version == 0) {
                            packet_len = remaining.len; // Use entire buffer for VN
                        }
                        // Retry packets also don't have a length field
                        else if (packet.longHeaderPacketType(version, first) == .Retry) {
                            packet_len = remaining.len; // Use entire buffer for Retry
                        }
                        // Initial, Handshake, and 0-RTT packets have length field
                        else {
                            // For Initial packets, skip token length varint
                            if (packet.longHeaderPacketType(version, first) == .Initial and remaining.len > offset) {
                                // Read token length as varint
                                const token_len_result = varint.decode(remaining[offset..]) catch {
                                    break; // Can't parse, treat as single packet
                                };
                                offset += token_len_result.n;
                                offset += @as(usize, @intCast(token_len_result.value)); // Skip token bytes
                            }

                            // Now read the packet length varint
                            if (remaining.len > offset) {
                                const len_result = varint.decode(remaining[offset..]) catch {
                                    break; // Can't parse, treat as single packet
                                };
                                offset += len_result.n;
                                // packet_len is header_so_far + payload_length + 16 (auth tag)
                                packet_len = offset + @as(usize, @intCast(len_result.value));
                                packet_len = @min(packet_len, remaining.len); // Don't exceed buffer
                            }
                        }
                    }
                }
            }

            // Extract just this packet
            const packet_bytes = remaining[0..packet_len];

            // RFC 9000 §12.2: ignore a packet whose destination connection ID
            // differs from that of the first packet in the datagram.
            const packet_dcid = longHeaderDcid(packet_bytes) orelse break;
            // The rest of the datagram would have to be for the same connection.
            if (!asksForVersion(packet_bytes, version) and self.isForNoConnection(packet_dcid)) break;
            if (first_dcid) |first_id| {
                if (!std.mem.eql(u8, first_id, packet_dcid)) {
                    remaining = remaining[packet_len..];
                    continue;
                }
            } else first_dcid = packet_dcid;

            // Debug: log packet extraction
            const packet_ty = (packet_bytes[0] >> 4) & 0x03;
            const packet_kind = packet.longHeaderPacketType(version, packet_bytes[0]);
            logger.debugPrint("processIncomingDatagram: Extracted type {} packet, len={} from datagram offset={}\n", .{
                packet_ty,
                packet_len,
                bytes.len - remaining.len,
            });

            // Process the packet based on type
            // Re-parse packet type from THIS packet's first byte (for coalesced packets)

            if (version == 0) {
                incoming.processVersionNegotiation(&rx_ctx, norm_peer, packet_bytes);
            } else if (packet_kind == .Initial) {
                // Server-side version negotiation for unsupported versions.
                // This is required by the interop simulator readiness probe
                // (wait-for-it-quic), which sends an Initial-like packet with
                // an unknown version and expects a Version Negotiation reply.
                if (self.role == .Server and version != packet.QUIC_V1 and version != packet.QUIC_V2) {
                    // Only the first packet of a datagram draws one.
                    if (remaining.len != bytes.len) break;
                    var dcid: []const u8 = &[_]u8{};
                    var scid: []const u8 = &[_]u8{};
                    if (packet_bytes.len >= 7) {
                        const dcid_len: usize = packet_bytes[5];
                        if (dcid_len > 20) break;
                        if (packet_bytes.len >= 6 + dcid_len + 1) {
                            dcid = packet_bytes[6 .. 6 + dcid_len];
                            const scid_len_off = 6 + dcid_len;
                            const scid_len: usize = packet_bytes[scid_len_off];
                            if (scid_len > 20) break;
                            const scid_off = scid_len_off + 1;
                            if (packet_bytes.len >= scid_off + scid_len) {
                                scid = packet_bytes[scid_off .. scid_off + scid_len];
                            }
                        }
                    }
                    const supported_versions = [_]u32{ packet.QUIC_V1, packet.QUIC_V2 };
                    var vn_buf: [256]u8 = undefined;
                    if (encodeVersionNegotiationPacket(scid, dcid, &supported_versions, vn_buf[0..])) |vn_packet| {
                        // Fire-and-forget: Version Negotiation is best-effort;
                        // client will retry or time out.
                        _ = self.sendTo(norm_peer, vn_packet) catch |err| {
                            logger.debugPrint("[ENDPOINT] VN send failed: {s}\n", .{@errorName(err)});
                        };
                    } else |_| {}
                    break; // one stateless reply for a datagram
                } else {
                    if (too_small_for_initial) {
                        logger.debugPrint("RFC 9000 §14.1: discarding Initial in undersized datagram ({d} < 1200 bytes)\n", .{bytes.len});
                        return;
                    }
                    // CANARY: REQ=REQ-QUIC-HC-168; FEATURE="High-Concurrency Handshake"; ASPECT=GenericLongHeaderTlsSerialization; STATUS=TESTED; TEST=generic_long_header_dispatch_uses_serialized_tls_wrappers; OWNER=transport; UPDATED=2026-05-29
                    //
                    // `processIncomingDatagram` handles coalesced packets and
                    // backend callback paths that do not already hold the
                    // endpoint map lock. Route long-header handshake packets
                    // through the same wrappers used by the burst receive
                    // drain so prepareInitialConnection runs under Endpoint.mu
                    // and TLS processCrypto/pollCrypto runs under the
                    // per-connection RX serializer. Calling incoming.* directly
                    // here reopened the pollCrypto ArrayList ownership race for
                    // coalesced Initial/Handshake datagrams.
                    const replied = self.processInitialDatagramConcurrent(norm_peer, packet_bytes, version, followedByInitial(remaining, packet_len, version), &datagram_credit);
                    if (replied) break; // one stateless reply for a datagram, as RFC 9000 §17.2.5.1 asks for Retry
                }
            } else if (packet_kind == .Retry) {
                self.processRetryPacket(norm_peer, packet_bytes, version);
            } else if (packet_kind == .Handshake) {
                self.processHandshakeDatagramConcurrent(norm_peer, packet_bytes, version, ecn_bits);
            }

            // Advance to next packet
            remaining = remaining[packet_len..];
        }
    }

    /// Remove the map entries for `path` of `c`. Their keys are known, so the
    /// map is not searched: the connection IDs of the handshake and the one
    /// that the change to this address recorded. Caller holds `mu`.
    fn removePathEntries(self: *Endpoint, c: *conn_mod.Connection, path: conn_mod.PeerPath) void {
        const peer_hash = hashSockaddr(&path.peer.storage, path.peer.len);
        const dcid_hashes = [_]?u64{
            hashBytes(c.our_scid.bytes[0..c.our_scid.len]),
            hashBytes(c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]),
            hashBytes(c.original_dcid.bytes[0..c.original_dcid.len]),
            path.dcid_hash,
        };
        for (dcid_hashes) |maybe_hash| {
            const key = Key{ .peer_hash = peer_hash, .dcid_hash = maybe_hash orelse continue };
            if (self.conns.get(key) == c) _ = self.conns.remove(key);
        }
    }

    /// Move `c` to `new_peer`, from where an authenticated non-probing packet
    /// with the highest packet number so far came, and validate that address
    /// (RFC 9000 §9.3). `dcid` is the packet's connection ID. The last
    /// validated address stays in the map and is trusted again when the peer
    /// returns to it; every other superseded address leaves the map.
    ///
    /// Caller holds endpoint_rx_serial_mu, and with its RX reference keeps `c`
    /// allocated; it holds neither `mu` nor Connection.mu.
    fn onAuthenticatedPeerMoved(endpoint_ctx: *anyopaque, c: *conn_mod.Connection, new_peer: conn_mod.SockAddr, dcid: []const u8, packet_len: usize) void {
        const self: *Endpoint = @ptrCast(@alignCast(endpoint_ctx));
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        c.lockForEndpoint();
        defer c.mu.unlock(io);
        if (c.closed) return;

        // Without a map entry the peer could not be heard: stay where we are.
        self.conns.ensureUnusedCapacity(1) catch |err| {
            logger.warn("path: address change refused: {s}", .{@errorName(err)});
            return;
        };
        // The packet may be a copy that someone sent on. Probe the path in use
        // too: if the peer still is there, its answer moves the connection
        // back (RFC 9000 §9.3.3).
        if (c.address_validated) c.probePathBeingLeft();
        const left = conn_mod.PeerPath{ .peer = c.peer, .dcid_hash = c.peer_dcid_hash };
        const returning = if (c.last_validated_path) |last| conn_mod.SockAddr.eq(&last.peer, &new_peer) else false;
        if (!c.address_validated) self.removePathEntries(c, left);
        if (returning or c.address_validated) {
            if (c.last_validated_path) |last| self.removePathEntries(c, last);
            c.last_validated_path = if (c.address_validated) left else null;
        }

        const key = Key{ .peer_hash = hashSockaddr(&new_peer.storage, new_peer.len), .dcid_hash = hashBytes(dcid) };
        self.conns.putAssumeCapacity(key, c);
        c.peer_dcid_hash = key.dcid_hash;
        c.setPeer(new_peer);
        c.resetPathValidation();
        c.address_validated = returning;
        if (!returning) {
            c.addRxUnvalidated(packet_len);
            c.sendPathChallenge();
        }
        self.armPathValidation(c);
        logger.debugPrint("path: change detected dcid_len={d} triggering validation (phase={d})\n", .{ dcid.len, @intFromBool(c.tx_key_phase) });
    }

    /// Set the timer for the next step of path validation, or cancel it when
    /// none runs. Caller holds Connection.mu.
    fn armPathValidation(self: *Endpoint, c: *conn_mod.Connection) void {
        if (c.path_validation_timer_id != 0) _ = self.cancelTimer(c.path_validation_timer_id);
        c.path_validation_timer_id = 0;
        if (!c.path_validation_pending) return;
        const left_ns = @as(i128, c.path_validation_deadline_ns) - nowNsMonotonic();
        // Rounded up, so that the timer is not early.
        const delay_ms = @divFloor(@max(left_ns, 0) + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        self.schedulePathValidationTimer(c, std.math.lossyCast(u32, delay_ms));
    }

    fn schedulePathValidationTimer(self: *Endpoint, c: *conn_mod.Connection, delay_ms: u32) void {
        c.path_validation_timer_id = self.scheduleConnPto(c, .PathValidation, delay_ms) catch |err| {
            logger.warn("path: no timer for validation: {s}", .{@errorName(err)});
            return;
        };
    }

    /// The path validation timer `id` of `c` expired. Caller holds `mu`, under
    /// which `c` was found to be live.
    fn onPathValidationTimer(self: *Endpoint, c: *conn_mod.Connection, id: u64) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        c.lockForEndpoint();
        defer c.mu.unlock(io);
        if (c.path_validation_timer_id != id) return;
        c.path_validation_timer_id = 0;
        if (c.closed) return;
        // The peer's address changes only under this mutex. A receive worker
        // may hold it and wait for `mu`: never wait for it here.
        if (!c.endpoint_rx_serial_mu.tryLock()) return self.schedulePathValidationTimer(c, path_validation_busy_retry_ms);
        defer c.unlockRxSerial();
        const now_ns: u64 = if (self.forcing_timer_expiry) c.path_validation_deadline_ns else @intCast(@max(nowNsMonotonic(), 0));
        _ = c.onPathValidationTimeout(now_ns);
        if (c.path_validation_failed) self.leaveFailedPath(c);
        self.armPathValidation(c);
    }

    /// The peer did not prove that it owns its new address: return to the last
    /// validated one, or without one end the connection silently (RFC 9000
    /// §9.3.2). The congestion state still is that of the last validated path.
    /// Caller holds `mu`, Connection.mu and endpoint_rx_serial_mu.
    fn leaveFailedPath(self: *Endpoint, c: *conn_mod.Connection) void {
        const last = c.last_validated_path orelse {
            logger.debugPrint("path: validation failed and no address is validated\n", .{});
            return c.markClosed();
        };
        self.removePathEntries(c, .{ .peer = c.peer, .dcid_hash = c.peer_dcid_hash });
        c.setPeer(last.peer);
        c.peer_dcid_hash = last.dcid_hash;
        c.last_validated_path = null;
        c.resetPathValidation();
        c.address_validated = true;
        c.releaseUnvalidatedSlot();
        // What the limit held back can go out now.
        c.markPtoDirty();
    }

    /// The peer's address is validated: the connection no longer returns to
    /// the previous one. A new IP address starts with new congestion and RTT
    /// state; a new port alone keeps it, since that is most often a NAT that
    /// lost its mapping (RFC 9000 §9.4). Same locks as
    /// onAuthenticatedPeerMoved.
    fn onPathValidated(endpoint_ctx: *anyopaque, c: *conn_mod.Connection) void {
        const self: *Endpoint = @ptrCast(@alignCast(endpoint_ctx));
        const io = std.Io.Threaded.global_single_threaded.io();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        c.lockForEndpoint();
        defer c.mu.unlock(io);
        self.armPathValidation(c);
        const last = c.last_validated_path orelse return;
        self.removePathEntries(c, last);
        c.last_validated_path = null;
        if (!std.mem.eql(u8, last.peer.getIpBytes(), c.peer.getIpBytes())) {
            c.rec.startNewPath(self.cfg.initial_congestion_window_packets, @intCast(@max(nowNsMonotonic(), 0)));
        }
    }

    fn nextTimeoutFromTimers(self: *Endpoint, now_ms: i64, requested_timeout_ms: i32) i32 {
        var eff = requested_timeout_ms;
        if (self.timers.items.len > 0) {
            const t = self.timers.items[0];
            const diff: i64 = t.deadline_ms - now_ms;
            const t_ms: i32 = if (diff <= 0) 0 else @intCast(@min(diff, @as(i64, std.math.maxInt(i32))));
            if (eff < 0 or t_ms < eff) eff = t_ms;
        }
        return eff;
    }

    /// Look for the connections of `set` in `conns` and `retired`, in one
    /// search. Half-open connections of clients that nobody authenticated have
    /// timers too, so a search for each timer would let them slow down all
    /// workers. Caller holds mu.
    fn markLive(self: *Endpoint, set: *TimerConns) void {
        if (set.addresses.len == 0) return;
        self.timer_conn_searches += 1;
        var missing = set.addresses.len;
        var it = self.conns.valueIterator();
        while (it.next()) |c| {
            missing -= @intFromBool(set.mark(c.*));
            if (missing == 0) return;
        }
        for (self.retired.items) |c| {
            missing -= @intFromBool(set.mark(c));
            if (missing == 0) return;
        }
    }

    /// Put paced datagrams a batched send did not take back in the timer
    /// queue, with their original deadlines (already past), so the next
    /// expiry sends them first and in their original order (SONNY-6737).
    /// Caller holds mu and not timer_mu.
    fn requeuePaced(self: *Endpoint, unsent: []const Timer) void {
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        for (unsent) |t| {
            self.pushTimerLocked(t) catch |err| {
                logger.debugPrint("[ENDPOINT] paced requeue failed: {s}; datagram dropped\n", .{@errorName(err)});
                if (t.payload) |bytes| self.allocator.free(bytes);
            };
        }
    }

    /// Process expired timers: collect under timer_mu, fire callbacks outside it.
    ///
    /// Caller must hold mu (for connection callbacks). Caller must hold timer_mu
    /// on entry; this function releases timer_mu before firing callbacks (which
    /// may call scheduleConnPto/cancelTimer that re-acquire timer_mu), then
    /// re-acquires timer_mu before returning.
    fn processExpiredTimers(self: *Endpoint, now_ms: i64) void {
        // Collect expired timers under timer_mu (already held by caller)
        var expired_buf: [max_expired_timers_per_call]Timer = undefined;
        var expired_count: usize = 0;

        // Sub-millisecond timers (paced sends) need ns precision; capture once.
        const now_ns: i128 = nowNsMonotonic();

        while (self.timers.items.len > 0 and expired_count < expired_buf.len) {
            const t = self.timers.items[0];
            if (!timerExpired(t.deadline_ms, t.deadline_ns_extra, now_ms, now_ns)) break;
            expired_buf[expired_count] = t;
            expired_count += 1;
            _ = self.removeTimerAtLocked(0);
        }

        // Release timer_mu before firing callbacks (they may schedule new timers)
        self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());

        // Fire callbacks under mu only (already held by caller).
        //
        // UAF guard: a Timer captures a raw `*Connection`. If the connection
        // was freed between schedule and fire (e.g. client goes silent
        // mid-handshake and the server tears down the Connection in a prior
        // poll cycle), dereferencing `t.conn` would be a use-after-free.
        // Validate the pointer against the live connection set (`conns`) and
        // the retired-but-not-destroyed list (`retired`) before touching it.
        // Dead connections produce a no-op; live ones still PTO-expire.
        // The result holds until the end of this function: a connection is
        // freed only by destroyConnections, which takes mu.
        var conn_buf: [max_expired_timers_per_call]usize = undefined;
        var conns = TimerConns.init(&conn_buf, expired_buf[0..expired_count]);
        self.markLive(&conns);
        //
        // #165 + #183 closure: collect paced sends into a sendBatch buffer
        // so a single `sendmmsg` syscall flushes up to UdpBatchCap packets at
        // once (Linux).
        const transport_mod_ns = @import("endpoint/transport.zig");
        var paced_batch: [16]transport_mod_ns.SendBatchItem = undefined;
        var paced_timers: [16]Timer = undefined;
        var paced_count: usize = 0;
        const flushBatch = struct {
            fn call(ep: *Endpoint, batch: []const transport_mod_ns.SendBatchItem, queued: []const Timer, count: *usize) void {
                const n = count.*;
                if (n == 0) return;
                count.* = 0;
                if (ep.test_capture_enabled) {
                    for (batch[0..n]) |it| {
                        _ = ep.sendTo(it.peer, it.data) catch |err| {
                            logger.debugPrint("[ENDPOINT] paced send (capture path) failed: {s}\n", .{@errorName(err)});
                        };
                    }
                    for (queued[0..n]) |t| ep.allocator.free(t.payload.?);
                    return;
                }
                // sendBatch sends a prefix of the batch and returns its
                // length; it fails only when it sent none of it. Their
                // packet numbers are already used, so each datagram is sent
                // exactly once: those past the count stay queued for the
                // next expiry instead of being freed unsent, and the
                // per-packet fallback never resends what went out
                // (SONNY-6737).
                const sent = ep.transport.sendBatch(batch[0..n]) catch |err| blk: {
                    if (err == error.WouldBlock) break :blk 0;
                    logger.debugPrint("[ENDPOINT] paced sendBatch failed: {s}; falling back to per-packet\n", .{@errorName(err)});
                    for (batch[0..n]) |it| {
                        _ = ep.sendTo(it.peer, it.data) catch |e2| {
                            logger.debugPrint("[ENDPOINT] paced fallback send failed: {s}\n", .{@errorName(e2)});
                        };
                    }
                    break :blk n;
                };
                const done = @min(sent, n);
                for (queued[0..done]) |t| ep.allocator.free(t.payload.?);
                if (done < n) ep.requeuePaced(queued[done..n]);
            }
        }.call;
        // A closed connection keeps its timers until pruneClosed below, but it
        // must not send for them any more (RFC 9000 §10.1, §10.2).
        for (expired_buf[0..expired_count]) |t| {
            switch (t.kind) {
                .Generic => {
                    if (t.paced) {
                        if (t.conn) |c| {
                            if (!conns.isLive(c)) {
                                if (t.payload) |bytes| self.allocator.free(bytes);
                                continue;
                            }
                            if (t.payload) |bytes| {
                                const paced_peer = if (t.paced_peer) |peer| peer else c.peer;
                                paced_batch[paced_count] = .{ .peer = paced_peer, .data = bytes };
                                paced_timers[paced_count] = t;
                                paced_count += 1;
                                if (paced_count == paced_batch.len) {
                                    flushBatch(self, &paced_batch, &paced_timers, &paced_count);
                                }
                            }
                        }
                    }
                },
                .AppAckDelay => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    // CANARY: REQ=REQ-QUIC-HC-149; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ServerDelayedAppAck; STATUS=IMPL; TEST=server_stream_ack_policy_defers_first_stream_ack_and_acks_second; OWNER=transport; UPDATED=2026-05-29
                    // The receive path defers the first server-side STREAM-only
                    // standalone ACK so request/response workloads can piggyback
                    // it on the response packet. This timer is the RFC 9000
                    // max_ack_delay fallback for upload-only or quiet peers.
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (c.app_ack_delay_timer_id == t.id) c.app_ack_delay_timer_id = 0;
                    if (c.closed or c.app_ack_eliciting_since_ack == 0 or c.app_tx_keys == null) continue;

                    current_io_endpoint = self;
                    defer current_io_endpoint = null;

                    var ack_ctx = incoming.AckContext{
                        .allocator = &self.allocator,
                        .conn = c,
                        .peer = c.peer,
                        .send_fn = struct {
                            fn send(peer_addr: conn_mod.SockAddr, data: []const u8) anyerror!usize {
                                const ep = current_io_endpoint.?;
                                return ep.sendTo(peer_addr, data);
                            }
                        }.send,
                        .cfg = &self.cfg,
                        .test_capture_enabled = self.test_capture_enabled,
                    };
                    incoming.generateAndSendAck(
                        &ack_ctx,
                        .{ .saw_ack_eliciting = true },
                        null,
                    ) catch |err| {
                        logger.debugPrint("[ENDPOINT] delayed Application ACK failed: {s}\n", .{@errorName(err)});
                    };
                },
                .PtoInitial => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    // CANARY: REQ=REQ-QUIC-HC-070; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PtoRecoveryMutex; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
                    // PTO expiry touches recovery packet accounting,
                    // retransmission buffers, and packet-number state. Serialize
                    // it with application writes and ACK processing on the
                    // connection mutex to keep burst-loss recovery deterministic.
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (c.closed or c.handshake_spaces_discarded.load(.acquire)) continue;
                    // Initial and Handshake packets are numbered on the
                    // receive path under endpoint_rx_serial_mu, not
                    // Connection.mu: a probe sent while a receive worker
                    // sends in the same space could take its packet number,
                    // and AEAD nonce (SONNY-6654). Endpoint.mu is held here
                    // and the receive path takes it under the serial mutex,
                    // so do not wait: when the receive path has the
                    // connection, re-arm for the next wake-up. If this timer
                    // was replaced, there is one too many then, and its
                    // expiry ends below.
                    if (!c.endpoint_rx_serial_mu.tryLock()) {
                        c.pto_initial_missed.store(true, .release);
                        c.markPtoDirty();
                        continue;
                    }
                    defer c.unlockRxSerial();
                    if (!c.pto_initial_active or c.pto_initial_id != t.id) continue;
                    if (!self.forcing_timer_expiry and !c.handshakePtoDue(.Initial, @intCast(@max(0, nowNsMonotonic())))) {
                        // Early wake-up (NEWGAP-10): re-arm for the real deadline.
                        if (c.pto_initial_active and c.pto_initial_id == t.id) {
                            c.pto_initial_active = false;
                            c.markPtoDirty();
                        }
                        continue;
                    }
                    c.setPtoExpiredInitial();
                },
                .PtoHandshake => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (c.closed or c.handshake_spaces_discarded.load(.acquire)) continue;
                    // Serialized with the receive path's Handshake packets
                    // without waiting, as the Initial probe above (SONNY-6654).
                    if (!c.endpoint_rx_serial_mu.tryLock()) {
                        c.pto_handshake_missed.store(true, .release);
                        c.markPtoDirty();
                        continue;
                    }
                    defer c.unlockRxSerial();
                    if (!c.pto_handshake_active or c.pto_handshake_id != t.id) continue;
                    if (!self.forcing_timer_expiry and !c.handshakePtoDue(.Handshake, @intCast(@max(0, nowNsMonotonic())))) {
                        // Early wake-up (NEWGAP-10): re-arm for the real deadline.
                        if (c.pto_handshake_active and c.pto_handshake_id == t.id) {
                            c.pto_handshake_active = false;
                            c.markPtoDirty();
                        }
                        continue;
                    }
                    c.setPtoExpiredHandshake();
                },
                .PtoApp => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (c.closed or !c.pto_app_active or c.pto_app_id != t.id) continue;
                    if (self.forcing_timer_expiry or c.appPtoDue(@intCast(@max(0, nowNsMonotonic())))) {
                        c.setPtoExpiredApp();
                    } else if (c.pto_app_active and c.pto_app_id == t.id) {
                        // Stale or early timer (SONNY-6478): no probe. The
                        // dirty recompute re-arms it for the real deadline,
                        // or not at all when nothing is in flight.
                        c.pto_app_active = false;
                        c.markPtoDirty();
                    }
                },
                .LossTime => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (c.closed or c.loss_timer_id != t.id) continue;
                    // Follow the handshake probe lock order. Never wait
                    // for the receive worker while holding Endpoint.mu.
                    if (!c.endpoint_rx_serial_mu.tryLock()) {
                        c.loss_timer_id = 0;
                        c.loss_timer_deadline_ns = null;
                        c.markPtoDirty();
                        continue;
                    }
                    defer c.unlockRxSerial();
                    c.onLossTimerExpired(@intCast(@max(nowNsMonotonic(), 0)));
                },
                .HandshakeSend => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    // False: sent in the meantime, for example with an answer.
                    if (!c.handshakeSendTimerExpired()) continue;
                    self.markPendingHandshakeSend(c);
                    self.pending_hs_send_due.store(true, .release);
                },
                .PathValidation => if (t.conn) |c| {
                    if (conns.isLive(c)) self.onPathValidationTimer(c, t.id);
                },
                .Pmtud => if (t.conn) |c| {
                    if (!conns.isLive(c)) continue;
                    // A PMTUD probe is a 1-RTT packet: under Connection.mu
                    // like the PTO probes above (SONNY-4379, NEWGAP-22).
                    c.lockForEndpoint();
                    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                    if (!c.closed) c.pmtudOnTimer(self);
                },
            }
        }

        // Flush any residual paced packets (#165 + #183).
        flushBatch(self, &paced_batch, &paced_timers, &paced_count);

        // Prune closed connections (under mu, which caller holds)
        self.pruneClosed();

        // Re-acquire timer_mu (caller expects it held on return)
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    }

    /// TEST-ONLY: force all timers to expire immediately and process them once.
    pub fn forceExpireAllTimers(self: *Endpoint) void {
        self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer {
            self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        }
        const now_ms = nowMsMonotonic();
        var i: usize = 0;
        while (i < self.timers.items.len) : (i += 1) {
            self.timers.items[i].deadline_ms = now_ms;
            self.timers.items[i].deadline_ns_extra = 0;
        }
        timerHeapifyAll(&self.timers, &self.timer_index);
        self.forcing_timer_expiry = true;
        defer self.forcing_timer_expiry = false;
        self.processExpiredTimers(now_ms);
    }

    /// Send one probe now, without waiting for its timer. Caller holds
    /// endpoint_rx_serial_mu.
    pub fn sendPtoProbe(_: *Endpoint, conn: *conn_mod.Connection, kind: TimerKind) !void {
        switch (kind) {
            .PtoInitial => conn.sendPtoProbeInitial(),
            .PtoHandshake => conn.sendPtoProbeHandshake(),
            else => return error.NotAHandshakeProbe,
        }
    }

    /// Close old connections from the same peer when a new connection completes its handshake.
    /// This prevents routing packets to stale connections with mismatched keys.
    /// Delegates to lifecycle module (Phase 10).
    pub fn closeStaleConnectionsForPeer(self: *Endpoint, new_conn: *conn_mod.Connection) void {
        var ctx = lifecycle_mod.LifecycleContext{
            // LifecycleContext.allocator is an `Allocator` value, not a pointer.
            // (Latent type error surfaced once this previously-dead path got a
            // real caller via the dead-connection reaper.)
            .allocator = self.allocator,
            .conns = &self.conns,
            .timers = &self.timers,
            .retired = &self.retired,
        };
        lifecycle_mod.closeStaleConnectionsForPeer(&ctx, new_conn);
    }

    /// Wake a poll that would sleep past the next connection sweep.
    fn capTimeoutForSweep(self: *Endpoint, timeout_ms: i32) i32 {
        if (self.undelivered_due.load(.acquire)) return 0;
        if (!self.sweep_needed.load(.acquire)) return timeout_ms;
        const since_ms = @divFloor(conn_mod.idle_mod.nowNs() - self.last_sweep_ns.load(.acquire), std.time.ns_per_ms);
        const due_ms: i32 = @intCast(std.math.clamp(conn_sweep_interval_ms - since_ms, 1, conn_sweep_interval_ms));
        return if (timeout_ms < 0) due_ms else @min(timeout_ms, due_ms);
    }

    /// Whether the application can still accept the closed connection `conn`
    /// and read what it received. Caller holds `mu`.
    fn waitsForAccept(conn: *const conn_mod.Connection) bool {
        return conn.accepted_enqueued and !conn.app_owned and conn.peer_finished_verified;
    }

    /// Free closed connections that the application never got, one batch. One
    /// that completed its handshake and waits in the accept queue keeps its
    /// place until its idle timeout, as if it were still open: the application
    /// may only be busy. The others go at once: nobody can get them any more,
    /// or anyone can make them, with a handshake that fails.
    fn freeUndelivered(self: *Endpoint, now_ns: i64) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        // The order of api.destroy's callers; no RX ref is held here.
        self.pto_lifetime_mu.lockUncancelable(io);
        defer self.pto_lifetime_mu.unlock(io);
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.unowned_retired == 0) return;

        var batch: [max_undelivered_frees_per_poll_cycle]*conn_mod.Connection = undefined;
        var n: usize = 0;
        for (self.retired.items) |c| {
            if (n == batch.len) break;
            // `endpoint_destroying`: another thread is freeing it already.
            if (c.app_owned or c.endpoint_destroying.load(.acquire)) continue;
            if (waitsForAccept(c)) {
                c.lockForEndpoint();
                const pto_ns = c.rec.rtt.computePtoNs();
                c.mu.unlock(io);
                const none = self.cfg.max_idle_timeout_ms == 0 and c.idle.peer_timeout_ms.load(.monotonic) == 0;
                const timeout_ms = if (none) undelivered_timeout_ms else self.cfg.max_idle_timeout_ms;
                if (!lifecycle_mod.idleExpired(c, timeout_ms, pto_ns, now_ns)) continue;
                logger.warn("quic: a closed connection reached its idle timeout before the application accepted it", .{});
            }
            batch[n] = c;
            n += 1;
        }
        self.destroyConnections(batch[0..n]);
        // The rest in the next poll cycle.
        if (n == batch.len) self.undelivered_due.store(true, .release);
    }

    /// Closes connections past one of their limits (`lifecycle.expiryOf`) and
    /// sends keep-alives. With cfg.dead_conn_reap_ms (opt-in), also closes older
    /// same-peer connections once a server connection completes its handshake (a
    /// churned pod reconnecting from a recycled address). Without this, a dead
    /// peer's connection lingered in `conns` forever, was probed forever, and
    /// blocked the replacement peer's fresh handshake (repeating HandshakeError).
    ///
    /// Locking mirrors `processExpiredTimers`: the whole sweep runs under `mu`
    /// (which protects `conns`). `markClosed`/`sendConnectionClose` never remove
    /// map entries (pruneClosed does that on a later tick, also under `mu`), and
    /// connection removal/destroy is `mu`-serialized, so the snapshotted pointers
    /// stay valid for the sweep. `closeStaleConnectionsForPeer` and
    /// `sendConnectionClose` are called with `mu` held, matching their contract
    /// and the documented `endpoint.mu -> connection.mu` lock order.
    fn reapDeadConnections(self: *Endpoint, now_ns: i64) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        const limits = lifecycle_mod.Limits{
            .handshake_timeout_ms = self.cfg.handshake_timeout_ms,
            .idle_timeout_ms = self.cfg.max_idle_timeout_ms,
            .dead_conn_reap_ms = self.cfg.dead_conn_reap_ms,
            .keep_alive_interval_ms = self.cfg.keep_alive_interval_ms,
        };

        var to_sweep_stale: std.ArrayList(*conn_mod.Connection) = .empty;
        defer to_sweep_stale.deinit(self.allocator);

        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        var it = self.conns.iterator();
        while (it.next()) |e| {
            const c = e.value_ptr.*;
            if (c.closed) {
                // Usually noted already; not if memory ran out meanwhile.
                notifyConnectionClosed(self, c);
                continue;
            }
            // Fast same-peer recovery: a freshly-established SERVER connection
            // closes older connections from the same peer address exactly once
            // (stale_swept latch). Collected here; applied after the iterator is
            // finished so the closeStale sub-iteration never nests a write.
            // It waits until the address is validated, or it could close
            // connections of an address that the peer only claims, and for the
            // peer's Finished: 1-RTT keys alone exist before that. Both come
            // before the latch, which would otherwise be used up.
            if (limits.dead_conn_reap_ms != 0 and c.role == .Server and c.peer_finished_verified and c.address_validated and !c.stale_swept) {
                if (to_sweep_stale.append(self.allocator, c)) |_| {
                    c.stale_swept = true;
                } else |err| {
                    // The next sweep tries again.
                    logger.warn("reapDeadConnections: stale sweep deferred: {s}", .{@errorName(err)});
                }
            }
            // Without the PTO floor and without Connection.mu first: almost
            // every connection stays. Closing removes nothing from `conns`.
            if (lifecycle_mod.expiryOf(c, limits, 0, now_ns) != .keep) expireConnection(c, limits, now_ns);
        }

        for (to_sweep_stale.items) |c| self.closeStaleConnectionsForPeer(c);
    }

    /// Decide again under Connection.mu, which excludes a packet arriving
    /// meanwhile, and act on the result. Caller holds `mu`.
    fn expireConnection(c: *conn_mod.Connection, limits: lifecycle_mod.Limits, now_ns: i64) void {
        // Under Connection.mu, as every 1-RTT send (SONNY-4379).
        c.lockForEndpoint();
        defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
        switch (lifecycle_mod.expiryOf(c, limits, c.rec.rtt.computePtoNs(), now_ns)) {
            .keep => {},
            .send_keep_alive => c.sendControlFrames(&.{ping_frame}),
            // Silent, like the idle timeout: a server's peer address is not
            // validated, and a client's server did not answer at all.
            .handshake_timeout => {
                if (c.last_handshake_error == null) c.last_handshake_error = error.HandshakeTimeout;
                c.markClosedBecause(.handshake_timeout);
            },
            // RFC 9000 §10.1: closed silently and its state discarded.
            .idle_timeout => c.markClosedBecause(.idle_timeout),
            .dead_peer => {
                c.setCloseReason(.peer_silent); // before the send, which closes
                c.sendConnectionClose(0x00, "idle: no packets within dead_conn_reap budget") catch |err| {
                    logger.warn("reapDeadConnections: sendConnectionClose failed: {s}", .{@errorName(err)});
                };
                c.markClosed();
                logger.warn("quic: reaped dead connection — peer silent past {d}ms reap budget", .{limits.dead_conn_reap_ms});
            },
        }
    }

    /// Record that `conn` is in `retired`. Caller holds `mu`.
    fn noteRetired(self: *Endpoint, conn: *conn_mod.Connection) void {
        if (conn.retired) return;
        conn.retired = true;
        if (!conn.app_owned) {
            self.unowned_retired += 1;
            if (!waitsForAccept(conn)) self.undelivered_due.store(true, .release);
        } else {
            // Its memory is the application's concern now.
            conn.releaseHalfOpenSlot();
            conn.releaseUnvalidatedSlot();
        }
    }

    fn reserveForPrune(
        self: *Endpoint,
        snapshot: *std.ArrayList(*conn_mod.Connection),
        set: *std.AutoHashMap(*conn_mod.Connection, void),
        count: usize,
    ) !void {
        try snapshot.ensureTotalCapacity(self.allocator, count);
        try set.ensureTotalCapacity(@intCast(count));
        try self.retired.ensureUnusedCapacity(self.allocator, count);
    }

    /// Remove all map entries / timers referencing connections that have transitioned to closed state.
    /// Caller must hold mu. Acquires timer_mu internally for timer cleanup.
    fn pruneClosed(self: *Endpoint) void {
        if (self.closed_conn_count.load(.acquire) == 0) return;

        var closed_snapshot: std.ArrayList(*conn_mod.Connection) = .empty;
        defer closed_snapshot.deinit(self.allocator);
        var closed_set = std.AutoHashMap(*conn_mod.Connection, void).init(self.allocator);
        defer closed_set.deinit();

        // Reserve everything first. A connection that left closed_conn_set but
        // did not reach `retired` would never be freed.
        self.closed_conn_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        self.reserveForPrune(&closed_snapshot, &closed_set, self.closed_conn_set.count()) catch |err| {
            self.closed_conn_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            logger.warn("closed connections stay until the next poll: {s}", .{@errorName(err)});
            return;
        };
        var cit = self.closed_conn_set.iterator();
        while (cit.next()) |entry| {
            closed_snapshot.appendAssumeCapacity(entry.key_ptr.*);
        }
        self.closed_conn_set.clearRetainingCapacity();
        self.closed_conn_count.store(0, .release);
        self.closed_conn_mu.unlock(std.Io.Threaded.global_single_threaded.io());

        if (closed_snapshot.items.len == 0) return;

        for (closed_snapshot.items) |conn| {
            if (!conn.closed) continue;
            closed_set.putAssumeCapacity(conn, {});
            unregisterLocalCids(conn);
        }
        if (closed_set.count() == 0) return;

        var keys_to_remove: std.ArrayList(Key) = .empty;
        defer keys_to_remove.deinit(self.allocator);
        var map_it = self.conns.iterator();
        while (map_it.next()) |entry| {
            if (closed_set.contains(entry.value_ptr.*)) {
                keys_to_remove.append(self.allocator, entry.key_ptr.*) catch |err| {
                    logger.warn("closed connection stays in the table until the next sweep: {s}", .{@errorName(err)});
                };
            }
        }
        for (keys_to_remove.items) |key| {
            _ = self.conns.remove(key);
        }

        self.timer_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
        defer self.timer_mu.unlock(std.Io.Threaded.global_single_threaded.io());

        timersRemoveConns(&self.timers, &self.timer_index, self.allocator, &closed_set);

        var retired_seen = std.AutoHashMap(*conn_mod.Connection, void).init(self.allocator);
        defer retired_seen.deinit();
        const use_retired_seen = blk: {
            retired_seen.ensureTotalCapacity(@intCast(self.retired.items.len + closed_set.count())) catch |err| {
                logger.debugPrint("[ENDPOINT] retired seen allocation failed: {s}\n", .{@errorName(err)});
                break :blk false;
            };
            for (self.retired.items) |retired_conn| retired_seen.putAssumeCapacity(retired_conn, {});
            break :blk true;
        };

        var closed_it = closed_set.iterator();
        while (closed_it.next()) |entry| {
            const conn = entry.key_ptr.*;
            if (use_retired_seen) {
                if (retired_seen.contains(conn)) continue;
                self.retired.appendAssumeCapacity(conn);
                self.noteRetired(conn);
                retired_seen.putAssumeCapacity(conn, {});
            } else {
                var already_retired = false;
                for (self.retired.items) |retired_conn| {
                    if (retired_conn == conn) {
                        already_retired = true;
                        break;
                    }
                }
                if (!already_retired) {
                    self.retired.appendAssumeCapacity(conn);
                    self.noteRetired(conn);
                }
            }
        }
    }
};

// PTO-dirty notification callback (#182 closure). Invoked by Connection's
// `markPtoDirty()` on the false→true transition. Updates the dirty hash set
// under the endpoint's dedicated `pto_dirty_mu` leaf lock (separate from `mu`
// so we avoid the lock-order inversion with `conn.mu`), then increments an
// atomic counter so the poll loop can short-circuit the dirty scan when nothing
// is pending. The order is important: publishing the count before the set entry
// lets poll drain an empty set and reset the count before the insert lands.
fn notifyPtoDirty(ctx: *anyopaque, conn: *conn_mod.Connection) void {
    const self: *Endpoint = @ptrCast(@alignCast(ctx));
    // Best-effort hash set update under the leaf mutex. If contention is
    // unbearable in a future profile, this can be replaced with a lock-free
    // intrusive linked list (CAS on a per-connection next pointer).
    self.pto_dirty_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    const already_dirty = self.pto_dirty_set.contains(conn);
    self.pto_dirty_set.put(conn, {}) catch |err| {
        self.pto_dirty_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        logger.debugPrint("[ENDPOINT] pto_dirty_set.put failed: {s}\n", .{@errorName(err)});
        return;
    };
    self.pto_dirty_mu.unlock(std.Io.Threaded.global_single_threaded.io());
    if (!already_dirty) _ = self.pto_dirty_count.fetchAdd(1, .release);
}

fn notifyConnectionClosed(ctx: *anyopaque, conn: *conn_mod.Connection) void {
    const self: *Endpoint = @ptrCast(@alignCast(ctx));
    self.closed_conn_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    const already_closed = self.closed_conn_set.contains(conn);
    self.closed_conn_set.put(conn, {}) catch |err| {
        self.closed_conn_mu.unlock(std.Io.Threaded.global_single_threaded.io());
        logger.debugPrint("[ENDPOINT] closed_conn_set.put failed: {s}\n", .{@errorName(err)});
        return;
    };
    self.closed_conn_mu.unlock(std.Io.Threaded.global_single_threaded.io());
    if (!already_closed) _ = self.closed_conn_count.fetchAdd(1, .release);
}

// Sender callback used by Connection for timer-driven pacing
fn senderPaced(ctx: *anyopaque, c: *conn_mod.Connection, data: []const u8) !usize {
    const self: *Endpoint = @ptrCast(@alignCast(ctx));
    // If pacing disabled, send directly
    if (!c.enable_pacing) {
        if (data.len == 141) {
            const sa: *const posix.sockaddr = @ptrCast(&c.peer.storage);
            if (sa.family == posix.AF.INET) {
                const sin: *const posix.sockaddr.in = @ptrCast(&c.peer.storage);
                const addr_bytes = @as([4]u8, @bitCast(sin.addr));
                logger.debugPrint("senderPaced using peer addr {}.{}.{}.{}:{}\n", .{ addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3], portFromNetwork(sin.port) });
            }
        }
        return self.sendTo(c.peer, data);
    }
    // Read recovery state lock-free via atomic mirrors (#160 closure).
    const delay_ns = recovery.computePacingDelayNs(
        c.rec.cwndSnapshot(),
        c.rec.bytesInFlightSnapshot(),
        c.rec.smoothedRttSnapshot(),
        c.rec.mdsSnapshot(),
    );
    // For very small pacing delays the cost of allocating + scheduling a timer
    // exceeds the actual delay being enforced; send immediately. (#158 closure)
    const inline_send_threshold_ns: u64 = 10_000;
    if (delay_ns < inline_send_threshold_ns) {
        return self.sendTo(c.peer, data);
    }
    // Own the payload and schedule a paced timer at full ns precision via
    // schedulePaced, which stores sub-ms residual in deadline_ns_extra.
    const owned = try self.allocator.alloc(u8, data.len);
    @memcpy(owned, data);
    _ = try self.schedulePaced(c, delay_ns, owned);
    // Report bytes as accepted; actual socket send happens when the timer fires.
    return data.len;
}

/// Test-only entry points into private endpoint paths, used by regression tests
/// that must drive the real code (not a copy) through a forced interleaving.
pub const testing_hooks = struct {
    /// The post-RX deferred-accept step that the short-header poll worker runs
    /// while it still holds an endpoint RX ref on `c`.
    pub fn queueDeferredAccepted(ep: *Endpoint, c: *conn_mod.Connection) void {
        ep.maybeQueueDeferredAccepted(c);
    }

    /// Add a timer with a deadline and connection of the test's choice.
    pub fn pushTimer(ep: *Endpoint, timer: Timer) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        ep.timer_mu.lockUncancelable(io);
        defer ep.timer_mu.unlock(io);
        try ep.pushTimerLocked(timer);
    }

    /// The sweep that poll runs once per second, at a time of the test's
    /// choice: `idle_mod.nowNs()` plus the time that should have passed.
    pub fn sweepConnections(ep: *Endpoint, now_ns: i64) void {
        ep.reapDeadConnections(now_ns);
        ep.freeUndelivered(now_ns);
    }

    /// Replace the connection ID that `c` chose for its handshake, everywhere.
    pub fn replaceInitialCid(ep: *Endpoint, c: *conn_mod.Connection, cid: []const u8) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        ep.mu.lockUncancelable(io);
        defer ep.mu.unlock(io);
        c.lockForEndpoint();
        defer c.mu.unlock(io);
        const peer_hash = hashSockaddr(&c.peer.storage, c.peer.len);
        _ = ep.conns.remove(.{ .peer_hash = peer_hash, .dcid_hash = hashBytes(c.our_scid.bytes[0..c.our_scid.len]) });
        c.unregisterLocalCids();
        c.our_scid = .{ .len = @intCast(cid.len) };
        @memcpy(c.our_scid.bytes[0..cid.len], cid);
        c.installInitialLocalCid();
        try c.registerLocalCids(&ep.local_cids);
        try ep.conns.put(.{ .peer_hash = peer_hash, .dcid_hash = hashBytes(cid) }, c);
    }
};

// Legacy poll_* functions removed - dead code (never called)
// Modern poll_*_backend() functions are used instead
// Helper functions parseIpv4() and resolveAny() moved to utils.zig

test "endpoint timers keep index consistent across heap operations" {
    const allocator = std.testing.allocator;

    var timers: std.ArrayList(Timer) = .empty;
    defer timers.deinit(allocator);
    var timer_index = std.AutoHashMap(u64, usize).init(allocator);
    defer timer_index.deinit();

    const Check = struct {
        fn call(list: *const std.ArrayList(Timer), index: *const std.AutoHashMap(u64, usize)) !void {
            try std.testing.expectEqual(list.items.len, index.count());

            for (list.items, 0..) |timer, idx| {
                try std.testing.expectEqual(idx, index.get(timer.id) orelse return error.MissingTimerIndex);
                const left = 2 * idx + 1;
                const right = left + 1;
                if (left < list.items.len) try std.testing.expect(!timerBefore(list.items[left], timer));
                if (right < list.items.len) try std.testing.expect(!timerBefore(list.items[right], timer));
            }
        }
    }.call;

    try timerPushIndexed(&timers, &timer_index, allocator, .{ .deadline_ms = 30, .id = 30 });
    try timerPushIndexed(&timers, &timer_index, allocator, .{ .deadline_ms = 10, .id = 10 });
    try timerPushIndexed(&timers, &timer_index, allocator, .{ .deadline_ms = 20, .id = 20 });
    try timerPushIndexed(&timers, &timer_index, allocator, .{ .deadline_ms = 40, .id = 40 });
    try Check(&timers, &timer_index);
    try std.testing.expectEqual(@as(u64, 10), timers.items[0].id);

    const remove_idx = timer_index.get(20) orelse return error.MissingTimerIndex;
    const removed = timerRemoveAtIndexed(&timers, &timer_index, remove_idx);
    try std.testing.expectEqual(@as(u64, 20), removed.id);
    try std.testing.expect(timer_index.get(20) == null);
    try Check(&timers, &timer_index);

    for (timers.items) |*timer| {
        timer.deadline_ms = 100 - @as(i64, @intCast(timer.id));
    }
    timerHeapifyAll(&timers, &timer_index);
    try Check(&timers, &timer_index);
}

test "endpoint client poll cycle fairness budget stays at one UDP batch" {
    try std.testing.expectEqual(udp_transport_mod.UdpBatchCap, maxPacketsPerPollCycleForRole(.Client));
}

test "endpoint server poll budget drains multiple UDP batches" {
    try std.testing.expectEqual(udp_transport_mod.UdpBatchCap * server_poll_receive_batches, maxPacketsPerPollCycleForRole(.Server));
    try std.testing.expect(maxPacketsPerPollCycleForRole(.Server) > maxPacketsPerPollCycleForRole(.Client));
}

test "endpoint short header poll budget keeps server app packets bounded" {
    try std.testing.expectEqual(maxPacketsPerPollCycleForRole(.Client), maxShortHeaderPacketsPerPollCycleForRole(.Client));
    try std.testing.expectEqual(udp_transport_mod.UdpBatchCap * server_short_header_receive_batches, maxShortHeaderPacketsPerPollCycleForRole(.Server));
    try std.testing.expectEqual(maxPacketsPerPollCycleForRole(.Server), maxShortHeaderPacketsPerPollCycleForRole(.Server));
    try std.testing.expect(maxShortHeaderPacketsPerPollCycleForRole(.Server) > 0);
}

test "endpoint pto dirty recompute has a poll cycle fairness budget" {
    try std.testing.expectEqual(udp_transport_mod.UdpBatchCap, max_pto_dirty_recomputes_per_poll_cycle);
    try std.testing.expect(max_pto_dirty_recomputes_per_poll_cycle >= udp_transport_mod.UdpBatchCap);
}

// REQ-QUIC-HC-150 (acceptor-wedge RC-A): the server socket-DRAIN cap must be
// strictly larger than the per-class PROCESSING budgets, otherwise pollWithStats
// stops READING the socket at the same point it stops PROCESSING and the shed
// path never runs — letting a reconnect storm back the kernel rx_queue up to the
// geode acceptor-watchdog 8 MiB threshold (exit(70)).
test "endpoint socket drain cap exceeds initial processing budget" {
    try std.testing.expect(maxSocketDrainPacketsForRole(.Server) > maxInitialPacketsPerPollCycleForRole(.Server));
    try std.testing.expect(maxSocketDrainPacketsForRole(.Server) > maxShortHeaderPacketsPerPollCycleForRole(.Server));
    try std.testing.expect(maxSocketDrainPacketsForRole(.Server) > maxPacketsPerPollCycleForRole(.Server));
}

test "endpoint client socket drain cap stays at one UDP batch (unchanged)" {
    try std.testing.expectEqual(maxPacketsPerPollCycleForRole(.Client), maxSocketDrainPacketsForRole(.Client));
    try std.testing.expectEqual(udp_transport_mod.UdpBatchCap, maxSocketDrainPacketsForRole(.Client));
}

test "setServerSocketDrainPackets overrides the cap and 0 restores the default" {
    const default_cap = server_max_socket_drain_packets_per_poll_cycle;
    setServerSocketDrainPackets(12345);
    try std.testing.expectEqual(@as(usize, 12345), maxSocketDrainPacketsForRole(.Server));
    setServerSocketDrainPackets(0);
    try std.testing.expectEqual(default_cap, maxSocketDrainPacketsForRole(.Server));
}

// =============================================================================
// Tests: Anti-replay cache wiring (RFC 8446 S8, RFC 9001 S9.2)
// =============================================================================

test "anti-replay: server endpoint creates cache when zero_rtt_anti_replay is true" {
    const alloc = std.testing.allocator;
    const config = cfg.QuicConfig{
        .alpn = &[_][]const u8{},
        .inline_server_cert_der = &[_]u8{0}, // Makes role = Server
        .zero_rtt_anti_replay = true,
    };
    var ep = try Endpoint.init(alloc, "127.0.0.1:0", &config);
    defer ep.deinit();

    // Server with zero_rtt_anti_replay=true must have a cache.
    try std.testing.expect(ep.anti_replay_cache != null);
}

test "anti-replay: server endpoint skips cache when zero_rtt_anti_replay is false" {
    const alloc = std.testing.allocator;
    const config = cfg.QuicConfig{
        .alpn = &[_][]const u8{},
        .inline_server_cert_der = &[_]u8{0}, // Makes role = Server
        .zero_rtt_anti_replay = false,
    };
    var ep = try Endpoint.init(alloc, "127.0.0.1:0", &config);
    defer ep.deinit();

    // Server with zero_rtt_anti_replay=false must NOT have a cache.
    try std.testing.expect(ep.anti_replay_cache == null);
}

test "anti-replay: client endpoint never creates cache" {
    const alloc = std.testing.allocator;
    const config = cfg.QuicConfig{
        .alpn = &[_][]const u8{},
        // No cert -> client role
        .zero_rtt_anti_replay = true,
    };
    var ep = try Endpoint.init(alloc, "127.0.0.1:0", &config);
    defer ep.deinit();

    // Clients never need an anti-replay cache (server-side only).
    try std.testing.expect(ep.anti_replay_cache == null);
}

test "anti-replay: accept0RTT rejects replay when cache is wired" {
    const alloc = std.testing.allocator;

    // Create a shared anti-replay cache (as the endpoint would).
    var cache = conn_mod.AntiReplayCache.init(alloc, 100, 10_000_000_000);
    defer cache.deinit();

    // Manually construct a minimal Connection on the stack. We only need the
    // fields that accept0RTT reads: anti_replay_cache, peer_initial_dcid,
    // and zero_rtt_accepted. Connection is a large struct so we zero-init
    // via undefined + selective field setting.
    var conn: conn_mod.Connection = undefined;
    conn.anti_replay_cache = &cache;
    conn.zero_rtt_accepted = false;

    // Set a deterministic peer_initial_dcid (simulates client's random DCID).
    conn.peer_initial_dcid.len = 8;
    @memcpy(conn.peer_initial_dcid.bytes[0..8], &[8]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x12, 0x34 });

    // First call: fresh ticket -- should accept.
    conn.accept0RTT();
    try std.testing.expect(conn.zero_rtt_accepted == true);

    // Reset for second attempt (simulating a replayed 0-RTT with same DCID).
    conn.zero_rtt_accepted = false;

    // Second call with same DCID: replay -- must reject.
    conn.accept0RTT();
    try std.testing.expect(conn.zero_rtt_accepted == false);
}

test "anti-replay: accept0RTT accepts unconditionally when cache is null" {
    var conn: conn_mod.Connection = undefined;
    conn.anti_replay_cache = null;
    conn.zero_rtt_accepted = false;
    conn.peer_initial_dcid.len = 4;
    @memcpy(conn.peer_initial_dcid.bytes[0..4], &[4]u8{ 0xAA, 0xBB, 0xCC, 0xDD });

    // Without cache, accept0RTT always accepts (backwards-compat path).
    conn.accept0RTT();
    try std.testing.expect(conn.zero_rtt_accepted == true);

    // Even a second call with the same DCID accepts (no replay detection).
    conn.zero_rtt_accepted = false;
    conn.accept0RTT();
    try std.testing.expect(conn.zero_rtt_accepted == true);
}
