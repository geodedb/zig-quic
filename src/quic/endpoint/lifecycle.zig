// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Connection Lifecycle Management (RFC 9000 §10)
//!
//! This module handles connection lifecycle operations:
//! - Stale connection detection and closure
//! - Expiry of idle and half-open connections
//!
//! RFC References:
//! - RFC 9000 §10: Connection Termination
//! - RFC 9000 §10.1: Idle Timeout
//! - RFC 9000 §10.2: Immediate Close
//! - RFC 9000 §5.1: Connection ID Management
//!
//! Phase 10: Extract connection lifecycle management from endpoint.zig

const std = @import("std");
const logger = @import("quic_logger");
const conn_mod = @import("quic_conn");
const types = @import("types");
const idle_mod = conn_mod.idle_mod;

/// Context for lifecycle operations.
/// Focused context pattern - only includes what's needed for lifecycle management.
pub const LifecycleContext = struct {
    /// Memory allocator
    allocator: std.mem.Allocator,
    /// Connection table (key -> connection)
    conns: *std.AutoHashMap(types.Key, *conn_mod.Connection),
    /// Retired connections list
    retired: *std.ArrayList(*conn_mod.Connection),
};

// =============================================================================
// Module Status and Documentation
// =============================================================================

/// Module marker for Phase 10.
/// Connection lifecycle management has been extracted from endpoint.zig.
pub const extracted = true;

/// Module version for documentation
pub const version = "Phase 10 - Connection Lifecycle Extraction";

// =============================================================================
// Utility Functions
// =============================================================================

/// Hash a sockaddr for peer comparison.
/// Extracted from endpoint.zig to support stale connection detection.
fn hashSockaddr(storage: *const std.posix.sockaddr.storage, len: std.posix.socklen_t) u64 {
    const bytes = @as([*]const u8, @ptrCast(storage))[0..len];
    return std.hash.Wyhash.hash(0, bytes); // fips-exempt: non-security — Wyhash sockaddr peer-compare key, not a FIPS algorithm.
}

// =============================================================================
// Connection expiry (RFC 9000 §10.1) and dead-connection reaping
// =============================================================================
//
// One sweep per second applies three limits, see `expiryOf`:
//
// - The handshake deadline (`handshake_timeout_ms`), for half-open connections.
// - The idle timeout that both endpoints advertise (`max_idle_timeout_ms`). The
//   peer knows it and can keep a quiet connection alive (RFC 9000 §10.1.2).
// - `dead_conn_reap_ms`, OPT-IN (default 0 = off) and not advertised: only for
//   endpoints whose peers are never quiet. geode's raft transport opts in: raft
//   peers exchange heartbeats every ~50ms, so a connection silent for tens of
//   seconds is provably dead (a killed/rescheduled pod), never merely quiet.
//   Such a connection used to starve the replacement pod's fresh handshake.

/// True iff two connections terminate at the SAME peer transport address
/// (sockaddr hash equality). Excluding self is the CALLER's responsibility --
/// `samePeerConn(a, a)` is true. Used both by `closeStaleConnectionsForPeer` and
/// by the endpoint reap sweep to find a churned pod's stale connection when its
/// replacement reconnects from a recycled address.
pub fn samePeerConn(a: *const conn_mod.Connection, b: *const conn_mod.Connection) bool {
    return hashSockaddr(&a.peer.storage, a.peer.len) == hashSockaddr(&b.peer.storage, b.peer.len);
}

/// PURE decision for the server-side dead-connection reaper: should a connection
/// whose last inbound packet arrived at `last_rx_ns` be reaped at `now_ns`?
///
/// `reap_ms == 0` disables reaping entirely (the default -- endpoints that do not
/// opt in are never affected). `last_rx_ns == 0` means "no packet received yet"
/// (a handshake still in flight); those are owned by the handshake/PTO timers,
/// not the idle reaper, so they are never reaped here. Otherwise the connection
/// is reaped once it has been silent for STRICTLY MORE than the budget.
///
/// RX-ONLY by design: this never resets on our own sends, so a leader that keeps
/// blindly retransmitting AppendEntries to a vanished follower still reaps the
/// dead connection.
pub fn shouldReapIdleConnection(last_rx_ns: i128, now_ns: i128, reap_ms: u64) bool {
    if (reap_ms == 0) return false;
    if (last_rx_ns == 0) return false;
    const budget_ns: i128 = @as(i128, @intCast(reap_ms)) * std.time.ns_per_ms;
    return (now_ns - last_rx_ns) > budget_ns;
}

pub const Limits = struct {
    handshake_timeout_ms: u64,
    idle_timeout_ms: u64,
    dead_conn_reap_ms: u64,
    keep_alive_interval_ms: u64,
};

pub const Expiry = enum { keep, send_keep_alive, handshake_timeout, idle_timeout, dead_peer };

/// Whether the idle timeout of `c` has passed (RFC 9000 §10.1). 0 never does.
/// `pto_ns` is the PTO without backoff: with it, a connection whose probes
/// stay unanswered would raise its own limit as fast as the time passes.
pub fn idleExpired(c: *const conn_mod.Connection, idle_timeout_ms: u64, pto_ns: u64, now_ns: i64) bool {
    const timeout_ns = idleTimeoutNs(c, idle_timeout_ms);
    return timeout_ns != 0 and
        idle_mod.exceeded(c.idle.start_ns.load(.monotonic), now_ns, @max(timeout_ns, idle_mod.threePtosNs(pto_ns)));
}

fn idleTimeoutNs(c: *const conn_mod.Connection, idle_timeout_ms: u64) u64 {
    return idle_mod.effectiveTimeoutMs(idle_timeout_ms, c.idle.peer_timeout_ms.load(.monotonic)) *| std.time.ns_per_ms;
}

/// What the sweep has to do with `c` at `now_ns` (clock of `idle_mod.nowNs`).
/// For `pto_ns` see `idleExpired`.
pub fn expiryOf(c: *const conn_mod.Connection, limits: Limits, pto_ns: u64, now_ns: i64) Expiry {
    const ms = std.time.ns_per_ms;
    const t = &c.idle;
    const established = @atomicLoad(bool, &c.peer_finished_verified, .acquire);
    if (!established and limits.handshake_timeout_ms != 0 and
        idle_mod.exceeded(t.created_ns, now_ns, limits.handshake_timeout_ms *| ms)) return .handshake_timeout;
    if (established and shouldReapIdleConnection(t.last_rx_ns.load(.monotonic), now_ns, limits.dead_conn_reap_ms)) return .dead_peer;

    if (idleExpired(c, limits.idle_timeout_ms, pto_ns, now_ns)) return .idle_timeout;

    // One PING per receive: a peer that does not answer is not kept alive.
    if (!established or limits.keep_alive_interval_ms == 0 or t.sent_since_rx.load(.acquire)) return .keep;
    const interval_ns = limits.keep_alive_interval_ms *| ms;
    const timeout_ns = idleTimeoutNs(c, limits.idle_timeout_ms);
    const quiet_ns = if (timeout_ns == 0) interval_ns else @min(interval_ns, timeout_ns / 2);
    return if (idle_mod.exceeded(t.start_ns.load(.monotonic), now_ns, quiet_ns)) .send_keep_alive else .keep;
}

// =============================================================================
// Stale Connection Detection (RFC 9000 §10)
// =============================================================================

/// Close stale connections from the same peer when a new connection is established.
/// Extracted from endpoint.zig:2723-2785 (Phase 10).
///
/// RFC 9000 §10: When a new connection is established from a peer, older connections
/// from the same peer should be closed to prevent resource exhaustion and connection
/// confusion.
///
/// This function:
/// 1. Identifies all connections from the same peer (by sockaddr hash)
/// 2. Excludes the new connection and any that is younger
/// 3. Sends CONNECTION_CLOSE to stale connections
/// 4. Marks them as closed for pruning
///
/// Note: Only runs once the address is validated and the peer's Finished is verified. The 1-RTT keys do not
/// show that: TLS installs them before the peer's identity is checked.
pub fn closeStaleConnectionsForPeer(ctx: *LifecycleContext, new_conn: *conn_mod.Connection) void {
    if (!new_conn.peer_finished_verified) return;
    // Until it is validated, anyone can claim the address (RFC 9000 §8).
    if (!new_conn.address_validated) return;

    const peer_hash = hashSockaddr(&new_conn.peer.storage, new_conn.peer.len);

    // Collect connections to close
    var to_close: std.ArrayList(*conn_mod.Connection) = .empty;
    defer to_close.deinit(ctx.allocator);

    // Find all connections from same peer
    var it = ctx.conns.iterator();
    while (it.next()) |e| {
        const c = e.value_ptr.*;
        if (c == new_conn or c.closed) continue; // Skip the new connection
        if (c.idle.created_ns > new_conn.idle.created_ns) continue;

        const c_peer_hash = hashSockaddr(&c.peer.storage, c.peer.len);
        if (c_peer_hash != peer_hash) continue;
        // A copied packet can bring a connection here whose peer is elsewhere.
        // It returns when validation fails (RFC 9000 §9.3.2). One that is still
        // in its handshake is not spared: its client restarted.
        if (c.path_validation_pending) continue;

        // Mark for closure
        to_close.append(ctx.allocator, c) catch continue;
    }

    // Close all stale connections with appropriate error message
    for (to_close.items) |c| {
        // Under Connection.mu, as every 1-RTT send (SONNY-4379).
        c.lockForEndpoint();
        c.sendConnectionClose(0x00, "Replaced by new connection from same peer") catch |err| {
            logger.warn("sendConnectionClose for stale conn failed: {s}", .{@errorName(err)});
        };
        c.markClosed();
        c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
    }
}

// =============================================================================
// Connection Destruction
// =============================================================================

/// Destroy a retired connection and free its resources.
/// Final cleanup step - deallocates the connection struct itself.
///
/// This should only be called after the draining period expires.
pub fn destroyConnection(ctx: *LifecycleContext, conn: *conn_mod.Connection) void {
    // Call connection's deinit to free internal resources
    conn.deinit();

    // Remove from retired list
    for (ctx.retired.items, 0..) |r, i| {
        if (r == conn) {
            // PERF-P2b: O(1) removal — retired list order is not significant.
            _ = ctx.retired.swapRemove(i);
            break;
        }
    }

    // Finally, free the connection struct itself
    ctx.allocator.destroy(conn);
}

// =============================================================================
// Lifecycle State Queries
// =============================================================================

/// Count total connections in all states (active + retired).
pub fn totalConnectionCount(ctx: *const LifecycleContext) usize {
    return ctx.conns.count() + ctx.retired.items.len;
}

/// Count only active connections (not retired).
pub fn activeConnectionCount(ctx: *const LifecycleContext) usize {
    return ctx.conns.count();
}

/// Count retired connections awaiting destruction.
pub fn retiredConnectionCount(ctx: *const LifecycleContext) usize {
    return ctx.retired.items.len;
}
