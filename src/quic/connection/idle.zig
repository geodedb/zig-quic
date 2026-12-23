// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! When a connection last heard from its peer, and what follows from it
//! (RFC 9000 §10.1). The endpoint's connection sweep (endpoint/lifecycle.zig
//! `expiryOf`) reads this state; nothing here closes a connection.

const std = @import("std");

/// Longest wait of `threePtosNs`. RFC 9000 names no upper limit, but the PTO
/// follows the RTT, and the peer decides when it sends the ACK that the RTT is
/// measured with: one that waits ten minutes would keep its connection for an
/// hour and a half. 30 s is the default idle timeout. It is reached at a PTO of
/// 10 s, which is far beyond any network path.
const max_pto_wait_ns: u64 = 30 * std.time.ns_per_s;

/// Three PTOs, so that several probes can be lost: the least idle timeout (RFC
/// 9000 §10.1) and the draining period (§10.2), up to `max_pto_wait_ns`. A
/// longer idle timeout that the endpoints agreed on is not shortened by this.
pub fn threePtosNs(pto_ns: u64) u64 {
    return @min(3 *| pto_ns, max_pto_wait_ns);
}

/// The clock of all times here. Monotonic: a step of the wall clock must not
/// expire every connection at once.
pub fn nowNs() i64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}

/// The smaller non-zero value of the two endpoints' max_idle_timeout, in
/// milliseconds; 0 when neither advertises one (RFC 9000 §10.1, §18.2).
pub fn effectiveTimeoutMs(local_ms: u64, peer_ms: u64) u64 {
    if (local_ms == 0) return peer_ms;
    if (peer_ms == 0) return local_ms;
    return @min(local_ms, peer_ms);
}

/// Whether more than `limit_ns` passed since `start_ns`. 0 is no start.
pub fn exceeded(start_ns: i64, now_ns: i64, limit_ns: u64) bool {
    if (start_ns == 0 or now_ns <= start_ns) return false;
    return @as(u64, @intCast(now_ns - start_ns)) > limit_ns;
}

/// Atomics: receive workers and senders write while the sweep reads, and the
/// sweep should not take Connection.mu of every connection each second.
pub const IdleTimer = struct {
    /// 0 for a connection that no endpoint created (some tests).
    created_ns: i64 = 0,
    /// Last packet that the peer authenticated, in any packet number space.
    last_rx_ns: std.atomic.Value(i64) = .init(0),
    /// Start of the idle period, see `onReceive` and `onAckElicitingSent`.
    start_ns: std.atomic.Value(i64) = .init(0),
    /// An ack-eliciting packet was sent since the last receive.
    sent_since_rx: std.atomic.Value(bool) = .init(false),
    /// The peer's max_idle_timeout in milliseconds, 0 when it has none.
    peer_timeout_ms: std.atomic.Value(u64) = .init(0),
    /// When the connection closed, 0 while it is open.
    closed_ns: std.atomic.Value(i64) = .init(0),

    pub fn init(now_ns: i64) IdleTimer {
        return .{ .created_ns = now_ns, .start_ns = .init(now_ns) };
    }

    /// A packet of the peer was authenticated and is not a duplicate.
    pub fn onReceive(self: *IdleTimer, now_ns: i64) void {
        self.last_rx_ns.store(now_ns, .monotonic);
        self.start_ns.store(now_ns, .monotonic);
        self.sent_since_rx.store(false, .release);
    }

    /// Only the first ack-eliciting packet after a receive restarts the
    /// period. If each one did, our own probes would keep a connection to a
    /// peer that is gone alive for ever.
    pub fn onAckElicitingSent(self: *IdleTimer) void {
        if (self.sent_since_rx.load(.monotonic)) return;
        if (self.sent_since_rx.swap(true, .acq_rel)) return;
        self.start_ns.store(nowNs(), .monotonic);
    }

    pub fn onClosed(self: *IdleTimer, now_ns: i64) void {
        _ = self.closed_ns.cmpxchgStrong(0, now_ns, .acq_rel, .monotonic);
    }
};
