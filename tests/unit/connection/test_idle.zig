// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Unit tests for the idle timer state (RFC 9000 §10.1).

const std = @import("std");
const testing = std.testing;
const idle = @import("idle");

test "the smaller non-zero timeout of both endpoints applies" {
    try testing.expectEqual(@as(u64, 20), idle.effectiveTimeoutMs(30, 20));
    try testing.expectEqual(@as(u64, 20), idle.effectiveTimeoutMs(20, 30));
    try testing.expectEqual(@as(u64, 20), idle.effectiveTimeoutMs(0, 20));
    try testing.expectEqual(@as(u64, 20), idle.effectiveTimeoutMs(20, 0));
    try testing.expectEqual(@as(u64, 0), idle.effectiveTimeoutMs(0, 0));
}

test "three PTOs have an upper limit" {
    const s = std.time.ns_per_s;
    try testing.expectEqual(@as(u64, 3 * s), idle.threePtosNs(s));
    try testing.expectEqual(@as(u64, 30 * s), idle.threePtosNs(600 * s));
    try testing.expectEqual(@as(u64, 30 * s), idle.threePtosNs(std.math.maxInt(u64)));
}

test "a limit is exceeded only strictly after it, and never without a start" {
    try testing.expect(!idle.exceeded(100, 150, 50));
    try testing.expect(idle.exceeded(100, 151, 50));
    try testing.expect(!idle.exceeded(0, std.math.maxInt(i64), 50));
    try testing.expect(!idle.exceeded(100, 50, 0));
    try testing.expect(!idle.exceeded(1, std.math.maxInt(i64), std.math.maxInt(u64)));
}

test "only the first ack-eliciting packet after a receive restarts the period" {
    var t = idle.IdleTimer.init(1);
    t.onAckElicitingSent();
    const first = t.start_ns.load(.monotonic);
    try testing.expect(first > 1);

    t.start_ns.store(2, .monotonic);
    t.onAckElicitingSent(); // a probe
    try testing.expectEqual(@as(i64, 2), t.start_ns.load(.monotonic));

    t.onReceive(3);
    try testing.expectEqual(@as(i64, 3), t.start_ns.load(.monotonic));
    try testing.expectEqual(@as(i64, 3), t.last_rx_ns.load(.monotonic));
    t.onAckElicitingSent();
    try testing.expect(t.start_ns.load(.monotonic) > 3);
}

test "the first close counts" {
    var t = idle.IdleTimer.init(1);
    t.onClosed(5);
    t.onClosed(9);
    try testing.expectEqual(@as(i64, 5), t.closed_ns.load(.monotonic));
}
