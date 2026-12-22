//! Unit tests for endpoint/pto.zig
//!
//! RFC References:
//! - RFC 9002 §6.2: Probe Timeout
//! - RFC 9002 §6.2.1: Computing PTO
//! - RFC 9002 §6.2.2.1: PTO Backoff
//! - RFC 9002 §6.2.4: Sending Probe Packets
//! - RFC 9000 §12.2: Coalescing Packets
//! - RFC 9000 §14.2: Path MTU Discovery
//!
//! Coverage: which timers are PTO timers, and their packet number spaces.
//! The probes are tested over loopback in tests/test_handshake_loss.zig.

const std = @import("std");
const testing = std.testing;

const pto = @import("pto");
const types = @import("types");

// =============================================================================
// Helper Function Tests (Phase 4b)
// =============================================================================

test "RFC 9002 §6.2 - isPtoTimer identifies PTO timers" {
    // PTO timers should be identified correctly
    try testing.expect(pto.isPtoTimer(.PtoInitial));
    try testing.expect(pto.isPtoTimer(.PtoHandshake));
    try testing.expect(pto.isPtoTimer(.PtoApp));
}

test "RFC 9002 §6.2 - isPtoTimer rejects non-PTO timers" {
    // Generic and PMTUD timers are not PTO timers
    try testing.expect(!pto.isPtoTimer(.Generic));
    try testing.expect(!pto.isPtoTimer(.AppAckDelay));
    try testing.expect(!pto.isPtoTimer(.Pmtud));
}

test "RFC 9002 §6.2 - ptoTimerSpace maps Initial timer" {
    // PtoInitial should map to Initial packet number space
    const space = pto.ptoTimerSpace(.PtoInitial);
    try testing.expect(space != null);
    try testing.expectEqual(.Initial, space.?);
}

test "RFC 9002 §6.2 - ptoTimerSpace maps Handshake timer" {
    // PtoHandshake should map to Handshake packet number space
    const space = pto.ptoTimerSpace(.PtoHandshake);
    try testing.expect(space != null);
    try testing.expectEqual(.Handshake, space.?);
}

test "RFC 9002 §6.2 - ptoTimerSpace maps Application timer" {
    // PtoApp should map to Application packet number space
    const space = pto.ptoTimerSpace(.PtoApp);
    try testing.expect(space != null);
    try testing.expectEqual(.Application, space.?);
}

test "RFC 9002 §6.2 - ptoTimerSpace returns null for non-PTO timers" {
    // Generic and PMTUD timers don't map to packet number spaces
    try testing.expect(pto.ptoTimerSpace(.Generic) == null);
    try testing.expect(pto.ptoTimerSpace(.AppAckDelay) == null);
    try testing.expect(pto.ptoTimerSpace(.Pmtud) == null);
}

test "RFC 9002 §6.2 - all PTO timers have corresponding spaces" {
    // Every PTO timer should map to a packet number space
    const pto_timers = [_]types.TimerKind{
        .PtoInitial,
        .PtoHandshake,
        .PtoApp,
    };

    for (pto_timers) |timer_kind| {
        try testing.expect(pto.isPtoTimer(timer_kind));
        const space = pto.ptoTimerSpace(timer_kind);
        try testing.expect(space != null);
    }
}
