// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Probe Timeout (PTO) timer kinds (RFC 9002 §6.2).
//!
//! The probes themselves are built in connection/crypto_retx.zig (Initial and
//! Handshake) and connection/methods_b.zig (1-RTT).

pub const types = @import("types");

/// Helper: Check if a timer kind is a PTO timer.
/// Used to identify PTO timers vs generic or PMTUD timers.
pub fn isPtoTimer(kind: types.TimerKind) bool {
    return switch (kind) {
        .PtoInitial, .PtoHandshake, .PtoApp => true,
        .Generic, .AppAckDelay, .Pmtud, .LossTime, .HandshakeSend, .PathValidation => false,
    };
}

/// Helper: Get the packet number space for a PTO timer kind.
/// Maps timer kind to the corresponding packet number space.
pub fn ptoTimerSpace(kind: types.TimerKind) ?enum { Initial, Handshake, Application } {
    return switch (kind) {
        .PtoInitial => .Initial,
        .PtoHandshake => .Handshake,
        .PtoApp => .Application,
        .Generic, .AppAckDelay, .Pmtud, .LossTime, .HandshakeSend, .PathValidation => null,
    };
}

/// Placeholder PtoHandler struct for test compatibility.
/// Full implementation will be provided in future phases.
pub const PtoHandler = struct {
    pub fn init() PtoHandler {
        return .{};
    }
};
