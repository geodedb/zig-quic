// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! A production Endpoint on the loopback transport, with the configuration and
//! certificate that the integration tests share. Part of the module
//! endpoint_loopback_helpers.zig, which re-exports it.

const std = @import("std");
const adapter_mod = @import("loopback_transport_adapter");
const endpoint_mod = @import("quic_endpoint");
const config_mod = @import("quic_config");
const test_certs = @import("test_p256_certs.zig");

/// The name in the certificate of the test servers.
pub const server_name = test_certs.server_name;

/// Endpoint role
pub const EndpointRole = enum {
    Client,
    Server,
};

/// Production endpoint wrapper for integration testing (Phase 14 - COMPLETED)
///
/// This struct wraps a real QUIC Endpoint created with loopback transport.
/// Phase 14 completion: Replaces stub implementation with real endpoint integration.
///
/// The wrapper provides the interface needed for integration testing while using
/// the production Endpoint implementation internally.
pub const EndpointWrapper = struct {
    /// Real production endpoint (heap-allocated)
    endpoint: *endpoint_mod.Endpoint,
    /// Adapter reference for cleanup (owned by helper)
    adapter: *adapter_mod.LoopbackTransportAdapter,
    /// Endpoint role (Client or Server)
    role: EndpointRole,
    /// Memory allocator
    allocator: std.mem.Allocator,
    /// Heap-allocated allocator pointer (for cleanup)
    alloc_ptr: *std.mem.Allocator,
    /// Test-only capture marker, used by higher-level fixtures to signal capture setup.
    capture: ?*anyopaque = null,
    /// Test-controlled clock for deterministic timeout scenarios.
    time_control: ?*TimeControl = null,

    /// Initialize endpoint wrapper with real production endpoint
    ///
    /// Creates a QUIC endpoint using Endpoint.initWithTransport() with the
    /// loopback adapter's transport interface. This enables deterministic
    /// testing with in-memory packet exchange.
    ///
    /// Phase 14: This now creates a REAL endpoint, not a stub!
    pub fn init(
        allocator: std.mem.Allocator,
        adapter: *adapter_mod.LoopbackTransportAdapter,
        role: EndpointRole,
    ) !EndpointWrapper {
        // Create minimal QuicConfig for testing
        // The client validates the self-signed certificate of the server as an
        // application would: `allow_insecure` needs a TLS build of its own,
        // which only the roots listed in src/insecure_testing.zig get.
        const quic_config = config_mod.QuicConfig{
            .alpn = &[_][]const u8{"test"},
            .enable_retry = false,
            .max_idle_timeout_ms = 30000,
            .max_udp_payload = 1350,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
            .inline_ca_chain_der = if (role == .Client) &.{test_certs.server_cert_der} else null,
        };

        // Heap-allocate endpoint (required because we return a pointer)
        const ep = try allocator.create(endpoint_mod.Endpoint);
        errdefer allocator.destroy(ep);

        // Heap-allocate allocator pointer (required because Endpoint stores pointer)
        // Phase 21 fix: Must outlive the EndpointWrapper to avoid dangling pointer
        const alloc_ptr = try allocator.create(std.mem.Allocator);
        errdefer allocator.destroy(alloc_ptr);
        alloc_ptr.* = allocator;

        // Create real endpoint with loopback transport
        // This is the Phase 14 completion: using initWithTransport() as documented
        // Phase 21 fix: Now correctly passing role parameter and heap-allocated allocator!
        const endpoint_role = if (role == .Client)
            endpoint_mod.EndpointRole.Client
        else
            endpoint_mod.EndpointRole.Server;
        ep.* = try endpoint_mod.Endpoint.initWithTransport(
            alloc_ptr,
            adapter.asTransport(),
            &quic_config,
            endpoint_role,
        );

        return EndpointWrapper{
            .endpoint = ep,
            .adapter = adapter,
            .role = role,
            .allocator = allocator,
            .alloc_ptr = alloc_ptr,
            .capture = null,
            .time_control = null,
        };
    }

    /// Clean up endpoint resources
    ///
    /// Phase 14: Now properly cleans up real endpoint
    /// Phase 21 fix: Also clean up heap-allocated allocator pointer
    pub fn deinit(self: *EndpointWrapper) void {
        if (self.time_control) |tc| {
            self.allocator.destroy(tc);
            self.time_control = null;
        }

        self.endpoint.deinit();
        self.allocator.destroy(self.endpoint);

        // Clean up heap-allocated allocator pointer
        self.allocator.destroy(self.alloc_ptr);

        // Adapter is owned by helper, not cleaned up here
    }

    /// Get the transport interface for this endpoint
    ///
    /// Phase 14: Returns real endpoint's transport
    pub fn getTransport(self: *EndpointWrapper) *adapter_mod.Transport {
        return &self.endpoint.transport;
    }

    pub fn enableTimeControl(self: *EndpointWrapper) !void {
        if (self.time_control == null) {
            self.time_control = try self.allocator.create(TimeControl);
            self.time_control.?.* = .{};
        }
    }

    pub fn advanceTime(self: *EndpointWrapper, ms: u64) void {
        if (self.time_control) |tc| {
            tc.advance(ms);
        }
    }
};

pub const TimeControl = struct {
    now_ms: i64 = 0,

    pub fn advance(self: *TimeControl, ms: u64) void {
        self.now_ms += @intCast(ms);
    }
};
