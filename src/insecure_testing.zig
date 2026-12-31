// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Build helper: gives chosen test and benchmark executables a TLS library
//! that accepts `allow_insecure`, while the modules that this package exports
//! and installs keep one that refuses it.
//!
//! The executable's module graph is copied. In the copy, every module that
//! leads to TLS is new and imports the replacement; all others are shared.
const std = @import("std");
const Module = std.Build.Module;

/// Root source files that set `allow_insecure = true`, directly or through a
/// support file they import. Everything else runs with certificate
/// validation, as an application does.
pub const test_roots = std.StaticStringMap(void).initComptime(.{
    .{"tests/integration/endpoint_loopback_helpers.zig"},
    .{"tests/integration/harness.zig"},
    .{"tests/smoke.zig"},
    .{"tests/test_ack_validation.zig"},
    .{"tests/test_client_finished_wouldblock.zig"},
    .{"tests/test_concurrent_handshake_race.zig"},
    .{"tests/test_concurrent_load.zig"},
    .{"tests/test_concurrent_keys.zig"},
    .{"tests/test_connect_failure.zig"},
    .{"tests/test_connection_expiry.zig"},
    .{"tests/test_connection_flow_control.zig"},
    .{"tests/test_contention_load.zig"},
    .{"tests/test_control_frame_retransmission.zig"},
    .{"tests/test_datagram_delivery.zig"},
    .{"tests/test_endpoint_teardown_churn_stress.zig"},
    .{"tests/test_h3_loopback.zig"},
    .{"tests/test_h3_robustness.zig"},
    .{"tests/test_high_parallel_scale_mutex.zig"},
    .{"tests/test_high_parallel_stream_progress.zig"},
    .{"tests/test_initial_handshake_loop.zig"},
    .{"tests/test_key_update_rules.zig"},
    .{"tests/test_large_stream_flow_control.zig"},
    .{"tests/test_long_response_stream_stall.zig"},
    .{"tests/test_long_transfer_liveness.zig"},
    .{"tests/test_peer_stream_limits.zig"},
    .{"tests/test_peer_transport_parameters.zig"},
    .{"tests/test_pending_hs_send_retry.zig"},
    .{"tests/test_poll_perf.zig"},
    .{"tests/test_pto_probe_zero_length_dcid.zig"},
    .{"tests/test_public_quic_exports.zig"},
    .{"tests/test_retry.zig"},
    .{"tests/test_rx_packet_protection.zig"},
    .{"tests/test_segment_limit.zig"},
    .{"tests/test_server_initial_processing.zig"},
    .{"tests/test_server_initial_response.zig"},
    .{"tests/test_small_rcvbuf_bulk_stream.zig"},
    .{"tests/test_sonny6654_handshake_pn_serialization.zig"},
    .{"tests/test_sonny6655_cid_frame_retransmission.zig"},
    .{"tests/test_sonny6668_client_new_cid.zig"},
    .{"tests/test_stream_admission.zig"},
    .{"tests/test_stream_retirement.zig"},
    .{"tests/test_tail_loss_pto.zig"},
    .{"tests/test_thread_safety.zig"},
    .{"tests/test_tls_handshake_context.zig"},
    .{"tests/test_tls_server_handshake_flight.zig"},
    .{"tests/test_tls_sni.zig"},
    .{"tests/test_transport_geode_compat.zig"},
    .{"tests/test_transport_peer_identity.zig"},
    .{"tests/test_transport_streams.zig"},
    .{"tests/test_version_negotiation.zig"},
    .{"tests/test_version_negotiation_pin.zig"},
    .{"tests/test_writer_ack_starvation.zig"},
    .{"tests/test_zero_length_scid_1rtt.zig"},
    .{"tests/test_zero_length_scid_coalescing.zig"},
    .{"tests/unit/endpoint/test_handshake_integration.zig"},
});

pub const Swap = struct {
    arena: std.mem.Allocator,
    /// Original module -> its replacement in the copied graph.
    replacement: std.AutoArrayHashMapUnmanaged(*Module, *Module) = .empty,
    executables: std.ArrayList(*std.Build.Step.Compile) = .empty,

    pub fn replace(self: *Swap, original: *Module, new: *Module) void {
        self.replacement.put(self.arena, original, new) catch @panic("OOM");
    }

    /// Let `exe` use the replacements. Takes effect in `apply`.
    pub fn use(self: *Swap, exe: *std.Build.Step.Compile) void {
        self.executables.append(self.arena, exe) catch @panic("OOM");
    }

    /// Call it once, when the module graph is complete.
    pub fn apply(self: *Swap) void {
        if (self.replacement.count() == 0) return;
        for (self.executables.items) |exe| {
            const affected = self.modulesToCopy(exe.root_module);
            for (affected) |module| {
                const copy = self.arena.create(Module) catch @panic("OOM");
                copy.* = module.*;
                copy.cached_graph = .{ .modules = &.{}, .names = &.{} };
                self.replace(module, copy);
            }
            for (affected) |module| self.redirectImports(module);
            exe.root_module = self.replacement.get(exe.root_module) orelse exe.root_module;
        }
    }

    fn redirectImports(self: *Swap, module: *Module) void {
        const copy = self.replacement.get(module).?;
        copy.import_table = module.import_table.clone(self.arena) catch @panic("OOM");
        for (copy.import_table.values()) |*import| {
            import.* = self.replacement.get(import.*) orelse import.*;
        }
    }

    /// The modules below `root` that reach a replaced module and have no copy
    /// yet. Imports may form cycles, so repeat until nothing is added.
    fn modulesToCopy(self: *Swap, root: *Module) []const *Module {
        var all: std.AutoArrayHashMapUnmanaged(*Module, void) = .empty;
        all.put(self.arena, root, {}) catch @panic("OOM");
        var next: usize = 0;
        while (next < all.count()) : (next += 1) {
            const module = all.keys()[next];
            if (self.replacement.contains(module)) continue;
            for (module.import_table.values()) |import| all.put(self.arena, import, {}) catch @panic("OOM");
        }
        var found: std.AutoArrayHashMapUnmanaged(*Module, void) = .empty;
        var changed = true;
        while (changed) {
            changed = false;
            for (all.keys()) |module| {
                if (self.replacement.contains(module) or found.contains(module)) continue;
                for (module.import_table.values()) |import| {
                    if (!self.replacement.contains(import) and !found.contains(import)) continue;
                    found.put(self.arena, module, {}) catch @panic("OOM");
                    changed = true;
                    break;
                }
            }
        }
        return found.keys();
    }
};
