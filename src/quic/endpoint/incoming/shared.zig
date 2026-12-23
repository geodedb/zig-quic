const std = @import("std");
const conn_mod = @import("quic_conn");
const cfg = @import("config");
const endpoint_types = @import("types");

pub const SendFn = *const fn (peer: conn_mod.SockAddr, data: []const u8) anyerror!usize;
pub const ScheduleTimerFn = *const fn (conn: *conn_mod.Connection, kind: endpoint_types.TimerKind, delay_ms: u32) anyerror!u64;
pub const SendInitialProbeFn = *const fn (conn: *conn_mod.Connection) anyerror!void;
pub const SetupSenderFn = *const fn (conn: *conn_mod.Connection) void;
pub const MarkPendingHsSendFn = *const fn (conn: *conn_mod.Connection) void;

// CANARY: REQ=REQ-QUIC-HC-097; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ShortHeaderPhaseTiming; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
pub const ShortHeaderTimingStats = struct {
    endpoint_map_ns: u64 = 0,
    rx_serial_wait_ns: u64 = 0,
    conn_lock_wait_ns: u64 = 0,
    decrypt_ns: u64 = 0,
    frame_process_ns: u64 = 0,
    ack_send_ns: u64 = 0,
};

/// Moves a connection to the address that an authenticated packet came from.
/// `dcid` is the packet's connection ID and `packet_len` its length. Called
/// with endpoint_rx_serial_mu and an RX reference, without Connection.mu.
pub const PeerMovedFn = *const fn (endpoint_ctx: *anyopaque, conn: *conn_mod.Connection, peer: conn_mod.SockAddr, dcid: []const u8, packet_len: usize) void;

/// Tells the endpoint that the peer's address is validated. Same rules.
pub const PathValidatedFn = *const fn (endpoint_ctx: *anyopaque, conn: *conn_mod.Connection) void;

pub const RxContext = struct {
    allocator: *std.mem.Allocator,
    conns: *std.AutoHashMap(endpoint_types.Key, *conn_mod.Connection),
    accepted: *std.ArrayList(*conn_mod.Connection),
    cfg: *const cfg.QuicConfig,
    send_fn: SendFn,
    schedule_timer_fn: ScheduleTimerFn,
    send_initial_probe_fn: SendInitialProbeFn,
    setup_sender_fn: SetupSenderFn,
    mark_pending_hs_send_fn: ?MarkPendingHsSendFn = null,
    test_capture_enabled: bool,
    endpoint_role: endpoint_types.EndpointRole,
    endpoint_ctx: ?*anyopaque = null,
    /// Without these (and endpoint_ctx) the peer's address never changes.
    peer_moved_fn: ?PeerMovedFn = null,
    path_validated_fn: ?PathValidatedFn = null,
    generated_token_secret: *const [32]u8 = undefined,
    max_connections: usize = 10000,
    short_header_timing: ?*ShortHeaderTimingStats = null,
    // Server-side 0-RTT anti-replay cache (RFC 8446 S8, RFC 9001 S9.2).
    // Shared across all server connections on this endpoint.
    // Null when anti-replay is disabled or endpoint is a client.
    anti_replay_cache: ?*conn_mod.AntiReplayCache = null,
};
