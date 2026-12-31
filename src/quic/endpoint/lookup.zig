// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Connection lookup and routing.
//!
//! RFC 9000 §5.1: Connection ID Routing
//! RFC 9000 §5.2: Matching Packets to Connections
//! RFC 9000 §9.3: Response to Address Change (NAT rebinding)

const std = @import("std");
const logger = @import("quic_logger");
const types = @import("types");
const conn_mod = @import("quic_conn");
const posix = std.posix;

// =============================================================================
// Phase 4b.5: Inline Hash Helpers
// =============================================================================

/// Hash arbitrary bytes using Wyhash.
inline fn hashBytes(b: []const u8) u64 {
    var h = std.hash.Wyhash.init(0); // fips-exempt: non-security — Wyhash connection-ID lookup key, not a FIPS algorithm.
    h.update(b);
    return h.final();
}

/// Hash socket address structure.
inline fn hashSockaddr(sa: *const posix.sockaddr.storage, len: u32) u64 {
    const bytes = std.mem.asBytes(sa)[0..@intCast(len)];
    return hashBytes(bytes);
}

// =============================================================================
// Legacy Connection Table (Phase 4a)
// =============================================================================

/// Connection lookup table using composite key (peer + DCID).
/// RFC 9000 §5.1: Servers route packets using address tuple and DCID.
pub const ConnectionTable = struct {
    map: std.AutoHashMap(types.Key, *conn_mod.Connection),

    pub fn init(allocator: std.mem.Allocator) ConnectionTable {
        return .{
            .map = std.AutoHashMap(types.Key, *conn_mod.Connection).init(allocator),
        };
    }

    pub fn deinit(self: *ConnectionTable) void {
        self.map.deinit();
    }

    /// Insert a connection with the given key.
    pub fn insert(self: *ConnectionTable, key: types.Key, conn: *conn_mod.Connection) !void {
        try self.map.put(key, conn);
    }

    /// Lookup a connection by key.
    pub fn lookup(self: *ConnectionTable, key: types.Key) ?*conn_mod.Connection {
        return self.map.get(key);
    }

    /// Remove a connection by key.
    pub fn remove(self: *ConnectionTable, key: types.Key) bool {
        return self.map.remove(key);
    }

    /// Get the number of connections.
    pub fn count(self: *const ConnectionTable) usize {
        return self.map.count();
    }
};

/// Create a lookup key from peer hash and DCID hash.
pub fn makeKey(peer_hash: u64, dcid_hash: u64) types.Key {
    return .{ .peer_hash = peer_hash, .dcid_hash = dcid_hash };
}

// =============================================================================
// Phase 4b.5: Extracted Connection Lookup (Session 3)
// =============================================================================

/// Result of connection lookup for short header packets.
pub const LookupResult = struct {
    /// Found connection, or null if no match
    conn: ?*conn_mod.Connection,
    /// DCID length used for matching (0 if no connection found)
    dcid_len: usize,
    /// True if NAT rebinding was detected (peer hash changed)
    nat_rebinding: bool,
};

/// Callback invoked when NAT rebinding is detected.
/// This allows updating connection table keys and triggering path validation.
pub const OnPathChangedFn = *const fn (
    conn: *conn_mod.Connection,
    new_peer: conn_mod.SockAddr,
    new_peer_hash: u64,
    dcid_len: usize,
) anyerror!void;

/// Default DCID length issued by the server (RFC 9000 §5.1 chooses an 8-byte
/// CID as the canonical compromise between collision resistance and packet
/// overhead). The endpoint's route cache holds only CIDs of this length.
pub const DEFAULT_DCID_LEN: usize = 8;

/// Find the connection that a short-header packet is for (RFC 9000 §5.2).
///
/// `cids` has every connection ID that a connection of the endpoint issued, so
/// the peer's address does not matter: it can change (RFC 9000 §9). Only an
/// empty ID needs it. `conns` has an entry for the address and an empty ID
/// then, and is asked only if some connection chose an empty one.
///
/// The time this takes does not depend on the number of connections. Anyone
/// can send a packet with an unknown ID, and nothing has authenticated it yet.
///
/// - packet_bytes: the packet; its DCID starts at byte 1
/// - path_changed_fn: told when the packet comes from another address than the
///   connection's; the result says so too
///
/// Caller holds Endpoint.mu.
pub fn findConnectionByDcid(
    cids: *conn_mod.LocalCidIndex,
    conns: *const std.AutoHashMap(types.Key, *conn_mod.Connection),
    peer: conn_mod.SockAddr,
    packet_bytes: []const u8,
    path_changed_fn: ?OnPathChangedFn,
) LookupResult {
    const none = LookupResult{ .conn = null, .dcid_len = 0, .nat_rebinding = false };
    if (packet_bytes.len == 0) return none;
    const match = cids.find(packet_bytes[1..]) orelse {
        if (cids.empty.load(.acquire) == 0) return none;
        const key = makeKey(hashSockaddr(&peer.storage, peer.len), hashBytes(""));
        return .{ .conn = conns.get(key), .dcid_len = 0, .nat_rebinding = false };
    };
    const moved = !conn_mod.SockAddr.eq(&match.conn.peer, &peer);
    if (moved) if (path_changed_fn) |callback| {
        callback(match.conn, peer, hashSockaddr(&peer.storage, peer.len), match.len) catch |err| {
            logger.warn("NAT rebinding callback failed: {s}", .{@errorName(err)});
        };
    };
    return .{ .conn = match.conn, .dcid_len = match.len, .nat_rebinding = moved };
}
