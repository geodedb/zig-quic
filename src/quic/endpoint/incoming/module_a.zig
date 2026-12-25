const std = @import("std");
const logger = @import("quic_logger");
const conn_mod = @import("quic_conn");
const packet = @import("packet");
const cfg = @import("config");
const endpoint_types = @import("types");
const key_schedule = @import("vendor_ztls_key_schedule");
const crypto = @import("crypto_quic");
const frame = @import("frame");
const frame_handler = @import("frame_handler");
const handshake_integration = @import("handshake_integration");
const lookup = @import("lookup");
const varint = @import("varint");

fn addDcidCandidate(len: u8, list: []u8, count: *usize, max_len: u8) void {
    if (len > max_len) return;
    var idx: usize = 0;
    while (idx < count.*) : (idx += 1) {
        if (list[idx] == len) return;
    }
    list[count.*] = len;
    count.* += 1;
}

pub const DcidLengthResult = struct {
    /// Successfully decoded packet, or null if all lengths failed
    decoded: ?packet.DecodedShort,
    /// DCID length that succeeded, or 0 if all failed
    dcid_len: u8,
    /// Whether connection appears to be stateless reset
    is_stateless_reset: bool,
};

/// Enumerate DCID lengths to decrypt short header packet (Bug #6 fix).
/// Extracted from endpoint.zig lines 1236-1264 (Phase 4b.5 Session 3).
///
/// RFC 9000 §17.2-17.3: Short headers omit DCID length field.
/// The length must be discovered via matching heuristics or enumeration.
///
/// Strategy:
/// 1. Try the provided `initial_dcid_len` first (cached or connection-matched)
/// 2. Check for stateless reset token if initial decryption fails
/// 3. Systematically enumerate all DCID lengths 0-20 until one succeeds
/// 4. Return successful decode result and discovered length
///
/// This fixes Bug #6 where incorrect DCID length assumptions caused packet drops.
///
/// Parameters:
/// - allocator: Allocator for packet decoding
/// - packet_bytes: Raw short header packet bytes
/// - initial_dcid_len: Initial DCID length to try (from cache or connection match)
/// - app_rx_keys: Application-level RX keys for decryption
/// - largest_pn: Largest packet number seen (for PN reconstruction)
/// - conn: Connection pointer (for stateless reset check only)
///
/// Returns: DcidLengthResult with decoded packet, dcid_len, and stateless reset flag
pub fn enumerateDcidLength(
    allocator: std.mem.Allocator,
    packet_bytes: []const u8,
    initial_dcid_len: usize,
    app_rx_keys: packet.AeadKeys,
    largest_pn: u64,
    conn: ?*conn_mod.Connection,
) DcidLengthResult {
    logger.debugPrint("[ENUM-SHORT] Start enumerateDcidLength initial_len={} bytes_len={} largest_pn={}\n", .{ initial_dcid_len, packet_bytes.len, largest_pn });
    var payload_scratch: [4096]u8 = undefined;

    // Try initial length first
    if (packet.decodeShortProtectedInto(
        packet_bytes,
        initial_dcid_len,
        .{ .key = app_rx_keys.key, .iv = app_rx_keys.iv, .hp = app_rx_keys.hp },
        largest_pn,
        payload_scratch[0..],
    )) |result| {
        const owned_payload = allocator.alloc(u8, result.payload.len) catch return .{
            .decoded = null,
            .dcid_len = 0,
            .is_stateless_reset = false,
        };
        @memcpy(owned_payload, result.payload);
        return .{
            .decoded = .{
                .packet_number = result.packet_number,
                .packet_number_len = result.packet_number_len,
                .payload = owned_payload,
                .key_phase = result.key_phase,
            },
            .dcid_len = @intCast(initial_dcid_len),
            .is_stateless_reset = false,
        };
    } else |_| {
        // Check for stateless reset token to fail fast
        if (conn) |c| {
            if (c.looksLikeStatelessReset(packet_bytes)) {
                return .{
                    .decoded = null,
                    .dcid_len = 0,
                    .is_stateless_reset = true,
                };
            }
        }

        // Bug #6 fix: Enumerate all DCID lengths 0-20 systematically
        var test_len: u8 = 0;
        while (test_len <= 20) : (test_len += 1) {
            if (test_len == initial_dcid_len) {
                // Already tried this length above
                continue;
            }

            if (packet.decodeShortProtectedInto(
                packet_bytes,
                test_len,
                .{ .key = app_rx_keys.key, .iv = app_rx_keys.iv, .hp = app_rx_keys.hp },
                largest_pn,
                payload_scratch[0..],
            )) |result| {
                const owned_payload = allocator.alloc(u8, result.payload.len) catch return .{
                    .decoded = null,
                    .dcid_len = 0,
                    .is_stateless_reset = false,
                };
                @memcpy(owned_payload, result.payload);
                // SUCCESS! Return discovered length
                return .{
                    .decoded = .{
                        .packet_number = result.packet_number,
                        .packet_number_len = result.packet_number_len,
                        .payload = owned_payload,
                        .key_phase = result.key_phase,
                    },
                    .dcid_len = test_len,
                    .is_stateless_reset = false,
                };
            } else |_| {
                // This length didn't work, continue trying
            }
        }

        // All lengths 0-20 failed
        return .{
            .decoded = null,
            .dcid_len = 0,
            .is_stateless_reset = false,
        };
    }
}

// =============================================================================
// Phase 4b.5 Session 5: Initial Packet Header Parsing
// =============================================================================

/// Result of parsing an Initial packet header.
/// Contains the extracted DCID and SCID along with the offset after header parsing.
pub const InitialHeader = struct {
    /// Destination Connection ID bytes
    dcid: []const u8,
    /// Source Connection ID bytes
    scid: []const u8,
    /// Offset in the packet after SCID (points to token length varint)
    offset: usize,
};

/// Parse Initial packet header to extract DCID and SCID.
/// Extracted from endpoint.zig lines 1682-1694 (Phase 4b.5 Session 5).
///
/// RFC 9000 §17.2.2: Initial Packet Format
/// ```
/// Initial Packet {
///   Header Form (1) = 1,
///   Fixed Bit (1) = 1,
///   Long Packet Type (2) = 0,
///   Reserved Bits (2),
///   Packet Number Length (2),
///   Version (32),
///   Destination Connection ID Length (8),
///   Destination Connection ID (0..160),
///   Source Connection ID Length (8),
///   Source Connection ID (0..160),
///   Token Length (i),
///   Token (..),
///   Length (i),
///   Packet Number (8..32),
///   Packet Payload (..),
/// }
/// ```
///
/// Parameters:
/// - bytes: Raw packet bytes (must be at least 6 bytes: 1 header + 4 version + 1 dcid_len)
///
/// Returns:
/// - InitialHeader with DCID, SCID, and offset after SCID
/// - error.InvalidPacket if packet is malformed or too short
///
/// RFC 9000 §17.2.2: "The Destination Connection ID field is preceded by a
/// one-byte length field that encodes the length of the Connection ID."
pub fn parseInitialHeader(bytes: []const u8) !InitialHeader {
    // Offset starts after: 1 byte header + 4 bytes version = 5
    var i: usize = 5;

    // Parse DCID length (1 byte)
    if (i >= bytes.len) return error.InvalidPacket;
    const dcid_len = bytes[i];
    i += 1;

    // RFC 9000 §17.2: CID length MUST NOT exceed 20 bytes (SF-022)
    if (dcid_len > 20) return error.ProtocolViolation;

    // Parse DCID bytes (0-20 bytes per RFC 9000 §17.2)
    if (i + dcid_len > bytes.len) return error.InvalidPacket;
    const dcid = bytes[i .. i + dcid_len];
    i += dcid_len;

    // Parse SCID length (1 byte)
    if (i >= bytes.len) return error.InvalidPacket;
    const scid_len = bytes[i];
    i += 1;

    // RFC 9000 §17.2: CID length MUST NOT exceed 20 bytes (SF-022)
    if (scid_len > 20) return error.ProtocolViolation;

    // Parse SCID bytes (0-20 bytes per RFC 9000 §17.2)
    if (i + scid_len > bytes.len) return error.InvalidPacket;
    const scid = bytes[i .. i + scid_len];
    i += scid_len;

    return InitialHeader{
        .dcid = dcid,
        .scid = scid,
        .offset = i,
    };
}

// =============================================================================
// Phase 4b.5 Session 6: Initial Key Derivation and Packet Decryption
// =============================================================================

/// Result of Initial key derivation.
/// Contains RX and TX keys for role-oriented encryption.
pub const InitialKeys = struct {
    /// RX keys (for decrypting received packets)
    rx_keys: packet.AeadKeys,
    /// TX keys (for encrypting sent packets)
    tx_keys: packet.AeadKeys,
};

/// Derive Initial packet protection keys from the active Initial key epoch DCID.
/// Extracted from endpoint.zig lines 1886-1938 (Phase 4b.5 Session 6).
///
/// RFC 9001 §5.2: Initial keys are derived from the Destination Connection ID in
/// the Initial packet sent by the client. If Retry is used, this changes to the
/// server-selected connection ID carried in the client's post-Retry Initial.
///
/// This function handles role-oriented key derivation:
/// - Server: Derives client keys for RX, server keys for TX
/// - Client: Derives server keys for RX, client keys for TX
///
/// Parameters:
/// - conn: Connection with role and ODCID information
/// - dcid: Current packet DCID (used for post-Retry re-keying on server)
/// - version: QUIC version (v1 or v2)
/// - token_valid: The packet carries a valid token, which validates the
///   client's address once the packet has authenticated
///
/// Returns:
/// - InitialKeys with rx_keys and tx_keys
///
/// RFC 9001 §5.2: "Initial packets use AEAD_AES_128_GCM with keys derived
/// from the Destination Connection ID field."
pub fn deriveInitialKeys(
    conn: *conn_mod.Connection,
    dcid: []const u8,
    version: u32,
    token_valid: bool,
) InitialKeys {
    // RFC 9001 §5.2 keys are bound to the client's Initial key epoch DCID.
    // In non-Retry handshakes this stays the first client Initial DCID even if
    // subsequent packets change destination CID for routing. After a successful
    // Retry token validation, the server re-keys to the post-Retry DCID.
    const derive_dcid = blk: {
        if (conn.role == .Server) {
            if (conn.retry_sent and (conn.address_validated or token_valid)) break :blk dcid;
            if (conn.peer_initial_dcid.len > 0) {
                break :blk conn.peer_initial_dcid.bytes[0..conn.peer_initial_dcid.len];
            }
            break :blk dcid;
        }
        if (conn.peer_initial_dcid.len > 0) {
            break :blk conn.peer_initial_dcid.bytes[0..conn.peer_initial_dcid.len];
        }
        break :blk dcid;
    };

    return initialKeysFor(conn.role == .Server, derive_dcid, version);
}

fn initialKeysFor(is_server: bool, dcid: []const u8, version: u32) InitialKeys {
    const keys = packet.initialAeadKeys(version == packet.QUIC_V2, is_server, dcid);
    return .{
        .rx_keys = .{ .key = keys.rx.key, .iv = keys.rx.iv, .hp = keys.rx.hp },
        .tx_keys = .{ .key = keys.tx.key, .iv = keys.tx.iv, .hp = keys.tx.hp },
    };
}

/// An Initial packet that authenticated before it had a connection, and the
/// keys for that connection.
pub const OpenedInitial = struct {
    keys: InitialKeys,
    packet: DecryptedInitial,

    pub fn deinit(self: OpenedInitial, allocator: std.mem.Allocator) void {
        allocator.free(self.packet.payload);
    }
};

/// Check every frame of an Initial packet before any of them takes effect.
///
/// RFC 9000 §12.4 makes a malformed or forbidden frame a connection error, but
/// Initial keys derive from public values (RFC 9001 §5.2): the packet may not
/// come from the peer at all. So the caller drops the whole packet, as RFC
/// 9000 §17.2.2 permits for frames that do not belong in it.
///
/// `conn` is null for a packet that belongs to no connection yet. Nothing was
/// sent then, so there is nothing that it could acknowledge.
pub fn checkInitialFrames(conn: ?*const conn_mod.Connection, payload: []const u8) !void {
    if (payload.len == 0) return error.NoFrames;
    var offset: usize = 0;
    while (offset < payload.len) {
        const frame_type = payload[offset];
        var fr = try frame.decodeOne(payload[offset..]);
        fr.anchor();
        offset += fr.n;
        switch (fr.f) {
            .padding, .ping, .crypto => {},
            .ack => |ack| try (conn orelse return error.AckOfUnsentPacket).checkAck(.Initial, ack.largest, ack.first_range, ack.ranges),
            // Only the transport's CONNECTION_CLOSE is allowed (§12.5).
            .connection_close => if (frame_type != @intFromEnum(frame.FrameType.CONNECTION_CLOSE)) return error.FrameNotAllowed,
            else => return error.FrameNotAllowed,
        }
    }
}

/// Decrypt an Initial packet that belongs to no connection of this server.
/// One whose frames are malformed or forbidden there is refused as well, so
/// that it does not create a connection.
///
/// The keys depend only on the destination connection ID in its header, with
/// or without a Retry before it (RFC 9001 §5.2). It is the first packet of its
/// packet number space, so its number is expanded as for a new connection.
pub fn openFirstInitial(allocator: std.mem.Allocator, bytes: []const u8, header: InitialHeader, version: u32) !OpenedInitial {
    // Before the keys, which cost more than the rest for a short packet.
    _ = try locateInitialPayload(bytes, header.offset);
    const keys = initialKeysFor(true, header.dcid, version);
    const opened: OpenedInitial = .{ .keys = keys, .packet = try decryptInitialPacket(allocator, bytes, header.offset, keys.rx_keys, 0) };
    errdefer opened.deinit(allocator);
    try checkInitialFrames(null, opened.packet.payload);
    return opened;
}

/// Result of Initial packet decryption.
pub const DecryptedInitial = struct {
    /// Decrypted payload (frames)
    payload: []const u8,
    /// Packet number (reconstructed from truncated PN)
    packet_number: u64,
    /// Packet number length (1-4 bytes)
    pn_len: u3,
};

/// Decrypt Initial packet using Initial keys.
/// Extracted from endpoint.zig lines 1940-2089 (Phase 4b.5 Session 6).
///
/// RFC 9001 §5.4: "Packet protection applies confidentiality protection to the
/// contents of the packet. This includes the packet number and the payload."
///
/// This function:
/// 1. Parses token length and token bytes
/// 2. Parses payload length varint
/// 3. Extracts ciphertext (PN + payload + 16-byte AEAD tag)
/// 4. Removes header protection, which reveals the PN length
/// 5. Decrypts once: a packet that fails costs one attempt
/// 6. Returns decrypted payload and reconstructed packet number
///
/// Parameters:
/// - allocator: Memory allocator for decrypted payload
/// - bytes: Raw Initial packet bytes
/// - header_offset: Offset after SCID (points to token length varint)
/// - keys: Initial AEAD keys for decryption
/// - largest_pn: Largest packet number seen (for PN reconstruction)
///
/// Returns:
/// - DecryptedInitial with payload, packet_number, pn_len
/// - error.DecryptionFailed if the packet does not authenticate
///
/// RFC 9000 §17.2: "The Length field is protected by using the same header
/// protection process as the packet number."
pub fn decryptInitialPacket(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    header_offset: usize,
    keys: packet.AeadKeys,
    largest_pn: u64,
) !DecryptedInitial {
    const at = try locateInitialPayload(bytes, header_offset);
    const ciphertext = bytes[at.pn_start..at.end];

    const payload = try allocator.alloc(u8, ciphertext.len - aead_tag_len);
    defer allocator.free(payload);
    var header_first = bytes[0];
    // The function finds the PN length in the unmasked header.
    var pn_masked = ciphertext[0..4].*;
    const result = crypto.unprotectInitialAutoSample(
        .aes_128_gcm,
        &keys.key,
        &keys.iv,
        &keys.hp,
        &header_first,
        &pn_masked,
        bytes[1..at.pn_start], // Everything before PN
        ciphertext,
        payload,
        largest_pn,
    ) catch return error.DecryptionFailed;
    if (result.payload_len > payload.len) return error.InvalidPacket;

    return DecryptedInitial{
        .payload = try allocator.dupe(u8, payload[0..result.payload_len]),
        .packet_number = result.packet_number,
        .pn_len = result.pn_len,
    };
}

const aead_tag_len = 16;
/// Header protection takes 16 bytes behind a packet number field that it
/// assumes to be 4 bytes long (RFC 9001 §5.4.2).
const min_protected_len = 4 + 16;

/// The protected part of an Initial packet: packet number, payload and tag.
fn locateInitialPayload(bytes: []const u8, header_offset: usize) !struct { pn_start: usize, end: usize } {
    var i = header_offset;
    const token_len = try varint.decode(bytes[i..]);
    i += token_len.n;
    if (token_len.value > bytes.len - i) return error.InvalidPacket;
    i += @intCast(token_len.value);
    const payload_len = try varint.decode(bytes[i..]);
    i += payload_len.n;
    if (payload_len.value > bytes.len - i) return error.InvalidPacket;
    if (payload_len.value < min_protected_len) return error.PacketTooShort;
    return .{ .pn_start = i, .end = i + @as(usize, @intCast(payload_len.value)) };
}
