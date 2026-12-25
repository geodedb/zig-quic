// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Shared QUIC configuration types (no dependencies on api/endpoint to avoid cycles)
//!
//! Unless otherwise noted, field level comments cite the RFC section that
//! motivated the exposed knob so integrators can reconcile behaviour with the
//! transport (RFC 9000), TLS binding (RFC 9001), or recovery (RFC 9002) text.
const std = @import("std");

/// RFC 9000 §14.1 minimum Initial datagram size and RFC 9002 default
/// max_datagram_size. Keep the field default named so packet sizing does not
/// drift from the protocol floor.
pub const MIN_INITIAL_DATAGRAM_SIZE: u16 = 1200;

/// Default receive windows; see QuicConfig.max_data and max_stream_data.
pub const default_max_data: u64 = 256 * 1024 * 1024;
pub const default_max_stream_data: u64 = 16 * 1024 * 1024;

/// Shortest token_secret: the output length of HMAC-SHA256, below which RFC 2104
/// section 3 advises against a key. Whoever guesses the secret can forge tokens.
pub const min_token_secret_len = 32;

/// Configuration for a QUIC endpoint and connections.
///
/// The defaults follow RFC 9000 §7 and §10 for handshake/path timeouts, RFC 9001
/// §4 for TLS, and RFC 9002 §7 for congestion-control specific parameters.
pub const QuicConfig = struct {
    // Wire version selection (RFC 9000 §6: version negotiation)
    version: enum { v1, v2 } = .v1,
    /// Required. Application-Layer Protocol Negotiation identifiers sent in the
    /// TLS ClientHello/ServerHello (RFC 9001 §4.2). At least one ALPN must be
    /// provided; the QUIC handshake will fail without it.
    ///
    /// Examples: `&.{"h3"}` for HTTP/3, `&.{"hq-interop"}` for interop testing.
    alpn: []const []const u8,
    // Congestion control selection (RFC 9002 §3)
    cc: enum { newreno, cubic } = .newreno,
    /// Bytes a peer may have sent on a connection beyond what the application
    /// consumed (RFC 9000 §4.1). Sent as initial_max_data.
    max_data: u64 = default_max_data,
    /// The same for one stream, whatever its type. Sent as the three
    /// initial_max_stream_data_* parameters.
    max_stream_data: u64 = default_max_stream_data,
    // Feature toggles (RFC 9221 §4 for DATAGRAM, RFC 9000 §17.4 for spin bit)
    enable_datagram: bool = false,
    enable_spin_bit: bool = false,
    // RFC 8701: GREASE compliance for transport parameters
    grease: bool = true,
    // RFC 9368 Compatible Version Negotiation toggle
    compatible_vn: bool = false,
    // RFC 9000 §18.2: advertise disable_active_migration and reject peer
    // address changes that violate the advertised local policy.
    disable_active_migration: bool = false,
    // Retry configuration (server) (RFC 9000 §8.1: stateless retry)
    enable_retry: bool = true,
    // MAC secret for Retry tokens (RFC 9000 §8.1.4). Servers behind one address
    // share it to accept each other's tokens. Each of them records only the
    // tokens that it accepted itself, so a token admits one connection per server.
    // The token format changed after v0.1.60. Servers that share a secret must be
    // upgraded together, or a client that reaches a server of the other format
    // during its Retry times out.
    // They must also keep their clocks within 5 s of each other, or a client that
    // is moved during its Retry can be refused with INVALID_TOKEN.
    // A server does not start with less than min_token_secret_len bytes. A client
    // ignores the secret.
    token_secret: ?[]const u8 = null,
    token_expiry_ms: u32 = 60000,
    // Optional pacing (RFC 9002 §6.7 suggests pacing to reduce bursts)
    enable_pacing: bool = false,
    // Congestion-control max_datagram_size per RFC 9002 §7.3.
    max_datagram_size: u16 = MIN_INITIAL_DATAGRAM_SIZE,
    // CANARY: REQ=REQ-QUIC-HC-088; FEATURE="QUIC High-Concurrency Requests"; ASPECT=ConfigurableInitialCwnd; STATUS=IMPL; TEST=test_quic_condition_timedwait_cadence; OWNER=transport; UPDATED=2026-05-27
    // RFC 9002 recommends 10 packets for Internet fairness, but embedded
    // loopback/datacenter deployments with thousands of fresh connections can
    // opt into a larger initial application window to avoid response fan-out
    // stalls. Values below 2 are clamped by Recovery.
    initial_congestion_window_packets: u16 = 10,
    /// Idle timeout that this endpoint advertises and enforces (RFC 9000
    /// §10.1); 0 advertises none. The smaller non-zero value of both peers
    /// applies, but at least three PTOs (30 s at most). A connection without a
    /// packet from the peer for that long closes silently. To keep a quiet
    /// connection, raise this on both sides or set `keep_alive_interval_ms` on
    /// one.
    max_idle_timeout_ms: u32 = 30000,
    /// Send a PING when an established connection was quiet for this long
    /// (RFC 9000 §10.1.2), at most half of the idle timeout. 0 = never. Only
    /// a peer that answers is kept: without an answer no further PING follows
    /// and the idle timeout ends the connection. Resolution: one second.
    keep_alive_interval_ms: u32 = 0,
    /// Close a connection whose handshake is not complete after this time.
    /// 0 = no limit: then only the idle timeout ends a handshake, and each
    /// packet of the peer extends that one. It also ends a server's handshake
    /// whose client sent CONNECTION_CLOSE in an Initial packet: a server ignores
    /// that, because anyone who sees the first packet can forge it.
    ///
    /// The probes of a lost flight go out after about 1, 3, 7 and 15 s, so 30 s
    /// covers four losses in a row, and a busy host. The time does not bound the
    /// memory that unfinished handshakes hold. Caps on their number do:
    /// `max_half_open_connections` for all of them, and for clients whose
    /// address is not validated a lower one, above which a server answers with
    /// a Retry (`max_unvalidated_connections` in endpoint/incoming.zig).
    handshake_timeout_ms: u32 = 30000,
    /// Server: how many connections may be in the handshake at once. Further
    /// Initial packets are dropped, and the client sends them again.
    /// Established connections do not count. 0 = only `max_connections`.
    /// 1024 half-open connections hold some 100 MB with their TLS state.
    max_half_open_connections: usize = 1024,
    // UDP payload limit (RFC 9000 §14.1)
    max_udp_payload: u16 = 1350,
    // Paths of TLS files. The endpoint does NOT read these files; use the
    // inline_* fields below. `cert_path` has one effect: when it is set,
    // Endpoint.init gives the endpoint the server role. QuicTransport loads
    // the files at its own cert_path and key_path into the inline fields.
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    /// The endpoint does not load this file; QuicTransport and
    /// QuicClient.connectEx do. Whoever sets it here also has to load the CAs
    /// into `inline_ca_chain_der` (client) or `inline_client_ca_der` (server),
    /// else the endpoint fails with error.CaPathNotLoaded. A server also needs
    /// `require_client_cert`, else error.CaPathWithoutRequireClientCert.
    ca_path: ?[]const u8 = null,
    /// Controls TLS certificate validation only. When true, self-signed and
    /// expired certificates are accepted. Does NOT affect Retry integrity
    /// verification, connection ID matching, or amplification protection.
    /// For development and testing only — never enable in production.
    /// Refused with error.InsecureTestingNotEnabled unless the build sets
    /// `-Dtls-insecure-testing=true`.
    /// (RFC 9001 §4.4)
    allow_insecure: bool = false,
    // AEAD usage limit overrides (tests/dev). RFC 9001 §6.6 supplies defaults.
    aead_confidentiality_limit_override: ?u64 = null,
    aead_integrity_limit_override: ?u64 = null,
    // Maximum concurrent connections (RFC 9000 §8.1 rate-limiting recommendation).
    // Protects against DoS via unbounded connection creation. 0 = unlimited.
    max_connections: usize = 10000,
    // Server-side dead-connection reap budget, in milliseconds. 0 = DISABLED
    // (default), which preserves legacy behavior for every endpoint that does not
    // opt in. When > 0, the endpoint poll loop reaps any connection that has
    // received no packet for this long (RFC 9000 §10.1/§10.2 idle close, applied
    // RX-only so a peer we keep blindly sending to is still reaped) and closes
    // older same-peer connections when a fresh server handshake completes. This
    // recovers a churned/rescheduled peer (e.g. a k8s pod that moved to a new IP
    // or whose old pod vanished without a CONNECTION_CLOSE) instead of leaving its
    // dead connection in the table forever. Only opt in on endpoints whose peers
    // are never legitimately quiet for the budget (e.g. raft, ~50ms heartbeats).
    // Unlike `max_idle_timeout_ms` it is not advertised, so a quiet peer that is
    // alive cannot know about it, and the peer gets a CONNECTION_CLOSE.
    dead_conn_reap_ms: u64 = 0,
    // CANARY: REQ=REQ-QUIC-HC-063; FEATURE="QUIC High-Concurrency Requests"; ASPECT=DeferredServerAccept; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
    // Server-side accept policy. When true, a newly created server connection
    // is kept in endpoint state but is not returned from accept() until at
    // least one peer-initiated stream has readable data. This lets high-fanout
    // applications avoid spawning handlers for half-ready handshakes while
    // preserving the default accept-on-Initial behavior for existing users.
    defer_accept_until_stream: bool = false,
    // Inline test/server certificate and raw P-256 private key (DER cert, 32-byte scalar) (RFC 9001 §4.4)
    inline_server_cert_der: ?[]const u8 = null,
    inline_server_priv_p256: ?[]const u8 = null,
    // mTLS: Server requests client certificate (RFC 8446 §4.3.2, RFC 9001 initial handshake only)
    require_client_cert: bool = false,
    // mTLS: Client certificate and private key (DER-encoded) for mutual authentication
    inline_client_cert_der: ?[]const u8 = null,
    inline_client_priv_key: ?[]const u8 = null,
    // Client trust anchors: DER-encoded CA certificate chain (RFC 9001 §4.4, RFC 5280 §6.1).
    // When set, the client adds these to its trust store AND completes a leaf-only
    // server chain with them before path validation. The caller has to load them
    // (geode's cluster TLS does); the endpoint does not read `ca_path`. null leaves only the
    // process-wide trust store, which trusts nothing unless the application sets it.
    // An empty list is refused with error.EmptyTrustAnchors.
    // Known limit with tls v0.1.32, here and in inline_client_ca_der: of several
    // CAs with the issuer's name only the first is tried, and the connection is
    // refused if it is the wrong one. During a CA key change, the CA that issued
    // the current certificates must come first; with peers from both CAs, no
    // order works for all of them until tls v0.1.33.
    // Backing memory must outlive every TLS context created from this config.
    inline_ca_chain_der: ?[]const []const u8 = null,
    // mTLS server: DER CA certificates trusted for CLIENT certificates (RFC 8446
    // §4.4.2, RFC 5280 §6.1). Handed to every server connection's TLS context
    // as its trust anchors, so only these CAs are trusted for client
    // certificates and a client chain sent without its CA is completed from
    // them (SONNY-6457). null keeps the process-global trust store; an empty
    // list is refused with error.EmptyTrustAnchors. Backing memory must outlive
    // every TLS context created from this config.
    inline_client_ca_der: ?[]const []const u8 = null,
    // Exempt localhost (127.0.0.1 / ::1) from anti-amplification and address validation.
    // Default true preserves existing behaviour; set false to enforce strict RFC 9000 §8.1
    // amplification limits even on loopback (useful for conformance testing). (#124)
    exempt_localhost: bool = true,
    // RFC 8446 §8 / RFC 9001 §9.2: enable server-side 0-RTT anti-replay cache.
    // When true the server maintains a bounded ticket-hash cache and rejects
    // replayed 0-RTT data. Default true for production safety; set false only
    // for testing or when the application layer handles replay protection.
    zero_rtt_anti_replay: bool = true,

    pub const TrustAnchorError = error{ EmptyTrustAnchors, CaPathNotLoaded, CaPathWithoutRequireClientCert };

    /// Refuse settings with which the process-wide trust store would decide
    /// although the caller named CAs: an empty list, which TLS treats like
    /// none, and a `ca_path` without the list of this role. Like QuicTransport,
    /// refuse a server's `ca_path` if clients would not be authenticated.
    pub fn checkTrustAnchors(self: *const QuicConfig, is_server: bool) TrustAnchorError!void {
        for ([_]?[]const []const u8{ self.inline_ca_chain_der, self.inline_client_ca_der }) |list| {
            if (list) |ders| if (ders.len == 0) return error.EmptyTrustAnchors;
        }
        if (self.ca_path == null) return;
        if (is_server and !self.require_client_cert) return error.CaPathWithoutRequireClientCert;
        const own = if (is_server) self.inline_client_ca_der else self.inline_ca_chain_der;
        if (own == null) return error.CaPathNotLoaded;
    }
};
