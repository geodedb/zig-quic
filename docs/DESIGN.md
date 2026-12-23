# Design Overview

This project provides a production-grade QUIC v1/v2 (RFC 9000/9001/9002) library and CLI tools in Zig 0.15.1 using only the Zig standard library plus a vendored Ed25519 implementation.

Key principles:

- std.crypto for AES-128-GCM and ChaCha20-Poly1305; vendored Ed25519 from vendor/ed25519/; TLS 1.3 handshake engine implemented in-repo.
- Strict parsing, constant-time crypto, zeroization of secrets.
- Event loop abstraction over epoll/kqueue/IOCP using std.os.
- Separation of transport, crypto, recovery, and congestion control.
- Deterministic tests/fuzz seeds for reproducibility.

Implementation status: the stack is under active development. Core QUIC transport, recovery, and an expanding TLS 1.3 handshake engine are in place, with authentication, resumption, and additional key-update workflows tracked in `docs/GAP.md` and `docs/NEXT.md`.

## TLS 1.3 Record Layer

- `src/quic/tls/record.zig` encapsulates TLSPlaintext framing (RFC 8446 §5.1), TLSInnerPlaintext packing/unpacking (RFC 8446 §5.4), and AEAD protection helpers for QUIC’s TLS binding.
- `AeadCipher` wraps std.crypto AES-GCM (128/256) and ChaCha20-Poly1305 with suite metadata, nonce derivation (`xorNonce`), and confidentiality/integrity usage counters enforcing RFC 8446 §5.2–§5.5 limits. All keying material and derived nonces are zeroized after use.
- Unit tests in `tests/test_tls_record_layer.zig` cover plaintext framing, AEAD round-trips, tamper-induced authentication failures, limit enforcement, and nonce validation; fuzz harness will follow once handshake CRYPTO buffering is wired up.

## TLS Handshake Context

- `Context.processCrypto` parses ClientHello into an owned `HandshakeState` record covering session_id, cipher suites, supported versions, X25519 key share, QUIC transport parameters, and the ALPN protocol list so downstream logic can inspect offers without aliasing packet buffers. `Context.clientHello()` exposes an immutable view for policy decisions.
- ClientHello PSK offers (identities + binders) are duplicated into owned storage so `ClientHelloView.pre_shared_key` can surface them for future resumption/0-RTT logic while the current implementation continues with the full handshake path.
- `driveServerHandshakeFlight()` intersects the configured ALPN preferences with the cached ClientHello list, emits the ALPN (0x0010) extension when a match exists, and stores the negotiated protocol via `Context.negotiatedAlpn()`. Absent overlap, the server aborts with `HandshakeError.AlpnNegotiationFailed`, enforcing RFC 7301 requirements. Regression coverage in `tests/test_tls_handshake_context.zig` exercises capture, success, and failure cases.
- `ensureLocalTransportParameters()` duplicates the configured QUIC transport-parameter blob so EncryptedExtensions always carries extension 0x0039 per RFC 9001 §8.2, and `tests/test_tls_handshake_context.zig` covers the emitted payload end-to-end.
- Peer Finished handling snapshots the handshake transcript, validates `verify_data` using the installed handshake receive secret, and only then mutates the running transcript hash. Once verification succeeds the context derives application traffic secrets exactly once per role and promotes the handshake to `application_ready`, matching RFC 8446 §4.4.4/§7.1 sequencing. The new regression test builds a synthetic client Finished to validate this transition.
- `Context.metadataView()` and the `on_handshake_metadata` callback surface the negotiated ALPN and encoded local transport parameters immediately after EncryptedExtensions emission, giving the QUIC layer enough information to program short-header state. When the peer Finished verifies, `confirmPeerFinished()` invokes the optional `on_peer_finished` callback before the existing `on_handshake_complete` notification so embedders can gate application data release.
- The QUIC connection now owns copies of the negotiated ALPN plus both local and peer transport parameter payloads. `Connection.setLocalTransportParameters` keeps TLS and connection caches aligned, while `getNegotiatedAlpn`/`getLocalTransportParams`/`getPeerTransportParams` provide a stable view for endpoint logic without peeking into TLS internals. Regression tests in `tests/test_conn_metadata.zig` ensure the cached slices stay valid independent of the original buffers.

## ACK handling and ECN propagation

- Frames:
  - ACK (0x02) supports multiple ranges; ACK_ECN (0x03) additionally carries ECN counters {ECT(0), ECT(1), CE} per RFC 9000 §19.3.2.
- Endpoint → Connection → Recovery:
  - On RX, decoded ACK/ACK_ECN frames are forwarded with ranges and optional ECN counts.
  - Connection.onAckReceivedSpace(space, largest, first_range, ranges, ecn: ?EcnCounts) builds the acked PN list and calls Recovery.onAckReceivedWithEcn(..., ecn).
  - Recovery.onAckReceivedWithEcn updates RTT, detects loss (packet/time threshold), and adjusts congestion window; on CE counter increase, cwnd is reduced similar to a loss event with a floor at 2\*max_datagram_size.
  - Recovery.onAckReceived(...) remains as a compatibility wrapper calling the ECN-aware variant with ecn = null for existing tests.
- Outgoing ACKs:
  - Endpoint emits ACK_ECN when the connection reports non-empty ECN counters for the corresponding PN space via Connection.getAckEcn(space).
  - Connection maintains per-space counters (ECT(0), ECT(1), CE) and exposes onEcnMark(space, ecn_bits) for the endpoint to call on packet reception. Until socket ancillary reception is implemented, counters remain zero and ACKs encode as plain ACK (0x02).

## Runtime Key Update (TLS 1.3 + QUIC binding)

- TX direction:
  - Maintain app_tx_secret and app_tx_keys. Trigger update after thresholds (packets/bytes).
  - Derive next secret via HKDF-Expand-Label("traffic upd"); derive key/iv/hp per QUIC v1/v2.
  - Toggle tx_key_phase bit for short headers; retain previous tx keys until any packet number in new phase is ACKed, then zeroize.
- RX direction:
  - Attempt decrypt with current app_rx_keys. On failure, derive next from app_rx_secret and attempt; on success, promote: move current to rx_prev_keys, set rx_prev_allow to a bounded window, set app_rx_keys/app_rx_secret to next, toggle rx_key_phase.
  - If next fails but rx_prev_keys exist, accept with previous and decrement rx_prev_allow. When allowance reaches zero, zeroize and clear rx_prev_keys.
- Security:
  - All key material is zeroized when retired. No secrets are logged.
  - Promotion occurs only on successful decryption/authentication of a short packet using derived-next keys.

## AEAD usage limits (RFC 9001 §6.6)

- Counters and limits:
  - Each connection counts the 1-RTT packets encrypted with the current send keys (confidentiality usage, restarts with each key update) and the received packets that failed authentication across all keys (integrity failures, never restarts).
  - Defaults follow RFC 9001 guidance (e.g., AES-GCM): confidentiality ~2^23 packets; integrity ~2^52 failures. Config overrides allow lowering these for tests.
- Enforcement:
  - RX: Each Handshake or 1-RTT packet that fails authentication counts toward the integrity limit. At the limit the endpoint sends CONNECTION_CLOSE with AEAD_LIMIT_REACHED (0x0f) and processes no more packets.
  - TX: Each 1-RTT packet sent counts toward the confidentiality limit. In the last 1% before it the endpoint updates its keys. If it may not update yet (RFC 9001 §6.1), the last packet that the limit permits carries CONNECTION_CLOSE with AEAD_LIMIT_REACHED, and the keys are dropped.
  - Peer key updates: a second update that the peer initiates before an acknowledgment was sent under the current keys closes the connection with KEY_UPDATE_ERROR (0x0e, RFC 9001 §6.2).
- Safety:
  - All enforcement and state changes occur without logging secrets, and retired keys are zeroized.

## Address validation & anti-amplification (3x limit)

- Policy:
  - Before a path is validated, a server must not send more than 3x the bytes it has received from that address (RFC 9000 §8.1). Validation is achieved by a Retry/Token, or by PATH_CHALLENGE/PATH_RESPONSE at 1-RTT.
- Implementation:
  - `Connection.canSendUnderAmplification()` and `Connection.overAmplification()` are the only gates used by both the connection and endpoint. They compare using `(tx/3) <= rx` to avoid 64-bit overflow.
  - Counters are updated via saturating helpers `addRxUnvalidated(n)` and `addTxUnvalidated(n)` to avoid wrap. When the address is validated, both counters are reset to 0.
  - Endpoint centralizes path-change transitions in `Endpoint.onPathAddressChanged(...)` and successful validation in `Endpoint.onPathValidated(...)`. These helpers update the peer address, reset counters and flags, refresh the map key for the new peer hash, and trigger/complete PATH validation.
- Notes:
  - The division-based compare has a floor bias of at most 2 bytes relative to the exact `tx > 3*rx` inequality. This bias is acceptable and intentional to prevent overflow when counters approach `u64::MAX`.

## PMTUD and DPLPMTUD

- Probing: Connection can generate MTU probes as exact-size UDP payloads using PING + PADDING. A pending probe records PN and size.
- Validation:
  - ACK-driven: when the probe PN is ACKed in Application space, path_mtu is raised to the probe size.
  - ICMP-driven: Endpoint drains the Linux error queue for IPv4 Frag Needed / IPv6 Packet Too Big. Quoted packets are parsed and spoof-checked (short header DCID must match a known connection) before calling `Connection.onIcmpPacketTooBig(mtu)` to clamp path_mtu.
- State machine: A basic DPLPMTUD state machine (ProbeStart/ProbeSearch) runs via endpoint timers (TimerKind.Pmtud). ACK progression hooks drive searches forward.
- Safety: ICMP processing is optional and guarded; spoof checks prevent off-path PTB from affecting path_mtu. Minimum QUIC datagram size (1200 bytes) is enforced.

## Connection ID Lifecycle & Rotation

Goals: Support migration, stateless reset robustness, and linkability reduction while respecting the peer's `active_connection_id_limit`.

Data structures:

- `local_cids`: fixed-size array of CID slots `{ sequence, cid_bytes, stateless_reset_token, in_use }`.
- `pending_new_cid`: bitset marking which slot indices must be (re)advertised as NEW_CONNECTION_ID.
- Counters: `issued_cids` (number of currently active issued CIDs), `next_cid_sequence` (monotonic sequence allocator), and `retired_prior_to` (inclusive lower bound the peer may retire without further notification).

Issuance:

- `issueNewConnectionId()`: allocate a new slot if under limit; derive CID bytes (random) & stateless reset token via HKDF (Extract(salt=stateless_reset_base, ikm=seq||cid) then Expand-Label "reset token" 16B); mark pending.
- `issueNewConnectionIdRotating()`: if at limit, select oldest non-zero sequence CID, retire it (mark not in_use, decrement `issued_cids`), advance `retired_prior_to` if all lower sequences retired, then issue a fresh CID as above.

Advertisement:

- `writePendingNewConnectionIds()`: iterates pending bitset, writing one NEW_CONNECTION_ID frame per set bit, each including current `retired_prior_to`.
- Piggyback: ACK send path calls the writer before finalizing packet framing so NEW_CONNECTION_ID frames share packets with ACK / ACK_ECN.
- `flushPendingNewConnectionIds()`: forces emission (e.g., for tests) even without other ack-eliciting frames.

Retirement handling:

- On RETIRE_CONNECTION_ID(frame.sequence), we mark the matching local CID retired, decrement `issued_cids` (except sequence 0 if policy differs), and recompute the minimal contiguous retired prefix to advance `retired_prior_to`.
- Advancement only occurs when all sequences below the new threshold are fully retired to maintain RFC 9000 invariants.

Security considerations:

- Stateless reset token derivation uses HKDF with a per-connection base secret (seeded from application traffic secret or randomized). Future: rotate base secret on key updates / timer without invalidating already-issued tokens.
- Rotation heuristics (time / traffic volume) pluggable (not yet implemented); current tests issue explicit rotations only.

Testing:

- Unit tests cover: limit enforcement, pending flush emission, retirement frees slot for reuse, rotation advancing `retired_prior_to` and advertising new CIDs.

Future work:

- Integrate with path migration triggers (issue new CID on validated new path, retire old after stable period).
- HKDF-based token derivation & secret rotation on key update or timer.
- Frame packing optimization (batch multiple NEW_CONNECTION_ID frames while respecting path MTU & congestion window).

## Initial vs Short-Header DCID Selection (peer_initial_scid & original_dcid)

Goals: (1) ensure post‑handshake short‑header packets sent by the client use the server's chosen SCID (so the server's per‑connection demux map matches), and (2) retain the Original Destination Connection ID (ODCID) across Retry so Initial secrets are derived per RFC 9000 §5.2.

Data fields (in `Connection`):

- `original_dcid`: immutable copy of the very first DCID the client used (Initial Destination CID prior to any Retry). If a Retry occurs, subsequent Initial key derivations still use this value.
- `peer_initial_dcid`: peer's first DCID observed (for server use / twin creation logic).
- `peer_initial_scid`: peer's Initial SCID captured from the first validated Initial packet we receive from that peer (client captures server SCID; server may capture client SCID for symmetry / diagnostics).

Transition rules:

1. When the client receives the first server Initial it stores the packet's SCID into `peer_initial_scid` (once only).
2. Short‑header DCID selection: if `peer_initial_scid.len > 0` use it, else emit a zero-length DCID slice so every Initial, Handshake, and short-header packet mirrors the client's zero-length SCID choice. This keeps coalesced datagrams RFC 9000 §12.2 compliant and avoids the TLS alert 0x010a (266) observed by strict peers.
3. Retry: if a server issues a Retry with a new SCID/DCID pair, the client still derives new Initial secrets using the unchanged `original_dcid` (ODCID) while updating its in‑flight DCID for routing, per §5.2. This prevents decryption failure observed when erroneously keying with the post‑Retry DCID.

Testing:

- `test_client_peer_initial_scid.zig` asserts `peer_initial_scid` is set and differs from `our_scid` for a basic handshake scenario. Test‑only C ABI accessors (`__test_export_peer_initial_scid`, `__test_export_our_scid`) are exported under `builtin.is_test` so production builds do not expose them.
- `test_zero_length_scid_coalescing.zig` injects a ClientHello with `scid_len = 0` and verifies the coalesced Handshake response also carries a zero-length DCID.

Security & Robustness:

- The accessor exports are no‑ops in release builds; no additional attack surface introduced.
- Persisting `original_dcid` aligns with Retry validation expectations and avoids key mismatch side effects.

Future work:

- Extend tests to confirm short‑header packet DCIDs on the wire match `peer_initial_scid` once set (requires capture hook or pcap harness).
- Incorporate preferred address / migration path updates to reselect appropriate DCID when paths change (may imply new peer SCIDs).

## Long-Header Length Encoding

- All long-header packet builders (`encodeInitialProtected`, `encodeHandshakeProtected`, `encode0RTTProtected`) now emit the Length field using the minimal varint size permitted by RFC 9000 §17.2. This restores compliance for small handshake flights and prevents peers from discarding packets encoded with oversized varints (notably quic-go clients using zero-length CIDs).
- New regression tests in `tests/test_packet_length_varint.zig` exercise each encoder with single-byte payloads and assert the Length varint consumes exactly one byte, covering Initial, Handshake, and 0-RTT cases.
