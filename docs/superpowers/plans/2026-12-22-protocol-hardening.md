# Protocol Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Close the verified security and correctness findings of the 2026-12-22 review in the QUIC and HTTP/3 code.

**Architecture:** Each task fixes one root cause at the layer that owns it: ACK validation in the ACK handler, admission after packet authentication, one accounting point for sends. Each task adds tests to the default test graph.

**Tech stack:** Zig 0.16.0, `zig build`, TLS dependency `zig/tls` v0.1.31.

## Global Constraints

- Zig 0.16.0. No new dependency. Do not change the `tls` pin.
- Write the failing test first, run it, and record the failing output. Then fix it and record the passing output.
- New tests are wired in `build.zig` with `addTst`, have their own named step, and join the default graph with `if (filter == null) test_step.dependOn(...)`. Copy the `test-peer-auth` block.
- A test drives production code. It must not reimplement the logic it checks. Prefer real endpoints over loopback; `tests/test_peer_authentication.zig` shows how.
- `Connection.mu` is not recursive. Code that holds it calls the `Locked` variants. Keep the order documented at `src/quic/endpoint.zig:124` and `:2062`.
- Close codes follow RFC 9000 section 20.1: FLOW_CONTROL_ERROR 0x03, STREAM_LIMIT_ERROR 0x04, STREAM_STATE_ERROR 0x05, FINAL_SIZE_ERROR 0x06, FRAME_ENCODING_ERROR 0x07, TRANSPORT_PARAMETER_ERROR 0x08, PROTOCOL_VIOLATION 0x0a, KEY_UPDATE_ERROR 0x0e, AEAD_LIMIT_REACHED 0x0f.
- No swallowed errors. New limits are named constants with a comment that gives the reason.
- Functions stay under 50 lines where the surrounding code allows it. Do not refactor unrelated code.
- `zig fmt --check build.zig src tests` is clean, and `zig build test` exits 0. Judge by exit code and the Build Summary: `failed command:` lines are noise from tests that provoke errors.
- Pass `--cache-dir /home/benji/.cache/quic-audit/cache-main` to every `zig build`. Do not write large files to `/tmp` or `/run/user`.
- Commit locally with a conventional message that ends with `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`. Never push, tag, or contact an external service.
- Do not run benchmarks. The paired performance gate runs once after the plan, on a quiet host.

---

### Task 1: Validate ACK frames

**Files:** Modify `src/quic/connection/methods_b.zig` (`onAckReceivedSpace` ~1305, `ackedIntervals` ~151) and its callers in `src/quic/endpoint/`. Create `tests/test_ack_validation.zig`.

**Produces:** `onAckReceivedSpace` returns `error.AckOfUnsentPacket` or `error.MalformedAckRanges`.

- [ ] Test, in all three packet number spaces: `largest == next packet number` is refused and closes with PROTOCOL_VIOLATION; `largest == next - 1` is accepted.
- [ ] Test: `first_range > largest`, or a gap that underflows, closes with FRAME_ENCODING_ERROR.
- [ ] Test: a refused ACK causes no retransmission, no RTT sample, no change to `largest_acked`, and no completed key update.
- [ ] Validate at the top of `onAckReceivedSpace`, before any state changes. Map each error to its close code in every caller.
- [ ] Commit `fix(recovery): reject acknowledgements of packets never sent`.

### Task 2: Base connection credit on consumed bytes

**Files:** Modify `src/quic/endpoint/frame_handler.zig` (`handleDataBlocked` ~484), `src/quic/connection/methods_b.zig` (~988), `src/quic/connection/methods_a.zig` (~1013), `src/quic/conn.zig`. Create `tests/test_connection_flow_control.zig`.

**Produces:** `Connection.conn_consumed_total: u64`.

- [ ] Test: fill the window without reading, send DATA_BLOCKED. The limit does not change, and one more byte closes with FLOW_CONTROL_ERROR.
- [ ] Test: reading grants credit. Data discarded by RESET_STREAM, STOP_SENDING or stream abort is credited exactly once.
- [ ] Test: retransmitted and overlapping STREAM data is counted once, by the increase in the highest received offset (RFC 9000 section 4.1).
- [ ] Use `conn_consumed_total + window` everywhere MAX_DATA is raised. DATA_BLOCKED resends the current limit only. Apply the same rule to STREAM_DATA_BLOCKED if it raises limits without consumption.
- [ ] Commit `fix(flow-control): grant connection credit only for consumed data`.

### Task 3: Bound state created by control frames

**Files:** Modify `src/quic/connection/methods_b.zig` (~1130-1188), `src/quic/connection/ctrl_retx.zig`, `src/quic/frame/connection_mgmt.zig` (~89), `src/quic/conn.zig` (~1910), `src/quic/endpoint/frame_handler.zig` (~528), `src/quic/endpoint/incoming/module_b2.zig` (~83). Create `tests/test_control_frame_limits.zig`.

- [ ] Test: STOP_SENDING for a locally initiated stream that was never opened closes with STREAM_STATE_ERROR. For a receive-only stream it closes with STREAM_STATE_ERROR. For a peer stream above the limit it closes with STREAM_LIMIT_ERROR.
- [ ] Test: repeated STOP_SENDING on a valid stream sends one RESET_STREAM.
- [ ] Test: `ctrl_retx` has a named cap. Reaching it closes the connection instead of dropping tracked frames.
- [ ] Test: NEW_CONNECTION_ID with length 0 or 21 is refused with FRAME_ENCODING_ERROR; 1 and 20 are accepted. `reset_tokens` never exceeds the connection ID limit. A known sequence number with a different ID or token closes with PROTOCOL_VIOLATION.
- [ ] Test: 100 PATH_CHALLENGE frames in one packet produce one PATH_RESPONSE, for the last one. Frames after one that closed the connection are not processed.
- [ ] Commit `fix(frames): bound the state a peer can create with control frames`.

### Task 4: Validate received stream IDs and bound the accept queue

**Files:** Modify `src/quic/connection/methods_a.zig` (~878, ~987), `src/quic/connection/methods_c.zig` (~223, ~290), `src/quic/connection/stream_retire.zig`. Create `tests/test_stream_admission.zig`.

- [ ] Test: STREAM, RESET_STREAM and STREAM_DATA_BLOCKED for a locally initiated stream that was never opened close with STREAM_STATE_ERROR and create no receive state. The same frames for a send-only stream do too. A late frame for a retired stream is ignored.
- [ ] Test: one data byte followed by 50,000 empty or duplicate frames leaves one accept-queue entry. New data after the entry is popped queues the stream again.
- [ ] Test: the queue stays bounded by the number of live streams when the application never accepts, as the HTTP/3 server does.
- [ ] Test with `std.testing.FailingAllocator`: a failed allocation while a stream is created or data is inserted closes with INTERNAL_ERROR. It does not panic, and the packet is not acknowledged as delivered.
- [ ] Commit `fix(streams): validate received stream ids and queue each stream once`.

### Task 5: Discard duplicate packets

**Files:** Modify `PnWindow` in `src/quic/conn.zig` (~300), `src/quic/endpoint/incoming/module_c.zig` (~392-448), `src/quic/endpoint/incoming/module_b.zig` (~237), `src/quic/endpoint/incoming.zig` (~811). Create `tests/test_duplicate_packets.zig`.

**Produces:** `PnWindow.track(pn) enum { new, duplicate, too_old }`.

- [ ] Test: the same protected DATAGRAM packet delivered twice reaches the application once, and credits the anti-amplification budget once.
- [ ] Test: packets 5, 3, 4 are all processed. A number below the window is dropped.
- [ ] Test all three spaces. A dropped duplicate of an ack-eliciting packet still causes an ACK, so a lost ACK does not stall the peer.
- [ ] Replace the 256-step rebuild loop in `track` with a shift, and test it against a simple reference model with random input.
- [ ] Drop `duplicate` and `too_old` after decryption and before credit, migration or frame processing.
- [ ] Commit `fix(packets): discard duplicate packet numbers`.

### Task 6: Enforce frame rules by role and packet type

**Files:** Create `src/quic/frame/admission.zig` and `tests/test_frame_admission.zig`. Modify the three frame loops in `src/quic/endpoint/incoming*`, `src/quic/endpoint/frame_handler.zig` (~235, ~330, ~592), `src/quic/transport_params.zig`.

**Produces:** `pub fn isAllowed(frame_type: u64, space: Space, receiver: Role) bool`, following RFC 9000 section 12.4, table 3.

- [ ] Table-driven test of every frame type, by packet type and role. A forbidden frame closes with PROTOCOL_VIOLATION. An Initial packet with a forbidden frame is dropped without closing, because Initial packets can be forged.
- [ ] Test: a server refuses HANDSHAKE_DONE and NEW_TOKEN.
- [ ] Test: a server refuses server-only transport parameters. Both roles refuse a duplicate parameter, a missing `initial_source_connection_id`, and a malformed `preferred_address`, with TRANSPORT_PARAMETER_ERROR.
- [ ] Test: a received DATAGRAM is not sent back with the default configuration. Remove the echo from the library. If a test, interop or benchmark program needs an echo, implement it there.
- [ ] Commit `fix(frames): enforce frame and transport parameter rules by role`.

### Task 7: Hold the connection lock in frame handlers

**Files:** Modify `src/quic/endpoint/frame_handler.zig`, `src/quic/api.zig` (~315, ~355-376), and the related methods. Create `tests/test_handler_locking.zig`.

- [ ] List every handler that touches state shared with the application (`stream_txs`, `streams_rx`, `writable_streams`, `dgram_inbox`, limits, tokens, path state). Put the list in the report.
- [ ] Test: two pollers and one application writer run against a peer that sends MAX_STREAM_DATA for many streams, under `-fsanitize-thread` where the host supports it. State in the report whether the sanitizer ran.
- [ ] Take `Connection.mu` in each listed handler and in `popDatagram`, `popWritableStream` and `pollReady`. No send callback or application callback may re-enter a method that takes the lock.
- [ ] Commit `fix(concurrency): hold the connection lock in frame handlers`.

### Task 8: Admit connections only after the Initial authenticates

**Files:** Modify `src/quic/endpoint/incoming.zig` (~381-600, ~655, ~790), `src/quic/endpoint.zig` (~2764-2983), `src/quic/endpoint/server.zig`. Create `tests/test_connection_admission.zig`.

- [ ] Test: an Initial that does not decrypt leaves `conns.count()` and `accepted` unchanged. So does one whose destination connection ID is shorter than 8 bytes.
- [ ] Test: 100 coalesced Initials with distinct destination connection IDs create at most one connection. Coalesced packets whose destination connection ID differs from the first one are ignored.
- [ ] Test: 100 coalesced Initials with no token, or with an unknown version, cause at most one Retry or Version Negotiation packet. A datagram under 1200 bytes causes none, wherever the Initial sits in it.
- [ ] Test: the client stores the server's source connection ID only after the packet authenticates. A forged Initial followed by a real one still completes the handshake.
- [ ] Derive the Initial keys from the header and decrypt before `createServerConnection`.
- [ ] Commit `fix(endpoint): authenticate an Initial before creating a connection`.

### Task 9: Expire half-open and idle connections

**Files:** Modify `src/quic/config.zig`, `src/quic/endpoint/lifecycle.zig` (~141), `src/quic/endpoint.zig` (~1718), `src/quic/transport.zig`. Use or delete `src/quic/connection/idle.zig`. Create `tests/test_connection_expiry.zig`.

- [ ] Test: a client that stops after its first Initial is closed and freed at the handshake deadline.
- [ ] Test: the idle timeout is the smaller non-zero value of both peers, and at least three PTOs (RFC 9000 section 10.1). Both roles enforce it. Activity in any packet number space restarts it.
- [ ] Test: a separate cap on half-open connections leaves established connections alone.
- [ ] Test: no timer or application pointer refers to a freed connection. State in the report who owns a connection that expires before the application accepts it.
- [ ] Defaults: 10 s handshake deadline. The idle timeout is the advertised `max_idle_timeout`; 0 keeps it disabled.
- [ ] Commit `fix(endpoint): expire half-open and idle connections`.

### Task 10: Lock and pin the fallback receive path

**Files:** Modify `src/quic/endpoint.zig` (~2162, ~2499, ~2582-2750, ~2845-2852, ~2928-2975), `src/quic/endpoint/incoming.zig` (~286-350). Create `tests/test_fallback_receive_path.zig`.

- [ ] Test: two pollers receive coalesced long and short header datagrams while another thread connects and destroys connections. No crash, and a sanitizer run where supported.
- [ ] Test: a Retry that arrives after an authenticated server packet changes nothing. So does one whose source connection ID equals the original destination connection ID.
- [ ] Test: an allocation failure while handling Retry leaves a valid TLS context. Build the new context before freeing the old one.
- [ ] Test: Version Negotiation is ignored once any server packet was processed.
- [ ] Route the short-header tail through `processShortHeaderDatagramConcurrent`. For Retry and Version Negotiation: look up under `Endpoint.mu`, take the receive reference, release the mutex, take `endpoint_rx_serial_mu`, then change state. Lock `handleIcmpPtb` too if it is reachable.
- [ ] Commit `fix(endpoint): lock the fallback receive path`.

### Task 11: Migrate only on an authenticated packet

**Files:** Modify `src/quic/endpoint.zig` (~1660-1675, ~2987-3014), `src/quic/endpoint/incoming/module_c.zig`, `src/quic/connection/methods_a.zig` (~1117, ~1190), `src/quic/endpoint/frame_handler.zig` (~579). Create `tests/test_authenticated_migration.zig`.

- [ ] Test: a forged short-header packet from a new address leaves the peer address, validation state and `conns.count()` unchanged, and sends nothing.
- [ ] Test: an authenticated non-probing packet with the highest packet number migrates. A reordered or duplicate one does not.
- [ ] Test: 1000 source ports leave the entry count bounded. Superseded map keys are removed.
- [ ] Test: PATH_RESPONSE counts only when its data matches a challenge outstanding for that path. Compare in constant time.
- [ ] Commit `fix(path): migrate only after a packet authenticates`.

### Task 12: Account for every send before address validation

**Files:** Modify `src/quic/endpoint/handshake_integration.zig` (~88), `src/quic/endpoint/pto.zig` (~49), `src/quic/endpoint/incoming.zig` (~1073), `src/quic/endpoint/incoming/module_b.zig`, `src/quic/connection/methods_a.zig` (~298). Create `tests/test_amplification_limit.zig`.

- [ ] Test with `exempt_localhost = false`, Retry off, an 8 KB certificate chain and a silent client: total bytes sent never exceed three times the bytes received, including retransmissions and probes.
- [ ] Test: the handshake completes once the client answers and credit arrives. A blocked flight is resumed, not lost.
- [ ] Check `sent + length <= 3 * received` before each send, in one function that all sends for one connection use. Stateless replies are not affected.
- [ ] Expose `enable_retry` in the transport configuration. Keep its current default and document it.
- [ ] Commit `fix(endpoint): apply the amplification limit to every send`.

### Task 13: Correct key update rules and AEAD limits

**Files:** Modify `src/quic/connection/methods_c.zig` (~56-71), `src/quic/connection/methods_b.zig` (~2225-2315), `src/quic/endpoint/incoming/module_c.zig` (~363). Create `tests/test_key_update_rules.zig`.

**Consumes:** Task 1. A forged ACK must not confirm an update.

- [ ] Test: with a small confidentiality limit, sending continues through at least three rotations. The packet count restarts for each key.
- [ ] Test: overriding one AEAD limit leaves the other at its default.
- [ ] Test: reaching the integrity limit closes with AEAD_LIMIT_REACHED. That count covers all keys and does not restart (RFC 9001 section 6.6).
- [ ] Test: a second peer update before the first is confirmed closes with KEY_UPDATE_ERROR. A confirmed one succeeds. Packets reordered across an update still decrypt.
- [ ] Commit `fix(crypto): rotate keys at the limit and gate peer key updates`.

### Task 14: Honour configured credentials

**Files:** Modify `src/quic/transport.zig` (~177, ~359-375, ~1019), `src/quic/config.zig`, `build.zig` (~210), `docs/TRANSPORT_LAYER.md` (~296). Create `tests/test_transport_credentials.zig`.

- [ ] Test: `listen` with `ca_path` and `require_client_cert` accepts a client from that CA, and refuses one from another CA or with no certificate.
- [ ] Test: `connectEx` verifies the server against its CA argument, presents its client certificate, and creates a client endpoint.
- [ ] Test: an unreadable or invalid file is an error from `listen` or `connectEx`. So is `ca_path` on a server without `require_client_cert`.
- [ ] Replace the constant `tls-insecure-testing = true` with a build option that defaults to false. Enable it only for tests and benchmarks that need it. `allow_insecure = true` without the option is a clear error, not a silent change in behaviour. If the `tls` build does not permit this, report BLOCKED with the evidence.
- [ ] Wipe private key buffers before they are freed.
- [ ] Commit `fix(transport): load and enforce configured credentials`.

### Task 15: Correct HTTP/3 decoding and bounds

**Files:** Modify `src/h3/server.zig` (~75-197, ~436-714), `src/h3/client.zig` (~157-221), `cmd/qns-endpoint.zig` (~951). Create `src/h3/huffman.zig` and `tests/test_h3_robustness.zig`.

- [ ] Test the Huffman table against RFC 7541 Appendix B: 257 entries, the RFC 7541 Appendix C vectors, and a round trip of every byte. Invalid padding, EOS inside a string, and truncated input return errors. Random input never panics.
- [ ] Test: `h3Get` stops at a configurable limit with an error (default 64 MiB). A stream that ends early is an error, not a success.
- [ ] Test: the server answers 404 for a missing file and 500 for a read error. It serves a file over 4 MiB in full.
- [ ] Test: a long request path does not end the server. Peer data in logs is escaped.
- [ ] Commit `fix(h3): correct Huffman decoding and bound responses`.

### Task 16: Bind and type address tokens

**Files:** Modify `src/quic/token.zig`, `src/quic/endpoint/incoming.zig` (~453, ~672), `src/quic/endpoint/server.zig` (~384). Extend the existing token tests.

- [ ] Test: a Retry token is refused for another port, another destination connection ID, after its lifetime, and on second use. A NEW_TOKEN token is never accepted as a Retry token, or the reverse.
- [ ] Test: a server sends NEW_TOKEN after the handshake when that is enabled, and a client that presents the token skips Retry. If this has no configuration option, remove `new_token_pending` instead and record NEWGAP-08 as not implemented.
- [ ] Bound the used-token cache. Delete the unused helper at `token.zig:179-191`.
- [ ] Commit `fix(token): bind retry tokens and reject replay`.

### Task 17: Bound buffers and report failed sends

**Files:** Modify `src/quic/connection/stream.zig` (~272), `src/quic/recovery/recovery.zig` (~221), `src/quic/connection/methods_b.zig` (~537, ~1506, ~2000), `src/quic/connection/methods_c.zig` (~548), `src/quic/transport.zig` (~473-557), `src/quic/endpoint/client.zig` (~316). Create `tests/test_resource_bounds.zig`.

- [ ] Test: 16,383 gapped two-byte segments hold no more than a fixed multiple of the stream window in allocated capacity.
- [ ] Test: packets that are never acknowledged stop at the congestion window for windows above 4096 packets.
- [ ] Test: a DATAGRAM too large for the packet or for the peer's `max_datagram_frame_size` returns an error. A long CONNECTION_CLOSE reason is shortened and stays well formed.
- [ ] Test with failing allocators: accepting a connection, scheduling a PTO and keeping the ClientHello copy each report the failure, leak nothing, and leave a consistent state. A failed `issueNewConnectionId` does not use up the counter. RETIRE_CONNECTION_ID for a sequence never issued closes with PROTOCOL_VIOLATION.
- [ ] Commit `fix(resources): bound buffers and report failed sends`.

---

## After the tasks

1. Review the whole branch.
2. Run the paired performance gate on a quiet host, and record the result in `docs/PERFORMANCE_TRACKING.md`.
3. The test graph, ECN validation, connection lookup cost, documentation and performance findings get their own plans, after the audit's gap phase reports.
