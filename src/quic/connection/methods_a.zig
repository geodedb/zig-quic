const std = @import("std");
const compat = @import("compat");
const tls13 = @import("quic_tls13");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const recovery = @import("quic_recovery");
const ks = @import("quic_tls");
const logger = @import("quic_logger");
const handshake_order = @import("../endpoint/handshake_order.zig");
const crypto_buffer = @import("crypto_buffer.zig");

pub fn bind(comptime Connection: type) type {
    return struct {
        const linux = std.os.linux;

        // Maximum number of distinct out-of-order STREAM segments buffered per
        // stream before further out-of-order data is rejected with
        // FLOW_CONTROL_ERROR (RFC 9000 §4.2 receive-buffer bounding, QC-01).
        // Contiguous data is coalesced into one segment (StreamRx.insert,
        // SONNY-6649), so this bounds the gaps in the received data, not the
        // STREAM frames: a peer has to leave 16384 holes to reach it, while
        // per-segment overhead under a flood of tiny gapped segments stays
        // bounded. For all streams of a connection together see
        // segment_limit.zig.
        const max_ooo_segments: usize = 16384;

        // Maximum number of received DATAGRAM frames buffered for the application
        // before the oldest is dropped (RFC 9221 datagrams are not flow-controlled,
        // QC-07).
        const max_datagram_inbox: usize = 1024;

        fn openAppendFd(path_str: []const u8) !linux.fd_t {
            // Path must be null-terminated for the syscall; copy to a stack buffer.
            var path_buf: [4096]u8 = undefined;
            if (path_str.len >= path_buf.len) return error.NameTooLong;
            @memcpy(path_buf[0..path_str.len], path_str);
            path_buf[path_str.len] = 0;
            const path_z: [*:0]const u8 = @ptrCast(path_buf[0..path_str.len :0]);
            // QC-14: 0o600 — this fd backs the TLS keylog, which contains traffic
            // secrets. It must not be world-readable. (The keylog is already
            // compiled out of release builds and opt-in via SSLKEYLOGFILE.)
            const fd_rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o600);
            if (linux.errno(fd_rc) != .SUCCESS) return error.FileOpenFailed;
            return @intCast(fd_rc);
        }

        fn currentClientRandom(self: *const Connection) ?[32]u8 {
            const tls_ctx = self.tls_context orelse return null;
            // Client side stores its own freshly-generated random in
            // `tls_ctx.client_random` (set in CH-build path). Server side
            // does not populate that field — it stores the parsed peer
            // random inside the parsed-CH state slot, accessed via
            // `clientHello()`. Try both so keylog works in either role.
            if (tls_ctx.client_random) |r| return r;
            if (tls_ctx.clientHello()) |ch| return ch.random;
            return null;
        }

        fn appendKeyLogLine(
            self: *Connection,
            label: []const u8,
            client_random: *const [32]u8,
            secret: *const ks.Secret,
        ) bool {
            // SF-024: Compile out the entire keylog path in release builds.
            // Only Debug and test builds may export key material.
            if (comptime @import("builtin").mode != .Debug and !@import("builtin").is_test) return false;

            const keylog_path = if (std.c.getenv("SSLKEYLOGFILE")) |v| std.mem.span(v) else return false;
            if (keylog_path.len == 0) return false;

            const fd = openAppendFd(keylog_path) catch |err| {
                logger.debugPrint("keylog: open failed ({s}): {}\n", .{ keylog_path, err });
                return false;
            };
            defer _ = linux.close(fd);

            var line: std.ArrayList(u8) = .empty;
            defer line.deinit(self.allocator.*);
            line.print(self.allocator.*, "{s} ", .{label}) catch return false;
            for (client_random) |b| {
                line.print(self.allocator.*, "{X:0>2}", .{b}) catch return false;
            }
            line.append(self.allocator.*, ' ') catch return false;
            for (secret.slice()) |b| {
                line.print(self.allocator.*, "{X:0>2}", .{b}) catch return false;
            }
            line.append(self.allocator.*, '\n') catch return false;

            const write_rc = linux.write(fd, line.items.ptr, line.items.len);
            if (linux.errno(write_rc) != .SUCCESS) {
                logger.debugPrint("keylog: write failed ({s})\n", .{label});
                return false;
            }
            return true;
        }

        fn emitTrafficSecretUpdate(self: *Connection, label_prefix: []const u8, epoch: *u32, secret: *const ks.Secret) void {
            if (!self.keylog_app_logged) return;
            const client_random = currentClientRandom(self) orelse return;
            const next_epoch = epoch.* + 1;

            var label_buf: [64]u8 = undefined;
            const label = std.fmt.bufPrint(&label_buf, "{s}_{d}", .{ label_prefix, next_epoch }) catch return;
            if (appendKeyLogLine(self, label, &client_random, secret)) {
                epoch.* = next_epoch;
            }
        }

        pub fn maybeEmitHandshakeKeyLog(
            self: *Connection,
            client_secret: *const ks.Secret,
            server_secret: *const ks.Secret,
        ) void {
            if (self.keylog_handshake_logged) return;
            const client_random = currentClientRandom(self) orelse return;
            const wrote_client = appendKeyLogLine(self, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", &client_random, client_secret);
            const wrote_server = appendKeyLogLine(self, "SERVER_HANDSHAKE_TRAFFIC_SECRET", &client_random, server_secret);
            if (wrote_client and wrote_server) {
                self.keylog_handshake_logged = true;
            }
        }

        pub fn maybeEmitApplicationKeyLog(
            self: *Connection,
            client_secret: *const ks.Secret,
            server_secret: *const ks.Secret,
        ) void {
            if (self.keylog_app_logged) return;
            const client_random = currentClientRandom(self) orelse return;
            const wrote_client = appendKeyLogLine(self, "CLIENT_TRAFFIC_SECRET_0", &client_random, client_secret);
            const wrote_server = appendKeyLogLine(self, "SERVER_TRAFFIC_SECRET_0", &client_random, server_secret);
            if (wrote_client and wrote_server) {
                self.keylog_client_traffic_epoch = 0;
                self.keylog_server_traffic_epoch = 0;
                self.keylog_app_logged = true;
            }
        }

        pub fn maybeEmitTxKeyUpdateLog(self: *Connection, secret: *const ks.Secret) void {
            if (self.role == .Client) {
                emitTrafficSecretUpdate(self, "CLIENT_TRAFFIC_SECRET", &self.keylog_client_traffic_epoch, secret);
            } else {
                emitTrafficSecretUpdate(self, "SERVER_TRAFFIC_SECRET", &self.keylog_server_traffic_epoch, secret);
            }
        }

        pub fn maybeEmitRxKeyUpdateLog(self: *Connection, secret: *const ks.Secret) void {
            if (self.role == .Client) {
                emitTrafficSecretUpdate(self, "SERVER_TRAFFIC_SECRET", &self.keylog_server_traffic_epoch, secret);
            } else {
                emitTrafficSecretUpdate(self, "CLIENT_TRAFFIC_SECRET", &self.keylog_client_traffic_epoch, secret);
            }
        }

        pub fn storeNegotiatedAlpn(self: *Connection, alpn: []const u8) !void {
            if (self.negotiated_alpn) |existing| {
                if (std.mem.eql(u8, existing, alpn)) return;
                self.allocator.free(existing);
            }
            const copy = try self.allocator.dupe(u8, alpn);
            self.negotiated_alpn = copy;
        }

        pub fn storePeerTransportParams(self: *Connection, encoded: []const u8) !void {
            if (self.peer_transport_params_raw) |existing| {
                if (std.mem.eql(u8, existing, encoded)) return;
                self.allocator.free(existing);
            }
            const copy = try self.allocator.dupe(u8, encoded);
            self.peer_transport_params_raw = copy;
        }

        pub fn storeLocalTransportParams(self: *Connection, encoded: []const u8) !void {
            if (self.local_transport_params_raw) |existing| {
                if (std.mem.eql(u8, existing, encoded)) return;
                self.allocator.free(existing);
            }
            const copy = try self.allocator.dupe(u8, encoded);
            self.local_transport_params_raw = copy;
        }

        /// Cache negotiated ALPN for outer layers (tests/interop helpers may call directly).
        pub fn cacheNegotiatedAlpn(self: *Connection, alpn: []const u8) !void {
            try storeNegotiatedAlpn(self, alpn);
        }

        /// Cache peer transport parameters (encoded form) for reuse outside TLS.
        pub fn cachePeerTransportParams(self: *Connection, encoded: []const u8) !void {
            try storePeerTransportParams(self, encoded);
        }

        /// Set locally advertised transport parameters on TLS and cache them for QUIC wiring.
        pub fn setLocalTransportParameters(self: *Connection, encoded: []const u8) !void {
            if (self.tls_context) |tls_ctx| {
                try tls_ctx.setTransportParameters(encoded);
            }
            try storeLocalTransportParams(self, encoded);
        }

        /// Returns true once the TLS stack has verified the peer's Finished and 1-RTT TX keys are ready.
        pub fn hasConfirmedAppTxKeys(self: *const Connection) bool {
            return @atomicLoad(bool, &self.peer_finished_verified, .acquire) and self.app_tx_keys != null;
        }

        /// Send the server HANDSHAKE_DONE control packet.
        ///
        /// This mutates handshake completion state only after packet protection and
        /// datagram transmission succeed, so injected encode/send failures remain
        /// observable to callers and do not make the connection believe the frame was sent.
        ///
        /// Takes Connection.mu: it runs on the receive path, in the step that
        /// completes the handshake, while the application may already be
        /// writing on the connection, and every 1-RTT packet number (and so
        /// AEAD nonce) is allocated under the mutex (RFC 9000 §12.3,
        /// RFC 9001 §5.3; SONNY-6654).
        pub fn sendHandshakeDoneControl(self: *Connection) !void {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.lockForEndpoint();
            defer self.mu.unlock(io);
            self.advertiseInitialFlowControl();
            _ = try self.ensureLocalConnectionIdSupply();

            var frames_list: std.ArrayList(u8) = .empty;
            defer frames_list.deinit(self.allocator.*);
            const w = compat.arrayListWriter(&frames_list, self.allocator.*);
            _ = try (frame.Frame{ .handshake_done = {} }).write(w);
            // Do not send MAX_STREAM_DATA for stream 0 unconditionally.
            _ = try (frame.Frame{ .max_data = .{ .max = self.local_max_data } }).write(w);
            _ = try (frame.Frame{ .max_streams_bidi = .{ .max = self.local_max_streams_bidi } }).write(w);
            // Writing the frames clears their pending bits. The retry must
            // send them again if this packet does not go out.
            const pending_new_cid = self.pending_new_cid;
            errdefer self.pending_new_cid = pending_new_cid;
            _ = try self.writePendingNewConnectionIds(w, 4);
            const max_streams = self.local_max_streams_bidi;

            logger.debugPrint("Server: Sending control frames ({} bytes):", .{frames_list.items.len});
            for (frames_list.items) |b| logger.debugPrint(" 0x{X:0>2}", .{b});
            logger.debugPrint("\n", .{});

            const tx = self.app_tx_keys orelse return error.NoApplicationKeys;
            const packet_storage = try self.packet_pool.checkout();
            defer self.packet_pool.release(packet_storage);
            const sent_pn = self.pn_app_tx;
            const pkt_len = try packet.encodeShortProtectedInto(
                packet_storage,
                self.shortHeaderDcid(),
                self.pn_app_tx,
                self.appPacketNumberLen(self.pn_app_tx),
                frames_list.items,
                .{ .key = tx.key, .iv = tx.iv, .hp = tx.hp },
                self.tx_key_phase,
            );
            const pkt = packet_storage[0..pkt_len];
            const sent = self.send(pkt) catch |err| {
                logger.warn("HANDSHAKE_DONE send failed: {s}", .{@errorName(err)});
                return classifiedSendError(err);
            };
            if (sent != pkt.len) return error.ShortWrite;
            // MAX_DATA, MAX_STREAMS and NEW_CONNECTION_ID are resent if this
            // packet is lost (RFC 9000 §13.3; SONNY-6655), HANDSHAKE_DONE
            // through handshake_done_pn.
            self.noteControlPacket(sent_pn, frames_list.items);
            self.onShortHeaderPacketSent(pkt.len, true);
            self.handshake_done_pn = sent_pn;
            self.last_sent_max_streams_bidi = @max(self.last_sent_max_streams_bidi, max_streams);

            self.initial_keys_dropped = true;
            self.initial_rx_keys = null;
            self.initial_tx_keys = null;
            self.discardSpaceRecovery(.Initial);
            self.handshake_done_sent = true;
        }

        const DirectSendFn = *const fn (peer: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize;
        const ContextSendFn = *const fn (ctx: ?*anyopaque, peer: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize;
        const Route = union(enum) {
            /// The endpoint's paced sender.
            paced,
            direct: DirectSendFn,
            context: struct { ctx: ?*anyopaque, send_fn: ContextSendFn },
        };

        /// Send one datagram through the endpoint's paced sender. Without a
        /// sender (tests) it only counts the bytes. Congestion control is
        /// enforced by the callers and the recovery module, not here.
        /// error.WouldBlock: the anti-amplification limit or the socket.
        pub fn send(self: *Connection, data: []const u8) !usize {
            return transmit(self, .paced, self.peer, data) catch |err| switch (err) {
                error.AmplificationLimited => error.WouldBlock,
                else => err,
            };
        }

        /// Send one datagram at once through `send_fn`, for the paths that
        /// answer a received packet.
        pub fn sendDirect(self: *Connection, send_fn: DirectSendFn, peer: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize {
            return transmit(self, .{ .direct = send_fn }, peer, data);
        }

        /// As `sendDirect`, for a `send_fn` that takes a context.
        pub fn sendThrough(self: *Connection, ctx: ?*anyopaque, send_fn: ContextSendFn, peer: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize {
            return transmit(self, .{ .context = .{ .ctx = ctx, .send_fn = send_fn } }, peer, data);
        }

        /// The one place where a connection hands over a datagram. Until the
        /// peer's address is validated, the bytes sent stay within three times
        /// the bytes received, this datagram included (RFC 9000 §8.1). A
        /// client has no limit: its address counts as validated from the start.
        fn transmit(self: *Connection, route: Route, peer: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize {
            if (!self.withinAmplification(data.len)) {
                self.amplification_blocked.store(true, .release);
                return error.AmplificationLimited;
            }
            const sent = switch (route) {
                .direct => |f| try f(peer, data),
                .context => |r| try r.send_fn(r.ctx, peer, data),
                .paced => if (self.sender_fn) |f|
                    (if (self.sender_ctx) |ctx| try f(ctx, self, data) else data.len)
                else
                    data.len,
            };
            self.addTxUnvalidated(sent);
            return sent;
        }

        fn quicVarintLen(value: usize) usize {
            if (value < 64) return 1;
            if (value < 16384) return 2;
            if (value < 1073741824) return 4;
            return 8;
        }

        fn initialProtectedLen(dcid_len: usize, scid_len: usize, token_len: usize, pn_len: usize, plaintext_len: usize) usize {
            const token_len_len = quicVarintLen(token_len);
            const length_value = pn_len + plaintext_len + 16;
            return 1 + 4 + 1 + dcid_len + 1 + scid_len + token_len_len + token_len + quicVarintLen(length_value) + pn_len + plaintext_len + 16;
        }

        /// Send CRYPTO data in Initial packets, each in its own datagram.
        /// After an error, crypto_tx_off_initial tells how much was sent.
        pub fn sendInitialCrypto(self: *Connection, crypto_data: []const u8) !void {
            var chunks = std.mem.window(u8, crypto_data, self.maxCryptoChunk(.Initial), self.maxCryptoChunk(.Initial));
            while (chunks.next()) |chunk| try sendInitialCryptoPacket(self, chunk);
        }

        fn sendInitialCryptoPacket(self: *Connection, crypto_data: []const u8) !void {
            const tx = self.initial_tx_keys orelse return error.NoKeys;

            // #163: stack buffer replaces per-call ArrayList assembly.
            var frame_buf: [2048]u8 = undefined;
            var fbs = @import("compat").fixedBufWriter(&frame_buf);
            const w = fbs.writer();
            const crypto_frame = frame.Frame{ .crypto = .{
                .offset = self.crypto_tx_off_initial,
                .data = crypto_data,
            } };
            _ = crypto_frame.write(w) catch return;

            // RFC 9000 §14.1: client Initial datagrams MUST be at least 1200 bytes.
            // RFC 9000 §8.1.2: client must echo Retry token on subsequent Initial packets.
            const token = if (self.role == .Client) self.initial_token.items else &[_]u8{};

            if (self.role == .Client) {
                const pn_len: usize = 2;
                const encoded_len = initialProtectedLen(
                    self.peer_initial_dcid.len,
                    self.our_scid.len,
                    token.len,
                    pn_len,
                    fbs.getWritten().len,
                );
                if (encoded_len < 1200) {
                    w.writeByteNTimes(@intFromEnum(frame.FrameType.PADDING), 1200 - encoded_len) catch return;
                }
            }

            // Encode Initial packet once with final padding already present.
            const out = packet.encodeInitialProtected(
                self.allocator.*,
                self.version,
                self.peer_initial_dcid.bytes[0..self.peer_initial_dcid.len],
                self.our_scid.bytes[0..self.our_scid.len],
                token,
                @as(u32, @truncate(self.pn_initial_tx)),
                2, // pn_len
                fbs.getWritten(),
                tx,
            ) catch return;

            defer self.allocator.free(out);
            // CANARY: REQ=REQ-QUIC-HC-081; FEATURE="QUIC High-Concurrency Requests"; ASPECT=HandshakeSendAccounting; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-27
            const sent = self.send(out) catch |err| {
                logger.warn("sendInitialCrypto send failed: {s}", .{@errorName(err)});
                return error.SendFailed;
            };
            if (sent != out.len) {
                logger.warn("sendInitialCrypto short send: sent={} expected={}", .{ sent, out.len });
                return error.ShortWrite;
            }

            // Update state
            self.noteCryptoSent(.Initial, self.pn_initial_tx, self.crypto_tx_off_initial, crypto_data.len);
            self.crypto_tx_off_initial += crypto_data.len;
            self.onPacketSent(.Initial, self.pn_initial_tx, out.len, true);
            self.pn_initial_tx +%= 1;

            logger.debugPrint("[sendInitialCrypto] Sent {} bytes of CRYPTO in Initial packet\n", .{crypto_data.len});
        }

        /// Send CRYPTO data in Handshake packets, each in its own datagram.
        /// After an error, crypto_tx_off_handshake tells how much was sent.
        pub fn sendHandshakeCrypto(self: *Connection, crypto_data: []const u8) !void {
            var chunks = std.mem.window(u8, crypto_data, self.maxCryptoChunk(.Handshake), self.maxCryptoChunk(.Handshake));
            while (chunks.next()) |chunk| try sendHandshakeCryptoPacket(self, chunk);
        }

        fn sendHandshakeCryptoPacket(self: *Connection, crypto_data: []const u8) !void {
            const tx = self.hs_tx_keys orelse return error.NoKeys;

            // #163: stack buffer replaces per-call ArrayList assembly.
            var frame_buf: [2048]u8 = undefined;
            var fbs = @import("compat").fixedBufWriter(&frame_buf);
            const w = fbs.writer();
            const crypto_frame = frame.Frame{ .crypto = .{
                .offset = self.crypto_tx_off_handshake,
                .data = crypto_data,
            } };
            _ = try crypto_frame.write(w);

            // Reserve the retransmission copy before submitting the packet.
            // A rejected write must leave the previous flight intact.
            const next_offset = try std.math.add(u64, self.crypto_tx_off_handshake, crypto_data.len);
            const previous = self.crypto_retx_handshake orelse &.{};
            if (previous.len != 0 and
                try std.math.add(u64, self.crypto_retx_handshake_off, previous.len) != self.crypto_tx_off_handshake)
                return error.InvalidHandshakeRecoveryOffset;
            const length = try std.math.add(usize, previous.len, crypto_data.len);
            const retained = try self.allocator.alloc(u8, length);
            errdefer self.allocator.free(retained);
            @memcpy(retained[0..previous.len], previous);
            @memcpy(retained[previous.len..], crypto_data);
            const offset = if (previous.len > 0) self.crypto_retx_handshake_off else self.crypto_tx_off_handshake;

            const out = try packet.encodeHandshakeProtected(
                self.allocator.*,
                self.version,
                self.peer_initial_scid.bytes[0..self.peer_initial_scid.len],
                self.our_scid.bytes[0..self.our_scid.len],
                @as(u32, @truncate(self.pn_handshake_tx)),
                2, // pn_len
                fbs.getWritten(),
                tx,
            );

            defer self.allocator.free(out);
            const sent = self.send(out) catch |err| {
                logger.warn("sendHandshakeCrypto send failed: {s}", .{@errorName(err)});
                return classifiedSendError(err);
            };
            if (sent != out.len) {
                logger.warn("sendHandshakeCrypto short send: sent={} expected={}", .{ sent, out.len });
                return error.ShortWrite;
            }

            if (self.crypto_retx_handshake) |old| self.allocator.free(old);
            self.crypto_retx_handshake = retained;
            self.crypto_retx_handshake_off = offset;
            self.noteCryptoSent(.Handshake, self.pn_handshake_tx, self.crypto_tx_off_handshake, crypto_data.len);
            self.crypto_tx_off_handshake = next_offset;
            self.handshake_packet_sent = true;
            self.onPacketSent(.Handshake, self.pn_handshake_tx, out.len, true);
            self.pn_handshake_tx +%= 1;

            logger.debugPrint("[sendHandshakeCrypto] Sent {} bytes of CRYPTO in Handshake packet\n", .{crypto_data.len});
        }

        /// Retry client TLS output without feeding already-consumed peer bytes
        /// back into TLS. Endpoint receive serialization must be held by caller.
        pub fn flushClientHandshakeCrypto(self: *Connection) !void {
            self.tls_context_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.tls_context_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            try flushClientHandshakeCryptoLocked(self);
        }

        /// On any failure the Finished stays in pending_hs_messages. After a
        /// lasting socket error the timer tries again. Otherwise
        /// pending_hs_send stays set, and the endpoint poll loop tries again or
        /// closes the connection.
        fn flushClientHandshakeCryptoLocked(self: *Connection) !void {
            if (self.role != .Client) return error.NotClient;
            const outgoing = self.pending_hs_messages orelse {
                self.pending_hs_send.store(false, .release);
                return;
            };
            self.pending_hs_send.store(true, .release);
            const tls_ctx = self.tls_context orelse return error.NoTlsContext;
            const before = self.crypto_tx_off_handshake;
            self.sendHandshakeCrypto(outgoing[self.pending_hs_sent..]) catch |err| {
                // The next attempt begins with the datagram that failed.
                self.pending_hs_sent += @intCast(self.crypto_tx_off_handshake - before);
                switch (sendRetry(err)) {
                    .next_poll => return,
                    .timer => {
                        self.pending_hs_send.store(false, .release);
                        return deferHandshakeSend(self);
                    },
                    .never => return err,
                }
            };
            self.allocator.free(outgoing);
            self.pending_hs_messages = null;
            self.pending_hs_send.store(false, .release);
            noteHandshakeSent(self);
            try tls_ctx.markLocalFinished();
            self.maybeDeriveAppKeysAfterFlush();
        }

        pub const SendRetry = enum { next_poll, timer, never };

        /// When to send the same handshake message again.
        pub fn sendRetry(err: anyerror) SendRetry {
            return switch (err) {
                // The socket or an allocator is short of buffers, which soon
                // passes. PoolExhausted: other sends hold every packet buffer.
                error.WouldBlock, error.SystemResources, error.OutOfMemory, error.PoolExhausted => .next_poll,
                // The socket refuses the datagram and may do so for long.
                error.SendFailed, error.ShortWrite => .timer,
                // The message or the connection state is at fault, so that the
                // connection cannot complete its handshake. MessageTooBig: no
                // datagram of the handshake is larger than 1200 bytes, and QUIC
                // cannot use a path that does not carry those (RFC 9000 §14).
                // Path MTU probes do not come here.
                else => .never,
            };
        }

        /// The error of a transport as `sendRetry` knows it.
        pub fn classifiedSendError(err: anyerror) anyerror {
            return if (sendRetry(err) == .next_poll or err == error.MessageTooBig) err else error.SendFailed;
        }

        /// The longest wait for the timer, so that a handshake goes on soon
        /// after a long outage.
        const max_handshake_send_delay_ms: u64 = 4 * std.time.ms_per_s;

        /// A lasting socket error held back handshake output: try again when a
        /// timer expires, after twice as long each time like a probe (RFC 9002
        /// §6.2.1), up to a limit. A failed send uses no credit of the
        /// anti-amplification limit, so that nothing else would bound the
        /// attempts. Caller holds endpoint_rx_serial_mu.
        pub fn deferHandshakeSend(self: *Connection) void {
            self.hs_send_deferred.store(true, .release);
            self.markPtoDirty();
        }

        /// The output went out, or no longer waits for the socket.
        pub fn noteHandshakeSent(self: *Connection) void {
            self.hs_send_deferred.store(false, .release);
            self.hs_send_timeouts.store(0, .release);
        }

        /// Caller holds Connection.mu.
        pub fn armHandshakeSendTimer(self: *Connection, ep: anytype) void {
            if (self.hs_send_timer_armed or !self.hs_send_deferred.load(.acquire)) return;
            const delay_ns = self.rec.rtt.computePtoNsWithBackoff(self.hs_send_timeouts.load(.acquire), self.rec.timer_granularity_ns);
            const delay_ms = std.math.clamp(delay_ns / std.time.ns_per_ms, 1, max_handshake_send_delay_ms);
            _ = ep.scheduleConnPto(self, .HandshakeSend, @intCast(delay_ms)) catch return self.markPtoDirty();
            self.hs_send_timer_armed = true;
        }

        /// Whether the output still waits, so that it has to be sent now.
        /// Caller holds Connection.mu.
        pub fn handshakeSendTimerExpired(self: *Connection) bool {
            self.hs_send_timer_armed = false;
            if (self.closed or !self.hs_send_deferred.swap(false, .acq_rel)) return false;
            self.hs_send_timeouts.store(self.hs_send_timeouts.load(.acquire) +| 1, .release);
            return true;
        }

        /// Server: send HANDSHAKE_DONE when the handshake is complete. The
        /// peer is authenticated by then, so a failure here is ours alone: the
        /// endpoint poll loop or the timer tries again.
        fn sendHandshakeDoneOrDefer(self: *Connection) void {
            if (self.role != .Server or self.handshake_done_sent or !self.hasConfirmedAppTxKeys()) return;
            self.sendHandshakeDoneControl() catch |err| {
                logger.warn("HANDSHAKE_DONE deferred: {s}", .{@errorName(err)});
                if (sendRetry(err) == .timer) return deferHandshakeSend(self);
                self.pending_hs_send.store(true, .release);
            };
        }

        /// Server: discard the Handshake keys once HANDSHAKE_DONE is sent
        /// (RFC 9001 §4.9.2).
        pub fn dropHandshakeKeysAfterDone(self: *Connection) void {
            if (self.role != .Server or !self.handshake_done_sent) return;
            if (self.hs_rx_keys == null and self.hs_tx_keys == null and
                self.crypto_retx_handshake == null and !self.pto_handshake_active) return;
            self.hs_rx_keys = null;
            self.hs_tx_keys = null;
            self.discardSpaceRecovery(.Handshake);
            if (self.crypto_retx_handshake) |buf| {
                self.allocator.free(buf);
                self.crypto_retx_handshake = null;
            }
            self.crypto_retx_handshake_off = 0;
            self.pto_handshake_active = false;
            self.pto_handshake_id = 0;
            self.pto_handshake_count = 0;
        }

        /// Apply the peer's transport parameters once. After an error nothing
        /// is applied, and a later call tries again.
        pub fn acceptPeerTransportParameters(self: *Connection, encoded: []const u8) !void {
            if (self.transport_params_applied) return;
            try self.applyPeerTransportParameters(encoded);
            storePeerTransportParams(self, encoded) catch |err| {
                // getPeerTransportParams falls back to the copy TLS holds.
                logger.warn("peer transport parameters not cached: {s}", .{@errorName(err)});
            };
        }

        /// Keep a copy of the peer's leaf certificate. TLS replaces and frees
        /// its own chain on its own schedule. Call it only once the peer has
        /// proven the certificate.
        pub fn storePeerLeafCertificate(self: *Connection, der: []const u8) !void {
            const copy = try self.allocator.dupe(u8, der);
            if (self.peer_leaf_cert) |old| self.allocator.free(old);
            self.peer_leaf_cert = copy;
        }

        /// CRYPTO streams that feed TLS. 1-RTT CRYPTO is checked and dropped
        /// (see receiveAppCrypto).
        pub const CryptoSpace = enum { Initial, Handshake };

        fn cryptoRxOffset(self: *Connection, space: CryptoSpace) *u64 {
            return switch (space) {
                .Initial => &self.crypto_rx_off_initial,
                .Handshake => &self.crypto_rx_off_handshake,
            };
        }

        /// Give TLS the next bytes of a CRYPTO stream once the message order
        /// allows them, and advance the receive offset as soon as TLS has
        /// accepted them. Later work may fail; the bytes must never reach TLS
        /// a second time. Caller holds tls_context_mu.
        fn feedTls(self: *Connection, tls_ctx: *tls13.Context, space: CryptoSpace, hs: []const u8) !void {
            const guard = switch (space) {
                .Initial => &self.crypto_order.initial,
                .Handshake => &self.crypto_order.handshake,
            };
            var checked = guard.*;
            try checked.feed(.{
                .client_cert_requested = tls_ctx.config.request_client_cert,
                .hello_retry_sent = tls_ctx.hrr_sent,
            }, hs);
            tls_ctx.processCrypto(switch (space) {
                .Initial => .Initial,
                .Handshake => .Handshake,
            }, hs) catch |err| {
                // Every TLS error is final. The refusals above are not.
                self.handshake_failed = true;
                return err;
            };
            guard.* = checked;
            cryptoRxOffset(self, space).* += hs.len;
        }

        /// Process received, contiguous CRYPTO bytes: feed them to TLS and
        /// derive keys when secrets become available. The packet number space
        /// that carried the bytes is their encryption level (RFC 9001 §4.1.3).
        ///
        /// An error means that these bytes were refused; handshake_failed
        /// tells whether the handshake can still continue. Failures to send
        /// our own messages are not returned: the endpoint poll loop deals
        /// with them, see pending_hs_send and deferHandshakeSend.
        pub fn pushCrypto(self: *Connection, space: CryptoSpace, hs: []const u8) !void {
            const tls_ctx = self.tls_context orelse {
                // No TLS Context (test scenarios): consume the bytes.
                cryptoRxOffset(self, space).* += hs.len;
                return;
            };
            const level: tls13.EncryptionLevel = switch (space) {
                .Initial => .Initial,
                .Handshake => .Handshake,
            };

            logger.debugPrint("pushCrypto: role={s}, level={s}, hs_len={}\n", .{
                if (self.role == .Server) "Server" else "Client",
                @tagName(level),
                hs.len,
            });
            if (self.role == .Client and level == .Handshake) {
                const head_len: usize = if (hs.len < 16) hs.len else 16;
                logger.debugPrint("[TLS-HS-CLIENT] Handshake bytes head ({}): {any}\n", .{ head_len, hs[0..head_len] });
                if (hs.len > 96) {
                    const mid_start: usize = 80;
                    const mid_end: usize = if (hs.len < 112) hs.len else 112;
                    logger.debugPrint("[TLS-HS-CLIENT] Handshake bytes mid ({}..{}): {any}\n", .{ mid_start, mid_end, hs[mid_start..mid_end] });
                }
                var h = std.hash.Wyhash.init(0); // fips-exempt: non-security — Wyhash debug-log fingerprint, not a FIPS algorithm.
                h.update(hs);
                const hash = h.final();
                const tail_len: usize = if (hs.len < 16) hs.len else 16;
                logger.debugPrint("[TLS-HS-CLIENT] Handshake hash=0x{X:0>16}, tail ({}): {any}\n", .{
                    hash,
                    tail_len,
                    hs[hs.len - tail_len ..],
                });
            }

            // NOTE: Caller must set current connection context via handshake_integration.setCurrentConnection()
            // before calling this function for TLS Context callbacks to work properly

            self.tls_context_mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.tls_context_mu.unlock(std.Io.Threaded.global_single_threaded.io());

            // Process CRYPTO data through TLS Context
            feedTls(self, tls_ctx, space, hs) catch |err| {
                logger.debugPrint("pushCrypto: failed with error: {}\n", .{err});
                logger.debugPrint("  role={s}, level={s}, hs_len={}\n", .{
                    if (self.role == .Server) "Server" else "Client",
                    @tagName(level),
                    hs.len,
                });
                return err;
            };

            if (self.key_install_error) |err| {
                self.handshake_failed = true;
                return err;
            }

            // Phase 24 FIX: Poll for client's Finished message after processing server's Finished
            // The server has separate code in handshake_integration.zig that sends its messages.
            // But the client needs to poll and send its Finished after verifying server's Finished.
            // Only poll at Handshake level when we're a CLIENT and just processed Handshake CRYPTO.
            if (self.role == .Client and level == .Handshake) {
                if (self.pending_hs_messages == null) {
                    if (self.pollTlsCrypto(self.allocator.*, .Handshake)) |outgoing_crypto| {
                        if (outgoing_crypto.len == 0) {
                            self.allocator.free(outgoing_crypto);
                        } else {
                            // pollCrypto transfers ownership. Keep the Finished
                            // until submission succeeds, including WouldBlock.
                            self.pending_hs_messages = outgoing_crypto;
                            self.pending_hs_sent = 0;
                        }
                    } else |err| {
                        // Unimplemented means no outgoing data.
                        if (err != error.Unimplemented) {
                            logger.debugPrint("[pushCrypto] Error polling Handshake CRYPTO: {}\n", .{err});
                        }
                    }
                }
                // A temporary send failure must not roll back the receive
                // offset: TLS has already consumed these peer CRYPTO bytes.
                flushClientHandshakeCryptoLocked(self) catch |err| {
                    logger.warn("client Finished deferred: {s}", .{@errorName(err)});
                };
            }

            // Check for and install Handshake keys if now available
            if (self.hs_client == null or self.hs_server == null) {
                const client_slot = tls_ctx.secrets.slot(.Handshake, .send);
                const server_slot = tls_ctx.secrets.slot(.Handshake, .recv);

                if (client_slot.valid and server_slot.valid) {
                    logger.debugPrint("{s}: Handshake secrets available, installing keys\n", .{if (self.role == .Server) "Server" else "Client"});
                    self.hs_client = client_slot.value;
                    self.hs_server = server_slot.value;
                    self.deriveHandshakeKeys(self.version_v2);
                }
            }

            // Install 1-RTT keys when both Finished messages exchanged and CRYPTO outbox flushed
            logger.debugPrint("[pushCrypto] Checking if should derive Application keys: app_tx_keys={any}, conn={*}\n", .{ self.app_tx_keys != null, self });
            if (self.app_tx_keys == null) {
                const flags = tls_ctx.flags;
                // NOTE: Use Connection's peer_finished_verified (set by callback), not TLS Context's flag
                logger.debugPrint("[pushCrypto] Flags: conn={*}, conn.peer_finished_verified={}, flags.local_finished_sent={}\n", .{ self, self.peer_finished_verified, flags.local_finished_sent });
                if (self.peer_finished_verified and flags.local_finished_sent) {
                    // Check if Context has pending CRYPTO data to send
                    // Context manages outgoing CRYPTO via callbacks, so we check if secrets are ready
                    const send_slot = tls_ctx.secrets.slot(.Application, .send);
                    const recv_slot = tls_ctx.secrets.slot(.Application, .recv);

                    if (send_slot.valid and recv_slot.valid) {
                        // Phase 24 FIX: Slots are role-relative (.send/.recv depend on role)
                        // CLIENT: send=client secret, recv=server secret
                        // SERVER: send=server secret, recv=client secret
                        // But deriveAppKeys expects (client_secret, server_secret) regardless of role
                        const client_secret = if (self.role == .Client) send_slot.value else recv_slot.value;
                        const server_secret = if (self.role == .Client) recv_slot.value else send_slot.value;

                        logger.debugPrint("{s}: Deriving application secrets (both Finished exchanged)\n", .{if (self.role == .Server) "Server" else "Client"});
                        self.deriveAppKeys(client_secret, server_secret, self.version_v2);
                    }
                } else if (self.peer_finished_verified and !flags.local_finished_sent) {
                    logger.debugPrint("{s}: Deferring 1-RTT key derivation until our Finished is sent\n", .{if (self.role == .Server) "Server" else "Client"});
                }
            }

            // Before HANDSHAKE_DONE: the peer's limits must hold for 1-RTT.
            if (tls_ctx.peer_quic_transport_parameters) |peer_tp_bytes| {
                self.acceptPeerTransportParameters(peer_tp_bytes) catch |err| {
                    if (err != error.OutOfMemory) {
                        self.handshake_failed = true;
                        return err;
                    }
                    // Ours to retry, at the latest before the peer's Finished
                    // is accepted (onPeerFinished).
                    logger.warn("peer transport parameters deferred: {s}", .{@errorName(err)});
                };
            }

            sendHandshakeDoneOrDefer(self);

            // Store negotiated ALPN (ALPN validation removed - was incorrectly revoking peer_finished_verified)
            // Note: Applications should validate ALPN after handshake completion if needed
            // Once the handshake is complete, other threads may read the value. If there
            // was no memory for the copy until then, getNegotiatedAlpn uses the one of TLS.
            if (!self.peer_finished_verified) if (tls_ctx.negotiatedAlpn()) |a| {
                storeNegotiatedAlpn(self, a) catch |err| {
                    logger.err("storeNegotiatedAlpn failed (OOM): {s}", .{@errorName(err)});
                };
                // REMOVED: ALPN mismatch should not revoke peer_finished_verified flag
                // The peer's Finished message was cryptographically verified by TLS
                // If ALPN validation is needed, it should be done at application level
                // and result in connection closure, not silent handshake stall
            };
        }

        /// Feed buffered CRYPTO data that has become contiguous.
        /// NOTE: Caller must set current connection context via
        /// handshake_integration.setCurrentConnection() (Phase 21.2).
        fn drainCrypto(self: *Connection, allocator: *std.mem.Allocator, space: CryptoSpace) !void {
            const buffer = switch (space) {
                .Initial => &self.crypto_buffer_initial,
                .Handshake => &self.crypto_buffer_handshake,
            };
            while (buffer.getContiguous(cryptoRxOffset(self, space).*)) |fragments| {
                for (fragments) |frag| {
                    if (frag.data.len > 0) try self.pushCrypto(space, frag.data);
                }
                buffer.removeProcessed(fragments.len, allocator.*);
            }
        }

        /// Process one CRYPTO frame. Returns whether it is ack-eliciting;
        /// duplicates are, so that the peer stops retransmitting them and a
        /// lost flight is sent again.
        fn receiveCrypto(
            self: *Connection,
            allocator: *std.mem.Allocator,
            space: CryptoSpace,
            offset: u64,
            data: []const u8,
        ) !bool {
            // Over a limit the packet is dropped without an ACK. RFC 9000 §7.5
            // asks for CRYPTO_BUFFER_EXCEEDED, but anyone who saw the first
            // Initial can forge this packet and would end the connection.
            const limits: crypto_buffer.Limits = if (space == .Initial and self.role == .Server) crypto_buffer.client_initial_limits else .{};
            if (space == .Initial and self.role == .Server and offset +| data.len > limits.bytes) return error.BufferFull;
            const expected = cryptoRxOffset(self, space).*;
            if (offset > expected) {
                const buffer = switch (space) {
                    .Initial => &self.crypto_buffer_initial,
                    .Handshake => &self.crypto_buffer_handshake,
                };
                buffer.addWithin(limits, offset, data, allocator.*) catch |err| return switch (err) {
                    // Our failure, unlike an OutOfMemory from TLS: the peer
                    // sends the data again if it is not acknowledged.
                    error.OutOfMemory => error.CryptoNotStored,
                    else => err,
                };
                return data.len > 0;
            }
            const consumed = expected - offset;
            if (consumed >= data.len) return data.len > 0;
            try self.pushCrypto(space, data[@intCast(consumed)..]);

            drainCrypto(self, allocator, space) catch |err| {
                if (space == .Handshake or self.handshake_failed) return err;
                // Anyone who saw the first Initial can forge fragments. This
                // frame itself was good: drop only what was buffered.
                logger.debugPrint("Buffered Initial CRYPTO refused: {}\n", .{err});
                self.crypto_buffer_initial.clear(allocator.*);
                self.last_handshake_error = err;
            };
            return true;
        }

        pub fn handleInitialCrypto(self: *Connection, allocator: *std.mem.Allocator, offset: u64, data: []const u8) !bool {
            return receiveCrypto(self, allocator, .Initial, offset, data);
        }

        pub fn handleHandshakeCrypto(self: *Connection, allocator: *std.mem.Allocator, offset: u64, data: []const u8) !bool {
            return receiveCrypto(self, allocator, .Handshake, offset, data);
        }

        /// Check a CRYPTO frame from a 1-RTT packet. Only NewSessionTicket is
        /// allowed there, and only from a server; TLS KeyUpdate and
        /// post-handshake authentication are not (RFC 9001 §4.4, §6). This
        /// stack does not resume sessions, so accepted bytes are dropped.
        pub fn receiveAppCrypto(self: *Connection, allocator: *std.mem.Allocator, offset: u64, data: []const u8) !void {
            if (offset > self.crypto_rx_off_app) return self.crypto_buffer_app.add(offset, data, allocator.*);
            const consumed = self.crypto_rx_off_app - offset;
            if (consumed >= data.len) return;
            try self.checkAppCrypto(data[@intCast(consumed)..]);
            while (self.crypto_buffer_app.getContiguous(self.crypto_rx_off_app)) |fragments| {
                for (fragments) |frag| try self.checkAppCrypto(frag.data);
                self.crypto_buffer_app.removeProcessed(fragments.len, allocator.*);
            }
        }

        pub fn checkAppCrypto(self: *Connection, data: []const u8) !void {
            try self.crypto_order.application.feed(.{}, data);
            self.crypto_rx_off_app += data.len;
        }

        /// Attempt to derive 1-RTT keys if both Finished messages have been exchanged.
        /// This is called after outgoing packets are sent to check if Application secrets are ready.
        pub fn maybeDeriveAppKeysAfterFlush(self: *Connection) void {
            if (self.app_tx_keys != null) return;

            const tls_ctx = self.tls_context orelse return;
            // Use the connection's flag: TLS sets its own before the callback
            // that checks the peer's identity, so it is also set on refusal.
            if (!(self.peer_finished_verified and tls_ctx.flags.local_finished_sent)) return;

            // Check if Application secrets are available
            const send_slot = tls_ctx.secrets.slot(.Application, .send);
            const recv_slot = tls_ctx.secrets.slot(.Application, .recv);

            if (send_slot.valid and recv_slot.valid) {
                // Phase 24 FIX: Slots are role-relative (.send/.recv depend on role)
                // CLIENT: send=client secret, recv=server secret
                // SERVER: send=server secret, recv=client secret
                // But deriveAppKeys expects (client_secret, server_secret) regardless of role
                const client_secret = if (self.role == .Client) send_slot.value else recv_slot.value;
                const server_secret = if (self.role == .Client) recv_slot.value else send_slot.value;

                logger.debugPrint("{s}: Deriving application secrets (maybeDeriveAppKeysAfterFlush)\n", .{if (self.role == .Server) "Server" else "Client"});
                self.deriveAppKeys(client_secret, server_secret, self.version_v2);
            }
        }

        /// Get negotiated ALPN if any.
        /// Return negotiated ALPN slice (if any) after handshake progression.
        pub fn getNegotiatedAlpn(self: *Connection) ?[]const u8 {
            if (self.negotiated_alpn) |alpn| return alpn;
            if (self.tls_context) |tls_ctx| {
                return tls_ctx.negotiatedAlpn();
            }
            return null;
        }

        /// Return cached peer transport parameters (encoded) if available.
        pub fn getPeerTransportParams(self: *Connection) ?[]const u8 {
            if (self.peer_transport_params_raw) |tp| return tp;
            if (self.tls_context) |tls_ctx| {
                return tls_ctx.peer_quic_transport_parameters;
            }
            return null;
        }

        /// Return locally advertised transport parameters (encoded) if cached.
        pub fn getLocalTransportParams(self: *Connection) ?[]const u8 {
            if (self.local_transport_params_raw) |tp| return tp;
            if (self.tls_context) |tls_ctx| {
                return tls_ctx.localTransportParameters();
            }
            return null;
        }

        /// Toggle congestion control (NewReno default, CUBIC optional).
        /// Switch congestion control mode between NewReno (false) and CUBIC (true).
        pub fn setUseCubic(self: *Connection, use: bool) void {
            self.use_cubic = use;
            self.rec.setCcMode(use);
        }

        /// Congestion control shim: record packet sent.
        pub fn ccOnPacketSent(self: *Connection, bytes: usize, ack_eliciting: bool) void {
            _ = self;
            _ = bytes;
            _ = ack_eliciting;
            // Compatibility no-op: Recovery.cc is the single congestion-control state.
        }

        /// Congestion control shim: on ACK.
        pub fn ccOnAck(self: *Connection, bytes_acked: usize) void {
            _ = self;
            _ = bytes_acked;
            // Compatibility no-op: ACK processing flows through Recovery.onAckReceived*.
        }

        /// Congestion control shim: on loss.
        pub fn ccOnLoss(self: *Connection, bytes_lost: usize) void {
            _ = self;
            _ = bytes_lost;
            // Compatibility no-op: loss processing flows through Recovery.
        }

        /// Update peer Initial DCID/SCID (observed in Initial packet).
        /// Record peer's Initial DCID/SCID values observed to support VN/Retry logic.
        pub fn setPeerInitialCids(self: *Connection, dcid: []const u8, scid: []const u8) void {
            logger.debugPrint("setPeerInitialCids: ENTER - dcid.len={}, scid.len={}\n", .{ dcid.len, scid.len });
            self.peer_initial_dcid.len = @intCast(@min(dcid.len, self.peer_initial_dcid.bytes.len));
            if (self.peer_initial_dcid.len > 0) @memcpy(self.peer_initial_dcid.bytes[0..self.peer_initial_dcid.len], dcid[0..self.peer_initial_dcid.len]);
            // Capture original destination connection ID (ODCID) only once (first client Initial).
            if (self.original_dcid.len == 0) {
                self.original_dcid.len = self.peer_initial_dcid.len;
                if (self.original_dcid.len > 0) @memcpy(self.original_dcid.bytes[0..self.original_dcid.len], self.peer_initial_dcid.bytes[0..self.peer_initial_dcid.len]);
            }
            logger.debugPrint("setPeerInitialCids: Before setting peer_initial_scid, current len={}\n", .{self.peer_initial_scid.len});
            self.peer_initial_scid.len = @intCast(@min(scid.len, self.peer_initial_scid.bytes.len));
            if (self.peer_initial_scid.len > 0) @memcpy(self.peer_initial_scid.bytes[0..self.peer_initial_scid.len], scid[0..self.peer_initial_scid.len]);
            self.peer_initial_scid_set = true;

            // Reset any cached DCID length hint. The peer may shorten the DCID once
            // the handshake completes, so defer caching until we successfully
            // authenticate a 1-RTT packet and observe the actual length in use.
            self.expected_rx_dcid_len = null;

            logger.debugPrint("setPeerInitialCids: EXIT - peer_initial_dcid.len={}, peer_initial_scid.len={}\n", .{ self.peer_initial_dcid.len, self.peer_initial_scid.len });
        }

        /// Ingest a STREAM frame payload into the RX buffer for the stream with reassembly.
        /// Ingest STREAM frame data (copy + reassembly); updates flow-control windows heuristically.
        /// CWE-366 mitigation: Thread-safe - acquires connection mutex to protect stream maps.
        pub fn pushStreamFrame(self: *Connection, stream_id: u64, offset: u64, data: []const u8, fin: bool) !void {
            var wake_readers = false;
            self.lockForEndpoint();
            defer {
                self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
                if (wake_readers) {
                    // CANARY: REQ=REQ-QUIC-HC-037; FEATURE="QUIC High-Concurrency Requests"; ASPECT=PerConnectionRxWake; STATUS=IMPL; OWNER=transport; UPDATED=2026-05-26
                    // Wake readers for this connection only. Geode's server
                    // waits on rx_data_generation after a WouldBlock, avoiding
                    // an endpoint-wide wake herd when unrelated connections get
                    // packets in the same poll cycle.
                    _ = self.rx_data_generation.fetchAdd(1, .release);
                    const io = std.Io.Threaded.global_single_threaded.io();
                    io.futexWake(u32, &self.rx_data_generation.raw, std.math.maxInt(u32));
                    self.notifyRxReady();
                }
            }

            logger.debugPrint("[CONN-PTR-PUSH] conn=0x{x} stream_id={}\n", .{ @intFromPtr(self), stream_id });
            logger.debugPrint("[STREAM-RX] id={} off={} len={} fin={} before recv_off={} inbox_len={} bufs={}\n", .{ stream_id, offset, data.len, fin, if (self.streams_rx.getPtr(stream_id)) |sr| sr.recv_off else 0, if (self.streams_rx.getPtr(stream_id)) |sr| sr.inbox.items.len else 0, if (self.streams_rx.getPtr(stream_id)) |sr| sr.bufs.items.len else 0 });
            // Stream 0 after RESET_STREAM is handled with every other stream
            // below, so a final-size violation is still detected (SONNY-6486).

            logger.debugPrint("\n=== PUSH_STREAM_FRAME ENTRY ===\n", .{});
            logger.debugPrint("stream_id={}, offset={}, len={}, fin={}, role={}\n", .{ stream_id, offset, data.len, fin, self.role });

            // CWE-400 mitigation: Validate peer-initiated streams don't exceed our limits.
            // RFC 9000 §4.6: Peers MUST NOT exceed our advertised MAX_STREAMS limits.
            // If exceeded, this is a STREAM_LIMIT_ERROR (0x04) per RFC 9000 §20.
            // A stream that we did not open is STREAM_STATE_ERROR (§19.8).
            try self.validateRecvStream(stream_id);

            // Data for a retired stream was already delivered; the frame is
            // still acknowledged by the caller (SONNY-6478).
            if (!try self.admitStream(stream_id)) {
                const end_off = std.math.add(u64, offset, @as(u64, data.len)) catch return error.FlowControlError;
                return self.dropRetiredData(stream_id, end_off, fin);
            }

            logger.debugPrint("Calling ensureStreamRx({})...\n", .{stream_id});
            const s = try self.ensureStreamRx(stream_id);
            logger.debugPrint("After ensureStreamRx: streams_rx now has {} entries\n", .{self.streams_rx.count()});
            // RFC 9000 §4.5: data past a known final size, or a FIN with a
            // different one, is FINAL_SIZE_ERROR, also once the stream was
            // reset or fully read (SONNY-6486).
            if (s.fin_off) |known| {
                const frame_end = std.math.add(u64, offset, @as(u64, data.len)) catch return error.FinalSizeError;
                if (frame_end > known or (fin and frame_end != known)) return error.FinalSizeError;
            }
            if (s.state == .ResetRead or s.state == .DataRead) return;

            // RFC 9000 §4.1-§4.2: enforce receive-side flow control. Without this
            // a peer can drive unbounded heap allocation (CWE-770/CWE-400) by
            // sending STREAM data past the advertised window or an endless stream
            // of gapped out-of-order segments that are buffered forever. A
            // violation is FLOW_CONTROL_ERROR (0x03); the caller turns the
            // returned error into a CONNECTION_CLOSE and the data is not buffered.
            {
                const end_off = std.math.add(u64, offset, @as(u64, data.len)) catch return error.FlowControlError;

                // Per-stream absolute offset ceiling: the largest MAX_STREAM_DATA
                // we have granted, floored at the connection's initial stream
                // window so a brand-new stream (whose per-stream grant is lazily
                // initialized to 0) is still bounded.
                const stream_window: u64 = if (s.initial_window_size > 0) s.initial_window_size else self.local_max_stream_data;
                const stream_limit: u64 = @max(@max(s.local_max_stream_data, s.last_sent_max_stream_data), stream_window);
                if (end_off > stream_limit) return error.FlowControlError;

                // Cap the number of distinct out-of-order segments, to bound
                // per-segment struct overhead from a flood of tiny 1-byte gapped
                // segments. The offsets above bound the bytes, because insert()
                // holds each one once.
                if (offset > s.recv_off and data.len > 0) {
                    if (s.bufs.items.len >= max_ooo_segments) return error.FlowControlError;
                    // The same for all streams together. Packets that would
                    // get there are dropped earlier (refusesForSegments), so
                    // only frames that hide from that check end up here. The
                    // peer broke no limit we told it, hence INTERNAL_ERROR.
                    if (self.buffered_segments >= Connection.max_buffered_segments and s.addsSegment(offset, data.len)) return error.TooManySegments;
                }

                // Connection-level flow control: the sum of the highest received
                // offsets across all streams must not exceed our MAX_DATA.
                if (end_off > s.highest_off) {
                    const delta = end_off - s.highest_off;
                    if (self.conn_recv_highest_total + delta > self.local_max_data) return error.FlowControlError;
                    self.conn_recv_highest_total += delta;
                    s.highest_off = end_off;
                }
            }

            // Below, this data then counts as delivered already.
            if (s.discarded) s.recv_off = s.highest_off;

            const readable_to = s.recv_off;
            if (fin) {
                const end_off: u64 = offset + @as(u64, data.len);
                try s.recordFin(end_off);
                wake_readers = true;
            }
            if (data.len > 0) {
                defer self.countSegments(s);
                try s.insert(self.allocator, offset, data);
                try s.tryDrain(self.allocator);
                if (s.available() > 0) wake_readers = true;
                logger.debugPrint("[STREAM-RX-AFTER] id={} recv_off={} inbox_len={} bufs={} fin_off={?}\n", .{ stream_id, s.recv_off, s.inbox.items.len, s.bufs.items.len, s.fin_off });
            }
            if (s.isFinished()) {
                if (stream_id == 0) {
                    self.stream_recv_state = s.state;
                    self.stream_recv_fin = true;
                }
            } else if (stream_id == 0) {
                self.stream_recv_state = s.state;
                self.stream_recv_fin = false;
            }

            // Queue the stream when it has new data to read (not just the
            // first time), unless it waits in the queue already. Empty and
            // repeated frames bring nothing new. A stream that ends without
            // data is queued for its end, or nobody would hear of it.
            const is_peer_initiated = self.isPeerInitiatedStream(stream_id);
            const has_new_data = s.recv_off > readable_to;
            const ended_unseen = s.fin_off == 0 and !s.offered;

            // Not after acceptNewStream, which returns each stream once, and
            // not if nobody reads the stream.
            const wanted = is_peer_initiated and !s.accepted and !s.discarded;
            if (wanted and (has_new_data or ended_unseen) and !s.queued) {
                try self.queueIncomingStream(stream_id);
                logger.debugPrint("[P57-6-QUEUE] Stream {} queued ({} bytes in inbox, {} total in queue)\n", .{ stream_id, s.available(), self.incoming_stream_queue.items.len });
            }

            // PHASE 57 PART 13: Send initial MAX_STREAM_DATA when stream receives first data
            // This ensures the peer knows the initial window size immediately, not just after first read
            // Note: Subsequent updates are sent in readStream() when application consumes data
            if (is_peer_initiated and s.last_sent_max_stream_data == 0 and self.hasConfirmedAppTxKeys()) {
                // Initialize local_max_stream_data to initial window size for new streams
                const receive_window = if (s.initial_window_size > 0) s.initial_window_size else self.local_max_stream_data;
                s.local_max_stream_data = receive_window; // bytes_consumed_total is 0 for new streams
                self.markStreamFlowControlDirty(stream_id);
                self.advertiseInitialFlowControl();
            }
            // Auto-echo implementation DISABLED: This conflicts with application-level echo servers.
            // The auto-echo would send "Hello QUIC\n" (11 bytes) on stream 0 with offset=0 and FIN=true,
            // then the application would send its own response also with offset=0 and FIN=true,
            // causing FINAL_SIZE_ERROR because the client sees two different final sizes (11 vs actual).
            // Applications should handle their own echo logic (see cmd/quic-server.zig).
            _ = self.app_echo_sent; // Suppress unused field warning
            // Other data returns its credit when it is read.
            if (s.discarded) self.creditDropped(stream_id, s);
            // A FIN arriving after the application read everything finishes
            // the receive side (RFC 9000 §3.2 Data Read).
            if (s.state.terminal()) self.maybeRetireStream(stream_id);
            // PHASE 57 PART 11: Flow control is now handled in readStream() using quinn-style calculation
            // (max_stream_data = bytes_consumed + receive_window)
            // We no longer expand windows here based on recv_off, as that conflicts with the quinn approach.
            // Window updates are triggered when the application consumes data via readStream().
            // Connection-level credit follows consumption too (recv_credit.zig).
        }

        /// Ingest a DATAGRAM frame payload (owned copy).
        /// Append an incoming DATAGRAM frame payload (owned copy) to inbox.
        ///
        /// RFC 9221 datagrams are not flow-controlled, so the receiver must bound
        /// its own queue (QC-07). When the inbox is full we drop the oldest
        /// payload (unreliable delivery permits loss) rather than grow without
        /// bound, which a peer could otherwise exploit to exhaust memory.
        pub fn pushDatagram(self: *Connection, data: []const u8) !void {
            const owned = try self.allocator.alloc(u8, data.len);
            errdefer self.allocator.free(owned);
            @memcpy(owned, data);
            self.lockForEndpoint();
            defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            if (self.dgram_inbox.items.len >= max_datagram_inbox) {
                const evicted = self.dgram_inbox.orderedRemove(0);
                self.allocator.free(evicted);
            }
            try self.dgram_inbox.append(self.allocator.*, owned);
        }

        /// Pop a DATAGRAM payload into buf; returns length copied or error if none.
        /// Pop next DATAGRAM payload into provided buffer; returns bytes copied or WouldBlock if none.
        /// Uses swapRemove for O(1) dequeue — datagram delivery order is not guaranteed.
        pub fn popDatagram(self: *Connection, buf: []u8) !usize {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.dgram_inbox.items.len == 0) return self.nothingReceived();
            const p = self.dgram_inbox.swapRemove(0);
            const n = @min(buf.len, p.len);
            @memcpy(buf[0..n], p[0..n]);
            self.allocator.free(p);
            return n;
        }

        /// No-op compatibility shim so Connection can be passed where an Endpoint is expected.
        /// This satisfies ep.scheduleConnPto(self, kind, delay_ms) used in some helpers.
        /// Compatibility shim for scheduling PTO timers when a Connection is used stand-alone in tests.
        pub fn scheduleConnPto(self: *Connection, _c: *Connection, kind: anytype, delay_ms: u32) !u64 {
            _ = self;
            _ = _c;
            _ = kind;
            _ = delay_ms;
            return 0;
        }

        /// PTO expiry hook for Initial space: clears active flag, increments per-space
        /// and global recovery PTO backoff counters, and sends a probe (see
        /// crypto_retx.zig).
        pub fn setPtoExpiredInitial(self: *Connection) void {
            if (!self.pto_initial_active) return;
            self.pto_initial_active = false;
            self.pto_initial_count +%= 1;
            // Increase recovery PTO backoff counter (shared across spaces) per RFC 9002.
            self.rec.pto_count +%= 1;
            self.sendPtoProbeInitial();
        }
        /// PTO expiry hook for Handshake space: clears active flag, increments counters
        /// and sends a probe (see crypto_retx.zig).
        pub fn setPtoExpiredHandshake(self: *Connection) void {
            if (!self.pto_handshake_active) return;
            self.pto_handshake_active = false;
            self.pto_handshake_count +%= 1;
            self.rec.pto_count +%= 1;
            self.sendPtoProbeHandshake();
        }
        /// PTO expiry hook for Application space: clears active flag, increments per-space
        /// and global recovery PTO counters, then sends a 1-RTT PING probe (with padding
        /// if needed) to re-arm loss detection and capture fresh RTT samples.
        pub fn setPtoExpiredApp(self: *Connection) void {
            if (!self.pto_app_active) return;
            self.pto_app_active = false;
            self.pto_app_count +%= 1;
            // Also bump recovery PTO backoff counter
            self.rec.pto_count +%= 1;
            self.sendPtoProbeApp();
        }

        fn nowNs() u64 {
            const ns = compat.nanoTimestamp();
            return if (ns <= 0) 0 else @intCast(ns);
        }

        /// PTO of a path without RTT samples: three times the initial RTT of
        /// 333 ms (RFC 9002 §6.2.2, Appendix A.2).
        const initial_path_pto_ns: u64 = 3 * 333 * std.time.ns_per_ms;

        /// Bound for the same, so that a peer that delays its ACKs, and with
        /// them the RTT samples, cannot stretch validation at will: the PTO of
        /// a path with an RTT of two seconds that varies by half of that.
        const max_path_pto_ns: u64 = 6 * std.time.ns_per_s;

        /// Time between two challenges, and a third of the time that
        /// validation may take: the larger of the current PTO and the PTO of
        /// a new path (RFC 9000 §8.2.4). It is not shorter than the time to
        /// the first retransmission of an Initial packet (§8.2.1). Without
        /// the PTO backoff, which describes the path that the peer left.
        fn pathValidationPtoNs(self: *const Connection) u64 {
            const current = self.rec.rtt.computePtoNsWithBackoff(0, self.rec.timer_granularity_ns);
            return std.math.clamp(current, initial_path_pto_ns, max_path_pto_ns);
        }

        fn addNsSaturating(a: u64, b: u64) u64 {
            const max = std.math.maxInt(u64);
            return if (a > max - b) max else a + b;
        }

        /// Start validation if none runs, and set the time of the next step.
        fn schedulePathValidation(self: *Connection, now_ns: u64) void {
            const pto = pathValidationPtoNs(self);
            if (!self.path_validation_pending or self.path_validation_failed) {
                self.path_validation_attempts = 0;
                self.path_validation_failed = false;
                self.path_validation_pending = true;
                self.path_validation_limit_ns = addNsSaturating(now_ns, 3 *| pto);
            }
            self.path_validation_deadline_ns = @min(addNsSaturating(now_ns, pto), self.path_validation_limit_ns);
        }

        /// Send a PATH_CHALLENGE on the 1-RTT path to validate current peer path.
        /// RFC 9000 §9.1/§9.3 require endpoints to probe a new path using
        /// PATH_CHALLENGE/RESPONSE pairs before migrating traffic; we keep retry
        /// state until a matching PATH_RESPONSE arrives or the time limit passes.
        /// Only a challenge that was sent is an attempt.
        pub fn sendPathChallengeAt(self: *Connection, now_ns: u64) void {
            schedulePathValidation(self, now_ns);
            if (self.path_validation_attempts >= @min(self.path_validation_max_attempts, self.path_challenges.len)) return;
            // Unpredictable data (§8.2.1), or no challenge at all (QC-04,
            // QC-10): the next deadline tries again.
            var data: [8]u8 = undefined;
            compat.secureRandomBytes(&data) catch |err| {
                logger.warn("PATH_CHALLENGE not sent: {s}", .{@errorName(err)});
                return;
            };
            // Without confirmed 1-RTT keys yet (e.g. test setup), still track
            // validation state.
            if (self.hasConfirmedAppTxKeys()) {
                sendPathChallengeFrame(self, data) catch |err| {
                    logger.debugPrint("PATH_CHALLENGE not sent: {s}\n", .{@errorName(err)});
                    return;
                };
            }
            self.path_challenge_data = data;
            self.path_challenges[self.path_validation_attempts] = data;
            self.path_validation_attempts += 1;
        }

        /// Send one PATH_CHALLENGE to the validated address in use, which the
        /// connection is about to leave. Its data is not recorded: the answer
        /// counts as a packet from there and must not validate the new path.
        pub fn probePathBeingLeft(self: *Connection) void {
            if (!self.hasConfirmedAppTxKeys()) return;
            var data: [8]u8 = undefined;
            compat.secureRandomBytes(&data) catch |err| {
                logger.warn("PATH_CHALLENGE not sent: {s}", .{@errorName(err)});
                return;
            };
            sendPathChallengeFrame(self, data) catch |err| {
                logger.debugPrint("PATH_CHALLENGE not sent: {s}\n", .{@errorName(err)});
            };
        }

        fn sendPathChallengeFrame(self: *Connection, data: [8]u8) !void {
            const tx = self.app_tx_keys.?;
            var frames: std.ArrayList(u8) = .empty;
            defer frames.deinit(self.allocator.*);
            _ = try (frame.Frame{ .path_challenge = data }).write(compat.arrayListWriter(&frames, self.allocator.*));

            const packet_storage = try self.packet_pool.checkout();
            defer self.packet_pool.release(packet_storage);
            const pkt_len = try packet.encodeShortProtectedInto(
                packet_storage,
                self.shortHeaderDcid(),
                self.pn_app_tx,
                self.appPacketNumberLen(self.pn_app_tx),
                frames.items,
                .{ .key = tx.key, .iv = tx.iv, .hp = tx.hp },
                self.tx_key_phase,
            );
            const pkt = packet_storage[0..pkt_len];
            // Path validation probes should be sent immediately on address change.
            // Bypass pacing here so PATH_CHALLENGE is the first packet emitted
            // on the new path.
            const was_pacing_enabled = self.enable_pacing;
            self.enable_pacing = false;
            defer self.enable_pacing = was_pacing_enabled;
            _ = try self.send(pkt);
            self.onShortHeaderPacketSent(pkt.len, true);
        }

        pub fn sendPathChallenge(self: *Connection) void {
            sendPathChallengeAt(self, nowNs());
        }

        /// Forget the challenge of the previous path: a response to it says
        /// nothing about the next one.
        pub fn resetPathValidation(self: *Connection) void {
            self.path_validation_pending = false;
            self.path_validation_failed = false;
            self.path_validation_attempts = 0;
            self.path_validation_deadline_ns = 0;
            self.path_validation_limit_ns = 0;
            self.path_challenge_data = .{0} ** 8;
            self.bytes_rx_unvalidated = 0;
            self.bytes_tx_unvalidated = 0;
        }

        /// Process a PATH_RESPONSE payload and clear path-validation state only
        /// when it matches a challenge sent for the current path.
        pub fn onPathResponse(self: *Connection, response_data: [8]u8) bool {
            if (!self.path_validation_pending) return false;
            var matches = false;
            for (self.path_challenges[0..self.path_validation_attempts]) |sent| {
                // fips-exempt: non-security — constant-time compare, not a FIPS algorithm.
                if (std.crypto.timing_safe.eql([8]u8, response_data, sent)) matches = true;
            }
            if (!matches) return false;
            resetPathValidation(self);
            self.address_validated = true;
            self.releaseUnvalidatedSlot();
            return true;
        }

        /// Advance path validation when the outstanding PATH_CHALLENGE deadline
        /// expires: try another challenge, or fail once the time limit has
        /// passed. Returns true if validation goes on.
        pub fn onPathValidationTimeout(self: *Connection, now_ns: u64) bool {
            if (!self.path_validation_pending) return false;
            if (self.path_validation_deadline_ns != 0 and now_ns < self.path_validation_deadline_ns) return false;
            if (now_ns >= self.path_validation_limit_ns) {
                self.path_validation_pending = false;
                self.path_validation_failed = true;
                self.path_validation_deadline_ns = 0;
                return false;
            }
            sendPathChallengeAt(self, now_ns);
            return true;
        }

        pub fn sendControlFrames(self: *Connection, frames_bytes: []const u8) void {
            // Reading what a closed connection had received still frees credit.
            if (self.closed) return;
            if (!self.hasConfirmedAppTxKeys()) return;
            const tx = self.app_tx_keys.?;
            logger.debugPrint("{s}: Sending control frames ({d} bytes)\n", .{ if (self.role == .Server) "Server" else "Client", frames_bytes.len });
            const packet_storage = self.packet_pool.checkout() catch return;
            defer self.packet_pool.release(packet_storage);
            const pkt_len = packet.encodeShortProtectedInto(
                packet_storage,
                self.shortHeaderDcid(),
                self.pn_app_tx,
                self.appPacketNumberLen(self.pn_app_tx),
                frames_bytes,
                .{ .key = tx.key, .iv = tx.iv, .hp = tx.hp },
                self.tx_key_phase,
            ) catch 0;
            if (pkt_len != 0) {
                const pkt = packet_storage[0..pkt_len];
                const sent_pn = self.pn_app_tx;
                _ = self.send(pkt) catch |err| {
                    logger.warn("sendControlFrames send failed: {s}", .{@errorName(err)});
                };
                // Resent with current values if lost (RFC 9000 §13.3).
                self.noteControlPacket(sent_pn, frames_bytes);
                self.onShortHeaderPacketSent(pkt.len, true);
            }
        }

        /// Enable 0-RTT for this connection (client-side)
        pub fn enable0RTT(self: *Connection, ticket: []const u8, secret: [32]u8) void {
            self.session_ticket = ticket;
            self.resumption_secret = secret;
            self.zero_rtt_enabled = true;
            // Derive 0-RTT keys from resumption secret
            // This is a simplified implementation - full implementation would need proper key derivation
            const zero_rtt_secret = ks.deriveSecret(secret, "c e traffic", &[_]u8{});
            const keys = if (self.version_v2) ks.deriveKeyIvHpV2(zero_rtt_secret) else ks.deriveKeyIvHp(zero_rtt_secret);
            self.zero_rtt_keys = .{ .key = keys.key, .iv = keys.iv, .hp = keys.hp };
        }

        /// Accept 0-RTT data from the peer (server-side).
        ///
        /// When an anti-replay cache is attached (see `anti_replay_cache`), the
        /// peer's Initial DCID is hashed and checked against previously-seen
        /// values. If the hash was already recorded within the time window the
        /// 0-RTT data is rejected as a replay (RFC 8446 §8, RFC 9001 §9.2).
        ///
        /// When no cache is present (backwards-compatible path) the 0-RTT is
        /// accepted unconditionally and a warning is emitted.
        pub fn accept0RTT(self: *Connection) void {
            if (self.anti_replay_cache) |cache| {
                // Build a ticket fingerprint from the peer's Initial DCID.
                // This CID is chosen randomly by the client for each new
                // connection attempt so it uniquely identifies the 0-RTT
                // offer within the cache window.
                const ticket_hash = std.hash.Wyhash.hash( // fips-exempt: non-security — Wyhash 0-RTT ticket cache key, not a FIPS algorithm.
                    0,
                    self.peer_initial_dcid.bytes[0..self.peer_initial_dcid.len],
                );

                const now_ns: u64 = @intCast(@max(0, compat.nanoTimestamp()));

                const is_fresh = cache.checkAndRecord(ticket_hash, now_ns) catch {
                    // On allocation failure, reject 0-RTT to be safe.
                    logger.debugPrint("0-RTT rejected: anti-replay cache allocation failure\n", .{});
                    return;
                };

                if (!is_fresh) {
                    logger.debugPrint("0-RTT rejected: replay detected by anti-replay cache (RFC 8446 S8)\n", .{});
                    return;
                }

                logger.debugPrint("0-RTT accepted: anti-replay cache check passed\n", .{});
            } else {
                logger.debugPrint("WARNING: 0-RTT accepted without anti-replay protection\n", .{});
            }
            self.zero_rtt_accepted = true;
        }

        /// Start another packet once this many bytes of flow-control frames are
        /// collected: with the frames that can still follow (17 + 3 * 9 bytes)
        /// and the packet overhead they fit in the 1200 bytes every path carries.
        const max_control_payload = 1024;

        /// Mark initial flow-control limits for transmission (sets flags so MAX_* frames are sent).
        pub fn advertiseInitialFlowControl(self: *Connection) void {
            if (!self.hasConfirmedAppTxKeys()) return;
            if (!self.canSendUnderAmplification()) return;
            var frames: std.ArrayList(u8) = .empty;
            defer frames.deinit(self.allocator.*);
            const w = compat.arrayListWriter(&frames, self.allocator.*);
            var wrote: bool = false;

            // PHASE 46: Quinn-style flow control with 1/8 threshold
            // Only send MAX_STREAM_DATA when increase is significant (at least 1/8 of window)
            if (self.streams_rx_init) {
                var it = self.streams_rx.iterator();
                while (it.next()) |entry| {
                    const stream_id = entry.key_ptr.*;
                    const stream_rx = entry.value_ptr;
                    // Held until MAX_STREAMS allows it (RFC 9000 §4.6); its
                    // handler calls this again.
                    if (self.exceedsPeerStreamCount(stream_id)) continue;

                    // Calculate the increase amount
                    const increase = stream_rx.local_max_stream_data -| stream_rx.last_sent_max_stream_data;

                    // Calculate threshold (1/8 of initial window size to avoid division)
                    // Use initial_window_size if set, otherwise fall back to current window
                    const window = if (stream_rx.initial_window_size > 0)
                        stream_rx.initial_window_size
                    else
                        stream_rx.local_max_stream_data;
                    const threshold = window >> 3; // Divide by 8 using bit shift (256KB for 2MB window)

                    // PHASE 57 PART 12: Use minimum threshold to ensure frequent updates for small reads
                    // With 4KB reads, we need updates more frequently than every 256KB
                    // Use minimum of 1/8 window or 32KB to ensure updates happen at least every 8 reads
                    const min_threshold: u64 = 32 * 1024; // 32KB minimum
                    const effective_threshold = @min(threshold, min_threshold);

                    // Only send if increase is significant (at least threshold)
                    if (increase >= effective_threshold and increase > 0) {
                        _ = (frame.Frame{ .max_stream_data = .{ .stream_id = stream_id, .max = stream_rx.local_max_stream_data } }).write(w) catch 0;
                        stream_rx.last_sent_max_stream_data = stream_rx.local_max_stream_data;
                        wrote = true;
                        if (frames.items.len >= max_control_payload) {
                            sendControlFrames(self, frames.items);
                            frames.clearRetainingCapacity();
                        }
                        logger.debugPrint("[PHASE 46] Sending MAX_STREAM_DATA for stream {}: max={} (increase={}, threshold={})\n", .{ stream_id, stream_rx.local_max_stream_data, increase, effective_threshold });
                    }
                }
            }

            var max_data_written = false;
            if (self.local_max_data > self.last_sent_max_data) {
                if ((frame.Frame{ .max_data = .{ .max = self.local_max_data } }).write(w)) |_| {
                    max_data_written = true;
                    wrote = true;
                } else |err| logger.err("MAX_DATA frame write failed: {s}", .{@errorName(err)});
            }
            // Stream-count credit returned by retired streams rides along when
            // a packet goes out anyway; otherwise it waits for half the limit
            // (SONNY-6478).
            if (!wrote) return self.maybeSendMaxStreams(false);
            if (self.local_max_streams_bidi > self.last_sent_max_streams_bidi) {
                _ = (frame.Frame{ .max_streams_bidi = .{ .max = self.local_max_streams_bidi } }).write(w) catch 0;
                self.last_sent_max_streams_bidi = self.local_max_streams_bidi;
            }
            if (self.local_max_streams_uni > self.last_sent_max_streams_uni) {
                _ = (frame.Frame{ .max_streams_uni = .{ .max = self.local_max_streams_uni } }).write(w) catch 0;
                self.last_sent_max_streams_uni = self.local_max_streams_uni;
            }
            const pn = self.pn_app_tx;
            if (frames.items.len > 0) sendControlFrames(self, frames.items);
            // Still due if no packet was built. One that was built but not sent
            // counts as lost, and ctrl_retx sends the limit again.
            if (max_data_written and self.pn_app_tx != pn) self.last_sent_max_data = self.local_max_data;
        }
    };
}
