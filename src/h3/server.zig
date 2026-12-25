// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

const std = @import("std");
const api = @import("quic_api");
const h3v = @import("h3_varint");
const h3_frame = @import("h3_frame");
const qpack = @import("h3_qpack");
const logger = @import("quic_logger");

const frame_type = h3_frame.frame_type;
const error_code = h3_frame.error_code;

/// The longest `:path` that is served; a longer one is answered with 414.
/// Larger than any sensible file name, small enough for the stack.
pub const max_path_bytes = 1024;

/// Memory for the header sections of requests that are not answered yet, per
/// connection. The stream limit alone would allow 1000 sections of
/// `max_field_section_bytes`. Requests beyond it are rejected with a code that
/// lets the client send them again.
pub const max_buffered_request_bytes = 1024 * 1024;

/// Files open at once for one connection. A client that stops reading keeps
/// them open, and it may have more streams than the process has descriptors.
/// Further requests wait. The descriptors of the process are shared by all its
/// connections: with a limit of 1024 descriptors, sixteen such clients use them
/// up, and further files are answered with 500.
pub const max_open_files = 64;

/// How much of a file is read, and sent on one stream, before the next stream
/// gets its turn.
const file_chunk_bytes = 16 * 1024;

/// Reads from one stream before the next one gets its turn.
const max_reads_per_turn = 16;

/// How much of a request path goes to the log.
const max_logged_path_bytes = 256;

/// Minimal HTTP/3 server helper for demo/tests (serves static files over QUIC).
pub const H3Server = struct {
    /// Allocator used for temporary buffers during request handling.
    allocator: std.mem.Allocator,
    /// The directory that request paths refer to. Symbolic links are followed
    /// only if they lead to a file below it. If it is empty, nothing is served.
    /// The system must be able to tell the path of an open file, for which Linux
    /// needs /proc; otherwise every file is answered with 500.
    document_root: []const u8 = "/www",
    /// `serveConnection` returns `error.H3IdleTimeout` when no stream moved for
    /// this long; null waits until the connection closes. The endpoint does not
    /// close a connection whose client is silent, so by default the limit is
    /// the default of `QuicConfig.max_idle_timeout_ms`.
    idle_limit_ms: ?u32 = 30_000,

    /// Per-request scratch buffers for parsing pseudo-headers.
    pub const ReqState = struct {
        method: []const u8 = &[_]u8{},
        authority: []const u8 = &[_]u8{},
        method_buf: [16]u8 = undefined,
        // A DNS name has at most 253 characters, a port six more with its colon.
        authority_buf: [260]u8 = undefined,
    };

    /// Initialize an H3Server with the provided allocator.
    pub fn init(allocator: std.mem.Allocator) H3Server {
        return .{ .allocator = allocator };
    }

    /// Transport write errors that mean "retry after polling" rather than
    /// a terminal stream/connection failure.
    pub fn isRetryableTransportError(err: anyerror) bool {
        return switch (err) {
            error.WouldBlock, error.FlowControlBlocked, error.KeysNotReady => true,
            else => false,
        };
    }

    /// The control stream and the QPACK encoder and decoder streams (RFC 9114
    /// §6.2.1, RFC 9204 §4.2). A client should leave credit for them but may
    /// not, so each is opened and written as credit arrives.
    const OwnStreams = struct {
        streams: [3]OwnStream = .{
            // Stream type 0x00, then a SETTINGS frame (0x04) of length 0.
            .{ .data = &.{ 0x00, 0x04, 0x00 } },
            .{ .data = &.{0x02} },
            .{ .data = &.{0x03} },
        },

        const OwnStream = struct { data: []const u8, id: ?u64 = null };

        /// Send what the client's limits allow now. Never waits.
        fn advance(self: *OwnStreams, conn: *api.QuicConnection) !void {
            for (&self.streams) |*s| {
                if (s.data.len == 0) continue;
                const id = s.id orelse api.openUni(conn) catch |err| switch (err) {
                    error.OutOfStreams => return,
                    else => return err,
                };
                s.id = id;
                const n = api.writeStream(conn, id, s.data, false) catch |err| blk: {
                    if (!isRetryableTransportError(err)) return err;
                    break :blk 0;
                };
                s.data = s.data[n..];
            }
        }
    };

    /// One request stream, or a unidirectional stream of the client, which is
    /// read only to return its flow control credit.
    const Stream = struct {
        id: u64,
        phase: Phase,
        recv_done: bool = false,
        parser: h3_frame.Parser = .{},
        kind: u64 = 0,
        /// HEADERS frames so far: the header section, then the trailers.
        sections: u2 = 0,
        /// The header section; allocated in full when its first byte arrives.
        section: []u8 = &.{},
        section_len: usize = 0,
        /// The part of `max_buffered_request_bytes` that this stream holds.
        reserved: usize = 0,
        /// HEADERS frame and DATA frame header of the response.
        head: [64]u8 = undefined,
        head_len: usize = 0,
        head_sent: usize = 0,
        file: ?std.Io.File = null,
        file_size: u64 = 0,
        file_sent: u64 = 0,
        /// What was read from the file and is not sent yet. It is kept, so that
        /// a client that stops reading costs no further reads.
        chunk: []u8 = &.{},
        chunk_len: usize = 0,
        chunk_sent: usize = 0,
        reset_code: u64 = 0,

        const Phase = enum {
            /// Waiting for the header section.
            receiving,
            /// The header section is complete.
            requested,
            /// The response is on its way.
            sending,
            /// RESET_STREAM has to be sent.
            resetting,
            /// Nothing more to send; what still arrives is dropped.
            done,
        };
    };

    /// A failure to be reported with CONNECTION_CLOSE and returned.
    const ProtocolError = error{ H3FrameError, H3FrameUnexpected, QpackDecompressionFailed };

    /// The state of one `serveConnection` call.
    const Session = struct {
        server: *const H3Server,
        conn: *api.QuicConnection,
        streams: std.AutoArrayHashMapUnmanaged(u64, Stream) = .empty,
        reserved: usize = 0,
        open_files: usize = 0,

        fn deinit(self: *Session) void {
            for (self.streams.values()) |*s| self.release(s);
            self.streams.deinit(self.server.allocator);
        }

        /// Free what a stream holds. It may be called again.
        fn release(self: *Session, s: *Stream) void {
            self.server.allocator.free(s.section);
            s.section = &.{};
            self.reserved -= s.reserved;
            s.reserved = 0;
            self.server.allocator.free(s.chunk);
            s.chunk = &.{};
            if (s.file) |file| {
                file.close(fileIo());
                self.open_files -= 1;
            }
            s.file = null;
        }

        fn end(self: *Session, s: *Stream) void {
            self.release(s);
            s.phase = .done;
        }

        fn reset(self: *Session, s: *Stream, code: u64) void {
            self.release(s);
            s.reset_code = code;
            s.phase = .resetting;
        }

        /// Do what is possible now. Returns whether any stream moved.
        fn advance(self: *Session) !bool {
            var moved = try self.accept();
            var i: usize = 0;
            while (i < self.streams.count()) {
                const s = &self.streams.values()[i];
                if (try self.receive(s)) moved = true;
                if (try self.send(s)) moved = true;
                if (s.phase == .done and s.recv_done and self.isRetired(s.id)) {
                    self.streams.swapRemoveAt(i);
                } else i += 1;
            }
            return moved;
        }

        fn accept(self: *Session) !bool {
            var moved = false;
            while (true) {
                // A stream is reported again whenever data arrived.
                const id = api.acceptStream(self.conn) catch |err| switch (err) {
                    error.WouldBlock => return moved,
                    error.ConnectionClosed => return err,
                };
                const entry = try self.streams.getOrPut(self.server.allocator, id);
                if (entry.found_existing) continue;
                entry.value_ptr.* = .{ .id = id, .phase = if (isRequest(id)) .receiving else .done };
                moved = true;
            }
        }

        /// Whether stream `id` is bidirectional (RFC 9000 §2.1).
        fn isRequest(id: u64) bool {
            return id & 0x2 == 0;
        }

        /// Finished in both directions: the connection has forgotten the
        /// stream and does not report it again.
        fn isRetired(self: *Session, id: u64) bool {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.conn.mu.lockUncancelable(io);
            defer self.conn.mu.unlock(io);
            return self.conn.isStreamRetired(id);
        }

        fn receive(self: *Session, s: *Stream) !bool {
            var buf: [4096]u8 = undefined;
            for (0..max_reads_per_turn) |turn| {
                if (s.recv_done) return turn > 0;
                const n = api.readStream(self.conn, s.id, &buf) catch |err| switch (err) {
                    error.WouldBlock => return turn > 0,
                    error.ConnectionClosed => return err,
                    // The connection has dropped the stream.
                    error.InvalidStream => 0,
                };
                if (n > 0) {
                    if (isRequest(s.id)) try self.consume(s, buf[0..n]);
                    continue;
                }
                s.recv_done = true;
                if (isRequest(s.id) and !s.parser.atBoundary() and self.endedWithFin(s.id)) return error.H3FrameError;
                // RFC 9114 §4.1.
                if (s.phase == .receiving) self.reset(s, error_code.request_incomplete);
            }
            return true;
        }

        /// Whether stream `id`, which `readStream` reported as ended, ended with
        /// a FIN. Only then a cut-off frame is an error (RFC 9114 §7.1): a client
        /// may reset a request anywhere. False too if the connection has
        /// forgotten the stream, which it does once the response is complete and
        /// acknowledged.
        fn endedWithFin(self: *Session, id: u64) bool {
            const io = fileIo();
            self.conn.mu.lockUncancelable(io);
            defer self.conn.mu.unlock(io);
            const rx = self.conn.streams_rx.getPtr(id) orelse return false;
            return rx.state != .ResetRead;
        }

        /// Read the request. After its header section only the order of the
        /// frames matters (RFC 9114 §4.1): HEADERS, DATA, HEADERS.
        fn consume(self: *Session, s: *Stream, bytes: []const u8) ProtocolError!void {
            var input = bytes;
            while (s.parser.next(&input)) |event| switch (event) {
                .begin => |frame| try self.beginFrame(s, frame),
                // `reserve` may have refused the section already.
                .payload => |part| if (s.kind == frame_type.headers and s.phase == .receiving) self.keep(s, part),
                .end => if (s.kind == frame_type.headers and s.phase == .receiving) {
                    s.phase = .requested;
                },
            };
        }

        fn beginFrame(self: *Session, s: *Stream, frame: h3_frame.Parser.Begin) ProtocolError!void {
            if (h3_frame.forbiddenOnRequestStream(frame.kind)) return error.H3FrameUnexpected;
            s.kind = frame.kind;
            switch (frame.kind) {
                frame_type.data => if (s.sections != 1) return error.H3FrameUnexpected,
                frame_type.headers => {
                    if (s.sections == 2) return error.H3FrameUnexpected;
                    s.sections += 1;
                    if (s.phase == .receiving) self.reserve(s, frame.len);
                },
                else => {},
            }
        }

        /// Add `part` to the header section. `reserve` has checked that it fits.
        fn keep(self: *Session, s: *Stream, part: []const u8) void {
            if (s.section.len == 0) {
                s.section = self.server.allocator.alloc(u8, s.reserved) catch
                    return self.reset(s, error_code.request_rejected);
            }
            @memcpy(s.section[s.section_len..][0..part.len], part);
            s.section_len += part.len;
        }

        fn reserve(self: *Session, s: *Stream, len: u64) void {
            if (len > h3_frame.max_field_section_bytes) return self.respondEmpty(s, "431");
            if (len > max_buffered_request_bytes - self.reserved) return self.reset(s, error_code.request_rejected);
            s.reserved = @intCast(len);
            self.reserved += s.reserved;
        }

        /// Choose the response to a complete header section.
        fn respond(self: *Session, s: *Stream) ProtocolError!void {
            var path_buf: [max_path_bytes]u8 = undefined;
            var rs: ReqState = .{};
            const path = parseRequest(s.section[0..s.section_len], &path_buf, &rs) catch |err| {
                logger.info("[h3] stream={d}: {s}", .{ s.id, @errorName(err) });
                return switch (err) {
                    error.QpackDecompressionFailed => |e| e,
                    error.MalformedRequest => self.respondEmpty(s, "400"),
                    error.PathTooLong => self.respondEmpty(s, "414"),
                    error.FieldTooLong => self.respondEmpty(s, "431"),
                };
            };
            const shown = path[0..@min(path.len, max_logged_path_bytes)];
            logger.info("[h3] request stream={d} path=\"{f}\"", .{ s.id, std.zig.fmtString(shown) });
            if (rs.method.len == 0 or path[0] != '/') return self.respondEmpty(s, "400");
            const is_head = std.mem.eql(u8, rs.method, "HEAD");
            if (!is_head and !std.mem.eql(u8, rs.method, "GET")) return self.respondEmpty(s, "501");
            const found = self.server.openFile(path) catch |err| {
                logger.info("[h3] stream={d}: {s}", .{ s.id, @errorName(err) });
                return self.respondEmpty(s, switch (err) {
                    error.FileNotFound, error.NotDir, error.IsDir, error.NameTooLong, error.BadPathName, error.SymLinkLoop => "404",
                    else => "500",
                });
            };
            self.release(s);
            s.file = found.file;
            self.open_files += 1;
            if (is_head) {
                // The same header section, no content (RFC 9110 §9.3.2).
                self.release(s);
                return startResponse(s, "200", found.size, false);
            }
            s.file_size = found.size;
            startResponse(s, "200", found.size, true);
        }

        fn respondEmpty(self: *Session, s: *Stream, status: *const [3]u8) void {
            self.release(s);
            startResponse(s, status, 0, false);
        }

        /// Move the response of `s` on, as far as the peer's credit allows but
        /// for one turn only. A failure of this stream alone ends only this
        /// stream.
        fn send(self: *Session, s: *Stream) !bool {
            if (s.phase == .requested) {
                if (self.open_files >= max_open_files) return false;
                try self.respond(s);
            }
            const result = switch (s.phase) {
                .sending => self.sendResponse(s),
                .resetting => self.sendReset(s),
                .receiving, .requested, .done => return false,
            };
            return result catch |err| {
                if (isRetryableTransportError(err)) return false;
                switch (err) {
                    // STOP_SENDING, or the stream is gone.
                    error.StreamStopped, error.InvalidStream => self.end(s),
                    else => return err,
                }
                return true;
            };
        }

        fn sendReset(self: *Session, s: *Stream) !bool {
            try api.resetStream(self.conn, s.id, s.reset_code);
            self.end(s);
            return true;
        }

        fn sendResponse(self: *Session, s: *Stream) !bool {
            const head = s.head[0..s.head_len];
            var moved = false;
            while (s.head_sent < head.len) {
                const n = try self.write(s.id, head[s.head_sent..]);
                if (n == 0) return moved;
                s.head_sent += n;
                moved = true;
            }
            if (s.file_sent < s.file_size) {
                const n = try self.sendFileChunk(s);
                if (s.file_sent < s.file_size) return moved or n > 0;
                moved = true;
            }
            api.closeStream(self.conn, s.id, 0) catch |err| {
                if (isRetryableTransportError(err)) return moved;
                return err;
            };
            self.end(s);
            return true;
        }

        fn sendFileChunk(self: *Session, s: *Stream) !usize {
            if (s.chunk_sent == s.chunk_len) self.readChunk(s) catch |err| {
                logger.warn("[h3] stream={d}: read failed: {s}", .{ s.id, @errorName(err) });
                // The length is announced already, so the client must see that
                // the content is incomplete.
                self.reset(s, error_code.internal);
                return 0;
            };
            var sent: usize = 0;
            while (s.chunk_sent < s.chunk_len) {
                const written = try self.write(s.id, s.chunk[s.chunk_sent..s.chunk_len]);
                if (written == 0) break;
                s.chunk_sent += written;
                s.file_sent += written;
                sent += written;
            }
            return sent;
        }

        /// Read what follows `file_sent`, the end of the last chunk.
        fn readChunk(self: *Session, s: *Stream) !void {
            if (s.chunk.len == 0) {
                s.chunk = try self.server.allocator.alloc(u8, @intCast(@min(file_chunk_bytes, s.file_size)));
            }
            const want: usize = @intCast(@min(s.chunk.len, s.file_size - s.file_sent));
            const n = try s.file.?.readPositionalAll(fileIo(), s.chunk[0..want], s.file_sent);
            if (n < want) return error.EndOfStream;
            s.chunk_len = n;
            s.chunk_sent = 0;
        }

        /// Returns 0 if the stream can take nothing now.
        fn write(self: *Session, id: u64, data: []const u8) !usize {
            return api.writeStream(self.conn, id, data, false) catch |err| {
                if (isRetryableTransportError(err)) return 0;
                return err;
            };
        }
    };

    fn fileIo() std.Io {
        return std.Io.Threaded.global_single_threaded.io();
    }

    fn nowMs() i64 {
        return @intCast(@divFloor(std.Io.Clock.awake.now(fileIo()).nanoseconds, std.time.ns_per_ms));
    }

    /// Serve a single QUIC connection: send control streams and respond once per bidi request.
    ///
    /// Returns when the connection is closed. Otherwise it returns an error:
    /// `error.H3IdleTimeout` after `idle_limit_ms`, or, after it closed the
    /// connection, the protocol error of the client. A failure of one request
    /// does not affect the others.
    pub fn serveConnection(self: *H3Server, ep: *api.QuicEndpoint, conn: *api.QuicConnection) !void {
        self.serveUntilError(ep, conn) catch |err| if (err != error.ConnectionClosed) return err;
    }

    fn serveUntilError(self: *H3Server, ep: *api.QuicEndpoint, conn: *api.QuicConnection) !void {
        var own = OwnStreams{};
        try own.advance(conn);
        api.flush(ep, 5);
        var session = Session{ .server = self, .conn = conn };
        defer session.deinit();
        var last_moved_ms = nowMs();
        var moved = false;
        while (true) {
            // Wait only when there was nothing to do.
            try api.poll(ep, if (moved) 0 else 2);

            // QUIC-H3-003: Use pollReady to detect connection-level events.
            const ready = api.pollReady(conn);
            if (ready.connection_closed) return;
            try own.advance(conn);

            // QUIC-H3-002: Drain any queued datagrams (echo back to peer).
            if (ready.has_datagram) try echoDatagrams(conn);

            moved = session.advance() catch |err| {
                closeWithProtocolError(ep, conn, err);
                return err;
            };
            if (moved or ready.has_datagram) last_moved_ms = nowMs();
            const limit = self.idle_limit_ms orelse continue;
            if (nowMs() - last_moved_ms >= limit) return error.H3IdleTimeout;
        }
    }

    fn echoDatagrams(conn: *api.QuicConnection) !void {
        var dgram_buf: [1500]u8 = undefined;
        while (true) {
            const dgram_len = api.recvDatagram(conn, dgram_buf[0..]) catch break;
            if (dgram_len == 0) break;
            _ = api.sendDatagram(conn, dgram_buf[0..dgram_len]) catch |err| switch (err) {
                // DATAGRAM is unreliable: what the client does not
                // take is dropped and its requests go on.
                error.DatagramNotSupported, error.DatagramTooLarge => std.log.debug("datagram echo dropped: {s}", .{@errorName(err)}),
                else => return err,
            };
        }
    }

    /// Tell the client which protocol error ended the connection
    /// (RFC 9114 §8). Other failures are local and left to the caller.
    fn closeWithProtocolError(ep: *api.QuicEndpoint, conn: *api.QuicConnection, err: anyerror) void {
        const code = switch (err) {
            error.H3FrameError => error_code.frame_error,
            error.H3FrameUnexpected => error_code.frame_unexpected,
            error.QpackDecompressionFailed => error_code.qpack_decompression_failed,
            else => return,
        };
        api.close(conn, code, @errorName(err)) catch |close_err| {
            logger.warn("[h3] close failed: {s}", .{@errorName(close_err)});
        };
        api.flush(ep, 5);
    }

    const OpenedFile = struct { file: std.Io.File, size: u64 };

    /// Open the file that the request path names. It must be readable, so that
    /// a failure becomes a status and not a broken response.
    fn openFile(self: *const H3Server, path: []const u8) !OpenedFile {
        // NEW-SEC-01: contain the served path under the document root. Reject
        // any request containing ".." or a NUL so a peer cannot escape it
        // (GET /../../etc/passwd -> /www/../../etc/passwd). H3Server is a public
        // library export, so this guard must live here, not only in the qns
        // interop binary (QC-12).
        if (std.mem.indexOf(u8, path, "..") != null or
            std.mem.indexOfScalar(u8, path, 0) != null) return error.FileNotFound;
        // An absolute path would not be resolved against the root.
        const below = std.mem.trimStart(u8, path, "/");
        if (self.document_root.len == 0 or below.len == 0) return error.FileNotFound;
        const root = try std.Io.Dir.cwd().openDir(fileIo(), self.document_root, .{});
        defer root.close(fileIo());
        // Before the open, which would wait for the other end of a FIFO.
        if ((try root.statFile(fileIo(), below, .{})).kind != .file) return error.FileNotFound;
        const file = try root.openFile(fileIo(), below, .{});
        errdefer file.close(fileIo());
        const stat = try file.stat(fileIo());
        if (stat.kind != .file or !try isBelow(root, file)) return error.FileNotFound;
        var probe: [1]u8 = undefined;
        const n = try file.readPositionalAll(fileIo(), &probe, 0);
        if (n == 0 and stat.size > 0) return error.InputOutput;
        return .{ .file = file, .size = stat.size };
    }

    /// False if a symbolic link led out of `root`. It compares where the opened
    /// file is, so a link that changes meanwhile makes no difference.
    fn isBelow(root: std.Io.Dir, file: std.Io.File) !bool {
        var root_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        var file_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const root_path = root_buf[0 .. root.realPath(fileIo(), &root_buf) catch |err| return cannotCheck(err)];
        const file_path = file_buf[0 .. file.realPath(fileIo(), &file_buf) catch |err| return cannotCheck(err)];
        return isPathBelow(if (@import("builtin").os.tag == .windows) .windows else .posix, root_path, file_path);
    }

    /// An error of its own: `err` may be FileNotFound, which would look like a
    /// missing file.
    fn cannotCheck(err: anyerror) error{CannotCheckPath} {
        logger.warn("[h3] cannot check that a file is below the document root: {s}", .{@errorName(err)});
        return error.CannotCheckPath;
    }

    /// Whether the real path `file` is inside the directory with the real path
    /// `root`.
    pub fn isPathBelow(comptime path_type: std.fs.path.PathType, root: []const u8, file: []const u8) bool {
        var dir = root;
        while (dir.len > 0 and path_type.isSep(u8, dir[dir.len - 1])) dir.len -= 1;
        return std.mem.startsWith(u8, file, dir) and file.len > dir.len and path_type.isSep(u8, file[dir.len]);
    }

    /// Prepare HEADERS with `status` and `content_length` and, if content
    /// follows, the header of the one DATA frame that holds it.
    fn startResponse(s: *Stream, status: *const [3]u8, content_length: u64, content: bool) void {
        var section: [40]u8 = undefined;
        const section_len = encodeResponseSection(status, content_length, &section);
        var n = h3v.encodeVarint(frame_type.headers, &s.head);
        n += h3v.encodeVarint(section_len, s.head[n..]);
        @memcpy(s.head[n..][0..section_len], section[0..section_len]);
        n += section_len;
        if (content and content_length > 0) {
            n += h3v.encodeVarint(frame_type.data, s.head[n..]);
            n += h3v.encodeVarint(content_length, s.head[n..]);
        }
        s.head_len = n;
        s.phase = .sending;
    }

    /// `:status` and `content-length`, at most 2 + 5 + 22 bytes.
    fn encodeResponseSection(status: *const [3]u8, content_length: u64, out: *[40]u8) usize {
        out[0] = 0; // Required Insert Count
        out[1] = 0; // Base
        var n: usize = 2;
        n += for (qpack.static_table, 0..) |entry, i| {
            if (std.mem.eql(u8, entry.name, ":status") and std.mem.eql(u8, entry.value, status))
                break h3v.encodeIndexedStatic(i, out[n..]);
        } else qpack.encodeStaticName(qpack.static_index.status, status, out[n..]) catch unreachable;
        var digits: [20]u8 = undefined;
        const length = std.fmt.bufPrint(&digits, "{d}", .{content_length}) catch unreachable;
        n += qpack.encodeStaticName(qpack.static_index.content_length, length, out[n..]) catch unreachable;
        return n;
    }

    test "write retry policy treats only flow-control/key readiness as transient" {
        const transient = [_]anyerror{ error.WouldBlock, error.FlowControlBlocked, error.KeysNotReady };
        for (transient) |err| {
            try std.testing.expect(isRetryableTransportError(err));
        }
        try std.testing.expect(!isRetryableTransportError(error.ConnectionClosed));
    }

    /// Parse an HTTP/3 HEADERS frame payload (QPACK block) and extract :path.
    pub fn parseReqFromHeadersFrame(data: []const u8, out: []u8, rs: *ReqState) ?[]const u8 {
        var off: usize = 0;
        const t = h3v.decodeVarint(data, &off) orelse return null;
        if (t != frame_type.headers) return null;
        const l = h3v.decodeVarint(data, &off) orelse return null;
        if (l > data.len - off) return null;
        return parseReqFromHeaders(data[off..][0..@intCast(l)], out, rs);
    }

    /// Variant that parses :path from a HEADERS frame without exposing ReqState.
    pub fn parsePathFromHeadersFrame(data: []const u8, out: []u8) ?[]const u8 {
        var dummy: ReqState = .{};
        return parseReqFromHeadersFrame(data, out, &dummy);
    }

    /// Parse a QPACK header block for a request and extract :path into out.
    pub fn parseReqFromHeaders(h: []const u8, out: []u8, rs: *ReqState) ?[]const u8 {
        return parseRequest(h, out, rs) catch null;
    }

    pub const ParseError = qpack.Error || error{
        /// RFC 9114 §4.1.2.
        MalformedRequest,
        /// `:path` does not fit `out`.
        PathTooLong,
        /// Another field that is needed does not fit `rs`.
        FieldTooLong,
    };

    /// Read a request header section. Returns `:path`, which is never empty,
    /// and fills `rs`; `rs.method` stays empty if there is no `:method`.
    pub fn parseRequest(section: []const u8, out: []u8, rs: *ReqState) ParseError![]const u8 {
        try qpack.validate(section);
        var path: ?[]const u8 = null;
        var method_seen = false;
        var authority_seen = false;
        var scheme_seen = false;
        var regular_seen = false;
        var fields = try qpack.FieldIterator.init(section);
        while (try fields.next()) |field| {
            // One byte more than the longest pseudo-header name, ":authority".
            var name_buf: [11]u8 = undefined;
            const name = try field.name.decodePrefix(&name_buf);
            if (!std.mem.startsWith(u8, name, ":")) {
                regular_seen = true;
                continue;
            }
            // Pseudo-header fields come first and only once (RFC 9114 §4.3).
            if (regular_seen) return error.MalformedRequest;
            if (std.mem.eql(u8, name, ":path")) {
                if (path != null) return error.MalformedRequest;
                path = try decodeValue(field.value, out, error.PathTooLong);
            } else if (std.mem.eql(u8, name, ":method")) {
                if (method_seen) return error.MalformedRequest;
                method_seen = true;
                rs.method = try decodeValue(field.value, &rs.method_buf, error.FieldTooLong);
            } else if (std.mem.eql(u8, name, ":authority")) {
                if (authority_seen) return error.MalformedRequest;
                authority_seen = true;
                rs.authority = try decodeValue(field.value, &rs.authority_buf, error.FieldTooLong);
            } else if (std.mem.eql(u8, name, ":scheme") and !scheme_seen) {
                scheme_seen = true;
            } else return error.MalformedRequest;
        }
        // CONNECT, which has neither, is not served.
        const found = path orelse return error.MalformedRequest;
        if (found.len == 0 or !scheme_seen) return error.MalformedRequest;
        return found;
    }

    fn decodeValue(value: qpack.String, out: []u8, comptime too_long: ParseError) ParseError![]const u8 {
        return value.decode(out) catch |err| switch (err) {
            error.NoSpaceLeft => too_long,
            error.QpackDecompressionFailed => |e| e,
        };
    }

    /// Decode an HPACK Huffman-encoded string into dst; returns bytes written or null on failure.
    pub fn hpackHuffmanDecode(src: []const u8, dst: []u8) ?usize {
        const decoded = qpack.huffman.decode(src, dst) catch return null;
        return decoded.len;
    }

    /// Encode a string using HPACK Huffman table, returning owned bytes.
    pub fn hpackHuffmanEncode(alloc: std.mem.Allocator, s: []const u8) ![]u8 {
        const out = try alloc.alloc(u8, qpack.huffman.encodedLen(s));
        errdefer alloc.free(out);
        return try qpack.huffman.encode(s, out);
    }
};
