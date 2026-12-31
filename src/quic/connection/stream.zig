// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Stream management for QUIC connections.
//!
//! RFC 9000 §2: Streams (bidirectional and unidirectional)
//! RFC 9000 §3: Stream States
//! RFC 9000 §4: Flow Control

const std = @import("std");
const logger = @import("quic_logger");

/// RFC 9000 §3.1 send-side states.
pub const SendState = enum {
    Ready,
    Send,
    DataSent,
    ResetSent,

    pub fn canWrite(self: SendState) bool {
        return switch (self) {
            .Ready, .Send => true,
            .DataSent, .ResetSent => false,
        };
    }
};

/// RFC 9000 §3.2 receive-side states.
pub const ReceiveState = enum {
    Recv,
    SizeKnown,
    DataRead,
    ResetRead,

    pub fn terminal(self: ReceiveState) bool {
        return switch (self) {
            .DataRead, .ResetRead => true,
            .Recv, .SizeKnown => false,
        };
    }
};

/// What one read of a stream returned.
pub const StreamRead = struct {
    /// Bytes copied.
    len: usize,
    /// The peer finished the stream and every byte has been read.
    fin: bool,
};

/// Data segment for stream reassembly.
pub const Segment = struct {
    off: u64,
    data: []u8,
    /// Length of the allocation `data` starts, when larger than `data.len`
    /// (data contiguous with the segment is appended in place, SONNY-6649);
    /// 0 when the allocation is exactly `data`. Free with freeSegment().
    cap: usize = 0,

    /// Offset after the last byte.
    fn end(self: Segment) u64 {
        return self.off + self.data.len;
    }

    /// The whole allocation behind `data`.
    pub fn allocation(self: Segment) []u8 {
        return if (self.cap > self.data.len) self.data.ptr[0..self.cap] else self.data;
    }
};

/// Free a segment's buffer, including capacity beyond `data.len`.
pub fn freeSegment(alloc: std.mem.Allocator, seg: Segment) void {
    alloc.free(seg.allocation());
}

/// Capacity a stream keeps for its next data once the application read what it
/// had. Enough for a dozen full packets between two reads, so that a steady
/// transfer does not allocate per read, and small next to a window for each of
/// a thousand idle streams.
const idle_inbox_capacity = 16 * 1024;

/// The same for the list of segments: a few holes are common after a loss.
const idle_segment_capacity = 64;

/// More than four times what is used, and worth giving back.
fn hasSpare(capacity: usize, used: usize, keep: usize) bool {
    return capacity > keep and capacity / 4 > used;
}

/// Shrink `list` to twice its length, but not below `keep`. The capacity falls
/// a lot each time, so the copies cost no more than filling the list did.
fn releaseSpare(comptime T: type, list: *std.ArrayList(T), alloc: std.mem.Allocator, keep: usize) void {
    const used = list.items.len;
    if (!hasSpare(list.capacity, used, keep)) return;
    const target = @max(keep, 2 * used);
    list.items.len = target;
    list.shrinkAndFree(alloc, target);
    list.items.len = used;
}

/// Stream receive state - handles out-of-order delivery and reassembly.
/// RFC 9000 §3: Stream States
pub const StreamRx = struct {
    state: ReceiveState = .Recv,
    recv_off: u64 = 0,
    inbox: std.ArrayList(u8),
    inbox_read_off: usize = 0,
    bufs: std.ArrayList(Segment),
    fin_off: ?u64 = null,
    // PHASE 42 PART 9: Per-stream flow control tracking (RFC 9000 §4.2)
    local_max_stream_data: u64 = 0, // Current receive window limit for this stream
    last_sent_max_stream_data: u64 = 0, // Last MAX_STREAM_DATA value sent to peer
    // PHASE 42 PART 18: RTT-based autotuning (RFC 9000 §4.3, quiche flowcontrol.rs)
    last_window_update_time_us: u64 = 0, // Timestamp of last window expansion (microseconds)
    // PHASE 46: Quinn-style flow control tracking
    initial_window_size: u64 = 0, // Initial window size for threshold calculation
    // PHASE 57 PART 11: Track bytes consumed by application (like quinn's assembler.bytes_read())
    bytes_consumed_total: u64 = 0, // Total bytes consumed by application via readStream()
    // Flow-control bookkeeping: stream needs MAX_STREAM_DATA emission.
    fc_dirty: bool = false,
    // RFC 9000 §4: receive-side flow control accounting (QC-01).
    // `buffered_bytes` is the number of bytes currently held in `bufs` (i.e.
    // received out-of-order and not yet drained into `inbox`), used to bound
    // out-of-order buffering. `highest_off` is the highest absolute byte offset
    // ever received on this stream (max of offset+len seen), used to compute the
    // per-stream contribution to connection-level flow control.
    buffered_bytes: u64 = 0,
    highest_off: u64 = 0,
    /// Bytes of this stream returned to the connection window: read or
    /// discarded (connection/recv_credit.zig).
    conn_credited: u64 = 0,
    /// Diagnostic counter (SONNY-6475): buffered segments examined by
    /// insert() and tryDrain(). Lets tests bound the reassembly work per
    /// received packet.
    reassembly_steps: u64 = 0,
    /// `acceptNewStream` returned this stream, so it is not queued again.
    accepted: bool = false,
    /// `readStreamResult` told the application that the stream is complete.
    end_reported: bool = false,
    /// Nobody reads this stream any more (stream_discard.zig). `recv_off` then
    /// follows `highest_off`, so everything that arrives counts as delivered
    /// and nothing is buffered.
    discarded: bool = false,
    /// The part of `bufs` that Connection.buffered_segments counts already.
    counted_segments: usize = 0,
    /// The stream is in `incoming_stream_queue`.
    queued: bool = false,
    /// The stream was in `incoming_stream_queue`, now or before.
    offered: bool = false,

    pub fn init() StreamRx {
        return .{
            .state = .Recv,
            .recv_off = 0,
            .inbox = .empty,
            .inbox_read_off = 0,
            .bufs = .empty,
            .fin_off = null,
            .local_max_stream_data = 0,
            .last_sent_max_stream_data = 0,
            .last_window_update_time_us = 0,
            .initial_window_size = 0,
            .bytes_consumed_total = 0,
            .fc_dirty = false,
            .buffered_bytes = 0,
            .highest_off = 0,
            .conn_credited = 0,
            .reassembly_steps = 0,
        };
    }

    pub fn deinit(self: *StreamRx, alloc: *std.mem.Allocator) void {
        for (self.bufs.items) |seg| freeSegment(alloc.*, seg);
        self.bufs.deinit(alloc.*);
        self.inbox.deinit(alloc.*);
    }

    /// Give up reading and free what is buffered.
    pub fn discard(self: *StreamRx, alloc: std.mem.Allocator) void {
        for (self.bufs.items) |seg| freeSegment(alloc, seg);
        self.bufs.clearAndFree(alloc);
        self.inbox.clearAndFree(alloc);
        self.inbox_read_off = 0;
        self.buffered_bytes = 0;
        self.recv_off = @max(self.recv_off, self.highest_off);
        self.discarded = true;
        self.refreshState();
    }

    pub fn available(self: *const StreamRx) usize {
        return self.inbox.items.len - self.inbox_read_off;
    }

    pub fn readInto(self: *StreamRx, out: []u8) usize {
        const readable = self.available();
        const n = @min(out.len, readable);
        if (n == 0) return 0;

        const start = self.inbox_read_off;
        const end = start + n;
        @memcpy(out[0..n], self.inbox.items[start..end]);
        self.inbox_read_off = end;

        if (self.inbox_read_off == self.inbox.items.len) {
            self.inbox.clearRetainingCapacity();
            self.inbox_read_off = 0;
        } else if (self.inbox_read_off >= 4096 and self.inbox_read_off * 2 >= self.inbox.items.len) {
            const rem = self.inbox.items.len - self.inbox_read_off;
            std.mem.copyForwards(u8, self.inbox.items[0..rem], self.inbox.items[self.inbox_read_off..]);
            self.inbox.shrinkRetainingCapacity(rem);
            self.inbox_read_off = 0;
        }

        self.refreshState();
        return n;
    }

    /// Record a FIN offset and reject conflicting final sizes.
    pub fn recordFin(self: *StreamRx, final_off: u64) !void {
        if (self.state == .ResetRead or self.state == .DataRead) return error.StreamStopped;
        if (self.fin_off) |known| {
            if (known != final_off) return error.FinalSizeError;
        }
        if (final_off < self.recv_off) return error.FinalSizeError;
        // RFC 9000 §4.5: below data already received (SONNY-6486).
        if (final_off < self.highest_off) return error.FinalSizeError;
        self.fin_off = final_off;
        self.refreshState();
    }

    /// Mark the receive side reset by the peer and cap the known final size.
    ///
    /// RFC 9000 §4.5 (NEW-SEC-02): the reset's final size MUST be consistent with
    /// any final size already established (e.g. from a FIN) and MUST NOT be
    /// smaller than data already received; otherwise it is a FINAL_SIZE_ERROR.
    /// Previously this overwrote fin_off unconditionally, allowing a peer to
    /// corrupt receive-state bookkeeping.
    ///
    /// A reset that follows the FIN and all data changes nothing: the stream
    /// is complete (RFC 9000 §3.2, "Data Recvd").
    pub fn recordReset(self: *StreamRx, final_size: u64) !void {
        if (self.fin_off) |known| {
            if (known != final_size) return error.FinalSizeError;
        }
        if (final_size < self.recv_off) return error.FinalSizeError;
        // Below data already received, buffered or not (SONNY-6486: a final
        // size cutting through a buffered segment was accepted).
        if (final_size < self.highest_off) return error.FinalSizeError;
        if (self.fin_off != null and self.recv_off >= final_size) return;
        self.fin_off = final_size;
        self.state = .ResetRead;
    }

    /// Refresh the explicit receive state from offset/final-size bookkeeping.
    pub fn refreshState(self: *StreamRx) void {
        if (self.state == .ResetRead) return;
        if (self.fin_off) |f| {
            self.state = if (self.recv_off >= f and self.available() == 0) .DataRead else .SizeKnown;
        } else {
            self.state = .Recv;
        }
    }

    /// Index of the first buffered segment starting at or after `off`.
    /// `bufs` is kept sorted by offset.
    fn segmentLowerBound(self: *StreamRx, off: u64) usize {
        var lo: usize = 0;
        var hi: usize = self.bufs.items.len;
        while (lo < hi) {
            self.reassembly_steps +%= 1;
            const mid = lo + (hi - lo) / 2;
            if (self.bufs.items[mid].off < off) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Buffer a data segment for reassembly, keeping `bufs` sorted by
    /// offset and free of overlaps: every byte is held at most once, so the
    /// bytes held never exceed the flow control credit the peer used for
    /// them. Of two copies of a byte the first one stays. Data that starts
    /// where the preceding segment ends is appended to it (SONNY-6649): a
    /// run of contiguous data is one segment however many STREAM frames
    /// carried it, so a sender of small frames behind one lost packet stays
    /// at one segment.
    ///
    /// SONNY-6475: segments used to be appended and the whole list sorted
    /// and walked on every received packet. After one early loss in a large
    /// window (thousands of segments buffered behind the hole) each packet
    /// cost a full sort, the receiver fell behind, its socket overflowed, and
    /// a transfer beyond the initial window slowed to a crawl. Insertion is
    /// now a binary search and draining touches only the contiguous prefix.
    ///
    /// On an error the data is not stored: the packet must not be acknowledged.
    pub fn insert(self: *StreamRx, alloc: *std.mem.Allocator, off: u64, data: []const u8) error{OutOfMemory}!void {
        if (self.state == .ResetRead or self.state == .DataRead) return;
        var seg_off = off;
        var bytes = data;
        if (seg_off < self.recv_off) {
            const delivered = self.recv_off - seg_off;
            if (delivered >= bytes.len) return;
            bytes = bytes[@intCast(delivered)..];
            seg_off = self.recv_off;
        }
        if (bytes.len == 0) return;
        const at = self.segmentLowerBound(seg_off);
        // Drop what the preceding segment holds; the rest, if any, starts
        // where that segment ends. No other segment starts before that.
        if (at > 0) {
            const prev_end = self.bufs.items[at - 1].end();
            if (prev_end > seg_off) {
                const covered = prev_end - seg_off;
                if (covered >= bytes.len) return;
                bytes = bytes[@intCast(covered)..];
                seg_off = prev_end;
            }
        }
        // Segments [at, last) lie within the new data, which takes them in.
        // A segment that reaches beyond it stays as it is, however large, and
        // the new data ends where that one starts.
        const new_end = seg_off + bytes.len;
        var last = at;
        while (last < self.bufs.items.len and self.bufs.items[last].end() <= new_end) : (last += 1) {
            self.reassembly_steps +%= 1;
        }
        if (last < self.bufs.items.len and self.bufs.items[last].off < new_end) {
            bytes = bytes[0..@intCast(self.bufs.items[last].off - seg_off)];
        }
        if (bytes.len == 0) return;
        // An exact retransmission.
        if (last == at + 1 and self.bufs.items[at].data.len == bytes.len) return;
        try self.store(alloc.*, seg_off, bytes, at, last);
    }

    /// Whether insert() of `len` bytes at `off` would leave one segment more:
    /// the data cannot be read yet, does not continue or repeat a segment,
    /// and does not take one in.
    pub fn addsSegment(self: *StreamRx, off: u64, len: usize) bool {
        if (self.discarded or self.state == .ResetRead or self.state == .DataRead) return false;
        if (len == 0 or off <= self.recv_off) return false;
        const at = self.segmentLowerBound(off);
        if (at > 0 and self.bufs.items[at - 1].end() >= off) return false;
        if (at == self.bufs.items.len) return true;
        const next = self.bufs.items[at];
        return next.off > off and next.end() - off > len;
    }

    /// Put `bytes` into `bufs` in place of the segments [at, last), which lie
    /// within them and whose data is kept.
    fn store(self: *StreamRx, alloc: std.mem.Allocator, off: u64, bytes: []const u8, at: usize, last: usize) error{OutOfMemory}!void {
        const inside = self.bufs.items[at..last];
        if (at > 0 and self.bufs.items[at - 1].end() == off) {
            const prev = &self.bufs.items[at - 1];
            if (appendToSegment(alloc, prev, bytes)) {
                self.takeIn(alloc, prev.data[prev.data.len - bytes.len ..], off, inside);
                if (inside.len > 0) self.replaceSegments(alloc, at, last, &.{});
                return;
            } else |_| {}
        }
        // store a copy of segment
        const owned = try alloc.dupe(u8, bytes);
        const seg = Segment{ .off = off, .data = owned };
        if (inside.len == 0) {
            self.bufs.insert(alloc, at, seg) catch |err| {
                alloc.free(owned);
                return err;
            };
            self.buffered_bytes += bytes.len;
            return;
        }
        self.takeIn(alloc, owned, off, inside);
        self.replaceSegments(alloc, at, last, &.{seg});
    }

    fn replaceSegments(self: *StreamRx, alloc: std.mem.Allocator, at: usize, last: usize, by: []const Segment) void {
        self.bufs.replaceRangeAssumeCapacity(at, last - at, by);
        releaseSpare(Segment, &self.bufs, alloc, idle_segment_capacity);
    }

    /// `dst`, the data at `off`, now stands for the segments `inside` as
    /// well: copy what they hold over it and free them.
    fn takeIn(self: *StreamRx, alloc: std.mem.Allocator, dst: []u8, off: u64, inside: []const Segment) void {
        self.buffered_bytes += dst.len;
        for (inside) |seg| {
            @memcpy(dst[@intCast(seg.off - off)..][0..seg.data.len], seg.data);
            self.buffered_bytes -= seg.data.len;
            freeSegment(alloc, seg);
        }
    }

    /// Append `bytes` to `seg` in place, growing its allocation by at least
    /// its current size (at most 1 MiB at a time), so that a run built from
    /// many small frames costs amortized O(bytes). There is no minimum: with
    /// one, thousands of tiny segments would allocate far more than they hold.
    fn appendToSegment(alloc: std.mem.Allocator, seg: *Segment, bytes: []const u8) !void {
        const used = seg.data.len;
        const cap = seg.allocation().len;
        if (used + bytes.len > cap) {
            const step = @max(bytes.len, @min(cap, 1 << 20));
            const grown = try alloc.realloc(seg.allocation(), used + step);
            seg.data = grown[0..used];
            seg.cap = grown.len;
        }
        @memcpy(seg.data.ptr[used .. used + bytes.len], bytes);
        seg.data = seg.data.ptr[0 .. used + bytes.len];
    }

    /// Give back inbox memory after a read. The credit for the data that was
    /// read returns to the peer, which could otherwise fill one stream after
    /// another and make each keep its largest buffer.
    pub fn trimInbox(self: *StreamRx, alloc: std.mem.Allocator) void {
        const unread = self.available();
        if (!hasSpare(self.inbox.capacity, unread, idle_inbox_capacity)) return;
        std.mem.copyForwards(u8, self.inbox.items[0..unread], self.inbox.items[self.inbox_read_off..]);
        self.inbox.items.len = unread;
        self.inbox_read_off = 0;
        releaseSpare(u8, &self.inbox, alloc, idle_inbox_capacity);
    }

    /// Try to drain contiguous segments into the inbox. Only the sorted
    /// prefix that starts at or before `recv_off` is examined; overlapping
    /// segments contribute just their bytes past `recv_off`. On an error the
    /// data that did not fit stays in `bufs`.
    pub fn tryDrain(self: *StreamRx, alloc: *std.mem.Allocator) error{OutOfMemory}!void {
        defer self.refreshState();
        var consumed: usize = 0;
        defer self.dropDrained(alloc.*, consumed);
        for (self.bufs.items) |seg| {
            self.reassembly_steps +%= 1;
            if (seg.off > self.recv_off) break;
            const seg_end = seg.off + @as(u64, seg.data.len);
            if (seg_end > self.recv_off) {
                const fresh = seg.data[@intCast(self.recv_off - seg.off)..];
                try self.inbox.appendSlice(alloc.*, fresh);
                self.recv_off = seg_end;
            }
            self.buffered_bytes -|= seg.data.len;
            freeSegment(alloc.*, seg);
            consumed += 1;
        }
    }

    /// Remove the first `count` segments, which were freed.
    fn dropDrained(self: *StreamRx, alloc: std.mem.Allocator, count: usize) void {
        if (count == 0) return;
        const items = self.bufs.items;
        std.mem.copyForwards(Segment, items[0 .. items.len - count], items[count..]);
        self.bufs.items.len -= count;
        releaseSpare(Segment, &self.bufs, alloc, idle_segment_capacity);
    }

    /// The stream ended without data, and the application has not heard of
    /// it yet: only the accept queue tells it.
    pub fn emptyEndPending(self: *const StreamRx) bool {
        return self.queued and self.fin_off == 0;
    }

    /// Check if stream is finished (FIN received and all data delivered).
    pub fn isFinished(self: *const StreamRx) bool {
        if (self.state.terminal()) return true;
        return if (self.fin_off) |f| self.recv_off >= f else false;
    }
};

/// Stream transmit state - tracks send offset and FIN flag.
/// RFC 9000 §3: Stream States
pub const StreamTx = struct {
    state: SendState = .Ready,
    off: u64 = 0,
    fin_sent: bool = false,
    aborted: bool = false,
    // PHASE 42 PART 10: Per-stream send-side flow control (RFC 9000 §4.2)
    peer_max_stream_data: u64 = 0, // Peer's receive window limit for this stream
    /// Packets carrying this stream's STREAM frames that are tracked for
    /// retransmission and not yet acknowledged. With the FIN sent, zero means
    /// the peer has everything: RFC 9000 §3.1 "Data Recvd" (SONNY-6478).
    retx_outstanding: u32 = 0,
    /// What the stream waits for; see connection/writable.zig.
    wait: enum {
        none,
        /// MAX_STREAMS, before any frame may name the stream.
        stream_limit,
        /// Credit to send data.
        data,
        /// In `writable_streams`, until the application takes it.
        reported,
    } = .none,

    /// RFC 9000 §3.1: the send side needs no more state once all data and
    /// the FIN are acknowledged ("Data Recvd") or the stream was reset.
    /// RESET_STREAM is not tracked for acknowledgement, so "Reset Sent"
    /// counts as terminal.
    pub fn sendTerminal(self: *const StreamTx) bool {
        if (self.aborted) return true;
        return self.fin_sent and self.retx_outstanding == 0;
    }

    pub fn canWrite(self: *const StreamTx) !void {
        if (!self.state.canWrite()) return error.StreamStopped;
        if (self.fin_sent or self.aborted) return error.StreamStopped;
    }

    pub fn recordDataSent(self: *StreamTx, bytes: u64, fin: bool) !void {
        try self.canWrite();
        self.off +%= bytes;
        if (fin) {
            self.fin_sent = true;
            self.state = .DataSent;
        } else if (bytes > 0) {
            self.state = .Send;
        }
    }

    pub fn recordFinSent(self: *StreamTx) !void {
        try self.canWrite();
        self.fin_sent = true;
        self.state = .DataSent;
    }

    pub fn recordResetSent(self: *StreamTx) !void {
        try self.canWrite();
        self.aborted = true;
        self.state = .ResetSent;
    }
};
