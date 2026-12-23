// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 CodePros

const std = @import("std");

/// Readers-writer synchronization for endpoint poll() vs concurrent stream I/O.
///
/// Endpoint poll mutates connection stream state for all active connections.
/// Handler threads doing read/write on the same connection tree must not race
/// with poll's mutable map access.
///
/// Several threads may poll at the same time, and several may do I/O, but never
/// both. The two sides take turns: once a thread waits, new ones of the other
/// side queue up behind it. When the running ones have left, all threads that
/// wait on the next side get in together. So neither side can starve the other,
/// however many threads it has.
///
/// Leave on the thread that entered. Entering can be nested on one thread.
pub const PollSync = struct {
    mu: std.Io.Mutex = std.Io.Mutex.init,
    cv: std.Io.Condition = .init,
    /// True while a thread polls or waits to poll.
    poll_requested: bool = false,
    active_polls: u32 = 0,
    active_io_count: u32 = 0,
    waiting_polls: u32 = 0,
    waiting_ios: u32 = 0,
    /// Counts how often waiting threads were let in. Whoever lets them in also
    /// counts them as active, so nobody can slip in before they wake up.
    poll_turn: u64 = 0,
    io_turn: u64 = 0,

    /// Waits for running polls. A callback of the endpoint must not call this:
    /// it would wait for the poll that runs it, so this panics. See `tryEnterIo`.
    pub fn enterIo(self: *PollSync) void {
        if (!self.tryEnterIo()) deadlock("PollSync.enterIo", "a poll");
    }

    /// As enterIo, but return false if this thread is polling.
    pub fn tryEnterIo(self: *PollSync) bool {
        switch (heldByThread(self)) {
            .io => push(self, .io, false),
            .poll => return false,
            .none => {
                const io = threadedIo();
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                if (self.active_polls + self.waiting_polls == 0) {
                    self.active_io_count += 1;
                } else {
                    self.waiting_ios += 1;
                    const turn = self.io_turn;
                    while (self.io_turn == turn) self.cv.waitUncancelable(io, &self.mu);
                }
                push(self, .io, true);
            },
        }
        return true;
    }

    pub fn leaveIo(self: *PollSync) void {
        if (!pop(self, .io)) return;
        const io = threadedIo();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        self.active_io_count -= 1;
        if (self.active_io_count == 0) self.admitPolls();
    }

    /// Waits for running I/O. Inside `enterIo` on the same thread that would be
    /// for itself, so this panics.
    pub fn enterPoll(self: *PollSync) void {
        switch (heldByThread(self)) {
            .io => deadlock("PollSync.enterPoll", "enterIo"),
            // Part of the outer poll. Queueing behind waiting I/O, which
            // waits for that one, would never end.
            .poll => push(self, .poll, false),
            .none => {
                const io = threadedIo();
                self.mu.lockUncancelable(io);
                defer self.mu.unlock(io);
                self.waitForPollTurn(io);
            },
        }
    }

    /// As enterPoll, but return false if another thread polls or waits to, or
    /// if this thread is inside enterIo or a poll.
    pub fn tryEnterPoll(self: *PollSync) bool {
        if (heldByThread(self) != .none) return false;
        const io = threadedIo();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.poll_requested) return false;
        self.waitForPollTurn(io);
        return true;
    }

    pub fn leavePoll(self: *PollSync) void {
        if (!pop(self, .poll)) return;
        const io = threadedIo();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        self.active_polls -= 1;
        self.poll_requested = self.active_polls + self.waiting_polls != 0;
        // Polls wait beside a running poll only behind I/O, so I/O is next.
        if (self.active_polls == 0) self.admitIo();
    }

    /// Whether the calling thread is inside a poll, for example in a callback.
    pub fn isPolling(self: *PollSync) bool {
        return heldByThread(self) == .poll;
    }

    /// Caller holds `mu`.
    fn waitForPollTurn(self: *PollSync, io: std.Io) void {
        self.poll_requested = true;
        if (self.active_io_count + self.waiting_ios == 0) {
            self.active_polls += 1;
        } else {
            self.waiting_polls += 1;
            const turn = self.poll_turn;
            while (self.poll_turn == turn) self.cv.waitUncancelable(io, &self.mu);
        }
        push(self, .poll, true);
    }

    /// Caller holds `mu`.
    fn admitPolls(self: *PollSync) void {
        if (self.waiting_polls == 0) return;
        self.active_polls += self.waiting_polls;
        self.waiting_polls = 0;
        self.poll_turn += 1;
        self.cv.broadcast(threadedIo());
    }

    /// Caller holds `mu`.
    fn admitIo(self: *PollSync) void {
        if (self.waiting_ios == 0) return;
        self.active_io_count += self.waiting_ios;
        self.waiting_ios = 0;
        self.io_turn += 1;
        self.cv.broadcast(threadedIo());
    }
};

fn threadedIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// This thread is about to wait for itself. A panic also in release builds:
/// the alternative is a thread that polls no more, without a trace.
fn deadlock(comptime what: []const u8, comptime inside: []const u8) noreturn {
    @panic(what ++ " called inside " ++ inside ++ " of the same thread, which would never return");
}

const Kind = enum { none, io, poll };

/// What a thread has entered, innermost last.
const Frame = struct {
    sync: *PollSync,
    kind: Kind,
    /// The outermost one of its kind, which the counters of `sync` include.
    counted: bool,
};

threadlocal var frames: [16]Frame = undefined;
threadlocal var frame_count: usize = 0;

fn heldByThread(sync: *PollSync) Kind {
    for (frames[0..frame_count]) |frame| {
        if (frame.sync == sync) return frame.kind;
    }
    return .none;
}

fn push(sync: *PollSync, kind: Kind, counted: bool) void {
    std.debug.assert(frame_count < frames.len);
    frames[frame_count] = .{ .sync = sync, .kind = kind, .counted = counted };
    frame_count += 1;
}

fn pop(sync: *PollSync, kind: Kind) bool {
    std.debug.assert(frame_count > 0);
    frame_count -= 1;
    const frame = frames[frame_count];
    std.debug.assert(frame.sync == sync and frame.kind == kind);
    return frame.counted;
}
