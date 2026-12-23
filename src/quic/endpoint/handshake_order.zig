// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Order of TLS handshake messages in the CRYPTO streams (RFC 8446 §4, §4.4;
//! RFC 9001 §4.4, §6, §8.3).
//!
//! CertificateVerify proves the Certificate before it. If TLS accepts another
//! Certificate later, the peer holds an identity it never proved. The guard
//! reads message headers from each contiguous CRYPTO stream and refuses a
//! message that is out of order before TLS sees it. It works on any split of
//! the stream and keeps no message bodies.

const std = @import("std");

/// Largest handshake message, header included. TLS buffers at most this many
/// bytes per level, so a longer message could never complete.
pub const max_message_len: usize = 65536;

const header_len = 4;

/// ServerHello.random of a HelloRetryRequest (RFC 8446 §4.1.3).
const hello_retry_random = [32]u8{
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};
/// The random follows the two bytes of legacy_version.
const random_offset = 2;

pub const Role = enum { client, server };
pub const Space = enum { initial, handshake, application };

pub const Error = error{
    /// The message is not allowed at this point (alert unexpected_message).
    UnexpectedMessage,
    /// The message is longer than `max_message_len` (alert decode_error).
    TooLarge,
};

/// What the guard has to know about the connection that is not in the stream.
pub const Context = struct {
    /// Server: the client was asked for a certificate.
    client_cert_requested: bool = false,
    /// Server: TLS answered the first ClientHello with a HelloRetryRequest.
    hello_retry_sent: bool = false,
};

/// TLS HandshakeType values that may appear in a CRYPTO stream.
const Type = struct {
    const client_hello: u8 = 1;
    const server_hello: u8 = 2;
    const new_session_ticket: u8 = 4;
    const encrypted_extensions: u8 = 8;
    const certificate: u8 = 11;
    const certificate_request: u8 = 13;
    const certificate_verify: u8 = 15;
    const finished: u8 = 20;
};

/// The message that is expected next.
const Next = enum {
    client_hello,
    second_client_hello,
    server_hello,
    server_hello_after_retry,
    encrypted_extensions,
    request_or_certificate,
    certificate,
    /// Server only: the client's first message, Certificate or Finished.
    client_flight,
    certificate_verify,
    finished,
    tickets,
    nothing,
};

/// Guard for one CRYPTO stream. A plain value: check a copy, and keep the copy
/// only when TLS has accepted the same bytes.
pub const Guard = struct {
    role: Role,
    next: Next,
    header: [header_len]u8 = undefined,
    header_seen: u8 = 0,
    body_len: u32 = 0,
    body_seen: u32 = 0,
    /// The current ServerHello still matches the HelloRetryRequest random.
    is_retry: bool = false,
    /// Position inside a client Certificate, up to its list length.
    cert_context_len: u8 = 0,
    cert_list_nonempty: bool = false,

    pub fn init(role: Role, space: Space) Guard {
        return .{ .role = role, .next = switch (space) {
            .initial => if (role == .server) .client_hello else .server_hello,
            .handshake => if (role == .server) .client_flight else .encrypted_extensions,
            .application => if (role == .server) .nothing else .tickets,
        } };
    }

    /// Check the next contiguous bytes of the stream.
    pub fn feed(self: *Guard, ctx: Context, data: []const u8) Error!void {
        var rest = data;
        while (rest.len > 0) {
            if (self.header_seen < header_len) {
                if (self.header_seen == 0) try self.checkType(ctx, rest[0]);
                self.header[self.header_seen] = rest[0];
                self.header_seen += 1;
                rest = rest[1..];
                if (self.header_seen < header_len) continue;
                try self.beginBody();
            } else {
                const n: usize = @min(rest.len, self.body_len - self.body_seen);
                self.inspectBody(rest[0..n]);
                self.body_seen += @intCast(n);
                rest = rest[n..];
            }
            if (self.body_seen == self.body_len) try self.endMessage();
        }
    }

    /// Server: TLS cannot answer before more of a ClientHello arrives, the first
    /// one or the one after a HelloRetryRequest.
    pub fn awaitsClientHello(self: *const Guard, ctx: Context) bool {
        return switch (self.next) {
            .client_hello => true,
            .second_client_hello => ctx.hello_retry_sent,
            else => false,
        };
    }

    fn checkType(self: *const Guard, ctx: Context, kind: u8) Error!void {
        const allowed = switch (self.next) {
            .client_hello => kind == Type.client_hello,
            .second_client_hello => kind == Type.client_hello and ctx.hello_retry_sent,
            .server_hello, .server_hello_after_retry => kind == Type.server_hello,
            .encrypted_extensions => kind == Type.encrypted_extensions,
            .request_or_certificate => kind == Type.certificate_request or kind == Type.certificate,
            .certificate => kind == Type.certificate,
            .client_flight => kind == if (ctx.client_cert_requested) Type.certificate else Type.finished,
            .certificate_verify => kind == Type.certificate_verify,
            .finished => kind == Type.finished,
            .tickets => kind == Type.new_session_ticket,
            .nothing => false,
        };
        if (!allowed) return error.UnexpectedMessage;
    }

    fn beginBody(self: *Guard) Error!void {
        self.body_len = std.mem.readInt(u24, self.header[1..4], .big);
        self.body_seen = 0;
        if (header_len + @as(usize, self.body_len) > max_message_len) return error.TooLarge;
        self.is_retry = self.header[0] == Type.server_hello;
        self.cert_context_len = 0;
        self.cert_list_nonempty = false;
    }

    fn inspectBody(self: *Guard, bytes: []const u8) void {
        switch (self.header[0]) {
            Type.server_hello => self.inspectServerHello(bytes),
            Type.certificate => self.inspectCertificate(bytes),
            else => {},
        }
    }

    fn inspectServerHello(self: *Guard, bytes: []const u8) void {
        for (bytes, self.body_seen..) |byte, pos| {
            if (pos < random_offset) continue;
            if (pos >= random_offset + hello_retry_random.len) return;
            if (byte != hello_retry_random[pos - random_offset]) self.is_retry = false;
        }
    }

    /// Certificate: context length (1), context, list length (3), list.
    fn inspectCertificate(self: *Guard, bytes: []const u8) void {
        for (bytes, self.body_seen..) |byte, pos| {
            if (pos == 0) {
                self.cert_context_len = byte;
                continue;
            }
            const list_len_at = 1 + @as(usize, self.cert_context_len);
            if (pos < list_len_at) continue;
            if (pos >= list_len_at + 3) return;
            if (byte != 0) self.cert_list_nonempty = true;
        }
    }

    fn endMessage(self: *Guard) Error!void {
        self.header_seen = 0;
        const retry = self.is_retry and self.body_len >= random_offset + hello_retry_random.len;
        self.next = switch (self.next) {
            .client_hello => .second_client_hello,
            .second_client_hello => .nothing,
            .server_hello => if (retry) .server_hello_after_retry else .nothing,
            // RFC 8446 §4.1.4: a second HelloRetryRequest is fatal.
            .server_hello_after_retry => if (retry) return error.UnexpectedMessage else .nothing,
            .encrypted_extensions => .request_or_certificate,
            .request_or_certificate => if (self.header[0] == Type.certificate) .certificate_verify else .certificate,
            .certificate => .certificate_verify,
            .client_flight => if (self.header[0] == Type.finished)
                .nothing
            else if (self.cert_list_nonempty)
                .certificate_verify
            else
                // No certificate, so nothing to prove (RFC 8446 §4.4.3).
                .finished,
            .certificate_verify => .finished,
            .finished => .nothing,
            .tickets => .tickets,
            .nothing => .nothing,
        };
    }
};

/// The guards of one connection, one for each CRYPTO stream.
pub const Guards = struct {
    initial: Guard,
    handshake: Guard,
    application: Guard,

    pub fn init(role: Role) Guards {
        return .{
            .initial = Guard.init(role, .initial),
            .handshake = Guard.init(role, .handshake),
            .application = Guard.init(role, .application),
        };
    }
};
