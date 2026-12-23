// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Loads the TLS files whose paths an application gives to `transport.zig`.
//! A file that cannot be used is an error: the caller must never go on with
//! other trust anchors, or without the certificate, that it was told to use.

const std = @import("std");
const logger = @import("quic_logger");
const x509 = @import("x509");
const api = @import("quic_api");

const Allocator = std.mem.Allocator;
pub const Error = error{ OutOfMemory, CertificateError };

/// Far above any CA bundle; stops a path like /dev/zero.
const max_file_bytes = 4 * 1024 * 1024;

fn read(allocator: Allocator, path: []const u8) ![]u8 {
    const io = std.Io.Threaded.global_single_threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_file_bytes));
}

fn refuse(path: []const u8, err: anyerror) Error {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    // The error is the contract; see the note on `warn` in connectEx.
    logger.warn("cannot use the TLS file {s}: {s}", .{ path, @errorName(err) });
    return error.CertificateError;
}

fn checkCertificate(allocator: Allocator, der: []const u8) !void {
    const cert = try x509.parseCert(allocator, der);
    cert.deinit(allocator);
}

/// All certificates in the PEM file at `path`: at least one, all well-formed.
/// Free them with `freeCertificates`.
pub fn loadCertificates(allocator: Allocator, path: []const u8) Error![]const []const u8 {
    const pem = read(allocator, path) catch |err| return refuse(path, err);
    defer allocator.free(pem);
    const ders = api.pem.parseCertificates(allocator, pem) catch |err| return refuse(path, err);
    errdefer freeCertificates(allocator, ders);
    for (ders) |der| checkCertificate(allocator, der) catch |err| return refuse(path, err);
    return ders;
}

pub fn freeCertificates(allocator: Allocator, ders: []const []const u8) void {
    for (ders) |der| allocator.free(der);
    allocator.free(ders);
}

/// The first certificate in the PEM file at `path`.
pub fn loadCertificate(allocator: Allocator, path: []const u8) Error![]u8 {
    const pem = read(allocator, path) catch |err| return refuse(path, err);
    defer allocator.free(pem);
    const der = api.pem.parseCertificate(allocator, pem) catch |err| return refuse(path, err);
    errdefer allocator.free(der);
    checkCertificate(allocator, der) catch |err| return refuse(path, err);
    return der;
}

/// The private key in the PEM file at `path`. Free it with `freeKey`.
pub fn loadKey(allocator: Allocator, path: []const u8) Error![]u8 {
    const pem = read(allocator, path) catch |err| return refuse(path, err);
    defer freeKey(allocator, pem);
    return api.pem.parsePrivateKey(allocator, pem) catch |err| refuse(path, err);
}

pub fn freeKey(allocator: Allocator, key: []const u8) void {
    std.crypto.secureZero(u8, @constCast(key));
    allocator.free(key);
}

/// Free the certificates and keys that `cfg` owns. No connection may use them.
pub fn freeCredentials(allocator: Allocator, cfg: *const api.QuicConfig) void {
    if (cfg.inline_server_cert_der) |cert| allocator.free(cert);
    if (cfg.inline_server_priv_p256) |key| freeKey(allocator, key);
    if (cfg.inline_client_cert_der) |cert| allocator.free(cert);
    if (cfg.inline_client_priv_key) |key| freeKey(allocator, key);
    if (cfg.inline_ca_chain_der) |ders| freeCertificates(allocator, ders);
    if (cfg.inline_client_ca_der) |ders| freeCertificates(allocator, ders);
}
