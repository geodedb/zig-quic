const std = @import("std");
const transport = @import("quic");

// Example QUIC server using the high-level transport API
pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Parse command-line arguments
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next(); // Skip program name

    var addr: []const u8 = "0.0.0.0";
    var port: u16 = 4433;

    if (args.next()) |bind_arg| {
        // Parse address in format "ip:port"
        if (std.mem.indexOf(u8, bind_arg, ":")) |colon_pos| {
            addr = bind_arg[0..colon_pos];
            const port_str = bind_arg[colon_pos + 1 ..];
            port = std.fmt.parseInt(u16, port_str, 10) catch {
                std.debug.print("Invalid port: {s}\n", .{port_str});
                return error.InvalidPort;
            };
        } else {
            std.debug.print("Invalid address format. Expected ip:port\n", .{});
            return error.InvalidAddress;
        }
    }

    // Configure the QUIC transport
    const config = transport.QuicTransport.Config{
        .address = addr,
        .port = port,
        .max_connections = 100,
        .idle_timeout_ms = 30000,
        // Provide valid certificates for production use.
        .cert_path = "certs/server.crt",
        .key_path = "certs/server.key",
    };

    // Initialize the transport
    var quic_transport = try transport.QuicTransport.init(allocator, config);
    defer quic_transport.deinit();

    // Start listening for connections
    try quic_transport.listen();
    std.debug.print("QUIC server listening on {s}:{d}\n", .{ config.address, config.port });

    // Accept and handle connections
    while (true) {
        // Free the connections that handlers are done with
        quic_transport.drainPendingDestroy();

        // Poll for incoming packets
        try quic_transport.poll(10);

        // Accept a new connection
        const conn = quic_transport.accept() catch |err| {
            if (err == transport.QuicError.ConnectionFailed or err == transport.QuicError.WouldBlock) {
                continue; // No connection available yet
            }
            return err;
        };

        std.debug.print("Accepted new connection\n", .{});

        // Spawn a thread to handle this connection
        const thread = try std.Thread.spawn(.{}, handleConnection, .{ &quic_transport, conn });
        thread.detach();
    }
}

/// How long a handler waits for the client to close the connection.
const linger_ms = 5_000;

fn handleConnection(server: *transport.QuicTransport, conn: *transport.QuicConnection) void {
    // Closes the connection and frees it with its streams.
    defer server.destroyConnection(conn);

    // Accept a stream
    const stream = conn.acceptStream() catch |err| {
        std.debug.print("Failed to accept stream: {}\n", .{err});
        return;
    };
    defer stream.close();

    // Read request
    var buf: [4096]u8 = undefined;
    const n = stream.read(&buf) catch |err| {
        std.debug.print("Failed to read from stream: {}\n", .{err});
        return;
    };

    std.debug.print("Received {d} bytes: {s}\n", .{ n, buf[0..n] });

    // Send response
    const response = "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Length: 13\r\n" ++
        "\r\n" ++
        "Hello, QUIC!\n";

    stream.writeAll(response) catch |err| {
        std.debug.print("Failed to write response: {}\n", .{err});
        return;
    };

    stream.finish() catch |err| {
        std.debug.print("Failed to finish the response: {}\n", .{err});
        return;
    };

    // Lost packets are repeated only while the connection is open, so let the
    // client close it when it has the whole response.
    for (0..linger_ms) |_| {
        if (conn.isDrained()) break;
        std.Io.Threaded.global_single_threaded.io().sleep(.fromMilliseconds(1), .awake) catch break;
    }

    std.debug.print("Sent response\n", .{});
}
