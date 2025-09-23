// Wrapper module for vendored QUIC library submodule (public API)
pub const api = @import("src/quic/api.zig");

// Re-export commonly used types from the QUIC implementation
pub const Listener = api.QuicEndpoint;
pub const Config = api.QuicConfig;

// Export the main QUIC types
pub const QuicVersion = api.QuicVersion;
pub const Role = api.Role;
pub const LoopBackend = api.LoopBackend;
pub const QuicConfig = api.QuicConfig;
pub const QuicEndpoint = api.QuicEndpoint;
pub const QuicConnection = api.QuicConnection;
pub const QuicStreamId = api.QuicStreamId;

// Export functions
pub const deriveInitialSecretsForConfig = api.deriveInitialSecretsForConfig;
pub const defaultLoopBackend = api.defaultLoopBackend;
pub const endpointInit = api.endpointInit;
pub const endpointDeinit = api.endpointDeinit;
pub const connect = api.connect;
pub const accept = api.accept;
pub const openStream = api.openStream;
pub const openUni = api.openUni;
pub const writeStream = api.writeStream;
pub const readStream = api.readStream;
pub const isStreamFinished = api.isStreamFinished;
pub const closeStream = api.closeStream;
pub const closeStreamSimple = api.closeStreamSimple;
pub const closeConnection = api.closeConnection;
pub const closeConnectionSimple = api.closeConnectionSimple;
pub const acceptStream = api.acceptStream;
pub const sendDatagram = api.sendDatagram;
pub const recvDatagram = api.recvDatagram;
pub const getNegotiatedAlpn = api.getNegotiatedAlpn;
pub const getPeerTransportParams = api.getPeerTransportParams;
pub const handshakeComplete = api.handshakeComplete;
pub const poll = api.poll;
