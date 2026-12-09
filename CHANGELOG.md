# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `nquic_lib:stop_sending/3`: stop reading a stream. The call sends STOP_SENDING (RFC 9000 §3.5), drops the buffered data, and gives the credit of that data and of every later octet of the stream back to the peer. A lost STOP_SENDING goes out again until the final size of the stream is known
- `nquic_lib:send_capped/4` and `nquic_lib:send_capped_noflush/4`: queue the part of a piece that the flow control windows and the send buffer allow, and return the count of octets queued. FIN goes out with the last octet. A `{stream_writable, StreamId}` event follows a partial send. A window limit sends DATA_BLOCKED or STREAM_DATA_BLOCKED one time for each limit (RFC 9000 §4.1)
- `initial_max_data`, `initial_max_stream_data_bidi_local`, `initial_max_stream_data_bidi_remote` and `initial_max_stream_data_uni` keys in the `transport` submap of `nquic:listen/2` and `nquic:connect/3`: the receive windows that the endpoint advertises (RFC 9000 §18.2). A bad value is `{error, {opts, {invalid_option, Key}}}`

### Changed

- Receive credit follows consumption. MAX_STREAM_DATA and MAX_DATA move the limit to the octets consumed plus one window, when less than half of a window is free. An octet is consumed when `nquic_lib:recv/2` returns it, when `stop_sending/3` drops it, or when the peer resets its stream. The receive buffer of a stream holds at most its window, and the buffers of a connection hold at most `initial_max_data`. Data that arrives does not move a limit. The owner must read every accepted stream to its end or stop it, or the peer stops sending when the windows are full
- The `{stream_writable, StreamId}` events of one turn come in stream ID order. They came in the order of an internal map, so with more than 32 blocked streams an owner that sent in event order starved the streams at the end of that order
- `nquic_lib:recv/2` sends the MAX_STREAM_DATA or MAX_DATA frame that a read frees
- DATA_BLOCKED and STREAM_DATA_BLOCKED from the peer send the current limit again when it is above the limit of the peer, and grant no more credit

### Fixed

- The MAX_STREAM_DATA that refreshes a stream window, and the answer to STREAM_DATA_BLOCKED, use the window of the stream type. They used `initial_max_stream_data_bidi_local` for every stream
- A DATA_BLOCKED or STREAM_DATA_BLOCKED near 2^62 no longer crashes the owner with a limit that does not fit in a varint. Every limit is capped at 2^62-1
- The send calls refuse data after a FIN on the same stream with `stream_closed`, whether the FIN is still queued or already sent. They queued the data past the final size of the stream, and the peer closed the connection with FINAL_SIZE_ERROR (RFC 9000 §4.5). An empty piece with FIN is still accepted
- The send calls and `close_stream/2` refuse a unidirectional stream that the peer opened, and a peer stream that the peer has not opened, with `stream_state_error` (RFC 9000 §19.8). A stream that is closed and reclaimed gives `stream_closed`. They opened a stream with that ID
- The send calls and `close_stream/2` refuse a local stream that `open_stream/2` has not returned with `stream_state_error`. They opened the stream without the check against the stream limit of the peer (RFC 9000 §4.6), and a later `open_stream/2` returned the same ID and replaced the live stream
- `nquic_lib:reset_stream/3` refuses a unidirectional stream that the peer opened with `stream_state_error`. It queued RESET_STREAM on a stream with no send side, and the peer closed the connection with STREAM_STATE_ERROR (RFC 9000 §19.4)
- A stream that a window held before its first octet gets `{stream_writable, StreamId}` when the window opens. A `send_capped/4` that queued 0 octets, or a refused `send/3` or `send_fin/3`, did not store the stream limits, so the stream never became writable
- `nquic_lib:flush/1` and `flush_notimers/1` build and send the 1-RTT data in chunks of at most 131072 octets, and build each chunk after the previous one is sent. A flush of a whole congestion window took one sent time before it built the first packet, so every RTT sample (RFC 9002 §5.1) counted the time that the flush took to build and send the window. The burst into the receive buffer of the peer is spread over the build time, and the debt that a burst left in the pacer is gone
- A flush shares the congestion window between the streams with queued data in stream ID order. The next flush starts at the stream where the last one stopped. Every flush started at the first stream of an internal map. A flush often has room for fewer packets than there are streams, so the same streams sent every time. With more than 32 streams that order is fixed, and the streams at its end waited for all the others
- The pacer bucket holds at least 4 ms of the pacing rate. It held 10 packets, so a `pace` timer that fired 1 to 2 ms late lost the credit of the time past the bucket, and a sender that the timer woke delivered half of the pacing rate or less

## [1.2.0] - 2026-10-27

### Added

- `ip` and `ipv6_v6only` listen options: the local address of every receiver socket. An IPv6 address such as `{0,0,0,0,0,0,0,0}` with `ipv6_v6only => false` serves IPv6 and IPv4 peers on one port

### Changed

- The response packet carries the ACK of a single request packet. A flush with no other frame holds the ACK of one ack-eliciting packet while the endpoint has nothing in flight, until the next frame or the 1 ms `ack_delay` timer (RFC 9000 §13.2.1). Request/response traffic sends one datagram per request in each direction instead of two

### Fixed

- Complete the handshake after the loss of the server Initial or the client Finished. The PTO probes every space with packets in flight, and a lost HANDSHAKE_DONE is sent again (RFC 9001 §4.9.2, RFC 9002 §6.2.4)
- Restart the PTO only when an ack-eliciting packet is sent, and keep the client PTO armed until the handshake is confirmed. A 1-RTT probe carries data when data is available (RFC 9002 §6.2)
- Remove the packets of a discarded Initial or Handshake space from the in-flight counters, and discard 1-RTT packets on the server until the client Finished (RFC 9001 §5.7, RFC 9002 §6.4)
- Declare loss only at or below the largest acknowledged packet, run the time threshold loss timer, and take an RTT sample when the largest acknowledged packet is ACK-only (RFC 9002 §5.1, §6.1)
- Send one ACK frame per flush with the measured ACK Delay, and advertise a `max_ack_delay` of 10 ms (RFC 9000 §13.2, §18.2)
- Size the congestion window by the datagrams that the sender sends, and start an ECN-CE congestion event at the send time of the largest acknowledged packet (RFC 9002 §7.2, Appendix B.7)
- Conform CUBIC to RFC 9438 §4. The window does not grow while the sender is application limited, the target is at most 1.5 times the window, K comes from the window at the start of congestion avoidance, and a rollback needs all lost bytes acknowledged. A datagram size change no longer crashes the owner with `badarith`

## [1.1.0] - 2026-09-30

### Fixed

- Return `{error, finished_not_found}` for an empty TLS handshake flight instead of a crash reason
- Ignore a `path_validation` timeout when the connection has no path state, instead of crashing the owner
- Drop Retry packets explicitly after the handshake
- Include `flowinfo` and `scope_id` in IPv6 sockaddr maps, as `socket:sockaddr_in6()` requires
- Correct type specs flagged by set-theoretic type checking, including the missing `aes_256_gcm` in `nquic_crypto`

## [1.0.3] - 2026-08-12

### Added

- Support for OTP 29 by removing deprecated `catch` expressions.

## [1.0.2] - 2026-06-08

### Fixed

- Budget CRYPTO handshake fragmentation off the peer's advertised `max_udp_payload_size` rather than the local 1200-byte floor, so the handshake flight fits the peer's datagram limit (#5)

## [1.0.1] - 2026-06-03

### Fixed

- Fragment the CRYPTO handshake flight to honor the peer's `max_udp_payload_size`, avoiding oversized datagrams during the handshake (#2, #3)

## [1.0.0] - 2026-05-28

Initial public release candidate.

### Added

- QUIC v1 transport (RFC 9000) and QUIC v2 (RFC 9369)
- TLS 1.3 handshake via OTP `ssl` and `crypto` (RFC 9001)
- Loss detection and congestion control (RFC 9002): CUBIC (default) and NewReno
- Bidirectional and unidirectional streams with connection- and stream-level flow control
- Unreliable datagrams (RFC 9221)
- 0-RTT early data with pluggable anti-replay callback (RFC 9001 §9.2)
- Key update (RFC 9001 §6)
- Connection migration with path validation (RFC 9000 §9)
- Server preferred-address migration (RFC 9000 §9.6)
- Stateless reset with constant-time token compare (RFC 9000 §10.3)
- Retry with HMAC-signed source-address tokens (RFC 9000 §8.1.4)
- Anti-amplification limit, 3x per RFC 9000 §8.1
- ECN with per-path validation (RFC 9000 §13.4, RFC 9002 §B.4)
- DPLPMTUD search and black-hole detection (RFC 8899)
- Library-mode API (`nquic_lib`): protocol exposed as pure functions over an opaque `nquic:ctx()`
- Connected UDP sockets for server connections, kernel-routed
- SO_REUSEPORT with multiple receiver processes for kernel-level load distribution
- Striped ETS dispatch tables with atomics-based counters
- Partitioned connection supervisors, one per scheduler
- Session resumption with pluggable session cache backend
- Property-based test suites backed by triq
- Self-interop compliance suite and Docker-based interop runner against aioquic, ngtcp2, picoquic
