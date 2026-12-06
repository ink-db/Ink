# 0023 — TCP_NODELAY, Zero-Allocation Pong, and Query Flush Batching

**Date:** 2026-12-06  
**Area:** Network

## Summary

Enabled `TCP_NODELAY` on both `ink-server` and `ink-client`, eliminated heap reallocation on `HeartbeatPong` replies, reduced `Store` mutex hold duration during `QueryReq`, and batched query response frames into a single flush.

## Main components

- `ink-server/src/server.rs`:
  - Enabled `stream.set_nodelay(true)` on accepted TCP connections to eliminate Nagle buffering delays.
  - Reused incoming `HeartbeatPing` payload buffer for `HeartbeatPong` responses without reallocating.
  - Released the `Store` mutex before serializing rows and batched `RowHeaderMsg`, `RowDataMsg`, and `QueryCompleteMsg` via `feed` + single `send`.
- `ink-client/src/connection.rs`:
  - Enabled `stream.set_nodelay(true)` on outgoing client TCP connections.
- `ink-server/tests/tcp_integration.rs`:
  - Added 20-sample warmup/median latency measurement for loopback `ping()`.

## Verification record

- Release loopback ping median latency: `49 us` (`0.049 ms`).
- Tests, clippy, and formatter verified across workspace.
