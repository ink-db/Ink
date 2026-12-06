# 0025 — Ink Browser Remote TCP Backend

**Date:** 2026-12-06  
**Area:** Desktop / Network

## Summary

Implemented `RemoteBackend` in `ink-browser`, enabling the "Connect to Server" tab to authenticate with a remote `ink-server` daemon over IWP/1.0 TCP and perform queries, signed appends, corrections, verifications, inclusion proofs, access inspection, and status monitoring.

## Main components

- `ink-browser/src/backend/remote.rs`:
  - Implemented `RemoteBackend::connect` over `ink_client::Connection` with latency measurement, tree head initialization, and role parsing.
  - Implemented `Backend` trait methods (`execute_iql`, `list_tables`, `read_page`, `get_record`, `get_history`, `append_record`, `correct_record`, `verify`, `get_tree_head`, `get_inclusion_proof`, `get_status`, `list_access`).
  - Added inline unit tests for IQL escaping, hex decoding, and query result mapping.
- `ink-browser/src/backend/mod.rs` and `ink-browser/src/lib.rs`:
  - Exported `RemoteBackend`.
- `ink-browser/src/ui/connection.rs`:
  - Wired "Connect to Server" to `RemoteBackend::connect` with encrypted/raw key loading, passphrase zeroization, and recent remote connection persistence.

## Verification record

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (120 tests passed, 0 failed) all passed.
