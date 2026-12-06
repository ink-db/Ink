# 0026 — RemoteBackend End-to-End Integration & Correction Metadata

**Date:** 2026-12-06  
**Area:** Desktop / Network / Testing

## Summary

Added `is_correction` and `correction_of` fields to `ink-server` query row serialization so `RemoteBackend` preserves full correction metadata for Browse Data, Latest-only filtering, and Record Details. Added an end-to-end integration test exercising `RemoteBackend` against a live `TcpDaemon`.

## Main components

- `ink-server/src/server.rs`:
  - Included `is_correction` and `correction_of` in `query_result_to_rows` JSON payloads for `Records` and `History`.
- `ink-browser/src/backend/remote.rs`:
  - Mapped `is_correction`, `correction_of`, and `flags` in `row_json_to_record_detail`.
- `ink-browser/Cargo.toml` and `ink-browser/tests/remote_backend_integration.rs`:
  - Added `ink-server` dev-dependency and end-to-end test covering connect, append, correct, read_page, get_record, get_history, verify, get_tree_head, get_inclusion_proof, get_status, list_access, and execute_iql.

## Verification record

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (121 tests passed, 0 failed) all passed.
