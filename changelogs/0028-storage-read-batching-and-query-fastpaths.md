# 0028 — Segment Handle Reuse, Single-Buffer Frame Reads, and O(1) Query Fast Paths

**Date:** 2026-12-06  
**Area:** Storage / Query

## Summary

Optimized segment record reading and IQL table scans by eliminating redundant buffer copies, reusing open file handles across consecutive records in `Store::get_records_in_table`, adding an O(1) `Store::table_record_count` index lookup, and pushing `LIMIT` bounds into unfiltered `READ` scans.

## Main components

- `ink-core/src/segment.rs`:
  - Combined frame reading into a single buffer allocation in `read_record_from_file` (eliminating the extra intermediate `Vec` + copy).
  - Exposed `read_record_from_file` for file-handle reuse.
- `ink-core/src/store.rs`:
  - Updated `get_records_in_table` to cache and reuse the open `std::fs::File` per `segment_seq` and pre-allocate `Vec::with_capacity`.
  - Added `Store::table_record_count` and its inline unit test.
- `ink-query/src/evaluator.rs`:
  - Used `Store::table_record_count` for unfiltered `COUNT FROM` queries (O(1) without disk reads).
  - Bounded `get_records_in_table` with `offset + limit` for unfiltered, unordered `READ` queries.

## Verification record

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (122 tests passed, 0 failed) all passed.
