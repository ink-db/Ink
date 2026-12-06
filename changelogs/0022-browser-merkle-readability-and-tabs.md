# 0022 — Browser Header Layout, Merkle Readability, and Access/Status Views

**Date:** 2026-12-06  
**Area:** Desktop

## Summary

Fixed the top header overlap in Ink Browser, redesigned Merkle tree node labels and inspector summaries for human readability, added direct navigation buttons (`Go to Record` / `Go to Change`, `View History`, `Generate Proof`), and implemented the Access Control and Status views.

## Main components

- `ink-browser/src/ui/app.rs`:
  - Moved the connection target label to a dedicated truncated row with hover tooltip so long paths never overlap the title or role badges.
  - Handled `MerkleAction` cross-tab navigation from the Merkle tree to Browse Data and Proofs.
  - Connected `AccessView` and `StatusView` to `MainTab::Access` and `MainTab::Status`.
- `ink-browser/src/ui/merkle.rs`:
  - Cached leaf `RecordDetail` metadata to display `#ID · table` and `[CORR]` correction badges instead of raw hex strings.
  - Computed inclusive record ranges (`#min–#max`) for internal subtree nodes.
  - Added drag-to-pan, auto-scroll on `Find record #`, and bounded canvas height so the inspector card never overlaps the tree.
  - Added `Go to Record` / `Go to Change`, `View History`, and `Generate Proof` buttons in the inspector.
- `ink-browser/src/ui/browse.rs` and `ink-browser/src/ui/proofs.rs`:
  - Added `open_record_details`, `open_record_history`, and `inspect_record` helpers for direct cross-tab jumps.
- `ink-browser/src/ui/access.rs` and `ink-browser/src/ui/status.rs`:
  - Added full UI and unit tests for viewing/granting/revoking `_ink_access` permissions and inspecting session and database status.

## Verification record

- Tests: 117 tests passed, 0 failed across workspace (`cargo test --workspace`, including 1 doc-test).
- Linter: `cargo clippy --workspace --all-targets -- -D warnings` passed with 0 warnings.
- Formatter: `cargo fmt --check` passed.
