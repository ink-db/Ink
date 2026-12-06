# 0024 — Remove Numbered Inline Comments

**Date:** 2026-12-06  
**Area:** Maintenance

## Summary

Removed 40 numbered inline comments (`// 1.`, `// 2.`, etc.) inside function bodies across `ink-browser`, `ink-core`, and `ink-query`.

## Main components

- `ink-browser/src/ui/browse.rs`
- `ink-browser/src/ui/execute_iql.rs`
- `ink-browser/tests/connection_integration.rs`
- `ink-browser/tests/local_backend_integration.rs`
- `ink-core/src/auth.rs`
- `ink-query/src/evaluator.rs`

## Verification record

- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (117 tests passed, 0 failed) all passed.
