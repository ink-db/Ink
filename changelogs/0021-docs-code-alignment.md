# 0021 — Align Markdown Documentation with Codebase

**Date:** 2026-11-29  
**Area:** Documentation

## Summary

Aligned technical and getting-started Markdown documentation with the actual CLI flags, TCP port defaults, IQL parser rules, and error messages implemented in the Rust workspace.

## Main components

- `docs/GETTING_STARTED.md`:
  - Replaced non-existent `ink-client` binary and `-q`/`--output` flags with actual `ink` CLI subcommands and flags (`--out`, `--dir`, positional query argument, and `ink connect`).
  - Updated default TCP port references from `7443` to `7777`.
  - Replaced unimplemented `GRANT`/`REVOKE` IQL snippets with `ink access grant` and `ink access revoke` commands.
- `docs/QUERY_LANGUAGE.md`:
  - Updated `APPEND` and `CORRECT` JSON payload examples to strict JSON with double-quoted keys required by `serde_json`.
  - Aligned parser and evaluator error messages in Section 6 with `ink-query/src/parser.rs` and `ink-query/src/evaluator.rs`.
- `docs/FORMAT.md`:
  - Normalized indentation inside the canonical record hash layout block.

## Verification record

Verified all internal Markdown links, code fence language tags, and CLI/IQL syntax references against `ink-server/src/cli.rs`, `ink-server/src/main.rs`, `ink-query/src/parser.rs`, and `ink-query/src/evaluator.rs`.
