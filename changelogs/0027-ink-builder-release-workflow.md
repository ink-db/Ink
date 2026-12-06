# 0027 — Ink Builder Multi-Platform Release Workflow

**Date:** 2026-12-06  
**Area:** Maintenance / CI

## Summary

Added the `ink-builder` GitHub Actions workflow to build and publish separate release archives for `ink-core` (workspace CLI/server/libraries excluding `ink-browser`) and `ink-browser` across Linux, macOS, and Windows.

## Main components

- `.github/workflows/ink-builder.yml`:
  - `build-ink-core` matrix (`linux`, `macos`, `windows`): compiles `--workspace --exclude ink-browser` in `--release` and packages the `ink` binary with `README.md` and `LICENSE`.
  - `build-ink-browser` matrix (`linux`, `macos`, `windows`): installs Linux desktop dependencies on Ubuntu, compiles `ink-browser` in `--release`, and packages `ink-browser` separately.
  - `release` job: triggers on `v*` tags or manual `workflow_dispatch` with release flag, generates `SHA256SUMS.txt`, and publishes a GitHub Release with all 6 archives.

## Verification record

Verified workflow structure against `.github/workflows/build.yml` and package names in `Cargo.toml`.
