# 0029 — Security Hardening

## Summary
Addressed critical, high, medium, and low security findings across the Ink workspace:

- **TLS (`ink-server`, `ink-client`)**: Wired `tokio-rustls` for `--tls-cert`/`--tls-key` (failing if only one is provided) and `Connection::connect_tls`, binding the leaf DER certificate BLAKE3 hash into `compute_auth_digest`.
- **Remote `SIGNED WITH` (`ink-query`, `ink-server`)**: Added `is_remote: bool` to `query_authenticated` and rejected `SIGNED WITH` in remote queries.
- **Path traversal (`ink-core`)**: Restricted `validate_table_name` to `[a-zA-Z0-9_-]`.
- **Pre-auth OOM & Slowloris (`ink-proto`, `ink-server`)**: Enforced a 4 KiB pre-auth frame limit, 64 KiB max incremental reserve chunks, post-handshake `unauth_sem` permit release, authenticated and per-IP connection limits, and configurable frame idle timeouts.
- **Memory leaks & ACLs (`ink-server`)**: Added periodic pruning and global/per-session caps on `leases` and `rate_limiter`, enforced `Role::Reader` and table ownership on `TreeHeadReq` and `ProofReq`, switched `Store` to `RwLock` with `spawn_blocking` and query row/time limits, and atomically reserved sequential IDs across concurrent `AppendInit`/`AppendCommit`.
- **Error hygiene, codec, keys, parser, CI**: Normalized client error messages and sanitized server logs; replaced lossy integer casts with `try_from` and required exact payload lengths in `ink-proto`; implemented `ZeroizeOnDrop`, `0600` Unix permissions, and `.inkkey` encryption option for `Keypair`; removed dead `regex_syntax` parsing, capped filter recursion depth at 64, and added `cargo-audit` to CI.
