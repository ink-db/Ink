# 0031 — Validate Access Registry Replay

**Date:** 2026-12-10  
**Area:** Access control

Opening a database now verifies each `_ink_access` record's hash, per-table chain, author signature, role authority, action attribution, and correction status. The first record must be a self-signed genesis administrator grant. Invalid records return an access-registry error instead of being ignored.

**Verification:** `opening_rejects_anonymous_non_admin_and_forged_access_records`, the `ink-core` test suite, and opening the demo database passed.

A complete replacement with a new self-signed genesis still requires comparison with an administrator key or tree head held outside the database to detect.
