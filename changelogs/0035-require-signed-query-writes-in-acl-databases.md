# 0035 — Require Signed Query Writes in ACL Databases

**Date:** 2026-12-11  
**Area:** Access control / Security

The storage API now rejects unsigned or unauthorized writes whenever an access registry is configured. Local authenticated IQL writes use the session key. Remote IQL appends in ACL databases direct callers to the signed append exchange, and remote corrections return a clear unsupported-flow error.

**Verification:** `acl_database_accepts_only_authorized_signed_data_writes`, `local_authenticated_query_signs_with_session_key`, `remote_acl_append_query_requires_signed_append_flow`, and `remote_correction_reports_missing_signed_protocol` cover the enforcement.
