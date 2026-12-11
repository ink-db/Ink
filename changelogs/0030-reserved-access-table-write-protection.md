# 0030 — Reserved Access Table Write Protection

**Date:** 2026-12-10  
**Area:** Access control

Generic append, correction, and signed remote append operations reject reserved `_ink_` tables. Access registry changes are written through the dedicated bootstrap, grant, and revoke paths. Genesis bootstrap is limited to an empty database.

**Verification:** `generic_writes_cannot_target_reserved_tables`, `wildcard_writer_cannot_append_access_control_records`, and `append_init_rejects_reserved_access_table_for_wildcard_writer` passed.
