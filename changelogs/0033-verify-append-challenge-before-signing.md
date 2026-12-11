# 0033 — Verify Append Challenges Before Signing

**Date:** 2026-12-10  
**Area:** Network / Security

The append challenge now carries the previous table hash. Clients recompute the canonical record hash from their requested record and reject a mismatch before sending a signature. The client returns its locally computed hash after successful commit. The wire protocol version is now IWP/2.0; the on-disk record format is unchanged.

**Verification:** `malicious_server_hash_does_not_receive_a_signature` confirms a server sending an arbitrary hash receives no commit. `cargo test -p ink-proto` validates the updated message codec.
