# 0032 — Read-Only Integrity Verification

**Date:** 2026-12-10  
**Area:** Storage / Security

Verification now scans every on-disk table directory without modifying segment files. It reports invalid headers and frames, incomplete tails, table-directory mismatches, broken or duplicate global IDs, bad hashes and signatures, and writers not authorized at record time. Corrupt databases reject writes. Normal open recovers only a genuinely incomplete tail in the active segment.

**Verification:** tamper integration tests cover first-record corruption, rehashed anonymous records in ACL databases, directory renaming, oversized frame lengths, incomplete-tail recovery, and read-only verification of incomplete tails.

Deletion of a valid suffix remains undetectable without a trusted external tree head. Unsigned histories without access control cannot establish writer identity.
