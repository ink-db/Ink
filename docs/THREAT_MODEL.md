# Ink Threat Model

**Version:** 0
**Status:** Security properties and implementation limits

Ink is a tamper-evident append-only database. Cryptographic checks can reveal changes to records and histories when a verifier has a trusted reference point. They do not prevent an administrator with direct storage access from replacing or deleting files. A complete replacement of `_ink_access` with a new self-signed genesis cannot be distinguished without an externally stored administrator key or tree head.

## Protected Assets

| Asset | Description |
|---|---|
| Record content | Stored JSON payloads and their table association |
| Authorship | Public key and signature associated with each signed record |
| Ordering | Global record IDs and per-table hash chains |
| Inclusion | Merkle commitment to the record set at a given tree head |
| Access history | Signed grant and revocation records in `_ink_access` |

## Trust Boundaries

| Boundary | Security role |
|---|---|
| Signing key | Controls the identity that can author signed records |
| Running Ink process | Applies role and table authorization to application requests |
| Database files | Store plaintext payloads and cryptographic record metadata |
| External tree-head witness | Provides an independent historical reference for comparison |
| Independent verifier | Checks record signatures, hash chains, proofs, and known tree heads |

## Threat Summary

| Actor or event | Exposure | Existing protection or limit |
|---|---|---|
| Network observer | Can read and alter traffic when plain TCP is used | TLS (`tokio-rustls`) via `--tls-cert`/`--tls-key`, `ink connect --tls`, and Ink Browser provides transport encryption, validates the certificate chain, and binds the leaf certificate BLAKE3 hash into `INK-AUTH-v1`. Plaintext listeners default to loopback and external plaintext binds require the explicit `--insecure-plaintext` option. |
| Unauthenticated remote client | Can attempt protocol handshakes and malformed requests | Challenge-response authentication, 5s handshake timeout, 4 KiB pre-auth frame limit, bounded codec buffer reserve, unauthenticated connection cap, per-IP connection cap, and bounded source-IP rate tracking are present. |
| Authorized writer | Can append within active writer grants | ACL databases accept only signed writes from active Writer or Admin keys. Local query writes use the session key; remote writes use the signed append flow. Remote `CORRECT` queries fail because the protocol has no signed correction flow. Generic append and correction paths reject reserved `_ink_` tables; access registry writes use the dedicated bootstrap, grant, and revoke paths. |
| Authorized reader or writer | Can query within access scopes | The query gate applies role checks. Access-control initialization is inferred from active admin grants, so expiry of the final active admin grant can disable query authorization checks. |
| Database administrator with file access | Can inspect, alter, or delete database files | Payloads are plaintext at rest. Access registry records are checked for record hash, chain continuity, signatures, genesis authority, active administrator authority, and action author attribution. Complete replacement or deletion without an external anchor is not detectable. |
| Compromised server process | Can read data and issue operations available to process memory | Records written before compromise remain independently verifiable; keys accessible to the process can be misused. |
| Lost or stolen signing key | Can prevent its owner from signing or enable impersonation | Encrypted `.inkkey` files can reduce offline theft risk. Grants remain active until expiry or revocation. |
| Simultaneous loss of all storage copies | Removes the only copies of records | Replication and external witnesses are design areas; the current workspace does not implement a replication service. |

## Cryptographic Properties

| Primitive | Use | Limitation |
|---|---|---|
| BLAKE3 | Record hashes, hash chains, and Merkle structures | No post-quantum security claim |
| Ed25519 | Record signatures and key identity | Long-term quantum resistance is not provided |
| CRC32-C | Frame corruption detection | Not an authenticity or tamper-resistance mechanism |

## Data and Process Boundaries

Database segment files contain plaintext JSON payloads. Access control is enforced by the running process and does not prevent direct operating-system file access. Independent verification is meaningful when the verifier compares against a tree head obtained from a trusted source outside the storage administrator's control.

Ink Browser uses an advisory lock for local database access. Its passphrase UI masks input, and key-loading code clears temporary key buffers. These measures reduce accidental disclosure but do not protect against a fully compromised operating system or process.

## Verification Behavior

`ink verify` scans table directories and segment files directly without changing them. It reports malformed headers, incomplete or corrupt frames, record hashes, chain breaks, invalid signatures, table-directory mismatches, and missing or duplicate global IDs. Opening a database for normal use can recover an incomplete final write only in an active segment; corruption blocks subsequent writes. In databases with an access registry, every non-access record must be signed by a key with an active Writer grant for its table at the record timestamp. Existing anonymous records are reported and are not rewritten.

Without a trusted tree head or administrator key stored outside the database, verification cannot detect deletion of a valid suffix or replacement of the access log with a new self-signed genesis. In databases without access control, record authorship is not enforced, so a party able to rewrite a record and recompute its hash and CRC can produce a valid-looking anonymous history.
