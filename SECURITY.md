# Security Policy

## Project status

Ink is pre-1.0 software and has not had an independent security audit. Do not rely on it as the only safeguard for sensitive or regulated data, and do not expose the server to untrusted networks.

## Supported versions

Security fixes are applied to the latest release and the `stable` branch. Older versions do not receive backports.

| Version | Supported |
|---|---|
| `stable` | Yes |
| Latest release | Yes |
| Older releases | No |

## Reporting a vulnerability

> [!CAUTION]
> **Please do not report security issues in public issues, pull requests, or discussions.**

Report them privately through [GitHub private vulnerability reporting](https://github.com/ink-db/Ink/security/advisories/new).

Include as much of the following as you can:

- Affected component (`ink-core`, `ink-query`, `ink-proto`, `ink-client`, `ink-server`, `ink-browser`) and commit or version
- Impact: what an attacker gains, and what access they need to start with
- Steps to reproduce or a minimal proof of concept
- Environment (operating system, Rust version, relevant configuration)
- A suggested fix, if you have one 

> [!NOTE]
> Do not include real private keys, passphrases, or production data.
## Scope

### In scope

- Bypassing authentication, authorization, or access revocation
- Privilege escalation between roles or tables
- Modifying, removing, reordering, or forging records or access grants in a way that verification does not detect (see the limits below)
- Forging signatures, authorship, or Merkle proofs
- Exposure or misuse of private keys and passphrases
- Remote crashes or resource exhaustion in the server
- Memory safety issues, path traversal, or injection
- Vulnerabilities in dependencies that are reachable through Ink
- Weaknesses in the build and release workflows

### Out of scope

These are documented properties of the design. See the [threat model](docs/THREAT_MODEL.md).

- Reading record payloads with direct access to the database files. Payloads are not encrypted at rest.
- Deleting or replacing a whole database, or truncating its history, when the verifier has no previously recorded tree head to compare against
- Attacks that require a fully compromised operating system or process memory
- Traffic interception when TLS has been left disabled by the operator
- The unencrypted demo key in `examples/demo-database`, which is public on purpose

If you are unsure whether something is in scope, report it privately.

## Safe harbor

We will not pursue action against research done in good faith under this policy: test only against systems and data you own or have permission to use, avoid disrupting others, and give us reasonable time to fix an issue before disclosing it.

## Deployment recommendations

- **Network:** bind to a trusted interface (for example `--bind 127.0.0.1:7777`); the default listens on all interfaces. `ink serve` supports TLS through `--tls-cert` and `--tls-key`, but `ink connect` and Ink Browser do not yet connect over TLS. For remote access, use an SSH tunnel or a VPN.
- **Single writer:** only one process should access a database directory at a time. Stop the server before running CLI commands against it, including access changes.
- **Integrity:** record tree heads in a separate system that database administrators cannot modify, and compare against them when verifying.
- **Backups:** back up the database directory before upgrading or recovering from a crash.
