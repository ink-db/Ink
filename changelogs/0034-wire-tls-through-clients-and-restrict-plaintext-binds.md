# 0034 — Wire TLS Through Clients and Restrict Plaintext Binds

**Date:** 2026-12-10  
**Area:** Network / Security

`ink connect` now accepts `--tls` and `--tls-ca`. Ink Browser connects over TLS and lets users select a PEM CA certificate. Both clients validate certificates and do not fall back to plaintext. `ink serve` defaults to `127.0.0.1:7777`; external plaintext binds require `--insecure-plaintext`.

**Verification:** the Browser remote backend integration test connects to a `rcgen` TLS server using the trusted CA and rejects a different CA. `public_plaintext_bind_requires_explicit_opt_in` covers the server bind policy.
