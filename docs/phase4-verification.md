# Phase 4 verification: real endpoint exchange

The phase 4 exit criteria require one exchange with a real endpoint,
verified by hand and documented. This note is that record. It was
produced once, from a residential connection, with the CLI built at
the phase 4 commit:

```bash
scancipher-rs scan-endpoint github.com
```

Result observed on 2026-12-06 (UTC), truncated to the findings:

```
scancipher-rs report for github.com:443
Scanned 0 files (0 skipped). 4 findings (0 critical, 0 high, 0 medium, 0 low, 4 info, 0 suppressed).

[info] PROTO-MODERN - TLS 1.2 accepted
[info] PROTO-MODERN - TLS 1.3 accepted
[info] SUITE-FS - TLS 1.2 - forward-secret suites accepted
  ECDHE-ECDSA-AES128-GCM-SHA256/ECDHE-ECDSA-CHACHA20-POLY1305/ECDHE-ECDSA-AES256-GCM-SHA384/ECDHE-ECDSA-AES128-CBC-SHA256
[info] SUITE-FS - TLS 1.3 - forward-secret suites accepted
  TLS_AES_128_GCM_SHA256/TLS_CHACHA20_POLY1305_SHA256/TLS_AES_256_GCM_SHA384

Quantum exposure: long-lived
  classical asymmetric usages: 1 (1 long-lived, 1 to clarify)
  post-quantum-ready usages: 0
  migration priorities: 0 high, 1 medium, 0 low
```

Cross-checks, by hand, against the same endpoint:

- Protocols: the report answers exactly what the enumeration
  observed. No obsolete protocol item appears, which matches an
  independent check (`openssl s_client -tls1` refuses, TLS 1.2 and
  1.3 answer).
- Suites: only forward-secret classes appear; no static-RSA, RC4 or
  3DES item, consistent with the server's published configuration.
- Certificate: no certificate finding (the chain validates against
  the webpki root store, the leaf covers the host, ECDSA P-256, no
  SHA-1 signature, expiry far out). The strict negotiation
  therefore returned trusted, and the permissive negotiation
  collected the same chain without aborting.
- Post-quantum: the reference negotiation completed on a classical
  group (no `PQC-HYBRID-ACCEPTED` item): the endpoint did not
  negotiate the X25519MLKEM768 hybrid during the exchange. The
  quantum block counts the certificate as one long-lived classical
  usage with no ready usage, which the rendered text above shows.

No secret, certificate body or response payload was stored during
this exchange: the report holds locations and classifications only.
