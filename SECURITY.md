# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `0.7.4` | **Current** | Supported-version table correction and documentation convergence; library code/ABI unchanged from `0.7.1` |
| `0.7.3` | Previous | Documentation convergence and audit-readiness pack |
| `0.7.2` | Previous | Security policy and deployment-hardening documentation |
| `0.7.1` | Previous | Multi-homing test-count documentation clarification |
| `0.7.0` | Previous | CRC-32C 16-way slicing, observability, RFC 6951 UDP CLI, red-team hardening |
| `<= 0.6.1` | Unsupported | Upgrade to the latest release |

Include the exact package version and target (`wasm`, `js`, or `native`) in any report.

## Reporting a Vulnerability

Please **do not open a public GitHub issue** for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub Security Advisories).
3. Include affected version/target, a minimal reproducer or wire trace, impact, and any suggested fix.

If private reporting is unavailable, contact the maintainer privately through the GitHub profile linked from this repository before disclosing details publicly. This is a best-effort open-source project without a paid bug bounty; reports are acknowledged and triaged as quickly as practical.

## Security Model and Scope

In scope:

- `packet/`: RFC 9260/3758 chunk codecs, strict length/alignment checks, and malformed packet rejection.
- `crc32c/`: Castagnoli CRC-32C verification and reference implementations.
- `cookie/`: stateless HMAC-SHA256 4-way handshake cookies and constant-time MAC comparison.
- `association/`: state machine, OOTB handling, SACK/TSN validation, multi-homing path validation, congestion control, and resource bounds.
- `dcep/`: RFC 8831/8832 WebRTC DataChannel/DCEP codec and state manager.
- `web_api/`: JS ESM export boundaries for the browser demo.

Out of scope (host/environment responsibilities):

- DTLS/TLS confidentiality and endpoint authentication (RFC 4895 SCTP-AUTH is not implemented; WebRTC uses an outer DTLS channel).
- OS sockets/threads FFI (the core is Sans-I/O; the independent `examples/udp_tunnel` shows RFC 6951 encapsulation), OS CSPRNG, cookie-secret storage, clocks, and host persistence.
- The host OS, JavaScript JIT, WebAssembly VM, GC, CPU microarchitecture, and physical side channels.
- Denial of service caused by a host supplying a weak or reused `cookie_secret`.

## Security Documentation

- [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) — internal red-team findings, fixes, and threat model.
- [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md) — runtime, CSPRNG/cookie-secret, rate-limit, and deployment controls.
- [`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md) — reproducible evidence pack for an independent reviewer.
- [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md) — three-target tests, chaos/interop, fuzz, and benchmark records.
- [`docs/DEFENSE_QA.md`](docs/DEFENSE_QA.md) — threat model and reviewer Q&A.

## Disclosure Policy

We aim to confirm the report, prepare and test a fix, publish a patched release with an advisory when appropriate, and credit the reporter unless anonymity is requested. Please do not publish exploit details before a fix or an agreed disclosure date.
