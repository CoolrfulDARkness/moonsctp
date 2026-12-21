# Third-Party Notices & Standards Attribution

`CoolrfulDARkness/moonsctp` is an original, clean-room, zero-FFI MoonBit implementation released under the Apache License 2.0 (`LICENSE`).

## Technical Standards Referenced

- **IETF RFC 9260**: *Stream Control Transmission Protocol (SCTP)* — packet/chunk wire format, 4-way stateless cookie handshake, multi-stream ordered/unordered delivery, SACK, congestion control, and §6.8 / Appendix A Castagnoli CRC-32C polynomial (`0x1EDC6F41` / reflected `0x82F63B78`).
- **IETF RFC 3758**: *Stream Control Transmission Protocol (SCTP) Partial Reliability Extension (PR-SCTP)* — `FORWARD_TSN` chunk (`0xC0`), `0xC000` capability parameter, and timed/max-retransmit abandonment policies.
- **IETF RFC 1982**: *Serial Number Arithmetic* — 32-bit TSN and 16-bit SSN wrap-around comparison semantics.
- **IETF RFC 4231 / FIPS 180-4**: *HMAC-SHA-256* — stateless anti-SYN-flood cookie authentication and official test vectors.
- **IETF RFC 8831 / RFC 8832**: *WebRTC Data Channels & Data Channel Establishment Protocol (DCEP)* — PPIDs (`50`/`51`/`53`/`56`/`57`), `DATA_CHANNEL_OPEN`/`ACK` wire codecs, DTLS-role odd/even stream allocation, and empty-message sentinel handling (`dcep/`).

## Independent Verification Baselines

- `harness/interop_wire.py` uses Python 3 standard library only (`hashlib`, `hmac`, `struct`) to implement an independent bitwise Castagnoli CRC-32C calculator and RFC 9260 packet dissector for cross-language wire verification. No third-party C/Rust/Go SCTP source code is copied or linked into this repository.
- `harness/pion_interop/` is a standalone Go interop harness executed in Linux CI against the external MIT-licensed `github.com/pion/sctp` (Pion WebRTC SCTP) package via Go modules at CI time; no Pion source code is vendored into this repository and the root MoonBit library remains strictly zero external dependencies.
- **Official test vector provenance**: `crc32c/crc32c_test.mbt` embeds the four byte-string CRC-32C check values from RFC 3720 Appendix B.4 (April 2004, *Copyright (C) The Internet Society (2004)* — a Pre-Existing IETF Document whose redistribution terms are governed by BCP 78 / RFC 3978 as amended, preserved by TLP §2.c) plus the canonical `"123456789" → 0xE3069283` check value; the CRC-32C algorithm itself is specified in RFC 9260 §6.8 / Appendix A. `cookie/cookie_test.mbt` embeds RFC 4231 §4.3 Test Case 2 (December 2005, *Copyright (C) The Internet Society (2005)* — same Pre-Existing IETF Document terms). No IETF Trust / Revised BSD License claim is made for these pre-TLP vectors; all are used solely for conformance verification.

## Third-Party MoonBit Dependencies (example sub-modules only)

- The core library published as `CoolrfulDARkness/moonsctp` has **zero external MoonBit dependencies** (standard library `moonbitlang/core` only).
- The isolated example sub-modules `examples/consumer` and `examples/udp_tunnel` (each with its own `moon.mod`) additionally depend on the published `CoolrfulDARkness/moonsctp@0.6.1` (this project) and, for `udp_tunnel`, `moonbitlang/async@0.22.10` — Apache-2.0, Copyright International Digital Economy Academy (IDEA). `moonbitlang/async` ships **no NOTICE file**, so Apache-2.0 Section 4(d) imposes no additional attribution duty for it.
- These sub-modules are resolved from mooncakes.io at build time and are never bundled into the root library, the `web_api` JS bundle, or the GitHub Pages artifact; their vendored copies live only in the git-ignored `.mooncakes/` directory (zero tracked third-party files in this repository).
