// The official HMAC-SHA256 test vector embedded in this file (key "Jefe",
// data "what do ya want for nothing?") is RFC 4231 §4.3 Test Case 2
// (December 2005):
// Copyright (C) The Internet Society (2005). All rights reserved.
//
// RFC 4231 is a Pre-Existing IETF Document; its redistribution terms are
// governed by the IETF copyright policy in effect at publication
// (BCP 78 / RFC 3978), preserved by Section 2.c of the IETF Trust Legal
// Provisions. No IETF Trust / Revised BSD License claim is made for this
// vector. It is used solely for conformance verification of the stateless
// cookie MAC in this repository's pure MoonBit implementation.

///|
fn to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    buf.write_char(digits[(v >> 4) & 0xF].to_int().unsafe_to_char())
    buf.write_char(digits[v & 0xF].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
test "RFC 4231 HMAC-SHA256 vector and stateless cookie round-trip" {
  // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
  let mac = @cookie.hmac_sha256(b"Jefe", b"what do ya want for nothing?")
  assert_eq(
    to_hex(mac),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
  let secret = b"sctp-server-cookie-secret-key-01"
  let p : @cookie.CookiePayload = {
    local_vtag: 0x11223344U,
    peer_vtag: 0xAABBCCDDU,
    local_tsn: 1000U,
    peer_tsn: 2000U,
    out_streams: 16U,
    in_streams: 16U,
    peer_arwnd: 65536U,
    created_ms: 5000UL,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0x0A0B0C0DU,
    peer_tie_tag: 0x0E0F1011U,
  }
  let cookie_bytes = @cookie.seal_cookie(secret, p)
  assert_eq(cookie_bytes.length(), @cookie.COOKIE_WIRE_LEN)
  assert_eq(@cookie.open_cookie(secret, cookie_bytes, 10000UL, 60000UL), p)
  // Expired cookie rejected
  let expired = try {
    ignore(@cookie.open_cookie(secret, cookie_bytes, 70000UL, 60000UL))
    false
  } catch {
    @cookie.Expired(_) => true
    _ => false
  }
  assert_true(expired)
  // Tampered cookie rejected
  let bad = FixedArray::make(cookie_bytes.length(), b'\x00')
  for i = 0; i < cookie_bytes.length(); i = i + 1 {
    bad[i] = cookie_bytes[i]
  }
  bad[0] = (bad[0].to_uint() ^ 0x01U).to_byte()
  let forged = try {
    ignore(
      @cookie.open_cookie(secret, Bytes::from_array(bad), 10000UL, 60000UL),
    )
    false
  } catch {
    @cookie.InvalidMac => true
    _ => false
  }
  assert_true(forged)
}

///|
test "cookie v2: seal/open round-trip carries format version and Tie-Tags" {
  let secret = b"sctp-cookie-v2-roundtrip-secret-32"
  let p : @cookie.CookiePayload = {
    local_vtag: 0xA1111111U,
    peer_vtag: 0xB2222222U,
    local_tsn: 77U,
    peer_tsn: 88U,
    out_streams: 8U,
    in_streams: 8U,
    peer_arwnd: 65536U,
    created_ms: 100UL,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0xCAFED00DU,
    peer_tie_tag: 0xFEEDFACEU,
  }
  let wire = @cookie.seal_cookie(secret, p)
  assert_eq(wire.length(), @cookie.COOKIE_WIRE_LEN)
  assert_eq(@cookie.open_cookie(secret, wire, 200UL, 60000UL), p)
  // v1 body fields stay byte-identical at the same offsets: the first 32B of
  // a v2 cookie equals the 32B v1 body with the same base fields.
  let p1 : @cookie.CookiePayload = {
    local_vtag: p.local_vtag,
    peer_vtag: p.peer_vtag,
    local_tsn: p.local_tsn,
    peer_tsn: p.peer_tsn,
    out_streams: p.out_streams,
    in_streams: p.in_streams,
    peer_arwnd: p.peer_arwnd,
    created_ms: p.created_ms,
    format_version: 1U,
    local_tie_tag: 0U,
    peer_tie_tag: 0U,
  }
  let legacy_wire = @cookie.seal_cookie(secret, p1)
  // Hand-craft a legacy format-v1 cookie: the first 32 bytes carry the
  // identical v1 field layout; the MAC covers exactly those 32 bytes.
  let v1_body = FixedArray::make(32, b'\x00')
  for i = 0; i < 32; i = i + 1 {
    v1_body[i] = legacy_wire[i]
  }
  let v1_mac = @cookie.hmac_sha256(secret, Bytes::from_array(v1_body))
  let v1 = FixedArray::make(@cookie.COOKIE_WIRE_LEN_V1, b'\x00')
  for i = 0; i < 32; i = i + 1 {
    v1[i] = v1_body[i]
    v1[32 + i] = v1_mac[i]
  }
  let v1_bytes = Bytes::from_array(v1)
  assert_eq(v1_bytes.length(), @cookie.COOKIE_WIRE_LEN_V1)
  let opened_v1 = @cookie.open_cookie(secret, v1_bytes, 200UL, 60000UL)
  assert_eq(opened_v1.format_version, 1U)
  assert_eq(opened_v1.local_tie_tag, 0U)
  assert_eq(opened_v1.peer_tie_tag, 0U)
  assert_eq(opened_v1.local_vtag, p.local_vtag)
  assert_eq(opened_v1.peer_vtag, p.peer_vtag)
  assert_eq(opened_v1.created_ms, p.created_ms)
  // Unknown format version inside a 76B cookie is rejected as a MAC failure.
  let bad_version = FixedArray::make(@cookie.COOKIE_WIRE_LEN, b'\x00')
  for i = 0; i < @cookie.COOKIE_WIRE_LEN; i = i + 1 {
    bad_version[i] = wire[i]
  }
  bad_version[32] = (0x00000007U >> 24).to_byte()
  bad_version[33] = ((0x00000007U >> 16) & 0xFFU).to_byte()
  bad_version[34] = ((0x00000007U >> 8) & 0xFFU).to_byte()
  bad_version[35] = (0x00000007U & 0xFFU).to_byte()
  // Version bytes changed => MAC no longer matches.
  let rej = try {
    ignore(
      @cookie.open_cookie(
        secret,
        Bytes::from_array(bad_version),
        200UL,
        60000UL,
      ),
    )
    false
  } catch {
    @cookie.InvalidMac => true
    _ => false
  }
  assert_true(rej)
  // Wrong length rejected.
  let len_err = try {
    ignore(
      @cookie.open_cookie(secret, Bytes::make(50, b'\x00'), 200UL, 60000UL),
    )
    false
  } catch {
    @cookie.InvalidLength(50) => true
    _ => false
  }
  assert_true(len_err)
}
