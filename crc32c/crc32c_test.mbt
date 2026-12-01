// Official Castagnoli CRC-32C check values embedded in this file:
// - the four byte-string vectors from RFC 3720 Appendix B.4 (April 2004):
//   Copyright (C) The Internet Society (2004). All rights reserved.
//   RFC 3720 is a Pre-Existing IETF Document; its redistribution terms are
//   governed by the IETF copyright policy in effect at publication
//   (BCP 78 / RFC 3978 as amended), preserved by Section 2.c of the IETF
//   Trust Legal Provisions. No IETF Trust / Revised BSD License claim is
//   made for these pre-TLP values.
// - the canonical "123456789" -> 0xE3069283 check value, widely published
//   with the Castagnoli polynomial specification (deterministic algorithm
//   output).
// The CRC-32C algorithm itself is specified in RFC 9260 §6.8 / Appendix A
// (originally RFC 4960 Appendix B). All values are used solely for
// conformance verification of this repository's pure MoonBit
// implementation.

///|
test "iSCSI RFC 3720 App. B / canonical CRC-32C Castagnoli check values" {
  // Standard check value: "123456789" -> 0xE3069283
  assert_eq(@crc32c.crc32c(b"123456789"), 0xE3069283U)
  // Empty input -> 0x00000000
  assert_eq(@crc32c.crc32c(b""), 0x00000000U)
  // Official check values (RFC 3720 Appendix B.4):
  // 32 bytes of zeros -> 0x8A9136AA
  let zeros = Bytes::from_array(FixedArray::make(32, b'\x00'))
  assert_eq(@crc32c.crc32c(zeros), 0x8A9136AAU)
  // 32 bytes of 0xFF -> 0x62A8AB43
  let ones = Bytes::from_array(FixedArray::make(32, b'\xFF'))
  assert_eq(@crc32c.crc32c(ones), 0x62A8AB43U)
  // 32 bytes incrementing 0x00..0x1F -> 0x46DD794E
  let inc = FixedArray::make(32, b'\x00')
  for i = 0; i < 32; i = i + 1 {
    inc[i] = i.to_byte()
  }
  assert_eq(@crc32c.crc32c(Bytes::from_array(inc)), 0x46DD794EU)
  // 32 bytes decrementing 0x1F..0x00 -> 0x113FDB5C
  let dec = FixedArray::make(32, b'\x00')
  for i = 0; i < 32; i = i + 1 {
    dec[i] = (31 - i).to_byte()
  }
  assert_eq(@crc32c.crc32c(Bytes::from_array(dec)), 0x113FDB5CU)
}

///|
test "CRC-32C streaming matches one-shot across odd boundaries" {
  let msg = b"The quick brown fox jumps over the lazy dog 0123456789!"
  let h = @crc32c.Crc32c::new()
  h.update_view(msg[0:1])
  h.update_view(msg[1:6])
  h.update_view(msg[6:29])
  h.update_view(msg[29:])
  assert_eq(h.finalize(), @crc32c.crc32c(msg))
}
