///|
fn raw_with_valid_crc(body_after_hdr : Bytes, vtag : UInt32) -> Bytes {
  let total = 12 + body_after_hdr.length()
  let buf = FixedArray::make(total, b'\x00')
  // src_port = 5000 (0x1388), dst_port = 5001 (0x1389)
  buf[0] = b'\x13'
  buf[1] = b'\x88'
  buf[2] = b'\x13'
  buf[3] = b'\x89'
  buf[4] = ((vtag >> 24) & 0xFFU).to_byte()
  buf[5] = ((vtag >> 16) & 0xFFU).to_byte()
  buf[6] = ((vtag >> 8) & 0xFFU).to_byte()
  buf[7] = (vtag & 0xFFU).to_byte()
  for i = 0; i < body_after_hdr.length(); i = i + 1 {
    buf[12 + i] = body_after_hdr[i]
  }
  let pre = Bytes::from_array(buf)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  buf[8] = (crc & 0xFFU).to_byte()
  buf[9] = ((crc >> 8) & 0xFFU).to_byte()
  buf[10] = ((crc >> 16) & 0xFFU).to_byte()
  buf[11] = ((crc >> 24) & 0xFFU).to_byte()
  Bytes::from_array(buf)
}

///|
fn flip_pkt_byte(data : Bytes, idx : Int32, mask : UInt32) -> Bytes {
  let buf = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    buf[i] = data[i]
  }
  buf[idx] = (buf[idx].to_uint() ^ mask).to_byte()
  Bytes::from_array(buf)
}

///|
test "RFC 1982 32-bit TSN and 16-bit SSN wraparound serial arithmetic" {
  // Normal comparisons
  assert_true(@packet.tsn_lt(10U, 20U))
  assert_true(@packet.tsn_le(10U, 10U))
  assert_true(@packet.tsn_gt(20U, 10U))
  assert_true(@packet.tsn_ge(20U, 20U))
  assert_eq(@packet.tsn_diff(20U, 10U), 10)
  assert_eq(@packet.tsn_diff(10U, 20U), -10)
  // 32-bit wraparound across 0xFFFFFFFF -> 0x00000000
  assert_true(@packet.tsn_lt(0xFFFFFFFEU, 0xFFFFFFFFU))
  assert_true(@packet.tsn_lt(0xFFFFFFFFU, 0x00000000U))
  assert_true(@packet.tsn_lt(0xFFFFFFFFU, 0x00000005U))
  assert_true(@packet.tsn_gt(0x00000000U, 0xFFFFFFFFU))
  assert_true(@packet.tsn_gt(0x00000005U, 0xFFFFFFF0U))
  assert_true(!@packet.tsn_lt(0x00000000U, 0xFFFFFFFFU))
  assert_eq(@packet.tsn_diff(0x00000000U, 0xFFFFFFFFU), 1)
  assert_eq(@packet.tsn_diff(0xFFFFFFFFU, 0x00000000U), -1)
  assert_eq(@packet.tsn_diff(0x00000003U, 0xFFFFFFFEU), 5)
  // Exact 2^31 boundary is incomparable in RFC 1982
  assert_true(!@packet.tsn_lt(0x00000000U, 0x80000000U))
  assert_true(!@packet.tsn_lt(0x80000000U, 0x00000000U))
  assert_true(@packet.tsn_lt(0x00000000U, 0x7FFFFFFFU))
  // 16-bit SSN wraparound across 0xFFFF -> 0x0000
  assert_true(@packet.ssn_lt(0xFFFEU, 0xFFFFU))
  assert_true(@packet.ssn_lt(0xFFFFU, 0x0000U))
  assert_true(@packet.ssn_lt(0xFFFFU, 0x0010U))
  assert_true(!@packet.ssn_lt(0x0000U, 0xFFFFU))
  assert_true(@packet.ssn_le(0xFFFFU, 0xFFFFU))
  assert_true(!@packet.ssn_lt(0x0000U, 0x8000U))
  assert_eq(@packet.ssn_inc(0xFFFEU), 0xFFFFU)
  assert_eq(@packet.ssn_inc(0xFFFFU), 0x0000U)
  assert_eq(@packet.ssn_inc(0x0000U), 0x0001U)
}

///|
test "all 14 RFC 9260 + RFC 3758 SCTP chunk types exact encode/decode round-trip" {
  let all_chunks : Array[@packet.Chunk] = [
    @packet.Data({
      tsn: 0x12345678U,
      stream_id: 3U,
      stream_seq: 42U,
      ppid: 51U,
      unordered: false,
      beginning: true,
      ending: true,
      immediate: false,
      payload: b"hello sctp!",
    }),
    @packet.Data({
      tsn: 0xFFFFFFFFU,
      stream_id: 7U,
      stream_seq: 0U,
      ppid: 53U,
      unordered: true,
      beginning: true,
      ending: false,
      immediate: false,
      payload: b"X",
    }),
    @packet.Init({
      initiate_tag: 0xAABBCCDDU,
      a_rwnd: 131072U,
      num_outbound_streams: 16U,
      num_inbound_streams: 64U,
      initial_tsn: 0x01020304U,
      forward_tsn_supported: true,
      has_hostname: false,
      unrecognized_params: [],
    }),
    @packet.Init({
      initiate_tag: 0x11223344U,
      a_rwnd: 65536U,
      num_outbound_streams: 1U,
      num_inbound_streams: 1U,
      initial_tsn: 0U,
      forward_tsn_supported: false,
      has_hostname: false,
      unrecognized_params: [],
    }),
    @packet.InitAck({
      initiate_tag: 0xDEADBEEFU,
      a_rwnd: 262144U,
      num_outbound_streams: 32U,
      num_inbound_streams: 32U,
      initial_tsn: 0xCAFEBABEU,
      state_cookie: b"signed-hmac-cookie-payload-odd-len!",
      forward_tsn_supported: true,
      has_hostname: false,
      unrecognized_params: [],
    }),
    @packet.Sack({
      cum_tsn_ack: 1000U,
      a_rwnd: 65535U,
      gap_blocks: [{ start: 2U, end: 5U, }, { start: 8U, end: 10U, }],
      dup_tsns: [1003U, 1009U],
    }),
    @packet.Heartbeat(b"hb-nonce-12345"),
    @packet.HeartbeatAck(b"hb-nonce-12345"),
    @packet.Abort(true, [
      { code: 1U, info: b"bad", },
      { code: 12U, info: b"user-initiated-abort", },
    ]),
    @packet.Shutdown(0x00001234U),
    @packet.ShutdownAck,
    @packet.Error([{ code: 3U, info: b"stale-cookie", }]),
    @packet.CookieEcho(b"opaque-state-cookie-bytes"),
    @packet.CookieAck,
    @packet.ShutdownComplete(true),
    @packet.ShutdownComplete(false),
    @packet.ForwardTsn({
      new_cum_tsn: 2050U,
      streams: [
        { stream_id: 1U, stream_seq: 10U, },
        { stream_id: 4U, stream_seq: 0xFFFFU, },
      ],
    }),
  ]
  for i = 0; i < all_chunks.length(); i = i + 1 {
    let pkt = @packet.Packet::{
      src_port: 5000U,
      dst_port: 5001U,
      verification_tag: 0x01020304U + i.reinterpret_as_uint(),
      chunks: [all_chunks[i]],
    }
    let wire = @packet.encode_packet(pkt)
    // Encoded packet is 4-byte aligned and >= 16 bytes
    assert_true(wire.length() >= 16)
    assert_eq(wire.length() % 4, 0)
    let decoded = @packet.decode_packet(wire[:])
    assert_eq(decoded, pkt)
  }
}

///|
test "multi-chunk bundling with 1B/2B/3B unaligned payloads and unpadded final chunk decoding" {
  let pkt = @packet.Packet::{
    src_port: 9000U,
    dst_port: 9001U,
    verification_tag: 0x55667788U,
    chunks: [
      @packet.Data({
        tsn: 1U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 51U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"A", // 1 byte -> 3 pad bytes
      }),
      @packet.Data({
        tsn: 2U,
        stream_id: 0U,
        stream_seq: 1U,
        ppid: 51U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"BC", // 2 bytes -> 2 pad bytes
      }),
      @packet.Data({
        tsn: 3U,
        stream_id: 0U,
        stream_seq: 2U,
        ppid: 51U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"DEF", // 3 bytes -> 1 pad byte
      }),
      @packet.Sack({
        cum_tsn_ack: 3U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
      @packet.CookieEcho(b"12345"), // 5 bytes -> 3 pad bytes
    ],
  }
  let wire = @packet.encode_packet(pkt)
  assert_eq(wire.length() % 4, 0)
  let decoded = @packet.decode_packet(wire[:])
  assert_eq(decoded, pkt)
  // Also verify decoding a packet whose final chunk omits trailing padding (permitted by RFC 9260 §3.2)
  // CookieEcho with 1-byte cookie ("Z"): chunk header(4) + 1 = 5 bytes, no trailing padding
  let unpadded = raw_with_valid_crc(
    Bytes::from_array([b'\x0A', b'\x00', b'\x00', b'\x05', b'Z']),
    0x11223344U,
  )
  assert_eq(unpadded.length(), 17)
  let dec_unpadded = @packet.decode_packet(unpadded[:])
  assert_eq(dec_unpadded.chunks, [@packet.CookieEcho(b"Z")])
}

///|
test "CRC-32C little-endian wire byte order verification and tamper rejection" {
  let pkt = @packet.Packet::{
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0x00000000U,
    chunks: [
      @packet.Init({
        initiate_tag: 0x12345678U,
        a_rwnd: 65536U,
        num_outbound_streams: 10U,
        num_inbound_streams: 10U,
        initial_tsn: 1U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  }
  let wire = @packet.encode_packet(pkt)
  // Verify exact RFC 9260 §6.8 / Appendix A little-endian byte order at bytes 8..12
  let expected_crc = @crc32c.sctp_packet_checksum(wire[:])
  assert_eq(wire[8], (expected_crc & 0xFFU).to_byte())
  assert_eq(wire[9], ((expected_crc >> 8) & 0xFFU).to_byte())
  assert_eq(wire[10], ((expected_crc >> 16) & 0xFFU).to_byte())
  assert_eq(wire[11], ((expected_crc >> 24) & 0xFFU).to_byte())
  // Flip 1 bit in header, checksum, and chunk body -> all must raise BadChecksum
  for off in [0, 7, 8, 11, 12, wire.length() - 1] {
    let tampered = flip_pkt_byte(wire, off, 0x01U)
    let rej = try {
      ignore(@packet.decode_packet(tampered[:]))
      false
    } catch {
      @packet.BadChecksum(exp, act) => exp != act
      _ => false
    }
    assert_true(rej)
  }
}

///|
test "strict rejection of malformed packets, invalid chunk lengths, bad INIT, and RFC 9260 unknown chunk rules" {
  // 1. Packet too short (< 12B)
  for n in [0, 4, 11] {
    let rej = try {
      ignore(@packet.decode_packet(Bytes::make(n, b'\x00')[:]))
      false
    } catch {
      @packet.TooShort(l) => l == n
      _ => false
    }
    assert_true(rej)
  }
  // 2. Chunk length < 4 (e.g. length = 2)
  let bad_len_pkt = raw_with_valid_crc(
    Bytes::from_array([b'\x0B', b'\x00', b'\x00', b'\x02']),
    1U,
  )
  let r_lt4 = try {
    ignore(@packet.decode_packet(bad_len_pkt[:]))
    false
  } catch {
    @packet.InvalidChunkLength(2) => true
    _ => false
  }
  assert_true(r_lt4)
  // 3. Truncated chunk (declared length 20, only 8 bytes present)
  let trunc_pkt = raw_with_valid_crc(
    Bytes::from_array([
      b'\x00', b'\x03', b'\x00', b'\x14', b'\x00', b'\x00', b'\x00', b'\x01',
    ]),
    1U,
  )
  let r_trunc = try {
    ignore(@packet.decode_packet(trunc_pkt[:]))
    false
  } catch {
    @packet.TruncatedChunk => true
    _ => false
  }
  assert_true(r_trunc)
  // 4. Invalid INIT: initiate_tag == 0
  let zero_tag_init = @packet.encode_packet({
    src_port: 1U,
    dst_port: 2U,
    verification_tag: 0U,
    chunks: [
      @packet.Init({
        initiate_tag: 0U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 1U,
        forward_tsn_supported: false,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let r_ztag = try {
    ignore(@packet.decode_packet(zero_tag_init[:]))
    false
  } catch {
    @packet.ProtocolViolation(_) => true
    _ => false
  }
  assert_true(r_ztag)
  // 5. Invalid INIT: num_outbound_streams == 0
  let zero_streams_init = @packet.encode_packet({
    src_port: 1U,
    dst_port: 2U,
    verification_tag: 0U,
    chunks: [
      @packet.Init({
        initiate_tag: 0x1234U,
        a_rwnd: 65536U,
        num_outbound_streams: 0U,
        num_inbound_streams: 4U,
        initial_tsn: 1U,
        forward_tsn_supported: false,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let r_zstr = try {
    ignore(@packet.decode_packet(zero_streams_init[:]))
    false
  } catch {
    @packet.ProtocolViolation(_) => true
    _ => false
  }
  assert_true(r_zstr)
  // 6. INIT-ACK missing State Cookie TLV
  let no_cookie_ack = raw_with_valid_crc(
    Bytes::from_array([
      b'\x02', b'\x00', b'\x00', b'\x14', b'\x11', b'\x22', b'\x33', b'\x44', b'\x00',
      b'\x01', b'\x00', b'\x00', b'\x00', b'\x04', b'\x00', b'\x04', b'\x00', b'\x00',
      b'\x00', b'\x01',
    ]),
    0x1234U,
  )
  let r_nocookie = try {
    ignore(@packet.decode_packet(no_cookie_ack[:]))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(r_nocookie)
  // 7. DATA reserved upper flag bits (0x80) rejected with InvalidFlags
  let bad_flags = raw_with_valid_crc(
    Bytes::from_array([
      b'\x00', b'\x83', b'\x00', b'\x10', b'\x00', b'\x00', b'\x00', b'\x01', b'\x00',
      b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    ]),
    1U,
  )
  let r_flags = try {
    ignore(@packet.decode_packet(bad_flags[:]))
    false
  } catch {
    @packet.InvalidFlags(b'\x83') => true
    _ => false
  }
  assert_true(r_flags)
  // 8. RFC 9260 §3.2 unknown chunk handling:
  //    - 0x20 (top 2 bits = 00) and 0x45 (top 2 bits = 01) => UnknownCriticalChunk
  for crit in [b'\x20', b'\x45'] {
    let crit_pkt = raw_with_valid_crc(
      Bytes::from_array([crit, b'\x00', b'\x00', b'\x04']),
      1U,
    )
    let r_crit = try {
      ignore(@packet.decode_packet(crit_pkt[:]))
      false
    } catch {
      @packet.UnknownCriticalChunk(c) => c == crit
      _ => false
    }
    assert_true(r_crit)
  }
  //    - 0x85 (top 2 bits = 10) and 0xC5 (top 2 bits = 11) => skipped, subsequent CookieAck decoded!
  let skip_pkt = raw_with_valid_crc(
    Bytes::from_array([
      b'\x85', b'\x00', b'\x00', b'\x05', b'\xAA', b'\x00', b'\x00', b'\x00', b'\xC5',
      b'\x00', b'\x00', b'\x04', b'\x0B', b'\x00', b'\x00', b'\x04',
    ]),
    1U,
  )
  let dec_skip = @packet.decode_packet(skip_pkt[:])
  assert_eq(dec_skip.chunks, [@packet.CookieAck])
}

///|
fn bytes_from_fixed(arr : FixedArray[Byte]) -> Bytes {
  Bytes::from_array(arr)
}

///|
/// Identity helper so byte-array literals elaborate as `FixedArray[Byte]`.
fn fa(arr : FixedArray[Byte]) -> FixedArray[Byte] {
  arr
}

///|
test "RFC 9260 §3.3.2.1.1/§3.3.2.1.2 IPv4/IPv6 address TLV encode exact bytes" {
  let v4 = fa([b'\xC0', b'\xA8', b'\x01', b'\x07'])
  let enc4 = @packet.encode_ipv4_address_param(v4)
  assert_eq(
    enc4,
    Bytes::from_array([
      b'\x00', b'\x05', b'\x00', b'\x08', b'\xC0', b'\xA8', b'\x01', b'\x07',
    ]),
  )
  let v6 = fa([
    b'\x20', b'\x01', b'\x0D', b'\xB8', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x01',
  ])
  let enc6 = @packet.encode_ipv6_address_param(v6)
  assert_eq(
    enc6,
    Bytes::from_array([
      b'\x00', b'\x06', b'\x00', b'\x14', b'\x20', b'\x01', b'\x0D', b'\xB8', b'\x00',
      b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
      b'\x00', b'\x01',
    ]),
  )
  // Wrong-length inputs are rejected.
  let bad4 = try {
    ignore(@packet.encode_ipv4_address_param(fa([b'\x01', b'\x02', b'\x03'])))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(bad4)
  let bad6 = try {
    ignore(@packet.encode_ipv6_address_param(fa([b'\x01', b'\x02'])))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(bad6)
}

///|
test "RFC 9260 §3.3.2.1.3 cookie preservative TLV encodes type 9 / length 8" {
  let cp = @packet.encode_cookie_preservative(5000U)
  assert_eq(
    cp,
    Bytes::from_array([
      b'\x00', b'\x09', b'\x00', b'\x08', b'\x00', b'\x00', b'\x13', b'\x88',
    ]),
  )
}

///|
test "RFC 9260 §3.3.2.1.5 supported address types encode + decode round-trip" {
  let sat = @packet.encode_supported_address_types([5, 6])
  // Length = 4 + 2*2 = 8 -> exact 4-byte alignment, no padding.
  assert_eq(
    sat,
    Bytes::from_array([
      b'\x00', b'\x0C', b'\x00', b'\x08', b'\x00', b'\x05', b'\x00', b'\x06',
    ]),
  )
  assert_eq(@packet.decode_supported_address_types(sat), [5, 6])
  // Odd entry count requires zero padding after the last 16-bit type.
  let sat1 = @packet.encode_supported_address_types([6])
  assert_eq(
    sat1,
    Bytes::from_array([
      b'\x00', b'\x0C', b'\x00', b'\x06', b'\x00', b'\x06', b'\x00', b'\x00',
    ]),
  )
  assert_eq(@packet.decode_supported_address_types(sat1), [6])
  // The deprecated Host Name Address type (11) is rejected when sending and
  // ignored when receiving (RFC 9260 §3.3.2.1.5).
  let bad_sat = try {
    ignore(@packet.encode_supported_address_types([5, 11, 6]))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(bad_sat)
  let with_hostname = Bytes::from_array([
    b'\x00', b'\x0C', b'\x00', b'\x08', b'\x00', b'\x05', b'\x00', b'\x0B',
  ])
  assert_eq(@packet.decode_supported_address_types(with_hostname), [5])
  // Malformed TLVs raise instead of returning partial data.
  let truncated = Bytes::from_array([b'\x00', b'\x0C', b'\x00'])
  let r_trunc = try {
    ignore(@packet.decode_supported_address_types(truncated))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(r_trunc)
  let odd_len = Bytes::from_array([
    b'\x00', b'\x0C', b'\x00', b'\x05', b'\x00', b'\x05', b'\x00',
  ])
  let r_odd = try {
    ignore(@packet.decode_supported_address_types(odd_len))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(r_odd)
  let wrong_type = Bytes::from_array([b'\x00', b'\x0D', b'\x00', b'\x04'])
  let r_type = try {
    ignore(@packet.decode_supported_address_types(wrong_type))
    false
  } catch {
    @packet.InvalidParameter(_) => true
    _ => false
  }
  assert_true(r_type)
}

///|
test "parse_address_params extracts v4/v6/混合 addresses in wire order and skips other TLVs" {
  let v4_a = @packet.encode_ipv4_address_param(
    fa([b'\x0A', b'\x00', b'\x00', b'\x01']),
  )
  let v6_a = @packet.encode_ipv6_address_param(
    fa([
      b'\xFE', b'\x80', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
      b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x02',
    ]),
  )
  let v4_b = @packet.encode_ipv4_address_param(
    fa([b'\xC0', b'\xA8', b'\x0A', b'\x0B']),
  )
  // Bundle: cookie preservative (type 9) first, then v4, v6, v4, supported
  // address types (type 12), and an unknown critical (action 00) parameter —
  // none of the non-address TLVs may interrupt the extraction.
  let sat = @packet.encode_supported_address_types([5, 6])
  let unknown = Bytes::from_array([b'\x80', b'\x01', b'\x00', b'\x04'])
  let mixed : Array[Byte] = []
  append_bytes(mixed, @packet.encode_cookie_preservative(1000U))
  append_bytes(mixed, v4_a)
  append_bytes(mixed, v6_a)
  append_bytes(mixed, v4_b)
  append_bytes(mixed, sat)
  append_bytes(mixed, unknown)
  let got = @packet.parse_address_params(Bytes::from_array(mixed))
  assert_eq(got.length(), 3)
  assert_eq(got[0], bytes_from_fixed([b'\x0A', b'\x00', b'\x00', b'\x01']))
  assert_eq(
    got[1],
    bytes_from_fixed([
      b'\xFE', b'\x80', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
      b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x02',
    ]),
  )
  assert_eq(got[2], bytes_from_fixed([b'\xC0', b'\xA8', b'\x0A', b'\x0B']))
  // No address parameters at all -> empty list.
  assert_eq(
    @packet.parse_address_params(@packet.encode_cookie_preservative(1U)),
    [],
  )
  assert_eq(@packet.parse_address_params(b""), [])
}

///|
test "parse_address_params skips illegal-length address TLVs and stops cleanly at a truncated tail" {
  // IPv4 TLV with a wrong value length (plen = 6, padded to the 8-byte
  // boundary): skipped entirely, the well-formed IPv4 TLV after it is
  // still extracted.
  let broken_v4 = Bytes::from_array([
    b'\x00', b'\x05', b'\x00', b'\x06', b'\x01', b'\x02', b'\xAA', b'\xBB',
  ])
  let good_v4 = @packet.encode_ipv4_address_param(
    fa([b'\x7F', b'\x00', b'\x00', b'\x01']),
  )
  let blob : Array[Byte] = []
  append_bytes(blob, broken_v4)
  append_bytes(blob, good_v4)
  let got = @packet.parse_address_params(Bytes::from_array(blob))
  assert_eq(got.length(), 1)
  assert_eq(got[0], bytes_from_fixed([b'\x7F', b'\x00', b'\x00', b'\x01']))
  // A header whose Length extends past the buffer ends the walk (no raise).
  let bad_len = Bytes::from_array([
    b'\x00', b'\x06', b'\x00', b'\x14', b'\x01', b'\x02',
  ])
  assert_eq(@packet.parse_address_params(bad_len), [])
  // A truncated 2-byte tail is tolerated (no raise).
  let trunc_tail = Bytes::from_array([b'\x00', b'\x05'])
  assert_eq(@packet.parse_address_params(trunc_tail), [])
  // An IPv6 TLV with a wrong value length is likewise skipped.
  let blob6 : Array[Byte] = []
  append_bytes(blob6, Bytes::from_array([b'\x00', b'\x06', b'\x00', b'\x10']))
  for i = 0; i < 12; i = i + 1 {
    blob6.push(b'\xEE')
  }
  append_bytes(blob6, good_v4)
  let got6 = @packet.parse_address_params(Bytes::from_array(blob6))
  assert_eq(got6.length(), 1)
  assert_eq(got6[0], bytes_from_fixed([b'\x7F', b'\x00', b'\x00', b'\x01']))
}

///|
fn append_bytes(dst : Array[Byte], src : Bytes) -> Unit {
  for i = 0; i < src.length(); i = i + 1 {
    dst.push(src[i])
  }
}

///|
fn push_u32(arr : Array[Byte], v : UInt32) -> Unit {
  arr.push(((v >> 24) & 0xFFU).to_byte())
  arr.push(((v >> 16) & 0xFFU).to_byte())
  arr.push(((v >> 8) & 0xFFU).to_byte())
  arr.push((v & 0xFFU).to_byte())
}

///|
fn push_u16(arr : Array[Byte], v : UInt32) -> Unit {
  arr.push(((v >> 8) & 0xFFU).to_byte())
  arr.push((v & 0xFFU).to_byte())
}

///|
fn init_chunk_bytes(chunk_type : Byte, body : Array[Byte]) -> Bytes {
  let fixed = FixedArray::make(4 + body.length(), b'\x00')
  fixed[0] = chunk_type
  fixed[1] = b'\x00'
  fixed[2] = (((4 + body.length()) >> 8) & 0xFF).to_byte()
  fixed[3] = (4 + body.length()).to_byte()
  for i = 0; i < body.length(); i = i + 1 {
    fixed[4 + i] = body[i]
  }
  Bytes::from_array(fixed)
}

///|
test "known address types never fall into the §3.2.1 unknown-parameter stop branch" {
  // An IPv4 TLV followed by a Forward-TSN-Supported parameter: the address
  // TLV must not stop INIT parameter parsing, so forward_tsn stays true.
  let v4 = @packet.encode_ipv4_address_param(
    fa([b'\xC0', b'\xA8', b'\x00', b'\x01']),
  )
  let fwd_tsn = Bytes::from_array([b'\xC0', b'\x00', b'\x00', b'\x04'])
  let body : Array[Byte] = []
  push_u32(body, 0xDEADBEEFU)
  push_u32(body, 65536U)
  push_u16(body, 16U)
  push_u16(body, 16U)
  push_u32(body, 1U)
  append_bytes(body, v4)
  append_bytes(body, fwd_tsn)
  let pkt = raw_with_valid_crc(init_chunk_bytes(b'\x01', body), 7U)
  let decoded = @packet.decode_packet(pkt[:])
  let chunks = decoded.chunks
  assert_eq(chunks.length(), 1)
  match chunks[0] {
    @packet.Init(init) => {
      assert_true(init.forward_tsn_supported)
      assert_true(!init.has_hostname)
      assert_eq(init.unrecognized_params, [])
    }
    _ => assert_true(false)
  }
  // The full INIT/INIT-ACK wire round trip keeps the addresses extractable
  // after a decode, and the known address TLVs are not echoed back as
  // "Unrecognized Parameter" values.
  let params : Array[Byte] = []
  append_bytes(params, v4)
  append_bytes(
    params,
    @packet.encode_ipv6_address_param(
      fa([
        b'\x20', b'\x01', b'\x0D', b'\xB8', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
        b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x09',
      ]),
    ),
  )
  // INIT ACK requires a State Cookie TLV.
  let cookie_tlv : Array[Byte] = [b'\x00', b'\x07', b'\x00', b'\x08']
  append_bytes(
    cookie_tlv,
    Bytes::from_array([b'\xAA', b'\xBB', b'\xCC', b'\xDD']),
  )
  append_bytes(params, Bytes::from_array(cookie_tlv))
  let body2 : Array[Byte] = []
  push_u32(body2, 0x11223344U)
  push_u32(body2, 65536U)
  push_u16(body2, 16U)
  push_u16(body2, 16U)
  push_u32(body2, 9U)
  append_bytes(body2, Bytes::from_array(params))
  let pkt2 = raw_with_valid_crc(init_chunk_bytes(b'\x02', body2), 9U)
  let decoded2 = @packet.decode_packet(pkt2[:])
  assert_eq(decoded2.chunks.length(), 1)
  match decoded2.chunks[0] {
    @packet.InitAck(ack) => {
      assert_eq(
        ack.state_cookie,
        Bytes::from_array([b'\xAA', b'\xBB', b'\xCC', b'\xDD']),
      )
      assert_eq(ack.unrecognized_params, [])
    }
    _ => assert_true(false)
  }
  // parse_address_params consumes the INIT parameter area only: everything
  // after the 20-byte INIT fixed part.
  let addrs = @packet.parse_address_params(Bytes::from_array(params))
  assert_eq(addrs.length(), 2)
  assert_eq(addrs[0], bytes_from_fixed([b'\xC0', b'\xA8', b'\x00', b'\x01']))
  assert_eq(
    addrs[1],
    bytes_from_fixed([
      b'\x20', b'\x01', b'\x0D', b'\xB8', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
      b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x09',
    ]),
  )
}

///|
test "INIT_ACK pads unaligned State Cookie before Unrecognized Parameter when forward_tsn_supported is false" {
  let pkt = @packet.Packet::{
    src_port: 5001U,
    dst_port: 5000U,
    verification_tag: 0x11223344U,
    chunks: [
      @packet.InitAck({
        initiate_tag: 0x55667788U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 2000U,
        state_cookie: b"12345", // 5 bytes (not 4-byte aligned) -> must pad 3B before next TLV
        forward_tsn_supported: false,
        has_hostname: false,
        unrecognized_params: [b"\xc1\x07\x00\x04"],
      }),
    ],
  }
  let wire = @packet.encode_packet(pkt)
  assert_eq(wire.length() % 4, 0)
  let decoded = @packet.decode_packet(wire[:])
  assert_eq(decoded, pkt)
}
