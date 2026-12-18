///|
/// Whitebox unit tests for the phase-B step 2 multi-homing core (same
/// package: private helpers like `merge_peer_addrs`, `hb_jitter_ms`,
/// `derive_hb_nonce` and `append_address_tlvs` are exercised directly).

///|
test "unit: hb_jitter_ms is deterministic and bounded by ±HB.interval" {
  let a = Association::new_client({
    ..Config::default_client(5000U, 5001U, 0x11223344U, 100U),
    local_addresses: [b"\x0a\x00\x00\x01"],
  })
  let tok = b"\x0a\x00\x00\x01"
  let nows : Array[UInt64] = [
    0UL,
    1UL,
    999UL,
    123456789UL,
    1UL << 40,
    0x7FFFFFFFFFFFFFFFUL,
  ]
  for k = 0; k < nows.length(); k = k + 1 {
    let j1 = a.hb_jitter_ms(tok, nows[k])
    let j2 = a.hb_jitter_ms(tok, nows[k])
    assert_eq(j1, j2)
    // jitter = (hash mod 2*interval) - interval ∈ [-interval, interval)
    assert_true(j1 >= -30000 && j1 < 30000)
  }
  // Distinct tokens / timestamps produce distinct jitter values.
  assert_true(
    a.hb_jitter_ms(b"\x0a\x00\x00\x02", 0UL) != a.hb_jitter_ms(tok, 0UL),
  )
  assert_true(a.hb_jitter_ms(tok, 0UL) != a.hb_jitter_ms(tok, 1UL))
}

///|
test "unit: §5.4 verification nonce is an 8-byte deterministic HMAC" {
  let a = Association::new_client({
    ..Config::default_client(5000U, 5001U, 0x11223344U, 100U),
    local_addresses: [b"\x0a\x00\x00\x01"],
  })
  let n1 = a.derive_hb_nonce(b"\x0a\x00\x00\x01", 7UL)
  assert_eq(n1.length(), 8)
  assert_eq(n1, a.derive_hb_nonce(b"\x0a\x00\x00\x01", 7UL))
  assert_true(n1 != a.derive_hb_nonce(b"\x0a\x00\x00\x01", 8UL))
  assert_true(n1 != a.derive_hb_nonce(b"\x0a\x00\x00\x02", 7UL))
  // Nonces of different associations (different cookie keys) differ.
  let b = Association::new_client({
    ..Config::default_client(6000U, 5001U, 0x99887766U, 100U),
    local_addresses: [b"\x0a\x00\x00\x01"],
  })
  assert_true(n1 != b.derive_hb_nonce(b"\x0a\x00\x00\x01", 7UL))
}

///|
test "unit: §5.1.2 rules A-D table-driven peer address merge" {
  let a1 = b"\x0a\x00\x00\x01"
  let a2 = b"\x0a\x00\x00\x02"
  let a3 = b"\x0a\x00\x00\x03"
  // Rule A: no address parameters -> the source address alone.
  assert_eq(merge_peer_addrs(a1, []), [a1])
  // Rule C/D: TLV addresses merged with the source; the source leads.
  assert_eq(merge_peer_addrs(a1, [a2]), [a1, a2])
  assert_eq(merge_peer_addrs(a1, [a2, a3]), [a1, a2, a3])
  // Duplicates across TLVs and against the source are dropped (dedup).
  assert_eq(merge_peer_addrs(a1, [a1, a2, a1]), [a1, a2])
  assert_eq(merge_peer_addrs(a1, [a2, a3, a2]), [a1, a2, a3])
  // Rule A with an unknown (empty) source: TLVs only.
  assert_eq(merge_peer_addrs(b"", [a2, a2]), [a2])
  // Nothing known -> the implicit single-path token.
  assert_eq(merge_peer_addrs(b"", []), [b""])
  // Unusable lengths are skipped.
  assert_eq(merge_peer_addrs(a1, [b"\x01\x02\x03", a2]), [a1, a2])
  // IPv6 entries pass through.
  let v6 = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
  assert_eq(merge_peer_addrs(a1, [v6, a2]), [a1, v6, a2])
  // The path table is capped at MAX_PATHS (anti-OOM bound).
  let many : Array[Bytes] = []
  for i = 0; i < 32; i = i + 1 {
    many.push(Bytes::from_array([b'\x0a', b'\x00', b'\x00', i.to_byte()]))
  }
  assert_eq(merge_peer_addrs(a1, many).length(), MAX_PATHS)
}

///|
test "unit: token_hex renders the path token label" {
  assert_eq(token_hex(b"\x0a\x00\x00\x01"), "0a000001")
  assert_eq(token_hex(b"\xc0\xa8\x01\x02"), "c0a80102")
  assert_eq(token_hex(b""), "")
  let v6 = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
  assert_eq(token_hex(v6), "20010db8000000000000000000000001")
}

///|
test "unit: address TLV splice + parse round trip on INIT/INIT_ACK" {
  let a1 = b"\x0a\x00\x00\x01"
  let a2 = b"\xc0\xa8\x01\x02"
  let v6 = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02"
  let init = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x11223344U,
        a_rwnd: 65536U,
        num_outbound_streams: 16U,
        num_inbound_streams: 16U,
        initial_tsn: 100U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  // Splicing is a no-op without addresses (v0.4.0 bytes preserved) and for
  // non-INIT/INIT-ACK chunks.
  assert_eq(append_address_tlvs(init, []), init)
  let sack = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0x11223344U,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 1U,
        a_rwnd: 1500U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  assert_eq(append_address_tlvs(sack, [a1]), sack)
  // v4 + v6 TLVs splice onto the INIT, stay CRC-valid and parse back.
  let spliced = append_address_tlvs(init, [a1, v6, a2])
  assert_true(spliced != init)
  let decoded = @packet.decode_packet(spliced[:]) catch {
    _ => abort("spliced INIT failed to decode (CRC broken?)")
  }
  assert_eq(decoded.chunks.length(), 1)
  match decoded.chunks[0] {
    @packet.Chunk::Init(ic) => {
      assert_eq(ic.initiate_tag, 0x11223344U)
      assert_true(ic.forward_tsn_supported)
    }
    _ => abort("expected an INIT chunk")
  }
  // B-1 parse_address_params recovers the values from the wire bytes.
  assert_eq(init_address_params(spliced, @packet.CHUNK_INIT), [a1, v6, a2])
  // INIT ACK splice keeps the State Cookie parseable alongside the TLVs.
  let cookie = @cookie.seal_cookie(b"unit-splice-secret", {
    local_vtag: 1U,
    peer_vtag: 2U,
    local_tsn: 3U,
    peer_tsn: 4U,
    out_streams: 16U,
    in_streams: 16U,
    peer_arwnd: 65536U,
    created_ms: 1000UL,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0U,
    peer_tie_tag: 0U,
  })
  let init_ack = @packet.encode_packet({
    src_port: 5001U,
    dst_port: 5000U,
    verification_tag: 0x11223344U,
    chunks: [
      @packet.Chunk::InitAck({
        initiate_tag: 0xAABBCCDDU,
        a_rwnd: 65536U,
        num_outbound_streams: 16U,
        num_inbound_streams: 16U,
        initial_tsn: 200U,
        state_cookie: cookie,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let spliced_ack = append_address_tlvs(init_ack, [a1, a2])
  assert_true(spliced_ack != init_ack)
  assert_eq(init_address_params(spliced_ack, @packet.CHUNK_INIT_ACK), [a1, a2])
  let ack_decoded = @packet.decode_packet(spliced_ack[:]) catch {
    _ => abort("spliced INIT ACK failed to decode")
  }
  match ack_decoded.chunks[0] {
    @packet.Chunk::InitAck(ac) =>
      assert_eq(
        @cookie.open_cookie(
          b"unit-splice-secret",
          ac.state_cookie,
          1001UL,
          10000UL,
        ).local_vtag,
        1U,
      )
    _ => abort("expected an INIT ACK chunk")
  }
}

///|
test "unit: matches_tcb has no listed addresses in single-path mode" {
  let a = Association::new_client(
    Config::default_client(5000U, 5001U, 0x11223344U, 100U),
  )
  assert_eq(a.path_count(), 0)
  assert_false(a.matches_tcb(b"\x0a\x00\x00\x01"))
}
