///|
fn flip_byte_at(b : Bytes, idx : Int32) -> Bytes {
  let out : FixedArray[Byte] = FixedArray::make(b.length(), b'\x00')
  for i = 0; i < b.length(); i = i + 1 {
    out[i] = if i == idx { (b[i].to_int() ^ 0x01).to_byte() } else { b[i] }
  }
  Bytes::from_array(out)
}

///|
fn adv_configs() -> (@association.Config, @association.Config) {
  let secret = b"adversarial-server-hmac-secret-32"
  let client_cfg = @association.Config::default_client(
    4000U,
    4001U,
    0x12345678U,
    1000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let server_cfg = @association.Config::default_server(
    4001U,
    4000U,
    0x87654321U,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  (client_cfg, server_cfg)
}

///|
fn adv_establish() -> (
  @association.Association,
  @association.Association,
  @association.Config,
  @association.Config,
) raise @association.AssocError {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    10UL,
  )
  let _ = client.handle_packet(init_ack[:], 20UL)
  let ce = client.poll_outbound()
  let server = @association.Association::new_server(s_cfg)
  let _ = server.handle_packet(ce[0][:], 30UL)
  let ca = server.poll_outbound()
  let _ = client.handle_packet(ca[0][:], 40UL)
  (client, server, c_cfg, s_cfg)
}

///|
fn encode_raw(pkt : @packet.Packet) -> Bytes {
  @packet.encode_packet(pkt) catch {
    _ => abort("unexpected encode failure in test")
  }
}

///|
test "adv 01: corrupted CRC-32C single bit flip rejected with SecurityViolation" {
  let (client, server, _, _) = adv_establish()
  client.send(
    b"protected-payload",
    @association.SendOptions::reliable(0U),
    100UL,
  )
  let pkts = client.poll_outbound()
  let tampered = flip_byte_at(pkts[0], pkts[0].length() - 1)
  let mut caught = false
  try {
    let _ = server.handle_packet(tampered[:], 110UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 02: spoofed non-zero Verification Tag on DATA silently discarded per RFC 9260 8.5" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let forged = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0xDEAD0001U,
    chunks: [
      @packet.Chunk::Data({
        tsn: 1000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"spoofed",
      }),
    ],
  })
  // RFC 9260 Section 8.5: a packet whose Verification Tag does not match the
  // receiver's own tag MUST be silently discarded — no error feedback that a
  // blind attacker could use for probing.
  let evs = server.handle_packet(forged[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  // The association remains fully functional after the discarded spoof.
  client.send(b"still-alive", @association.SendOptions::reliable(0U), 110UL)
  let pkts = client.poll_outbound()
  let ev2 = server.handle_packet(pkts[0][:], 120UL)
  assert_eq(ev2.length(), 1)
}

///|
test "adv 03: zero Verification Tag on DATA silently discarded per RFC 9260 8.5" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let forged = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Data({
        tsn: 1000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"zero-vtag-data",
      }),
    ],
  })
  let evs = server.handle_packet(forged[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  client.send(b"still-alive", @association.SendOptions::reliable(0U), 110UL)
  let pkts = client.poll_outbound()
  assert_eq(server.handle_packet(pkts[0][:], 120UL).length(), 1)
}

///|
test "adv 04: zero Verification Tag on SACK silently discarded per RFC 9260 8.5" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let forged = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 1000U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let evs = client.handle_packet(forged[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(client.poll_outbound().length(), 0)
  assert_eq(client.state(), @association.AssocState::Established)
  // A legitimate round trip afterwards still works: DATA is delivered and
  // the SACK returns cleanly.
  client.send(b"post-spoof", @association.SendOptions::reliable(0U), 110UL)
  let pkts = client.poll_outbound()
  assert_eq(pkts.length(), 1)
  let ev2 = server.handle_packet(pkts[0][:], 120UL)
  assert_eq(ev2.length(), 1)
  let _ = server.poll_outbound()
}

///|
test "adv 05: zero Verification Tag on SHUTDOWN silently discarded per RFC 9260 8.5" {
  let (_, server, c_cfg, s_cfg) = adv_establish()
  let forged = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [@packet.Chunk::Shutdown(1999U)],
  })
  let evs = server.handle_packet(forged[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
}

///|
test "adv 06: single-bit tampered HMAC State Cookie rejected" {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    10UL,
  )
  let ack_pkt = @packet.decode_packet(init_ack[:]) catch {
    _ => abort("decode init_ack failed")
  }
  let valid_cookie = match ack_pkt.chunks[0] {
    @packet.Chunk::InitAck(ia) => ia.state_cookie
    _ => abort("expected InitAck")
  }
  let bad_cookie = flip_byte_at(valid_cookie, 10)
  let ce_forged = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::CookieEcho(bad_cookie)],
  })
  let server = @association.Association::new_server(s_cfg)
  let mut caught = false
  try {
    let _ = server.handle_packet(ce_forged[:], 20UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
  assert_eq(server.state(), @association.AssocState::Closed)
}

///|
test "adv 07: expired State Cookie rejected" {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(100UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    100UL,
  )
  let _ = client.handle_packet(init_ack[:], 110UL)
  let ce = client.poll_outbound()

  let server = @association.Association::new_server(s_cfg)
  let mut caught = false
  try {
    let _ = server.handle_packet(
      ce[0][:],
      100UL + s_cfg.cookie_lifetime_ms() + 1UL,
    )
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
  assert_eq(server.state(), @association.AssocState::Closed)
}

///|
test "adv 08: cookie signed with wrong server secret rejected" {
  let (c_cfg, s_cfg) = adv_configs()
  let rogue_cfg = @association.Config::default_server(
    s_cfg.local_port(),
    s_cfg.remote_port(),
    s_cfg.local_vtag(),
    s_cfg.initial_tsn(),
    b"wrong-attacker-secret-key-000000!",
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let rogue_ack = @association.Association::process_stateless_init(
    rogue_cfg,
    init_pkts[0][:],
    10UL,
  )
  let _ = client.handle_packet(rogue_ack[:], 20UL)
  let ce = client.poll_outbound()

  let real_server = @association.Association::new_server(s_cfg)
  let mut caught = false
  try {
    let _ = real_server.handle_packet(ce[0][:], 30UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 09: replayed State Cookie re-answered while established (RFC 9260 5.2.4), rejected after teardown" {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    10UL,
  )
  let _ = client.handle_packet(init_ack[:], 20UL)
  let ce = client.poll_outbound()

  let server = @association.Association::new_server(s_cfg)
  let ev1 = server.handle_packet(ce[0][:], 30UL)
  assert_eq(ev1, [@association.Event::Connected])
  let first_ack = server.poll_outbound()
  assert_eq(first_ack.length(), 1)

  // NOTE (RFC 9260 Section 5.2.4, case E / Table 12 Action D): replaying the
  // byte-identical COOKIE_ECHO while the server still hosts this association
  // IS the legitimate T1-cookie retransmission (e.g. after our COOKIE_ACK was
  // lost). Since v0.3.3 the server re-answers COOKIE_ACK and keeps the
  // association intact instead of raising SecurityViolation. Anti-replay now
  // guards association *creation*: replaying the same cookie after teardown
  // must not recreate it (asserted below via the consumed-cookie digest
  // table), which is the equivalent anti-hijack assertion for this test.
  let retx_evs = server.handle_packet(ce[0][:], 40UL)
  assert_eq(retx_evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let ack_again = server.poll_outbound()
  assert_eq(ack_again.length(), 1)
  let ack_pkt = @packet.decode_packet(ack_again[0][:]) catch {
    _ => abort("decode COOKIE_ACK failed")
  }
  match ack_pkt.chunks[0] {
    @packet.Chunk::CookieAck => ()
    _ => abort("expected COOKIE_ACK chunk")
  }

  // Anti-replay equivalent: after the association is torn down, replaying
  // the same State Cookie must NOT recreate the association.
  server.abort(b"teardown-for-replay-test")
  assert_eq(server.state(), @association.AssocState::Closed)
  let mut caught = false
  try {
    let _ = server.handle_packet(ce[0][:], 50UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 10: stateless SYN flood defense handles 100 forged INITs with zero session allocation" {
  let (_, s_cfg) = adv_configs()
  for i = 0; i < 100; i = i + 1 {
    let forged_init = encode_raw({
      src_port: (10000 + i).reinterpret_as_uint(),
      dst_port: s_cfg.local_port(),
      verification_tag: 0U,
      chunks: [
        @packet.Chunk::Init({
          initiate_tag: (0x50000000 + i + 1).reinterpret_as_uint(),
          a_rwnd: 65536U,
          num_outbound_streams: 4U,
          num_inbound_streams: 4U,
          initial_tsn: (i * 100).reinterpret_as_uint(),
          forward_tsn_supported: true,
          has_hostname: false,
          unrecognized_params: [],
        }),
      ],
    })
    let ack_bytes = @association.Association::process_stateless_init(
      s_cfg,
      forged_init[:],
      i.to_uint64(),
    )
    let ack = @packet.decode_packet(ack_bytes[:]) catch {
      _ => abort("stateless init_ack decode failed")
    }
    assert_eq(ack.verification_tag, (0x50000000 + i + 1).reinterpret_as_uint())
    match ack.chunks[0] {
      @packet.Chunk::InitAck(ia) =>
        assert_eq(ia.state_cookie.length(), @cookie.COOKIE_WIRE_LEN)
      _ => abort("expected InitAck")
    }
  }
}

///|
test "adv 11: INIT with zero initiate_tag rejected" {
  let (_, s_cfg) = adv_configs()
  let bad_init = encode_raw({
    src_port: 4000U,
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 1U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let mut caught = false
  try {
    let _ = @association.Association::process_stateless_init(
      s_cfg,
      bad_init[:],
      0UL,
    )
  } catch {
    @association.SecurityViolation(_) | @association.PacketError(_) =>
      caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 12: INIT with zero stream counts rejected" {
  let (_, s_cfg) = adv_configs()
  let bad_init = encode_raw({
    src_port: 4000U,
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x11112222U,
        a_rwnd: 65536U,
        num_outbound_streams: 0U,
        num_inbound_streams: 4U,
        initial_tsn: 1U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let mut caught = false
  try {
    let _ = @association.Association::process_stateless_init(
      s_cfg,
      bad_init[:],
      0UL,
    )
  } catch {
    @association.SecurityViolation(_) | @association.PacketError(_) =>
      caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 13: INIT with non-zero Verification Tag rejected" {
  let (_, s_cfg) = adv_configs()
  let bad_init = encode_raw({
    src_port: 4000U,
    dst_port: s_cfg.local_port(),
    verification_tag: 0x12345678U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x11112222U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 1U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let mut caught = false
  try {
    let _ = @association.Association::process_stateless_init(
      s_cfg,
      bad_init[:],
      0UL,
    )
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 14: premature DATA injected before handshake rejected" {
  let (c_cfg, s_cfg) = adv_configs()
  let server = @association.Association::new_server(s_cfg)
  let early_data = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 1000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"early-data",
      }),
    ],
  })
  let mut caught = false
  try {
    let _ = server.handle_packet(early_data[:], 10UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 15: premature COOKIE_ACK injected in CookieWait rejected" {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let _ = client.connect(0UL)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  let early_ca = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [@packet.Chunk::CookieAck],
  })
  let mut caught = false
  try {
    let _ = client.handle_packet(early_ca[:], 10UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
  assert_eq(client.state(), @association.AssocState::CookieWait)
}

///|
test "adv 16: premature SHUTDOWN injected in CookieWait silently discarded per RFC 9260 9.2" {
  let (c_cfg, s_cfg) = adv_configs()
  let client = @association.Association::new_client(c_cfg)
  let _ = client.connect(0UL)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  let early_sd = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [@packet.Chunk::Shutdown(0U)],
  })
  // RFC 9260 Section 9.2: a SHUTDOWN chunk arriving while the handshake is
  // still in progress (embryonic TCB) is silently discarded — there is no
  // established association to shut down, and the handshake continues.
  let evs = client.handle_packet(early_sd[:], 10UL)
  assert_eq(evs.length(), 0)
  assert_eq(client.poll_outbound().length(), 0)
  assert_eq(client.state(), @association.AssocState::CookieWait)
}

///|
test "adv 17: forged ABORT with wrong Verification Tag silently ignored" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let forged_abort = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0xBAD0F00DU,
    chunks: [@packet.Chunk::Abort(false, [{ code: 12U, info: b"hijack", }])],
  })
  let evs = server.handle_packet(forged_abort[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)

  // Verify association still functions normally after ignored spoofed ABORT
  client.send(b"still-alive", @association.SendOptions::reliable(0U), 110UL)
  let pkts = client.poll_outbound()
  let ev2 = server.handle_packet(pkts[0][:], 120UL)
  assert_eq(ev2.length(), 1)
}

///|
test "adv 18: valid ABORT with matching Verification Tag closes association" {
  let (client, server, _, _) = adv_establish()
  client.abort(b"fatal-app-error")
  assert_eq(client.state(), @association.AssocState::Closed)
  let abort_pkts = client.poll_outbound()
  assert_eq(abort_pkts.length(), 1)

  let evs = server.handle_packet(abort_pkts[0][:], 100UL)
  assert_eq(evs, [@association.Event::Aborted("fatal-app-error")])
  assert_eq(server.state(), @association.AssocState::Closed)
}

///|
test "adv 19: anti-OOM max_message_size enforced on both send and fragmented receive" {
  let (c_cfg, s_cfg) = adv_configs()
  let small_c_cfg = c_cfg.with_max_payload_size(256).with_max_message_size(512)
  let small_s_cfg = s_cfg.with_max_payload_size(256).with_max_message_size(512)
  let client = @association.Association::new_client(small_c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    small_s_cfg,
    init_pkts[0][:],
    10UL,
  )
  let _ = client.handle_packet(init_ack[:], 20UL)
  let ce = client.poll_outbound()
  let server = @association.Association::new_server(small_s_cfg)
  let _ = server.handle_packet(ce[0][:], 30UL)
  let ca = server.poll_outbound()
  let _ = client.handle_packet(ca[0][:], 40UL)

  // 1. Oversized send rejected with MessageTooLarge
  let oversized_send = Bytes::make(513, b'\x41')
  let mut send_caught = false
  client.send(oversized_send, @association.SendOptions::reliable(0U), 100UL) catch {
    @association.MessageTooLarge(513) => send_caught = true
    _ => ()
  }
  assert_true(send_caught)

  // 2. Fragmented reassembly OOM attack (3 x 200B = 600B > 512B) rejected on receive!
  let frag_payload = Bytes::make(200, b'\x42')
  let p1 = encode_raw({
    src_port: small_c_cfg.local_port(),
    dst_port: small_s_cfg.local_port(),
    verification_tag: small_s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 1000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: false,
        immediate: false,
        payload: frag_payload,
      }),
    ],
  })
  let p2 = encode_raw({
    src_port: small_c_cfg.local_port(),
    dst_port: small_s_cfg.local_port(),
    verification_tag: small_s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 1001U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: false,
        ending: false,
        immediate: false,
        payload: frag_payload,
      }),
    ],
  })
  let p3 = encode_raw({
    src_port: small_c_cfg.local_port(),
    dst_port: small_s_cfg.local_port(),
    verification_tag: small_s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 1002U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: false,
        ending: true,
        immediate: false,
        payload: frag_payload,
      }),
    ],
  })
  let _ = server.handle_packet(p1[:], 110UL)
  let _ = server.handle_packet(p2[:], 120UL)
  let mut recv_oom_caught = false
  try {
    let _ = server.handle_packet(p3[:], 130UL)
  } catch {
    @association.MessageTooLarge(600) => recv_oom_caught = true
    _ => ()
  }
  assert_true(recv_oom_caught)
}

///|
test "adv 20: unknown critical chunk type rejected with PacketError" {
  let (_, server, c_cfg, s_cfg) = adv_establish()
  // Hand-craft packet with chunk type 0x20 (top 2 bits = 00 -> stop/critical) and valid CRC-32C
  let buf : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  buf[0] = ((c_cfg.local_port() >> 8) & 0xFFU).to_byte()
  buf[1] = (c_cfg.local_port() & 0xFFU).to_byte()
  buf[2] = ((s_cfg.local_port() >> 8) & 0xFFU).to_byte()
  buf[3] = (s_cfg.local_port() & 0xFFU).to_byte()
  buf[4] = ((s_cfg.local_vtag() >> 24) & 0xFFU).to_byte()
  buf[5] = ((s_cfg.local_vtag() >> 16) & 0xFFU).to_byte()
  buf[6] = ((s_cfg.local_vtag() >> 8) & 0xFFU).to_byte()
  buf[7] = (s_cfg.local_vtag() & 0xFFU).to_byte()
  buf[12] = b'\x20'
  buf[13] = b'\x00'
  buf[14] = b'\x00'
  buf[15] = b'\x04'
  let pre = Bytes::from_array(buf)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  buf[8] = (crc & 0xFFU).to_byte()
  buf[9] = ((crc >> 8) & 0xFFU).to_byte()
  buf[10] = ((crc >> 16) & 0xFFU).to_byte()
  buf[11] = ((crc >> 24) & 0xFFU).to_byte()
  let wire = Bytes::from_array(buf)

  let mut caught = false
  try {
    let _ = server.handle_packet(wire[:], 100UL)
  } catch {
    @association.PacketError(_) => caught = true
    _ => ()
  }
  assert_true(caught)
}

///|
test "adv 21: out-of-range Stream ID rejected on send; receive acknowledged with ERROR(cause 1)" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let mut send_err = false
  client.send(b"bad-stream", @association.SendOptions::reliable(4U), 100UL) catch {
    @association.InvalidStream(4U) => send_err = true
    _ => ()
  }
  assert_true(send_err)

  // RFC 9260 Section 3.3.10.1: DATA pointing to a nonexistent stream is
  // dropped, but the packet is not killed — the TSN is still acknowledged
  // and ERROR(Invalid Stream Identifier, cause 1) is returned to the sender.
  let bad_rx = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 1000U,
        stream_id: 99U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"oob-stream",
      }),
    ],
  })
  let evs = server.handle_packet(bad_rx[:], 110UL)
  assert_eq(evs.length(), 0)
  let replies = server.poll_outbound()
  assert_eq(replies.length(), 1)
  let reply = @packet.decode_packet(replies[0][:]) catch {
    _ => abort("decode ERROR/SACK reply failed")
  }
  assert_eq(reply.chunks.length(), 2)
  match reply.chunks[0] {
    @packet.Chunk::Error(causes) => {
      assert_eq(causes.length(), 1)
      assert_eq(causes[0].code, 1U)
      // Cause info: Stream Identifier (2B) + reserved (2B)
      assert_eq(causes[0].info, b"\x00\x63\x00\x00")
    }
    _ => abort("expected ERROR chunk")
  }
  match reply.chunks[1] {
    @packet.Chunk::Sack(sk) => assert_eq(sk.cum_tsn_ack, 1000U)
    _ => abort("expected SACK chunk acknowledging the dropped TSN")
  }

  // The association stays healthy: a HEARTBEAT round trip still works.
  client.send_heartbeat(b"hb-after-invalid-stream", 120UL)
  let hb = client.poll_outbound()
  assert_eq(hb.length(), 1)
  let _ = server.handle_packet(hb[0][:], 130UL)
  let hb_ack = server.poll_outbound()
  assert_eq(hb_ack.length(), 1)
  let hb_evs = client.handle_packet(hb_ack[0][:], 140UL)
  assert_eq(hb_evs, [
    @association.Event::HeartbeatAcked(b"hb-after-invalid-stream"),
  ])
}

///|
/// Decodes an OOTB helper response and asserts it is a single-chunk packet.
fn adv_decode_single(raw : Bytes) -> @packet.Packet {
  @packet.decode_packet(raw[:]) catch {
    _ => abort("ootb response decode failed")
  }
}

///|
fn adv_ootb_cfg() -> @association.Config {
  let (c_cfg, s_cfg) = adv_configs()
  ignore(c_cfg)
  s_cfg
}

///|
/// RFC 9260 §8.4 step 5: an OOTB SHUTDOWN ACK is answered with a
/// SHUTDOWN COMPLETE (T=1) carrying the received Verification Tag.
test "adv 33: OOTB SHUTDOWN_ACK answered with SHUTDOWN_COMPLETE (T=1, reflected vtag)" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5AU,
    chunks: [@packet.Chunk::ShutdownAck],
  })
  let resp = @association.handle_ootb(cfg, ootb[:], 10UL)
  let raw = match resp {
    Some(r) => r
    None => abort("expected SHUTDOWN COMPLETE response")
  }
  let pkt = adv_decode_single(raw)
  assert_eq(pkt.verification_tag, 0x5A5A5A5AU)
  assert_eq(pkt.chunks, [@packet.Chunk::ShutdownComplete(true)])
}

///|
/// RFC 9260 §8.4 step 8: an OOTB DATA packet is answered with an ABORT
/// (T=1) carrying the received Verification Tag.
test "adv 34: OOTB DATA answered with ABORT (T=1, reflected vtag)" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5BU,
    chunks: [
      @packet.Chunk::Data({
        tsn: 1U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"ootb-data",
      }),
    ],
  })
  let resp = @association.handle_ootb(cfg, ootb[:], 10UL)
  let raw = match resp {
    Some(r) => r
    None => abort("expected ABORT response")
  }
  let pkt = adv_decode_single(raw)
  assert_eq(pkt.verification_tag, 0x5A5A5A5BU)
  assert_eq(pkt.chunks, [@packet.Chunk::Abort(true, [])])
}

///|
/// RFC 9260 §8.4 step 8: an OOTB SACK packet is answered with an ABORT (T=1).
test "adv 35: OOTB SACK answered with ABORT (T=1, reflected vtag)" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5CU,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 9U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let resp = @association.handle_ootb(cfg, ootb[:], 10UL)
  let raw = match resp {
    Some(r) => r
    None => abort("expected ABORT response")
  }
  let pkt = adv_decode_single(raw)
  assert_eq(pkt.verification_tag, 0x5A5A5A5CU)
  assert_eq(pkt.chunks, [@packet.Chunk::Abort(true, [])])
}

///|
/// RFC 9260 §8.4 step 2: an OOTB packet containing an ABORT chunk is
/// silently discarded — never answered.
test "adv 36: OOTB ABORT silently discarded" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5DU,
    chunks: [@packet.Chunk::Abort(false, [{ code: 12U, info: b"ootb", }])],
  })
  assert_eq(@association.handle_ootb(cfg, ootb[:], 10UL), None)
}

///|
/// RFC 9260 §8.4 step 3: an OOTB INIT with Verification Tag 0 is processed
/// statelessly per §5.1 — the response is an INIT ACK.
test "adv 37: OOTB INIT processed statelessly into INIT ACK" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x07112233U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 55U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let resp = @association.handle_ootb(cfg, ootb[:], 10UL)
  let raw = match resp {
    Some(r) => r
    None => abort("expected INIT ACK response")
  }
  let pkt = adv_decode_single(raw)
  assert_eq(pkt.verification_tag, 0x07112233U)
  match pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => {
      assert_eq(ack.initiate_tag, cfg.local_vtag())
      assert_true(ack.state_cookie.length() == @cookie.COOKIE_WIRE_LEN)
    }
    _ => abort("expected INIT ACK chunk")
  }
}

///|
/// RFC 9260 §8.4 step 6: an OOTB SHUTDOWN COMPLETE is silently discarded.
test "adv 38: OOTB SHUTDOWN_COMPLETE silently discarded" {
  let cfg = adv_ootb_cfg()
  let ootb_t1 = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5EU,
    chunks: [@packet.Chunk::ShutdownComplete(true)],
  })
  assert_eq(@association.handle_ootb(cfg, ootb_t1[:], 10UL), None)
  let ootb_t0 = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5EU,
    chunks: [@packet.Chunk::ShutdownComplete(false)],
  })
  assert_eq(@association.handle_ootb(cfg, ootb_t0[:], 10UL), None)
}

///|
/// RFC 9260 §8.4 step 7: an OOTB ERROR chunk (including the "Stale Cookie"
/// cause) is silently discarded.
test "adv 39: OOTB ERROR silently discarded" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5FU,
    chunks: [@packet.Chunk::Error([{ code: 3U, info: b"\x00\x00\x00\x00", }])],
  })
  assert_eq(@association.handle_ootb(cfg, ootb[:], 10UL), None)
  let ootb2 = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A5FU,
    chunks: [
      @packet.Chunk::Error([{ code: 13U, info: b"protocol violation", }]),
    ],
  })
  assert_eq(@association.handle_ootb(cfg, ootb2[:], 10UL), None)
}

///|
/// RFC 9260 §8.4 step 7: an OOTB COOKIE ACK is silently discarded.
test "adv 40: OOTB COOKIE_ACK silently discarded" {
  let cfg = adv_ootb_cfg()
  let ootb = encode_raw({
    src_port: 4444U,
    dst_port: cfg.local_port(),
    verification_tag: 0x5A5A5A60U,
    chunks: [@packet.Chunk::CookieAck],
  })
  assert_eq(@association.handle_ootb(cfg, ootb[:], 10UL), None)
}

///|
/// RFC 9260 §3.3.2.1.4: an INIT carrying the deprecated Host Name Address
/// parameter (type 11) is answered with an ABORT carrying the
/// "Unresolvable Address" error cause (5) — both through the stateless
/// responder and the OOTB API.
test "adv 41: Host Name Address parameter in INIT answered with ABORT (cause 5)" {
  let (c_cfg, s_cfg) = adv_configs()
  ignore(c_cfg)
  // Hand-craft an INIT whose variable parameters contain the Host Name TLV
  // (type 11, length 8, "host" payload + 4-byte chunk padding).
  let buf : FixedArray[Byte] = FixedArray::make(12 + 28, b'\x00')
  buf[0] = b'\x0F'
  buf[1] = b'\xA0'
  buf[2] = ((s_cfg.local_port() >> 8) & 0xFFU).to_byte()
  buf[3] = (s_cfg.local_port() & 0xFFU).to_byte()
  // verification tag stays 0
  buf[12] = b'\x01' // INIT
  buf[13] = b'\x00'
  buf[14] = b'\x00'
  buf[15] = b'\x1C' // chunk length = 20 + 8
  buf[16] = b'\x08'
  buf[17] = b'\x00'
  buf[18] = b'\x00'
  buf[19] = b'\x01' // initiate_tag = 0x08000001
  // a_rwnd 65536 at offset 20..24
  buf[20] = b'\x00'
  buf[21] = b'\x01'
  buf[22] = b'\x00'
  buf[23] = b'\x00'
  // OS/MIS = 4/4 at 24..28
  buf[24] = b'\x00'
  buf[25] = b'\x04'
  buf[26] = b'\x00'
  buf[27] = b'\x04'
  // initial TSN 1 at 32..36? No: 20(a_rwnd) + 4(OS/MIS) + 4(TSN) — the fixed
  // INIT part is 20B: tag(16..20), a_rwnd(20..24), OS(24..26), MIS(26..28),
  // TSN(28..32). Host Name TLV follows at 32..40.
  buf[31] = b'\x01'
  buf[32] = b'\x00'
  buf[33] = b'\x0B'
  buf[34] = b'\x00'
  buf[35] = b'\x08'
  buf[36] = b'h'
  buf[37] = b'o'
  buf[38] = b's'
  buf[39] = b't'
  let pre = Bytes::from_array(buf)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  buf[8] = (crc & 0xFFU).to_byte()
  buf[9] = ((crc >> 8) & 0xFFU).to_byte()
  buf[10] = ((crc >> 16) & 0xFFU).to_byte()
  buf[11] = ((crc >> 24) & 0xFFU).to_byte()
  let hostname_init = Bytes::from_array(buf)

  // 1. Static stateless responder returns an ABORT packet.
  let resp = @association.Association::process_stateless_init(
    s_cfg,
    hostname_init[:],
    10UL,
  )
  let pkt = adv_decode_single(resp)
  assert_eq(pkt.verification_tag, 0x08000001U)
  match pkt.chunks[0] {
    @packet.Chunk::Abort(t_bit, causes) => {
      assert_false(t_bit)
      assert_eq(causes.length(), 1)
      assert_eq(causes[0].code, 5U)
    }
    _ => abort("expected ABORT chunk for Host Name INIT")
  }
  // 2. The §8.4 OOTB API returns the same ABORT.
  let resp2 = @association.handle_ootb(s_cfg, hostname_init[:], 10UL)
  let raw2 = match resp2 {
    Some(r) => r
    None => abort("expected ABORT response via OOTB")
  }
  let pkt2 = adv_decode_single(raw2)
  match pkt2.chunks[0] {
    @packet.Chunk::Abort(_, causes) => assert_eq(causes[0].code, 5U)
    _ => abort("expected ABORT chunk via OOTB")
  }
}

///|
/// RFC 9260 §5.2.1 (Item B): a client in COOKIE-WAIT receiving an INIT
/// responds with an INIT ACK built from its ORIGINAL parameters, keeps its
/// state and leaves T1-init running.
test "adv 42: client in CookieWait answers INIT per Item B without state change" {
  let (c_cfg, s_cfg) = adv_configs()
  ignore(s_cfg)
  let client = @association.Association::new_client(c_cfg)
  let _ = client.connect(0UL)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  // A peer initiates towards us at the same time (initialization collision).
  let peer_init = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x0B0B0B0BU,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 800U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let evs = client.handle_packet(peer_init[:], 10UL)
  assert_eq(evs.length(), 0)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  let out = client.poll_outbound()
  assert_eq(out.length(), 1)
  let pkt = adv_decode_single(out[0])
  assert_eq(pkt.verification_tag, 0x0B0B0B0BU)
  match pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => {
      // Original parameters: the client's own Initiate Tag, unchanged.
      assert_eq(ack.initiate_tag, c_cfg.local_vtag())
      assert_eq(ack.initial_tsn, c_cfg.initial_tsn())
    }
    _ => abort("expected INIT ACK chunk")
  }
  // T1-init is untouched: the next tick retransmits the original INIT.
  let _ = client.tick(10UL + c_cfg.rto_initial_ms())
  let retx = client.poll_outbound()
  assert_eq(retx.length(), 1)
  let retx_pkt = adv_decode_single(retx[0])
  match retx_pkt.chunks[0] {
    @packet.Chunk::Init(ic) => assert_eq(ic.initiate_tag, c_cfg.local_vtag())
    _ => abort("expected INIT retransmission")
  }
  assert_eq(client.state(), @association.AssocState::CookieWait)
}

///|
/// RFC 9260 §8.5.1(E) / §9.2: a SHUTDOWN ACK received while COOKIE-WAIT is
/// treated as an OOTB packet — answered with a SHUTDOWN COMPLETE (T=1,
/// reflected Verification Tag).
test "adv 43: client in CookieWait answers SHUTDOWN_ACK with SHUTDOWN_COMPLETE (T=1)" {
  let (c_cfg, s_cfg) = adv_configs()
  ignore(s_cfg)
  let client = @association.Association::new_client(c_cfg)
  let _ = client.connect(0UL)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  let sda = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [@packet.Chunk::ShutdownAck],
  })
  let evs = client.handle_packet(sda[:], 10UL)
  assert_eq(evs.length(), 0)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  let out = client.poll_outbound()
  assert_eq(out.length(), 1)
  let pkt = adv_decode_single(out[0])
  assert_eq(pkt.verification_tag, c_cfg.local_vtag())
  assert_eq(pkt.chunks, [@packet.Chunk::ShutdownComplete(true)])
}

///|
test "adv 22: duplicate TSN reported in SACK dup_tsns and never delivered twice" {
  let (client, server, _, _) = adv_establish()
  client.send(b"deliver-once", @association.SendOptions::reliable(0U), 100UL)
  let pkts = client.poll_outbound()

  let ev1 = server.handle_packet(pkts[0][:], 110UL)
  assert_eq(ev1.length(), 1)
  let _ = server.poll_outbound()

  // Replay exact same DATA packet
  let ev2 = server.handle_packet(pkts[0][:], 120UL)
  assert_eq(ev2.length(), 0)
  let sacks = server.poll_outbound()
  assert_eq(sacks.length(), 1)
  let sack_pkt = @packet.decode_packet(sacks[0][:]) catch {
    _ => abort("decode sack failed")
  }
  match sack_pkt.chunks[0] {
    @packet.Chunk::Sack(sk) => assert_eq(sk.dup_tsns, [1000U])
    _ => abort("expected SACK chunk")
  }
}

///|
test "adv 23: send rejected after ShutdownSent and Closed states" {
  let (client, _, _, _) = adv_establish()
  client.shutdown(100UL)
  assert_eq(client.state(), @association.AssocState::ShutdownSent)
  let mut sd_err = false
  client.send(b"after-shutdown", @association.SendOptions::reliable(0U), 110UL) catch {
    @association.InvalidState(_) => sd_err = true
    _ => ()
  }
  assert_true(sd_err)

  client.abort(b"close-now")
  assert_eq(client.state(), @association.AssocState::Closed)
  let mut closed_err = false
  client.send(b"after-closed", @association.SendOptions::reliable(0U), 120UL) catch {
    @association.InvalidState(_) => closed_err = true
    _ => ()
  }
  assert_true(closed_err)
}

///|
test "adv 24: truncated packet and malformed chunk length DoS rejected" {
  let (_, server, c_cfg, s_cfg) = adv_establish()

  // 1. Truncated header (< 12 bytes)
  let mut trunc_caught = false
  try {
    let _ = server.handle_packet(b"\x01\x02\x03\x04\x05"[:], 100UL)
  } catch {
    @association.PacketError(_) => trunc_caught = true
    _ => ()
  }
  assert_true(trunc_caught)

  // 2. Malformed chunk length = 2 (< 4) with valid CRC-32C
  let buf : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  buf[0] = ((c_cfg.local_port() >> 8) & 0xFFU).to_byte()
  buf[1] = (c_cfg.local_port() & 0xFFU).to_byte()
  buf[2] = ((s_cfg.local_port() >> 8) & 0xFFU).to_byte()
  buf[3] = (s_cfg.local_port() & 0xFFU).to_byte()
  buf[4] = ((s_cfg.local_vtag() >> 24) & 0xFFU).to_byte()
  buf[5] = ((s_cfg.local_vtag() >> 16) & 0xFFU).to_byte()
  buf[6] = ((s_cfg.local_vtag() >> 8) & 0xFFU).to_byte()
  buf[7] = (s_cfg.local_vtag() & 0xFFU).to_byte()
  buf[12] = b'\x00'
  buf[13] = b'\x00'
  buf[14] = b'\x00'
  buf[15] = b'\x02' // illegal length < 4
  let pre = Bytes::from_array(buf)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  buf[8] = (crc & 0xFFU).to_byte()
  buf[9] = ((crc >> 8) & 0xFFU).to_byte()
  buf[10] = ((crc >> 16) & 0xFFU).to_byte()
  buf[11] = ((crc >> 24) & 0xFFU).to_byte()
  let bad_len_pkt = Bytes::from_array(buf)

  let mut len_caught = false
  try {
    let _ = server.handle_packet(bad_len_pkt[:], 110UL)
  } catch {
    @association.PacketError(_) => len_caught = true
    _ => ()
  }
  assert_true(len_caught)
}

///|
test "adv 25: invalid Config parameters rejected with InvalidConfig" {
  let (c_cfg, s_cfg) = adv_configs()

  let mut e1 = false
  try {
    let _ = @association.Association::new_client(
      c_cfg.with_identity(local_vtag=0U),
    )
  } catch {
    @association.InvalidConfig(_) => e1 = true
    _ => ()
  }
  assert_true(e1)

  let mut e2 = false
  try {
    let _ = @association.Association::new_client(
      c_cfg.with_streams(num_outbound_streams=0U),
    )
  } catch {
    @association.InvalidConfig(_) => e2 = true
    _ => ()
  }
  assert_true(e2)

  let mut e3 = false
  try {
    let _ = @association.Association::new_server(s_cfg.with_cookie_secret(b""))
  } catch {
    @association.InvalidConfig(_) => e3 = true
    _ => ()
  }
  assert_true(e3)

  let mut e4 = false
  try {
    let _ = @association.Association::new_client(c_cfg.with_max_payload_size(8))
  } catch {
    @association.InvalidConfig(_) => e4 = true
    _ => ()
  }
  assert_true(e4)
}

///|
test "adv 26: foreign stateless COOKIE_ECHO on Established server classified per Table 12 Action B" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  // Attacker mints a fresh valid cookie via process_stateless_init (same
  // source port as the real client, so the packet reaches this association).
  // RFC 9260 Section 5.2.4 Table 12 classifies it precisely: the cookie's
  // Local Tag matches the TCB (it was minted with this server's tag) while
  // the Peer's Tag does not -> row (M, X) -> Action B: update the peer
  // Verification Tag from the State Cookie, answer COOKIE ACK, and stay
  // ESTABLISHED. The restart path (Action A) remains unreachable for the
  // attacker because the stateless mint carries no Tie-Tags (and only
  // HMAC-bound §5.2.2 cookies carry matching ones).
  let attacker_init = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0xDEAD1234U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 9999U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let init_ack_raw = @association.Association::process_stateless_init(
    s_cfg,
    attacker_init[:],
    500UL,
  )
  let ack_pkt = @packet.decode_packet(init_ack_raw[:]) catch {
    _ => abort("decode init_ack failed")
  }
  let fresh_cookie = match ack_pkt.chunks[0] {
    @packet.Chunk::InitAck(ia) => ia.state_cookie
    _ => abort("expected INIT_ACK")
  }
  let hijack_pkt = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::CookieEcho(fresh_cookie)],
  })
  // Structured Table 12 disposal: no exception, COOKIE ACK emitted, state
  // stays Established, and the peer Verification Tag is updated per §5.2.4
  // Action B (observable on the next outbound packet's Verification Tag).
  let evs = server.handle_packet(hijack_pkt[:], 510UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let acks = server.poll_outbound()
  assert_eq(acks.length(), 1)
  let ack = @packet.decode_packet(acks[0][:]) catch {
    _ => abort("decode COOKIE_ACK failed")
  }
  match ack.chunks[0] {
    @packet.Chunk::CookieAck => ()
    _ => abort("expected COOKIE_ACK chunk")
  }
  // The updated peer tag shows up in the next server->client packet.
  client.send(b"still-alive", @association.SendOptions::reliable(0U), 520UL)
  let pkts = client.poll_outbound()
  let ev = server.handle_packet(pkts[0][:], 530UL)
  assert_eq(ev.length(), 1)
  let _ = server.poll_outbound()
  server.send(b"reply", @association.SendOptions::reliable(0U), 540UL)
  let out = server.poll_outbound()
  assert_eq(out.length(), 1)
  let out_pkt = @packet.decode_packet(out[0][:]) catch {
    _ => abort("decode server DATA failed")
  }
  assert_eq(out_pkt.verification_tag, 0xDEAD1234U)
}

///|
test "adv 27: mismatched src/dst port rejected with SecurityViolation" {
  let (_, server, c_cfg, s_cfg) = adv_establish()
  let wrong_dst = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port() + 1U,
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::Heartbeat(b"hb")],
  })
  let mut dst_err = false
  try {
    let _ = server.handle_packet(wrong_dst[:], 100UL)
  } catch {
    @association.SecurityViolation(_) => dst_err = true
    _ => ()
  }
  assert_true(dst_err)

  let wrong_src = encode_raw({
    src_port: c_cfg.local_port() + 9U,
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::Heartbeat(b"hb")],
  })
  let mut src_err = false
  try {
    let _ = server.handle_packet(wrong_src[:], 110UL)
  } catch {
    @association.SecurityViolation(_) => src_err = true
    _ => ()
  }
  assert_true(src_err)
}

///|
test "adv 28: future SACK cum_tsn_ack >= next_tsn ignored without dropping future data" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  let future_sack = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: c_cfg.initial_tsn() + 500U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let _ = client.handle_packet(future_sack[:], 100UL)
  // Subsequent message must still be transmitted and acknowledged normally
  client.send(
    b"must-not-be-pruned",
    @association.SendOptions::reliable(0U),
    110UL,
  )
  let pkts = client.poll_outbound()
  assert_eq(pkts.length(), 1)
  let ev = server.handle_packet(pkts[0][:], 120UL)
  assert_eq(ev.length(), 1)
}

///|
test "adv 29: stale/backward FORWARD_TSN never corrupts ordered stream next_ssn" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  // Deliver message ssn=0 (tsn=1000)
  client.send(b"msg-0", @association.SendOptions::reliable(0U), 100UL)
  let p0 = client.poll_outbound()
  let ev0 = server.handle_packet(p0[0][:], 110UL)
  assert_eq(ev0.length(), 1)
  let _ = server.poll_outbound()

  // Inject stale FORWARD_TSN with new_cum_tsn == current cum_tsn (1000) trying to skip ssn=5
  let stale_ft = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::ForwardTsn({
        new_cum_tsn: 1000U,
        streams: [{ stream_id: 0U, stream_seq: 5U, }],
      }),
    ],
  })
  let _ = server.handle_packet(stale_ft[:], 120UL)

  // Legitimate next message ssn=1 (tsn=1001) must still deliver cleanly!
  client.send(b"msg-1", @association.SendOptions::reliable(0U), 130UL)
  let p1 = client.poll_outbound()
  let ev1 = server.handle_packet(p1[0][:], 140UL)
  assert_eq(ev1.length(), 1)
}

///|
test "adv 30: far-ahead OOO TSN flood bounded and high-bit a_rwnd (0x80000000) non-stalling" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  // Flood far-ahead TSNs (> 4096 ahead) — must be silently dropped without OOM or SACK blowup
  for k = 0; k < 20; k = k + 1 {
    let far_pkt = encode_raw({
      src_port: c_cfg.local_port(),
      dst_port: s_cfg.local_port(),
      verification_tag: s_cfg.local_vtag(),
      chunks: [
        @packet.Chunk::Data({
          tsn: 1000U + 10000U + (k * 2).reinterpret_as_uint(),
          stream_id: 0U,
          stream_seq: (k + 100).reinterpret_as_uint(),
          ppid: 0U,
          unordered: false,
          beginning: true,
          ending: true,
          immediate: false,
          payload: b"flood",
        }),
      ],
    })
    let ev = server.handle_packet(far_pkt[:], 100UL + k.to_uint64())
    assert_eq(ev.length(), 0)
    let _ = server.poll_outbound()
  }

  // Feed a valid SACK with high-bit a_rwnd = 0x80000000U — must saturate positive and not stall!
  client.send(b"first", @association.SendOptions::reliable(0U), 200UL)
  let p0 = client.poll_outbound()
  let _ = server.handle_packet(p0[0][:], 210UL)
  let _ = server.poll_outbound()
  let high_rwnd_sack = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 1000U,
        a_rwnd: 0x80000000U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let _ = client.handle_packet(high_rwnd_sack[:], 220UL)
  client.send(b"second", @association.SendOptions::reliable(0U), 230UL)
  client.send(b"third", @association.SendOptions::reliable(0U), 231UL)
  // Both chunks must be emitted immediately (not stalled to 1 packet by negative i32 overflow!)
  assert_eq(client.poll_outbound().length(), 2)
}

///|
test "adv 31: forged-MAC COOKIE_ECHO in Established rejected with session intact" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  // Mint a cookie whose Verification Tags MATCH the current association,
  // then flip one HMAC bit: forged MACs must fail authentication even for a
  // same-association COOKIE_ECHO (RFC 9260 Section 5.2.4 steps 1-2 come
  // before any tag comparison).
  let attacker_init = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: c_cfg.local_vtag(),
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 7777U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let init_ack_raw = @association.Association::process_stateless_init(
    s_cfg,
    attacker_init[:],
    500UL,
  )
  let ack_pkt = @packet.decode_packet(init_ack_raw[:]) catch {
    _ => abort("decode init_ack failed")
  }
  let fresh_cookie = match ack_pkt.chunks[0] {
    @packet.Chunk::InitAck(ia) => ia.state_cookie
    _ => abort("expected INIT_ACK")
  }
  let forged = flip_byte_at(fresh_cookie, fresh_cookie.length() - 1)
  let forged_pkt = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::CookieEcho(forged)],
  })
  let mut caught = false
  try {
    let _ = server.handle_packet(forged_pkt[:], 510UL)
  } catch {
    @association.SecurityViolation(_) => caught = true
    _ => ()
  }
  assert_true(caught)
  assert_eq(server.state(), @association.AssocState::Established)
  // Legitimate session remains fully intact
  client.send(b"still-alive", @association.SendOptions::reliable(0U), 520UL)
  let pkts = client.poll_outbound()
  let evs = server.handle_packet(pkts[0][:], 530UL)
  assert_eq(evs.length(), 1)
}

///|
test "adv 32: expired COOKIE_ECHO of a foreign association answered with ERROR(Stale Cookie)" {
  let (client, server, c_cfg, s_cfg) = adv_establish()
  // Valid HMAC under the real secret, but the Verification Tags belong to no
  // current association and the cookie is far past its lifespan: RFC 9260
  // Section 5.2.4 step 3 — expired cookies whose tags do not both match the
  // current association are discarded and answered with ERROR(Stale Cookie,
  // cause 3) while the association state stays untouched.
  let foreign_expired = @cookie.seal_cookie(
    b"adversarial-server-hmac-secret-32",
    {
      local_vtag: s_cfg.local_vtag(),
      peer_vtag: 0xFEEDF00DU,
      local_tsn: 42U,
      peer_tsn: 43U,
      out_streams: 4U,
      in_streams: 4U,
      peer_arwnd: 65536U,
      created_ms: 1UL,
      format_version: @cookie.COOKIE_FORMAT_V2,
      local_tie_tag: 0U,
      peer_tie_tag: 0U,
    },
  )
  let foreign_pkt = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [@packet.Chunk::CookieEcho(foreign_expired)],
  })
  let now = 100UL + s_cfg.cookie_lifetime_ms() + 1UL
  let evs = server.handle_packet(foreign_pkt[:], now)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let replies = server.poll_outbound()
  assert_eq(replies.length(), 1)
  let reply = @packet.decode_packet(replies[0][:]) catch {
    _ => abort("decode Stale Cookie ERROR failed")
  }
  match reply.chunks[0] {
    @packet.Chunk::Error(causes) => {
      assert_eq(causes.length(), 1)
      assert_eq(causes[0].code, 3U)
    }
    _ => abort("expected ERROR chunk with Stale Cookie cause")
  }
  // Legitimate session remains fully intact
  client.send(b"still-alive-2", @association.SendOptions::reliable(0U), 200UL)
  let pkts = client.poll_outbound()
  let evs2 = server.handle_packet(pkts[0][:], 210UL)
  assert_eq(evs2.length(), 1)
}
