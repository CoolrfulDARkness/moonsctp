///|
/// Permanent regression tests for the v0.6.1 Red-Team security & RFC 9260
/// conformance remediation (P0-1, P0-2, P1-4, P1-5, P1-6).

///|
fn rt_make_established_pair() -> (
  @association.Association,
  @association.Association,
) raise @association.AssocError {
  let c_cfg = @association.Config::default_client(
    5000U, 5000U, 0x11111111U, 100U,
  )
  let s_cfg = @association.Config::default_server(
    5000U, 5000U, 0x22222222U, 200U, b"rt-cookie-secret-key-v061",
  )
  let client = @association.Association::new_client(c_cfg)
  let server = @association.Association::new_server(s_cfg)
  let init_pkts = client.connect(10UL)
  for i = 0; i < init_pkts.length(); i = i + 1 {
    ignore(server.handle_packet(init_pkts[i][:], 11UL))
  }
  let init_ack_pkts = server.poll_outbound()
  for i = 0; i < init_ack_pkts.length(); i = i + 1 {
    ignore(client.handle_packet(init_ack_pkts[i][:], 12UL))
  }
  let ce_pkts = client.poll_outbound()
  for i = 0; i < ce_pkts.length(); i = i + 1 {
    ignore(server.handle_packet(ce_pkts[i][:], 13UL))
  }
  let ca_pkts = server.poll_outbound()
  for i = 0; i < ca_pkts.length(); i = i + 1 {
    ignore(client.handle_packet(ca_pkts[i][:], 14UL))
  }
  (client, server)
}

///|
test "P0-1: handle_ootb safely discards 0-chunk and skippable-only packets without panic" {
  let cfg = @association.Config::default_server(
    5000U, 5000U, 0x22222222U, 200U, b"ootb-secret",
  )
  // 1. Valid 12-byte common header with 0 chunks
  let empty_pkt = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0x12345678U,
    chunks: [],
  })
  assert_eq(@association.handle_ootb(cfg, empty_pkt[:], 100UL), None)

  // 2. Packet containing ONLY an unknown skippable chunk (type 0x80, length 4)
  //    with valid CRC-32C -> decode_packet returns chunks = []
  let raw_arr : FixedArray[Byte] = [
    // src_port=5000 (0x1388), dst_port=5000 (0x1388)
    b'\x13', b'\x88', b'\x13', b'\x88',
    // vtag = 0x12345678
     b'\x12', b'\x34', b'\x56', b'\x78',
    // crc placeholder (4B)
     b'\x00', b'\x00', b'\x00', b'\x00',
    // unknown skippable chunk: type=0x80, flags=0, len=4
     b'\x80', b'\x00', b'\x00', b'\x04',
  ]
  let crc = @crc32c.crc32c(Bytes::from_array(raw_arr))
  raw_arr[8] = (crc & 0xFFU).to_byte()
  raw_arr[9] = ((crc >> 8) & 0xFFU).to_byte()
  raw_arr[10] = ((crc >> 16) & 0xFFU).to_byte()
  raw_arr[11] = ((crc >> 24) & 0xFFU).to_byte()
  let skip_pkt = Bytes::from_array(raw_arr)
  assert_eq(@association.handle_ootb(cfg, skip_pkt[:], 100UL), None)
}

///|
test "P0-2: blind off-path COOKIE_ECHO chunk bundling & vtag=0 bypass blocked" {
  let (_client, server) = rt_make_established_pair()
  assert_eq(server.state(), @association.AssocState::Established)

  // Step 1: Blind off-path attacker sends unauthenticated INIT(vtag=0) to obtain
  // a valid HMAC-signed state cookie via §5.2.2.
  let forged_init = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x33333333U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 500U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  ignore(server.handle_packet(forged_init[:], 20UL))
  let out = server.poll_outbound()
  assert_eq(out.length(), 1)
  let init_ack_pkt = @packet.decode_packet(out[0][:])
  let stolen_cookie = match init_ack_pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => ack.state_cookie
    _ => abort("expected INIT_ACK")
  }

  // Step 2: Off-path attacker bundles [CookieEcho(stolen), Data("FORGED"), Abort]
  // with bogus verification_tag = 0xDEADBEEF. Must NOT deliver DATA or abort!
  let attack_pkt = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0xDEADBEEFU,
    chunks: [
      @packet.Chunk::CookieEcho(stolen_cookie),
      @packet.Chunk::Data({
        tsn: 100U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"FORGED-OFF-PATH-DATA",
      }),
      @packet.Chunk::Abort(false, [{ code: 12U, info: b"blind-kill", }]),
    ],
  })
  let evs = server.handle_packet(attack_pkt[:], 21UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)

  // Step 3: Closed server must reject COOKIE_ECHO with vtag == 0 (§5.1.5 step 3)
  // without consuming the cookie; a subsequent valid vtag COOKIE_ECHO succeeds.
  let fresh_srv = @association.Association::new_server(
    @association.Config::default_server(
      5000U, 5000U, 0x44444444U, 300U, b"rt-fresh-secret",
    ),
  )
  ignore(fresh_srv.handle_packet(forged_init[:], 30UL))
  let ia2 = @packet.decode_packet(fresh_srv.poll_outbound()[0][:])
  let c2 = match ia2.chunks[0] {
    @packet.Chunk::InitAck(ack) => ack.state_cookie
    _ => abort("expected INIT_ACK")
  }
  let vtag0_ce = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0U,
    chunks: [@packet.Chunk::CookieEcho(c2)],
  })
  let evs_zero = fresh_srv.handle_packet(vtag0_ce[:], 31UL)
  assert_eq(evs_zero.length(), 0)
  assert_eq(fresh_srv.state(), @association.AssocState::Closed)
  let valid_ce = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0x44444444U,
    chunks: [@packet.Chunk::CookieEcho(c2)],
  })
  let evs_ok = fresh_srv.handle_packet(valid_ce[:], 32UL)
  assert_eq(evs_ok, [@association.Event::Connected])
  assert_eq(fresh_srv.state(), @association.AssocState::Established)

  // Step 4: ShutdownComplete(t_bit=true) with vtag == peer_vtag must NOT
  // authorize bundled trailing DATA or ABORT chunks.
  let sc_bundled = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0x11111111U, // peer_vtag, NOT server's local_vtag 0x22222222
    chunks: [
      @packet.Chunk::ShutdownComplete(true),
      @packet.Chunk::Abort(false, [{ code: 12U, info: b"sc-bundle", }]),
    ],
  })
  let evs_sc = server.handle_packet(sc_bundled[:], 40UL)
  assert_eq(evs_sc.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
}

///|
test "P1-4 & P1-5: delayed SACK conserves flightsize=0 & disarms T3; PMTU=512 fits <=512B on wire" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  let b1 = mh_addr(192, 168, 1, 1)

  // Send 1000-byte payload on primary -> flightsize == 1000, T3 armed.
  client.send(
    Bytes::make(1000, b'\x41'),
    @association.SendOptions::reliable(0U),
    t,
  )
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(mh_path(client, 0).flightsize, 1000)
  assert_true(mh_path(client, 0).t3_deadline_ms is Some(_))

  // Trigger ICMP PTB(512): lowers PMTU -> 512, PMDCS -> 484 (512 - 28), marks
  // the 1000B chunk needs_retransmit=true & in_flight=false WITHOUT retransmitting yet.
  ignore(client.handle_icmp_hint(out[0].raw[:], false, Some(512), t + 1UL))
  assert_eq(mh_path(client, 0).pmtu, 512)
  assert_eq(mh_path(client, 0).pmdcs, 484)

  // Delayed SACK arrives BEFORE retransmission flush: MUST still release the
  // 1000-byte flightsize charge and disarm T3!
  ignore(client.handle_packet_from(b3_sack(100U)[:], t + 2UL, b1))
  assert_eq(mh_path(client, 0).flightsize, 0)
  assert_eq(mh_path(client, 0).t3_deadline_ms, None)

  // P1-5 wire-size proof: next message fragmented under PMTU=512 MUST produce
  // SCTP wire packets <= 512 bytes (12B common + 16B DATA + 484B payload == 512B).
  client.send(
    Bytes::make(1000, b'\x42'),
    @association.SendOptions::reliable(0U),
    t + 3UL,
  )
  let frags = client.poll_outbound_routed()
  assert_eq(frags.length(), 3)
  assert_eq(frags[0].raw.length(), 512)
  for k = 0; k < frags.length(); k = k + 1 {
    assert_true(frags[k].raw.length() <= 512)
  }
}

///|
test "P1-6: RFC 9260 §3.3.1 rejects 0-byte outbound DATA and ABORTs (Cause 9) on 0-byte inbound DATA" {
  let (client, server) = rt_make_established_pair()

  // Outbound: send(b"", ...) must raise PacketError
  let rejected_empty = try {
    client.send(b"", @association.SendOptions::reliable(0U), 50UL)
    false
  } catch {
    @association.PacketError(_) => true
    _ => false
  }
  assert_true(rejected_empty)

  // Inbound: 0-byte DATA chunk triggers ABORT(Cause 9 "No User Data" + 4B TSN)
  let zero_data = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5000U,
    verification_tag: 0x22222222U,
    chunks: [
      @packet.Chunk::Data({
        tsn: 100U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"",
      }),
    ],
  })
  let evs = server.handle_packet(zero_data[:], 51UL)
  assert_eq(evs.length(), 1)
  assert_true(evs[0] is @association.Event::Aborted(_))
  assert_eq(server.state(), @association.AssocState::Closed)
  let aborts = server.poll_outbound()
  assert_eq(aborts.length(), 1)
  let abort_pkt = @packet.decode_packet(aborts[0][:])
  match abort_pkt.chunks[0] {
    @packet.Chunk::Abort(false, causes) => {
      assert_eq(causes.length(), 1)
      assert_eq(causes[0].code, 9U)
      assert_eq(causes[0].info, b"\x00\x00\x00\x64") // TSN 100 = 0x64
    }
    _ => abort("expected ABORT with Cause 9 No User Data")
  }
}
