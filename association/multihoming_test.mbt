///|
/// Phase-B step 2 multi-homing integration tests (RFC 9260 #5.1.2, #5.4,
/// #6.4, #8.1-8.3). Style follows chaos_test.mbt: a deterministic Sans-I/O
/// harness drives tick / handle_packet_from / poll_outbound_routed with an
/// explicit timeline. Address labels (Event payloads) are the lowercase hex
/// of the path token bytes.
const MH_B1_HEX : String = "c0a80101"

///|
const MH_B2_HEX : String = "c0a80102"

///|
fn mh_addr(a : Int32, b : Int32, c : Int32, d : Int32) -> Bytes {
  Bytes::from_array([a.to_byte(), b.to_byte(), c.to_byte(), d.to_byte()])
}

///|
fn mh_path(a : @association.Association, idx : Int32) -> @association.PathState {
  match a.path_at(idx) {
    Some(p) => p
    None => abort("path index out of range")
  }
}

///|
/// Wire-level scan: does `haystack` contain `needle` verbatim?
fn mh_wire_contains(haystack : Bytes, needle : Array[Byte]) -> Bool {
  let n = needle.length()
  if n == 0 || haystack.length() < n {
    return false
  }
  for i = 0; i <= haystack.length() - n; i = i + 1 {
    let mut same = true
    for k = 0; k < n; k = k + 1 {
      if haystack[i + k] != needle[k] {
        same = false
        break
      }
    }
    if same {
      return true
    }
  }
  false
}

///|
/// IPv4 address parameter TLV wire pattern (RFC 9260 3.3.2.1.1: type 5,
/// length 8, then the 4 address octets) for `mh_wire_contains`.
fn mh_v4_tlv(a : Int32, b : Int32, c : Int32, d : Int32) -> Array[Byte] {
  [
    b'\x00',
    b'\x05',
    b'\x00',
    b'\x08',
    a.to_byte(),
    b.to_byte(),
    c.to_byte(),
    d.to_byte(),
  ]
}

///|
/// One established multi-homed association pair plus the client's original
/// COOKIE ECHO wire packet (reused by the Table-12 replay test).
priv struct MhPair {
  client : @association.Association
  server : @association.Association
  cookie_echo : Bytes
}

///|
/// Builds a fully established multi-homed pair:
/// - client local addresses 10.0.0.1/10.0.0.2, server local addresses
///   192.168.1.1/192.168.1.2, advertised via INIT / INIT ACK TLVs;
/// - the handshake flows client:10.0.0.1 -> server:192.168.1.1;
/// - fast timers (RTO 50 ms, HB.interval 20 ms) for simulation speed.
fn mh_establish_pair() -> MhPair raise {
  mh_establish_pair_cfg(20UL, 1200)
}

///|
/// Parameterized pair builder (phase-B step 3): `hb_ms` sets HB.interval for
/// both ends (large values silence the §8.3 engine for routed-data tests),
/// `max_payload` sets the fragmentation cap so tests can pin the fragment
/// size independently of the PMTU-derived AMDCS.
fn mh_establish_pair_cfg(hb_ms : UInt64, max_payload : Int32) -> MhPair raise {
  let secret = b"mh-test-cookie-secret-32-bytes!!"
  let client_cfg = @association.Config::default_client(
      5000U, 5001U, 0x11223344U, 100U,
    )
    .with_local_addresses([mh_addr(10, 0, 0, 1), mh_addr(10, 0, 0, 2)])
    .with_hb_interval_ms(hb_ms)
    .with_rto(rto_initial_ms=50UL, rto_min_ms=50UL)
    .with_max_payload_size(max_payload)
  let server_cfg = @association.Config::default_server(
      5001U, 5000U, 0xAABBCCDDU, 200U, secret,
    )
    .with_local_addresses([mh_addr(192, 168, 1, 1), mh_addr(192, 168, 1, 2)])
    .with_hb_interval_ms(hb_ms)
    .with_rto(rto_initial_ms=50UL, rto_min_ms=50UL)
    .with_max_payload_size(max_payload)
  let client = @association.Association::new_client(client_cfg)
  let init_pkts = client.connect(0UL)
  assert_eq(init_pkts.length(), 1)
  let server = @association.Association::new_server(server_cfg)
  // INIT arrives at the server from client address 10.0.0.1.
  let evs1 = server.handle_packet_from(
    init_pkts[0][:],
    5UL,
    mh_addr(10, 0, 0, 1),
  )
  assert_eq(evs1.length(), 0)
  let ack_pkts = server.poll_outbound_routed()
  assert_eq(ack_pkts.length(), 1)
  assert_eq(ack_pkts[0].to, mh_addr(10, 0, 0, 1))
  // INIT ACK arrives at the client from server address 192.168.1.1.
  let evs2 = client.handle_packet_from(
    ack_pkts[0].raw[:],
    10UL,
    mh_addr(192, 168, 1, 1),
  )
  assert_eq(evs2.length(), 0)
  assert_eq(client.state(), @association.AssocState::CookieEchoed)
  let echo_pkts = client.poll_outbound_routed()
  assert_eq(echo_pkts.length(), 1)
  assert_eq(echo_pkts[0].to, mh_addr(192, 168, 1, 1))
  let cookie_echo = echo_pkts[0].raw
  // COOKIE ECHO arrives at the server from client address 10.0.0.1.
  let evs3 = server.handle_packet_from(
    cookie_echo[:],
    15UL,
    mh_addr(10, 0, 0, 1),
  )
  assert_eq(evs3, [@association.Event::Connected])
  assert_eq(server.state(), @association.AssocState::Established)
  let ca_pkts = server.poll_outbound_routed()
  assert_eq(ca_pkts.length(), 1)
  assert_eq(ca_pkts[0].to, mh_addr(10, 0, 0, 1))
  let evs4 = client.handle_packet_from(
    ca_pkts[0].raw[:],
    20UL,
    mh_addr(192, 168, 1, 1),
  )
  assert_eq(evs4, [@association.Event::Connected])
  { client, server, cookie_echo, }
}

///|
/// Crafts a DATA chunk packet the client accepts (server port 5001, client
/// verification tag, given TSN and stream sequence number; single-fragment
/// message on stream 0).
fn mh_data_packet(tsn : UInt32, ssn : UInt32, payload : Bytes) -> Bytes raise {
  @packet.encode_packet({
    src_port: 5001U,
    dst_port: 5000U,
    verification_tag: 0x11223344U,
    chunks: [
      @packet.Chunk::Data({
        tsn,
        stream_id: 0U,
        stream_seq: ssn,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload,
      }),
    ],
  })
}

///|
/// Confirms the client's secondary path (192.168.1.2) through one full
/// 5.4/8.3 HEARTBEAT exchange and returns the (unchanged) time.
fn mh_confirm_secondary(p : MhPair, t : UInt64) -> UInt64 raise {
  let evs = p.client.tick(t)
  assert_eq(evs.length(), 0)
  let out = p.client.poll_outbound_routed()
  assert_eq(out.length(), 2)
  assert_eq(out[0].to, mh_addr(192, 168, 1, 1))
  assert_eq(out[1].to, mh_addr(192, 168, 1, 2))
  // The server answers the probe (from client 10.0.0.1); the HEARTBEAT ACK
  // returns to the client as if sent from server 192.168.1.2.
  let _ = p.server.handle_packet_from(out[1].raw[:], t, mh_addr(10, 0, 0, 1))
  let serv = p.server.poll_outbound_routed()
  assert_eq(serv.length(), 1)
  assert_eq(serv[0].to, mh_addr(10, 0, 0, 1))
  let hb = @packet.decode_packet(out[1].raw[:])
  let nonce = match hb.chunks[0] {
    @packet.Chunk::Heartbeat(info) => info
    _ => abort("expected a HEARTBEAT chunk")
  }
  let evs2 = p.client.handle_packet_from(
    serv[0].raw[:],
    t,
    mh_addr(192, 168, 1, 2),
  )
  assert_eq(evs2, [
    @association.Event::HeartbeatAcked(nonce),
    @association.Event::PathActive(MH_B2_HEX),
  ])
  assert_eq(mh_path(p.client, 1).state, @association.PathStateKind::Active)
  t
}

///|
test "mh1: dual-address INIT/INIT_ACK carry TLVs; path tables init 2 paths with dedup" {
  // Wire-level proof: the client INIT carries both local address TLVs.
  let client_cfg = @association.Config::default_client(
    5000U, 5001U, 0x11223344U, 100U,
  ).with_local_addresses([mh_addr(10, 0, 0, 1), mh_addr(10, 0, 0, 2)])
  let fresh = @association.Association::new_client(client_cfg)
  let init = fresh.connect(0UL)
  assert_eq(init.length(), 1)
  assert_true(mh_wire_contains(init[0], mh_v4_tlv(10, 0, 0, 1)))
  assert_true(mh_wire_contains(init[0], mh_v4_tlv(10, 0, 0, 2)))
  // Single-path INIT stays free of address TLVs (v0.4.0 bytes).
  let sp = @association.Association::new_client(
    @association.Config::default_client(5000U, 5001U, 0x11223344U, 100U),
  )
  let sp_init = sp.connect(0UL)
  assert_false(mh_wire_contains(sp_init[0], mh_v4_tlv(10, 0, 0, 1)))

  // Full handshake: the INIT ACK carries the server's two addresses; both
  // path tables initialize with exactly 2 deduplicated peer paths.
  let p = mh_establish_pair()
  assert_eq(p.client.path_count(), 2)
  assert_eq(p.client.primary_path_index(), 0)
  assert_eq(mh_path(p.client, 0).token, mh_addr(192, 168, 1, 1))
  assert_eq(mh_path(p.client, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(p.client, 1).token, mh_addr(192, 168, 1, 2))
  assert_eq(mh_path(p.client, 1).state, @association.PathStateKind::Unconfirmed)
  assert_eq(p.server.path_count(), 2)
  assert_eq(mh_path(p.server, 0).token, mh_addr(10, 0, 0, 1))
  assert_eq(mh_path(p.server, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(p.server, 1).token, mh_addr(10, 0, 0, 2))
  assert_eq(mh_path(p.server, 1).state, @association.PathStateKind::Unconfirmed)
  // 5.1.2 rule D helper: listed addresses hit, foreign addresses miss.
  assert_true(p.client.matches_tcb(mh_addr(192, 168, 1, 1)))
  assert_true(p.client.matches_tcb(mh_addr(192, 168, 1, 2)))
  assert_false(p.client.matches_tcb(mh_addr(8, 8, 8, 8)))
  // Dedup proof: the INIT ACK source 192.168.1.1 is also listed in the TLVs;
  // the merge collapsed 3 candidate addresses into 2 paths.
  assert_eq(p.client.path_count(), 2)
}

///|
test "mh2: UNCONFIRMED path carries no data; nonce-checked HB-ACK confirms path" {
  let p = mh_establish_pair()
  let (client, server) = (p.client, p.server)
  // Drive the 8.3 engine: primary (192.168.1.1) probes go unanswered while
  // the secondary (192.168.1.2) is answered by the server every round.
  let mut t = 20UL
  let mut b1_down = false
  let mut b2_up = false
  while !b1_down && t < 8000UL {
    t = t + 5UL
    let evs = client.tick(t)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::PathInactive(s) =>
          if s == MH_B1_HEX {
            b1_down = true
          }
        @association.Event::PathActive(s) => if s == MH_B2_HEX { b2_up = true }
        _ => ()
      }
    }
    let out = client.poll_outbound_routed()
    for k = 0; k < out.length(); k = k + 1 {
      if out[k].to == mh_addr(192, 168, 1, 2) {
        let _ = server.handle_packet_from(
          out[k].raw[:],
          t,
          mh_addr(10, 0, 0, 1),
        )
        let serv = server.poll_outbound_routed()
        for j = 0; j < serv.length(); j = j + 1 {
          if serv[j].to == mh_addr(10, 0, 0, 1) {
            let ack_evs = client.handle_packet_from(
              serv[j].raw[:],
              t,
              mh_addr(192, 168, 1, 2),
            )
            for m = 0; m < ack_evs.length(); m = m + 1 {
              match ack_evs[m] {
                @association.Event::PathActive(s) =>
                  if s == MH_B2_HEX {
                    b2_up = true
                  }
                _ => ()
              }
            }
          }
        }
      }
    }
  }
  assert_true(b1_down)
  assert_true(b2_up)
  assert_eq(mh_path(client, 0).state, @association.PathStateKind::Inactive)
  assert_eq(mh_path(client, 1).state, @association.PathStateKind::Active)
  // (a) The 8.3 engine keeps probing: with no user data queued, every
  // outbound packet is a HEARTBEAT bound to one of the two peer addresses.
  let mut saw_hb = false
  while !saw_hb && t < 8000UL {
    t = t + 5UL
    let _ = client.tick(t)
    let out = client.poll_outbound_routed()
    if out.length() > 0 {
      saw_hb = true
      for k = 0; k < out.length(); k = k + 1 {
        let pkt = @packet.decode_packet(out[k].raw[:])
        assert_eq(pkt.chunks.length(), 1)
        assert_true(pkt.chunks[0] is @packet.Chunk::Heartbeat(_))
        assert_true(
          out[k].to == mh_addr(192, 168, 1, 1) ||
          out[k].to == mh_addr(192, 168, 1, 2),
        )
      }
    }
  }
  assert_true(saw_hb)
  // (b) Phase-B step 3 (RFC 9260 §6.4.1): with the primary path down, user
  // data fails over to the confirmed secondary (192.168.1.2) — the B-2
  // interim suppression is superseded by the routed send (test b3-r1 pins
  // the same contract).
  client.send(b"data-failover", @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, mh_addr(192, 168, 1, 2))
  let dpkt = @packet.decode_packet(out[0].raw[:])
  assert_true(dpkt.chunks[0] is @packet.Chunk::Data(_))
}

///|
test "mh3: SACK follows the source of the acknowledged DATA" {
  let p = mh_establish_pair()
  let t = mh_confirm_secondary(p, 30UL)
  // DATA arriving on the primary path -> SACK to 192.168.1.1.
  let d1 = mh_data_packet(200U, 0U, b"mh3-first")
  let evs = p.client.handle_packet_from(d1[:], t, mh_addr(192, 168, 1, 1))
  assert_eq(evs.length(), 1)
  let out = p.client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, mh_addr(192, 168, 1, 1))
  // DATA arriving on the secondary path -> SACK to 192.168.1.2 (the last
  // DATA source, RFC 9260 6.4).
  let d2 = mh_data_packet(201U, 1U, b"mh3-second")
  let evs2 = p.client.handle_packet_from(d2[:], t, mh_addr(192, 168, 1, 2))
  assert_eq(evs2.length(), 1)
  match evs2[0] {
    @association.Event::Message(m) => assert_eq(m.payload, b"mh3-second")
    _ => abort("expected a Message event")
  }
  let out2 = p.client.poll_outbound_routed()
  assert_eq(out2.length(), 1)
  assert_eq(out2[0].to, mh_addr(192, 168, 1, 2))
  // The SACK wire chunk acknowledges the received TSN.
  let sack = @packet.decode_packet(out2[0].raw[:])
  match sack.chunks[0] {
    @packet.Chunk::Sack(s) => assert_eq(s.cum_tsn_ack, 201U)
    _ => abort("expected a SACK chunk")
  }
}

///|
test "mh4: reply chunks return to the incoming path (COOKIE_ACK, HEARTBEAT ACK)" {
  let p = mh_establish_pair()
  let t = 30UL
  // (a) The original COOKIE ECHO replayed from the client's SECOND address
  // (10.0.0.2): Table 12 Action D re-answers with a COOKIE ACK routed back
  // to 10.0.0.2 (RFC 9260 6.4 reply routing).
  let _ = p.server.handle_packet_from(p.cookie_echo[:], t, mh_addr(10, 0, 0, 2))
  let out = p.server.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, mh_addr(10, 0, 0, 2))
  let ack_pkt = @packet.decode_packet(out[0].raw[:])
  assert_true(ack_pkt.chunks[0] is @packet.Chunk::CookieAck)
  // (b) A HEARTBEAT from 10.0.0.2 is answered by a HEARTBEAT ACK to
  // 10.0.0.2 with the Info reflected verbatim (3.3.6).
  let hb = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0xAABBCCDDU,
    chunks: [@packet.Chunk::Heartbeat(b"\x11\x22\x33\x44\x55\x66\x77\x88")],
  })
  let evs = p.server.handle_packet_from(hb[:], t, mh_addr(10, 0, 0, 2))
  assert_eq(evs.length(), 0)
  let out2 = p.server.poll_outbound_routed()
  assert_eq(out2.length(), 1)
  assert_eq(out2[0].to, mh_addr(10, 0, 0, 2))
  let hback = @packet.decode_packet(out2[0].raw[:])
  match hback.chunks[0] {
    @packet.Chunk::HeartbeatAck(info) =>
      assert_eq(info, b"\x11\x22\x33\x44\x55\x66\x77\x88")
    _ => abort("expected a HEARTBEAT ACK chunk")
  }
}

///|
test "mh5: 8.2 marks the failing path INACTIVE; 8.1 aborts past the ledger" {
  // (a) Secondary path 192.168.1.2 fails repeatedly (its probes are never
  // answered) while the primary is answered: PathInactive after the error
  // counter exceeds Path.Max.Retrans, association stays alive (the 8.1
  // ledger is cleared by the primary's HEARTBEAT ACKs).
  let p = mh_establish_pair()
  let (client, server) = (p.client, p.server)
  let mut t = 20UL
  let mut b2_down = false
  let mut aborted = false
  while !b2_down && t < 8000UL {
    t = t + 5UL
    let evs = client.tick(t)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::PathInactive(s) =>
          if s == MH_B2_HEX {
            b2_down = true
          }
        @association.Event::Aborted(_) => aborted = true
        _ => ()
      }
    }
    let out = client.poll_outbound_routed()
    for k = 0; k < out.length(); k = k + 1 {
      if out[k].to == mh_addr(192, 168, 1, 1) {
        let _ = server.handle_packet_from(
          out[k].raw[:],
          t,
          mh_addr(10, 0, 0, 1),
        )
        let serv = server.poll_outbound_routed()
        for j = 0; j < serv.length(); j = j + 1 {
          if serv[j].to == mh_addr(10, 0, 0, 1) {
            let _ = client.handle_packet_from(
              serv[j].raw[:],
              t,
              mh_addr(192, 168, 1, 1),
            )
          }
        }
      }
    }
  }
  assert_true(b2_down)
  assert_false(aborted)
  assert_eq(mh_path(client, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(client, 1).state, @association.PathStateKind::Inactive)
  assert_eq(client.state(), @association.AssocState::Established)

  // (b) 8.1: with both paths fully unanswered, the association ledger
  // exceeds Association.Max.Retrans (10) and the association terminates.
  let p2 = mh_establish_pair()
  let mut t2 = 20UL
  let mut done = false
  while !done && t2 < 20000UL {
    t2 = t2 + 5UL
    let evs = p2.client.tick(t2)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::Aborted(_) => done = true
        _ => ()
      }
    }
  }
  assert_true(done)
  assert_eq(p2.client.state(), @association.AssocState::Closed)
}

///|
test "mh6: heartbeat engine fires on schedule with deterministic jitter" {
  // Two identical runs produce byte-identical HEARTBEAT streams and
  // identical follow-up deadlines: the pseudo-random hook is a pure
  // function of (now, token) - no RNG, no wall clock.
  fn run_once() -> (Array[Bytes], Array[UInt64]) raise {
    let p = mh_establish_pair()
    // Boundary: one tick before the first deadline emits nothing.
    let evs0 = p.client.tick(29UL)
    assert_eq(evs0.length(), 0)
    assert_eq(p.client.poll_outbound_routed().length(), 0)
    // At the deadline both paths transmit (path order = table order).
    let evs = p.client.tick(30UL)
    assert_eq(evs.length(), 0)
    let out = p.client.poll_outbound_routed()
    assert_eq(out.length(), 2)
    let raws : Array[Bytes] = []
    for k = 0; k < out.length(); k = k + 1 {
      raws.push(out[k].raw)
      let pkt = @packet.decode_packet(out[k].raw[:])
      match pkt.chunks[0] {
        @packet.Chunk::Heartbeat(info) => assert_eq(info.length(), 8)
        _ => abort("expected a HEARTBEAT chunk")
      }
    }
    // 8.3 schedule after on_hb_send: deadline = now + max(RTO, RTO.Min) +
    // HB.interval + jitter, jitter in [-HB.interval, +HB.interval) ->
    // [now + base, now + base + 2*HB.interval) = [80, 120) here.
    let deadlines : Array[UInt64] = []
    for i = 0; i < 2; i = i + 1 {
      match mh_path(p.client, i).hb_deadline_ms {
        Some(d) => {
          assert_true(d >= 80UL && d < 120UL)
          deadlines.push(d)
        }
        None => abort("path deadline not armed")
      }
    }
    (raws, deadlines)
  }
  let (r1, d1) = run_once()
  let (r2, d2) = run_once()
  assert_eq(r1.length(), r2.length())
  for k = 0; k < r1.length(); k = k + 1 {
    assert_eq(r1[k], r2[k])
  }
  assert_eq(d1, d2)
}
