///|
/// RFC 9260 conformance phase A unit tests: Table 12 dispatch
/// (§5.2.4), Fast Recovery (§7.2.4), and shutdown-state completion (§9.2).

///|
fn t12_configs() -> (@association.Config, @association.Config) {
  let secret = b"moonsctp-t12-secret-key-32bytes!!"
  let c_cfg = @association.Config::default_client(
    7000U,
    7001U,
    0x0AAA0001U,
    3000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let s_cfg = @association.Config::default_server(
    7001U,
    7000U,
    0x0BBB0002U,
    4000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  (c_cfg, s_cfg)
}

///|
fn t12_establish() -> (
  @association.Association,
  @association.Association,
  @association.Config,
  @association.Config,
) raise @association.AssocError {
  let (c_cfg, s_cfg) = t12_configs()
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    5UL,
  )
  let _ = client.handle_packet(init_ack[:], 10UL)
  let ce = client.poll_outbound()
  let server = @association.Association::new_server(s_cfg)
  let _ = server.handle_packet(ce[0][:], 15UL)
  let ca = server.poll_outbound()
  let _ = client.handle_packet(ca[0][:], 20UL)
  (client, server, c_cfg, s_cfg)
}

///|
fn t12_seal(
  local_vtag : UInt32,
  peer_vtag : UInt32,
  tie_local : UInt32,
  tie_peer : UInt32,
  created_ms : UInt64,
) -> Bytes {
  @cookie.seal_cookie(b"moonsctp-t12-secret-key-32bytes!!", {
    local_vtag,
    peer_vtag,
    local_tsn: 4321U,
    peer_tsn: 5432U,
    out_streams: 4U,
    in_streams: 4U,
    peer_arwnd: 65536U,
    created_ms,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: tie_local,
    peer_tie_tag: tie_peer,
  })
}

///|
priv enum T12Expect {
  T12ActD
  T12ActB
  T12ActC
  T12Discard
  T12StaleError
}

///|
/// Table 12 combination table (RFC 9260 §5.2.4), driven row by row against a
/// fresh ESTABLISHED server per row. Columns: the State Cookie's Local Tag /
/// Peer's Tag (M = matches the TCB, X = mismatch), Tie-Tags (0 = absent) and
/// the cookie age (fresh vs. expired).
test "t12 01: Table 12 combination rows dispatch per RFC 9260 5.2.4" {
  let (c_cfg0, s_cfg0) = t12_configs()
  let s_tag = s_cfg0.local_vtag()
  let c_tag = c_cfg0.local_vtag()
  let fresh = 100UL
  let expired_created = 1UL
  let rows : Array[(String, UInt32, UInt32, UInt32, UInt32, UInt64, T12Expect)] = [
    // Row 5 (M/M, ties A): legitimate T1-cookie retransmission -> Action D.
    ("M/M full match -> Action D", s_tag, c_tag, 0U, 0U, fresh, T12ActD),
    // Case E: expired cookie whose tags both match stays valid -> Action D.
    (
      "M/M expired (case E) -> Action D",
      s_tag,
      c_tag,
      0U,
      0U,
      expired_created,
      T12ActD,
    ),
    // Row 2 (M/X): simultaneous-open collision -> Action B.
    (
      "M/X peer tag mismatch -> Action B",
      s_tag,
      0x1DEAD001U,
      0U,
      0U,
      fresh,
      T12ActB,
    ),
    // Row 4 (X/M, no Tie-Tags): late own cookie -> Action C (discard).
    ("X/M ties absent -> Action C", 0x1CEAD001U, c_tag, 0U, 0U, fresh, T12ActC),
    // (X/X) without Tie-Tags is not listed -> silently discard.
    (
      "X/X ties absent -> discard",
      0x1DEAD001U,
      0x2DEAD002U,
      0U,
      0U,
      fresh,
      T12Discard,
    ),
    // (X/M) with foreign (non-matching) Tie-Tags is not listed -> discard.
    (
      "X/M foreign ties -> discard",
      0x1CEAD001U,
      c_tag,
      0x31313131U,
      0x32323232U,
      fresh,
      T12Discard,
    ),
    // Expired cookie whose tags do not match -> ERROR(Stale Cookie, cause 3).
    (
      "X/X expired -> ERROR(Stale Cookie)",
      0x1DEAD001U,
      0x2DEAD002U,
      0U,
      0U,
      expired_created,
      T12StaleError,
    ),
  ]
  for row in rows {
    let (name, local_tag, peer_tag, tie_l, tie_p, created, expect) = row
    let (client, server, c_cfg, s_cfg) = t12_establish()
    let cookie = t12_seal(local_tag, peer_tag, tie_l, tie_p, created)
    let echo = encode_raw({
      src_port: c_cfg.local_port(),
      dst_port: s_cfg.local_port(),
      verification_tag: s_cfg.local_vtag(),
      chunks: [@packet.Chunk::CookieEcho(cookie)],
    })
    let now = if created == expired_created {
      100UL + s_cfg.cookie_lifetime_ms() + 5000UL
    } else {
      500UL
    }
    let evs = server.handle_packet(echo[:], now)
    assert_eq(server.state(), @association.AssocState::Established)
    match expect {
      T12ActD => {
        assert_eq(evs.length(), 0)
        let out = server.poll_outbound()
        assert_true(out.length() == 1)
        let pkt = @packet.decode_packet(out[0][:]) catch {
          _ => abort("t12 decode failed")
        }
        match pkt.chunks[0] {
          @packet.Chunk::CookieAck => ()
          _ => abort("t12 row expected COOKIE_ACK: " + name)
        }
        // Peer tag untouched: the next server->client packet uses c_tag.
        server.send(
          b"t12-d",
          @association.SendOptions::reliable(0U),
          now + 10UL,
        )
        let data = server.poll_outbound()
        let dpkt = @packet.decode_packet(data[0][:]) catch {
          _ => abort("t12 decode failed")
        }
        assert_eq(dpkt.verification_tag, c_tag)
      }
      T12ActB => {
        assert_eq(evs.length(), 0)
        let out = server.poll_outbound()
        assert_true(out.length() == 1)
        let pkt = @packet.decode_packet(out[0][:]) catch {
          _ => abort("t12 decode failed")
        }
        match pkt.chunks[0] {
          @packet.Chunk::CookieAck => ()
          _ => abort("t12 row expected COOKIE_ACK: " + name)
        }
        // Peer Verification Tag updated from the State Cookie (§5.2.4 B).
        server.send(
          b"t12-b",
          @association.SendOptions::reliable(0U),
          now + 10UL,
        )
        let data = server.poll_outbound()
        let dpkt = @packet.decode_packet(data[0][:]) catch {
          _ => abort("t12 decode failed")
        }
        assert_eq(dpkt.verification_tag, peer_tag)
      }
      T12ActC => {
        assert_eq(evs.length(), 0)
        assert_eq(server.poll_outbound().length(), 0)
      }
      T12Discard => {
        assert_eq(evs.length(), 0)
        assert_eq(server.poll_outbound().length(), 0)
      }
      T12StaleError => {
        assert_eq(evs.length(), 0)
        let out = server.poll_outbound()
        assert_true(out.length() == 1)
        let pkt = @packet.decode_packet(out[0][:]) catch {
          _ => abort("t12 decode failed")
        }
        match pkt.chunks[0] {
          @packet.Chunk::Error(causes) => assert_eq(causes[0].code, 3U)
          _ => abort("t12 row expected ERROR(Stale Cookie): " + name)
        }
      }
    }
    // The client-side association stays healthy in every row.
    client.send(
      b"t12-alive",
      @association.SendOptions::reliable(0U),
      now + 20UL,
    )
    let alive = client.poll_outbound()
    let alive_evs = server.handle_packet(alive[0][:], now + 30UL)
    assert_eq(alive_evs.length(), 1)
    let _ = server.poll_outbound()
  }
}

///|
/// RFC 9260 §5.2.4.1 / Table 12 Action A: association restart. The §5.2.2
/// INIT ACK (new Initiate Tag + Tie-Tags) echoed back must rebuild the TCB:
/// new peer VTag, cookie Initial TSNs, §7.2.1 initial cwnd, and a RESTART
/// notification to the ULP.
test "t12 02: Action A restart rebuilds the TCB with Event::Restart and reset congestion state" {
  let (client_old, server, c_cfg, s_cfg) = t12_establish()
  // Make the server's congestion state grow beyond the §7.2.1 initial values
  // (initial cwnd = min(4 x MTU, max(2 x MTU, 4380)) = 4380 for MTU 1200).
  client_old.send(
    fr_payload(1200),
    @association.SendOptions::reliable(0U),
    100UL,
  )
  let warm = client_old.poll_outbound()
  let _ = server.handle_packet(warm[0][:], 110UL)
  let warm_sack = server.poll_outbound()
  let _ = client_old.handle_packet(warm_sack[0][:], 120UL)
  let _ = client_old.poll_outbound()
  server.send(fr_payload(1200), @association.SendOptions::reliable(0U), 130UL)
  let wr = server.poll_outbound()
  let _ = client_old.handle_packet(wr[0][:], 140UL)
  let wr_sack = client_old.poll_outbound()
  let _ = server.handle_packet(wr_sack[0][:], 150UL)
  assert_true(server.stats().cwnd > 4380)

  // The peer crashes and comes back with a NEW tag and NEW Initial TSN.
  let new_peer_tag = 0x4C0FFEE1U
  let restart_init = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: new_peer_tag,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 9000U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  // §5.2.2: the TCB-holding server answers with a NEW Initiate Tag and
  // Tie-Tag-carrying cookie, leaving its TCB unchanged.
  let evs_init = server.handle_packet(restart_init[:], 200UL)
  assert_eq(evs_init.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let ia_pkts = server.poll_outbound()
  assert_eq(ia_pkts.length(), 1)
  let ia = @packet.decode_packet(ia_pkts[0][:]) catch {
    _ => abort("decode §5.2.2 INIT_ACK failed")
  }
  let (restart_cookie, new_local_tag) = match ia.chunks[0] {
    @packet.Chunk::InitAck(ack) => {
      assert_true(ack.initiate_tag != s_cfg.local_vtag())
      assert_true(ack.initiate_tag != 0U)
      (ack.state_cookie, ack.initiate_tag)
    }
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ia.verification_tag, new_peer_tag)

  // The restarted peer echoes the cookie (packet VTag = the new local tag).
  let restart_echo = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: new_local_tag,
    chunks: [@packet.Chunk::CookieEcho(restart_cookie)],
  })
  // Table 12 Action A (X/X + matching Tie-Tags): restart.
  let revs = server.handle_packet(restart_echo[:], 210UL)
  assert_eq(revs, [@association.Event::Restart])
  assert_eq(server.state(), @association.AssocState::Established)
  // §7.2.1 initial congestion window restored (cwnd = min(4 x MTU,
  // max(2 x MTU, 4380)) = 4380 for MTU 1200; ssthresh and flightsize are
  // rebuilt through the same SendQueue::new initialization).
  assert_eq(server.stats().cwnd, 4380)
  let ca = server.poll_outbound()
  assert_eq(ca.length(), 1)
  let ca_pkt = @packet.decode_packet(ca[0][:]) catch {
    _ => abort("decode COOKIE_ACK failed")
  }
  match ca_pkt.chunks[0] {
    @packet.Chunk::CookieAck => ()
    _ => abort("expected COOKIE_ACK")
  }
  assert_eq(ca_pkt.verification_tag, new_peer_tag)

  // Old incarnation's in-flight packet (VTag = the retired local tag) is
  // silently discarded because the association's tag changed.
  let old_incarnation = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 3000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"old-incarnation-ghost",
      }),
    ],
  })
  let ghost_evs = server.handle_packet(old_incarnation[:], 220UL)
  assert_eq(ghost_evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)

  // The new incarnation's fresh TCB is built with the same parameters the
  // restart cookie carries (same client identity, new tag, new Initial TSN).
  let new_client_assoc = @association.Association::new_client(
    c_cfg.with_identity(local_vtag=new_peer_tag, initial_tsn=9000U),
  )
  // A Closed endpoint must not accept DATA (§8.5.1 B): the restarted peer
  // first completes its own restart handshake. Its INIT carries exactly the
  // identity the §5.2.2 INIT ACK above was minted for (Initiate Tag =
  // new_peer_tag, Initial TSN = 9000), so the captured INIT ACK is its valid
  // response: COOKIE-WAIT -> COOKIE-ECHOED.
  let _ = new_client_assoc.connect(222UL)
  let _ = new_client_assoc.handle_packet(ia_pkts[0][:], 224UL)
  let re_ce = new_client_assoc.poll_outbound()
  assert_eq(re_ce.length(), 1)
  // The duplicate COOKIE ECHO lands on the restarted TCB: Table 12 row
  // (M/M) -> Action D -> the COOKIE ACK is re-answered, TCB untouched.
  let _ = server.handle_packet(re_ce[0][:], 226UL)
  let re_ca = server.poll_outbound()
  assert_eq(re_ca.length(), 1)
  let _ = new_client_assoc.handle_packet(re_ca[0][:], 228UL)
  assert_eq(new_client_assoc.state(), @association.AssocState::Established)
  // Drive the restarted association with the new incarnation's traffic.
  let data_from_peer = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: new_local_tag,
    chunks: [
      @packet.Chunk::Data({
        tsn: 9000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 7U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"new-epoch-hello",
      }),
    ],
  })
  let hello_evs = server.handle_packet(data_from_peer[:], 230UL)
  assert_eq(hello_evs.length(), 1)
  let _ = server.poll_outbound()
  server.send(b"new-epoch-reply", @association.SendOptions::reliable(0U), 240UL)
  let reply = server.poll_outbound()
  assert_eq(reply.length(), 1)
  let reply_pkt = @packet.decode_packet(reply[0][:]) catch {
    _ => abort("decode reply failed")
  }
  // Server->peer packets address the restarted peer with its NEW tag (the
  // server's own new local tag is exercised on the receive side above: the
  // ghost packet was silently dropped and the new incarnation's DATA was
  // accepted only because the association adopted the new tag).
  assert_eq(reply_pkt.verification_tag, new_peer_tag)
  // The new incarnation receives it cleanly (its TCB expects vtag=new tag).
  let reply_evs = new_client_assoc.handle_packet(reply[0][:], 250UL)
  assert_eq(reply_evs.length(), 1)
}

///|
/// Table 12 (X/M + matching Tie-Tags) is not a listed row -> silently
/// discarded even though the Tie-Tags match.
test "t12 03: X/M with matching Tie-Tags is unlisted and discarded" {
  let (client, server, c_cfg, s_cfg) = t12_establish()
  // §5.2.2 response to an INIT whose Initiate Tag equals the CURRENT peer
  // tag: the minted cookie has local = new tag (X), peer = current peer tag
  // (M), and matching Tie-Tags -> row (X/M/M/M) is not in Table 12.
  let dup_init = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: c_cfg.local_vtag(),
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 3100U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let _ = server.handle_packet(dup_init[:], 100UL)
  let ia_pkts = server.poll_outbound()
  assert_eq(ia_pkts.length(), 1)
  let cookie = match
    (@packet.decode_packet(ia_pkts[0][:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack.state_cookie
    _ => abort("expected INIT_ACK")
  }
  let new_tag = match
    (@packet.decode_packet(ia_pkts[0][:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack.initiate_tag
    _ => abort("expected INIT_ACK")
  }
  let echo = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: new_tag,
    chunks: [@packet.Chunk::CookieEcho(cookie)],
  })
  let evs = server.handle_packet(echo[:], 110UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  // Session untouched.
  client.send(b"t12-03-alive", @association.SendOptions::reliable(0U), 120UL)
  let alive = client.poll_outbound()
  assert_eq(server.handle_packet(alive[0][:], 130UL).length(), 1)
}

///|
/// RFC 9260 §9.2: while SHUTDOWN-SENT, every received packet containing DATA
/// chunks is answered with a SHUTDOWN chunk (updated Cumulative TSN Ack) and
/// a SACK.
test "sd 01: SHUTDOWN-SENT endpoint answers DATA with SHUTDOWN + SACK" {
  let (client, server, _, _) = t12_establish()
  // Server sends data and it is acknowledged so the shutdown can drain.
  server.send(b"bye-data", @association.SendOptions::reliable(0U), 100UL)
  let data = server.poll_outbound()
  let evs = client.handle_packet(data[0][:], 110UL)
  assert_eq(evs.length(), 1)
  let sack = client.poll_outbound()
  let _ = server.handle_packet(sack[0][:], 120UL)
  // Graceful shutdown start: queue empty -> SHUTDOWN sent immediately.
  server.shutdown(130UL)
  assert_eq(server.state(), @association.AssocState::ShutdownSent)
  let _ = server.poll_outbound()
  // The peer still transmits: DATA arrives while SHUTDOWN-SENT.
  client.send(b"late-data", @association.SendOptions::reliable(0U), 140UL)
  let late = client.poll_outbound()
  let late_evs = server.handle_packet(late[0][:], 150UL)
  assert_eq(late_evs.length(), 1)
  let reply = server.poll_outbound()
  assert_eq(reply.length(), 1)
  let reply_pkt = @packet.decode_packet(reply[0][:]) catch {
    _ => abort("decode SHUTDOWN+SACK failed")
  }
  assert_eq(reply_pkt.chunks.length(), 2)
  match reply_pkt.chunks[0] {
    @packet.Chunk::Shutdown(cum) => assert_eq(cum, 3000U)
    _ => abort("expected SHUTDOWN chunk")
  }
  match reply_pkt.chunks[1] {
    @packet.Chunk::Sack(sk) => assert_eq(sk.cum_tsn_ack, 3000U)
    _ => abort("expected SACK chunk")
  }
  assert_eq(server.state(), @association.AssocState::ShutdownSent)
}

///|
/// RFC 9260 §9.2: an INIT received in SHUTDOWN-ACK-SENT state is discarded
/// and the SHUTDOWN ACK is retransmitted.
test "sd 02: INIT in SHUTDOWN-ACK-SENT discarded, SHUTDOWN ACK retransmitted" {
  let (client, server, c_cfg, s_cfg) = t12_establish()
  // Drive the server into SHUTDOWN-ACK-SENT: the client initiates the
  // shutdown, the server drains immediately and answers SHUTDOWN ACK.
  client.send(b"drain", @association.SendOptions::reliable(0U), 100UL)
  let data = client.poll_outbound()
  let _ = server.handle_packet(data[0][:], 110UL)
  let _ = client.handle_packet(server.poll_outbound()[0][:], 120UL)
  client.shutdown(130UL)
  assert_eq(client.state(), @association.AssocState::ShutdownSent)
  let sd = client.poll_outbound()
  let s_evs = server.handle_packet(sd[0][:], 140UL)
  assert_eq(s_evs, [@association.Event::PeerShutdown])
  assert_eq(server.state(), @association.AssocState::ShutdownAckSent)
  let pending_sda = server.poll_outbound()
  assert_eq(pending_sda.length(), 1)
  // A fresh INIT arrives (e.g. the peer's SHUTDOWN COMPLETE was lost and it
  // re-established): §9.2 says discard the INIT, retransmit SHUTDOWN ACK.
  let init_pkt = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: 0x51510001U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 700U,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let evs = server.handle_packet(init_pkt[:], 150UL)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::ShutdownAckSent)
  let out = server.poll_outbound()
  assert_eq(out.length(), 1)
  let pkt = @packet.decode_packet(out[0][:]) catch {
    _ => abort("decode SHUTDOWN ACK failed")
  }
  match pkt.chunks[0] {
    @packet.Chunk::ShutdownAck => ()
    _ => abort("expected SHUTDOWN ACK chunk")
  }
  // The retransmitted SHUTDOWN ACK completes the shutdown normally.
  let c_evs = client.handle_packet(out[0][:], 160UL)
  assert_eq(c_evs, [@association.Event::Closed])
  assert_eq(client.state(), @association.AssocState::Closed)
  // The server consumes the client's SHUTDOWN COMPLETE.
  let comp = client.poll_outbound()
  assert_eq(comp.length(), 1)
  let comp_evs = server.handle_packet(comp[0][:], 170UL)
  assert_eq(comp_evs, [@association.Event::Closed])
  assert_eq(server.state(), @association.AssocState::Closed)
}

///|
/// RFC 9260 §9.2: in SHUTDOWN-ACK-SENT, chunks bundled before SHUTDOWN COMPLETE
/// (a delayed SACK or DATA) must be ignored rather than raising, so the
/// SHUTDOWN COMPLETE in the same packet still closes the association.
test "sd 03: SACK/DATA bundled with SHUTDOWN COMPLETE in SHUTDOWN-ACK-SENT ignored" {
  let (client, server, c_cfg, s_cfg) = t12_establish()
  client.send(b"drain", @association.SendOptions::reliable(0U), 100UL)
  let data = client.poll_outbound()
  let _ = server.handle_packet(data[0][:], 110UL)
  let _ = client.handle_packet(server.poll_outbound()[0][:], 120UL)
  client.shutdown(130UL)
  let sd = client.poll_outbound()
  let _ = server.handle_packet(sd[0][:], 140UL)
  assert_eq(server.state(), @association.AssocState::ShutdownAckSent)
  let _ = server.poll_outbound()
  let sack_and_complete = encode_raw({
    src_port: c_cfg.local_port(),
    dst_port: s_cfg.local_port(),
    verification_tag: s_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 3000U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
      @packet.Chunk::ShutdownComplete(false),
    ],
  })
  let evs = server.handle_packet(sack_and_complete[:], 150UL)
  assert_eq(evs, [@association.Event::Closed])
  assert_eq(server.state(), @association.AssocState::Closed)

  let (client2, server2, c_cfg2, s_cfg2) = t12_establish()
  client2.send(b"drain", @association.SendOptions::reliable(0U), 100UL)
  let data2 = client2.poll_outbound()
  let _ = server2.handle_packet(data2[0][:], 110UL)
  let _ = client2.handle_packet(server2.poll_outbound()[0][:], 120UL)
  client2.shutdown(130UL)
  let sd2 = client2.poll_outbound()
  let _ = server2.handle_packet(sd2[0][:], 140UL)
  assert_eq(server2.state(), @association.AssocState::ShutdownAckSent)
  let _ = server2.poll_outbound()
  let data_and_complete = encode_raw({
    src_port: c_cfg2.local_port(),
    dst_port: s_cfg2.local_port(),
    verification_tag: s_cfg2.local_vtag(),
    chunks: [
      @packet.Chunk::Data({
        tsn: 3000U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"late-data",
      }),
      @packet.Chunk::ShutdownComplete(false),
    ],
  })
  let evs2 = server2.handle_packet(data_and_complete[:], 150UL)
  assert_eq(evs2, [@association.Event::Closed])
  assert_eq(server2.state(), @association.AssocState::Closed)
}

///|
fn fr_payload(len : Int32) -> Bytes {
  Bytes::make(len, b'\x46')
}

///|
/// RFC 9260 §7.2.4 Fast Recovery: while in Fast Recovery a second gap event
/// must NOT reduce cwnd again, the FR-period retransmission of the newly
/// detected missing chunk goes out ignoring cwnd, and chunks already fast
/// retransmitted are ineligible for a subsequent Fast Retransmit.
test "fr 01: two gap events inside Fast Recovery cut the window only once" {
  let (client, server, _, _) = t12_establish()
  // Initial cwnd = min(4 x MTU, max(2 x MTU, 4380)) = 4380 for MTU 1200.
  // 1. Six 1200B messages -> TSN 3000..3005; the flushes emit 3000-3002.
  for i = 0; i < 6; i = i + 1 {
    client.send(fr_payload(1200), @association.SendOptions::reliable(0U), 100UL)
  }
  let pkts1 = client.poll_outbound()
  assert_eq(pkts1.length(), 3)
  // 2. Deliver 3000 -> SACK (cum 3000) -> slow start grows cwnd to 5580.
  let _ = server.handle_packet(pkts1[0][:], 120UL)
  let s1 = server.poll_outbound()
  let _ = client.handle_packet(s1[0][:], 130UL)
  // 3. Flush emits 3003, 3004 (flight 2400 + 2 x 1200 <= 5580).
  let _ = client.tick(140UL)
  let pkts2 = client.poll_outbound()
  assert_eq(pkts2.length(), 2)
  // 4. Deliver 3002 and 3004 (3001/3003 are "lost"); feed the SACKs.
  let _ = server.handle_packet(pkts1[2][:], 150UL)
  let s2 = server.poll_outbound()
  let _ = server.handle_packet(pkts2[1][:], 160UL)
  let s3 = server.poll_outbound()
  let _ = client.handle_packet(s2[0][:], 170UL)
  let _ = client.handle_packet(s3[0][:], 180UL)
  // 5. One more message -> TSN 3006. The flush emits BOTH still-unsent
  //    chunks in TSN order: 3005 (window-blocked since step 1) and the new
  //    3006 (flight 2400 + 2 x 1200 = 4800 <= 5580).
  client.send(fr_payload(1200), @association.SendOptions::reliable(0U), 190UL)
  let pkts3 = client.poll_outbound()
  assert_eq(pkts3.length(), 2)
  // 6. Deliver 3005 and 3006 -> SACK (cum 3000; only 3001 and 3003 missing).
  let _ = server.handle_packet(pkts3[0][:], 200UL)
  let _ = server.poll_outbound()
  let _ = server.handle_packet(pkts3[1][:], 205UL)
  let s4 = server.poll_outbound()
  // 7. Feed it: 3001 reaches 3 missing reports -> Fast Retransmit entry:
  //    cwnd cut ONCE (5580 -> max(2790, 4800) = 4800), FR exit point =
  //    highest outstanding TSN = 3003.
  let _ = client.handle_packet(s4[0][:], 210UL)
  let cwnd_after_first_cut = client.stats().cwnd
  assert_eq(cwnd_after_first_cut, 4800)
  // 8. FR active: 3001 retransmitted immediately, ignoring cwnd.
  let _ = client.tick(220UL)
  let rtx = client.poll_outbound()
  assert_eq(rtx.length(), 1)
  // 9. Deliver the retransmitted 3001 -> server cum advances to 3002
  //    (3002 was gap-acked earlier).
  let _ = server.handle_packet(rtx[0][:], 230UL)
  let s5 = server.poll_outbound()
  // 10. RFC 9260 §7.2.4: in Fast Recovery, a SACK that advances the
  //     Cumulative TSN Ack Point increments miss indications for ALL
  //     reported missing TSNs -> 3003 reaches 3 reports and is re-marked,
  //     but the cwnd MUST NOT be reduced a second time (and stays frozen
  //     until FR exits).
  let _ = client.handle_packet(s5[0][:], 240UL)
  assert_eq(client.stats().cwnd, cwnd_after_first_cut)
  // 11. The single newly missing chunk (3003) is retransmitted during FR,
  //     ignoring cwnd; the already-fast-retransmitted 3001 stays ineligible.
  let _ = client.tick(250UL)
  let rtx2 = client.poll_outbound()
  assert_eq(rtx2.length(), 1)
  let rtx2_pkt = @packet.decode_packet(rtx2[0][:]) catch {
    _ => abort("decode FR retransmission failed")
  }
  match rtx2_pkt.chunks[0] {
    @packet.Chunk::Data(dc) => assert_eq(dc.tsn, 3003U)
    _ => abort("expected DATA chunk 3003")
  }
  // 12. Delivering it lets the cumulative ack pass the FR exit point (3003):
  //     Fast Recovery exits, normal growth resumes, transfer continues.
  let _ = server.handle_packet(rtx2[0][:], 260UL)
  let s6 = server.poll_outbound()
  let _ = client.handle_packet(s6[0][:], 270UL)
  let _ = client.tick(280UL)
  let _ = client.poll_outbound()
  // FR-period retransmissions were real retransmissions (3001, 3003).
  assert_eq(client.stats().retransmissions, 2)
  client.send(fr_payload(600), @association.SendOptions::reliable(0U), 290UL)
  assert_eq(client.poll_outbound().length(), 1)
}

///|
/// Builds a raw INIT packet (ports 7000 -> 7001, Verification Tag 0) whose
/// variable parameters are the given raw TLV bytes, with a correct CRC-32C.
fn a15_init_with_params(params : Array[Byte]) -> Bytes {
  let total = 32 + params.length()
  let buf = FixedArray::make(total, b'\x00')
  // Common header: source port 7000 (0x1B58), destination port 7001 (0x1B59),
  // Verification Tag 0, checksum patched below.
  buf[0] = b'\x1B'
  buf[1] = b'\x58'
  buf[2] = b'\x1B'
  buf[3] = b'\x59'
  // INIT chunk: type 1, flags 0, length = 20 + params.
  buf[12] = b'\x01'
  buf[13] = b'\x00'
  let chunk_len = 20 + params.length()
  buf[14] = ((chunk_len >> 8) & 0xFF).to_byte()
  buf[15] = (chunk_len & 0xFF).to_byte()
  // Fixed INIT part: Initiate Tag 0x51500001, a_rwnd 65536, OS/MIS 4/4,
  // Initial TSN 7000.
  buf[16] = b'\x51'
  buf[17] = b'\x50'
  buf[18] = b'\x00'
  buf[19] = b'\x01'
  buf[20] = b'\x00'
  buf[21] = b'\x01'
  buf[22] = b'\x00'
  buf[23] = b'\x00'
  buf[24] = b'\x00'
  buf[25] = b'\x04'
  buf[26] = b'\x00'
  buf[27] = b'\x04'
  buf[28] = b'\x00'
  buf[29] = b'\x00'
  buf[30] = b'\x1B'
  buf[31] = b'\x58'
  for i = 0; i < params.length(); i = i + 1 {
    buf[32 + i] = params[i]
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
/// RFC 9260 §3.2.1 Table 3 + §3.2.2: unknown INIT parameters are classified
/// by their type's top two action bits. Action `01` (stop + report) and
/// `11` (skip + continue + report) must surface verbatim in the INIT ACK's
/// "Unrecognized Parameter" (type 8) TLVs — both on the wire and after a
/// decode round trip — while `00` (stop) and `10` (skip) stay unreported.
test "a15: unknown INIT parameters classified per Table 3, reported via Unrecognized Parameter (8)" {
  let (c_cfg, s_cfg) = t12_configs()
  ignore(c_cfg)
  let fwd_tsn_tlv : Array[Byte] = [b'\xC0', b'\x00', b'\x00', b'\x04']
  // Action `01` (type 0x4007, 8B value): stop + report verbatim.
  let act01 : Array[Byte] = [
    b'\x40', b'\x07', b'\x00', b'\x08', b'\xDE', b'\xAD', b'\xBE', b'\xEF',
  ]
  let resp1 = @association.Association::process_stateless_init(
    s_cfg,
    a15_init_with_params(act01)[:],
    10UL,
  )
  let ack1 = match
    (@packet.decode_packet(resp1[:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ack1.unrecognized_params.length(), 1)
  assert_eq(ack1.unrecognized_params[0], b"\x40\x07\x00\x08\xde\xad\xbe\xef")
  // Action `01` stops: a second reportable parameter behind it is cancelled
  // and therefore NOT reported (RFC 9260 §3.2.1 "processing canceled").
  let act01b : Array[Byte] = [b'\x41', b'\x07', b'\x00', b'\x04']
  let two01 : Array[Byte] = act01 + act01b
  let resp1b = @association.Association::process_stateless_init(
    s_cfg,
    a15_init_with_params(two01)[:],
    10UL,
  )
  let ack1b = match
    (@packet.decode_packet(resp1b[:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ack1b.unrecognized_params.length(), 1)
  assert_eq(ack1b.unrecognized_params[0], b"\x40\x07\x00\x08\xde\xad\xbe\xef")
  // Action `11` (type 0xC007): skip + continue + report — BOTH unknown
  // reportable parameters are reported in order.
  let act11 : Array[Byte] = [b'\xC0', b'\x07', b'\x00', b'\x04']
  let act11b : Array[Byte] = [b'\xC1', b'\x07', b'\x00', b'\x04']
  let two11 : Array[Byte] = act11 + act11b
  let resp2 = @association.Association::process_stateless_init(
    s_cfg,
    a15_init_with_params(two11)[:],
    10UL,
  )
  let ack2 = match
    (@packet.decode_packet(resp2[:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ack2.unrecognized_params.length(), 2)
  assert_eq(ack2.unrecognized_params[0], b"\xc0\x07\x00\x04")
  assert_eq(ack2.unrecognized_params[1], b"\xc1\x07\x00\x04")
  // Action `00` (type 0x0C07): stop silently — the reportable parameter
  // behind it is cancelled and nothing is reported at all.
  let act00 : Array[Byte] = [b'\x0C', b'\x07', b'\x00', b'\x04']
  let mix00 : Array[Byte] = act00 + act11b
  let resp3 = @association.Association::process_stateless_init(
    s_cfg,
    a15_init_with_params(mix00)[:],
    10UL,
  )
  let ack3 = match
    (@packet.decode_packet(resp3[:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ack3.unrecognized_params.length(), 0)
  // Action `10` (type 0x8007): skip silently — parsing continues, so the
  // reportable parameter behind it IS reported while itself is not.
  let act10 : Array[Byte] = [b'\x80', b'\x07', b'\x00', b'\x04']
  let mix10 : Array[Byte] = act10 + act11b
  let resp4 = @association.Association::process_stateless_init(
    s_cfg,
    a15_init_with_params(mix10)[:],
    10UL,
  )
  let ack4 = match
    (@packet.decode_packet(resp4[:]) catch { _ => abort("decode failed") }).chunks[0] {
    @packet.Chunk::InitAck(ack) => ack
    _ => abort("expected INIT_ACK")
  }
  assert_eq(ack4.unrecognized_params.length(), 1)
  assert_eq(ack4.unrecognized_params[0], b"\xc1\x07\x00\x04")
  ignore(fwd_tsn_tlv)
}

///|
/// RFC 9260 §3.3.1 / §6.1 / §6.2 (I-bit; RFC 7053): when a flush stops early
/// because the congestion window is exhausted, the LAST emitted DATA chunk
/// carries I=1 requesting an immediate SACK; earlier chunks and the post-ack
/// continuation chunks (flushed with the window open) leave the I-bit clear.
test "a14: window-limited flush marks the last DATA chunk with the I-bit" {
  let (client, server, _, _) = t12_establish()
  // One 5000B message fragments into 5 DATA chunks (4 x 1200B + 200B); the
  // §7.2.1 initial cwnd (4380 for MTU 1200) admits only the first three.
  client.send(
    Bytes::make(5000, b'\x49'),
    @association.SendOptions::reliable(0U),
    100UL,
  )
  let pkts = client.poll_outbound()
  assert_eq(pkts.length(), 3)
  for k = 0; k < 3; k = k + 1 {
    let pkt = @packet.decode_packet(pkts[k][:]) catch {
      _ => abort("decode I-bit flush failed")
    }
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_eq(dc.immediate, k == 2)
      _ => abort("expected DATA chunk")
    }
  }
  // The peer acknowledges the window-limited transfer with SACKs; feeding
  // the final cumulative SACK resumes the remaining chunks with the I-bit
  // clear (nothing is window-limited any more).
  let _ = server.handle_packet(pkts[0][:], 110UL)
  let _ = server.handle_packet(pkts[1][:], 111UL)
  let _ = server.handle_packet(pkts[2][:], 112UL)
  let sacks = server.poll_outbound()
  let _ = client.handle_packet(sacks[sacks.length() - 1][:], 130UL)
  let rest = client.poll_outbound()
  assert_eq(rest.length(), 2)
  for k = 0; k < 2; k = k + 1 {
    let pkt = @packet.decode_packet(rest[k][:]) catch {
      _ => abort("decode resumed flush failed")
    }
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_false(dc.immediate)
      _ => abort("expected DATA chunk")
    }
  }
}

///|
/// RFC 9260 §5.2.3: an INIT ACK received in any state other than COOKIE-WAIT
/// is silently discarded (old or duplicated INIT processing) — no events, no
/// response packets, and the TCB is left completely untouched.
test "a4: unexpected INIT ACK while ESTABLISHED is silently discarded" {
  let (client, server, c_cfg, s_cfg) = t12_establish()
  ignore(s_cfg)
  let stray_ack = encode_raw({
    src_port: s_cfg.local_port(),
    dst_port: c_cfg.local_port(),
    verification_tag: c_cfg.local_vtag(),
    chunks: [
      @packet.Chunk::InitAck({
        initiate_tag: 0x9E9E0001U,
        a_rwnd: 65536U,
        num_outbound_streams: 4U,
        num_inbound_streams: 4U,
        initial_tsn: 9999U,
        state_cookie: b"\x00\x01\x02\x03",
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  })
  let evs = client.handle_packet(stray_ack[:], 100UL)
  assert_eq(evs.length(), 0)
  assert_eq(client.poll_outbound().length(), 0)
  assert_eq(client.state(), @association.AssocState::Established)
  // The TCB was untouched: normal traffic still flows afterwards.
  client.send(b"post-a4", @association.SendOptions::reliable(0U), 110UL)
  let alive = client.poll_outbound()
  assert_eq(alive.length(), 1)
  let alive_evs = server.handle_packet(alive[0][:], 120UL)
  assert_eq(alive_evs.length(), 1)
}
