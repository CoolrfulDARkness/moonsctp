///|
/// Phase-B step 4 full-chain multi-homing chaos tests (chaos 16-22, RFC 9260
/// §6.4/§6.4.1/§7.2.3/§7.3/§8.1-8.4/§5.2.4/§5.4/§10/§14.3). Style follows
/// chaos_test.mbt: a deterministic Sans-I/O harness drives tick /
/// handle_packet_from / poll_outbound_routed with an explicit timeline and
/// per-link loss policy. Infrastructure is shared with multihoming_test.mbt
/// (MhPair, mh_addr, mh_path, mh_confirm_secondary, mh_wire_contains) and
/// multihoming_b3_test.mbt (b3_quiet_confirmed, b3_sack).
///
/// Address labels (Event payloads) are the lowercase hex of the path token
/// bytes; test addresses: client 10.0.0.1/10.0.0.2, server 192.168.1.1
/// ("b1", primary) / 192.168.1.2 ("b2", secondary). Fast timers: RTO 50 ms.

///|
/// chaos 16 (§8.2/§6.4/§6.4.1): the primary path black-holes 100% of its
/// packets while the confirmed backup path loses none. The first
/// transmission still targets the primary; its T3-rtx expiry re-addresses
/// the pending chunk to the ACTIVE alternate (§6.4), the §8.3 engine keeps
/// charging the dead primary's error counter until it exceeds
/// Path.Max.Retrans (5) -> `Event::PathInactive`, the message completes
/// exactly once over the backup path, and the §6.4 flightsize charge stays
/// conserved across the migration (total over paths is either the full
/// message or zero, never split or lost).
test "chaos 16: black-holed primary -> PathInactive after Path.Max.Retrans; data completes over the backup path" {
  let p = mh_establish_pair()
  let (client, server) = (p.client, p.server)
  let c1 = mh_addr(10, 0, 0, 1)
  let b1 = mh_addr(192, 168, 1, 1)
  let b2 = mh_addr(192, 168, 1, 2)
  let t = mh_confirm_secondary(p, 30UL)
  // From here: every packet to/from the primary (192.168.1.1) is lost; the
  // backup link (192.168.1.2) is lossless.
  let msg = b"chaos16-backup-delivery"
  client.send(msg, @association.SendOptions::reliable(0U), t)
  let first = client.poll_outbound_routed()
  assert_eq(first.length(), 1)
  assert_eq(first[0].to, b1)
  // (dropped on the primary)
  let got : Array[Bytes] = []
  let mut delivered = false
  let mut inactive = false
  let mut rtx_on_backup = false
  let mut t = 30UL
  while !(inactive && delivered) && t < 30000UL {
    t = t + 5UL
    let evs = client.tick(t)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::PathInactive(s) =>
          if s == MH_B1_HEX {
            inactive = true
          }
        @association.Event::Aborted(_) =>
          abort("a single dead path must not abort the association (§8.2)")
        _ => ()
      }
    }
    // §6.4 conservation: the outstanding charge sits on exactly one path
    // (before the ack) or nowhere (after it) — never split, never lost.
    let fs = mh_path(client, 0).flightsize + mh_path(client, 1).flightsize
    assert_true(fs == 0 || fs == msg.length())
    let out = client.poll_outbound_routed()
    for k = 0; k < out.length(); k = k + 1 {
      if out[k].to == b2 {
        // The 0%-loss backup link: deliver to the server from client 10.0.0.1.
        let pkt = @packet.decode_packet(out[k].raw[:])
        let mut is_data = false
        for c = 0; c < pkt.chunks.length(); c = c + 1 {
          if pkt.chunks[c] is @packet.Chunk::Data(_) {
            is_data = true
          }
        }
        if is_data {
          // Fresh data targets the primary only; any DATA on the backup link
          // is a §6.4-re-addressed retransmission.
          rtx_on_backup = true
        }
        let sevs = server.handle_packet_from(out[k].raw[:], t, c1)
        for j = 0; j < sevs.length(); j = j + 1 {
          match sevs[j] {
            @association.Event::Message(dm) => {
              got.push(dm.payload)
              delivered = true
            }
            _ => ()
          }
        }
        let serv = server.poll_outbound_routed()
        for j = 0; j < serv.length(); j = j + 1 {
          let revs = client.handle_packet_from(serv[j].raw[:], t, b2)
          for m = 0; m < revs.length(); m = m + 1 {
            match revs[m] {
              @association.Event::Message(dm) => {
                got.push(dm.payload)
                delivered = true
              }
              _ => ()
            }
          }
        }
      }
      // Packets towards the black-holed primary are silently dropped.
    }
  }
  assert_true(inactive)
  assert_true(delivered)
  // Complete delivery over the backup path, exactly once.
  assert_eq(got, [msg])
  assert_true(rtx_on_backup)
  // §8.2: Path.Max.Retrans = 5; the transition fires when the counter
  // exceeds it (6), and INACTIVE paths stop counting (§8.3).
  let p0 = mh_path(client, 0)
  let p1 = mh_path(client, 1)
  assert_eq(p0.error_threshold, 5)
  assert_eq(p0.error_count, 6)
  assert_eq(p0.state, @association.PathStateKind::Inactive)
  assert_eq(p1.state, @association.PathStateKind::Active)
  assert_eq(p0.flightsize, 0)
  assert_eq(p1.flightsize, 0)
  assert_eq(client.state(), @association.AssocState::Established)
}

///|
/// chaos 17 (§8.3/§8.2/§5.4/§6.4.1): with the primary link silent and no
/// user data queued, every outbound packet towards the primary is a
/// HEARTBEAT whose 64-bit nonce changes per send (§5.4 verification state);
/// consecutive unanswered probes charge the path error counter until
/// `Event::PathInactive`. When the link recovers, the next probe is answered
/// by a nonce-matched HEARTBEAT ACK -> `Event::PathActive`, the error counter
/// and probing backoff reset, and the revived primary carries new user data
/// again (§6.4.1 selection).
test "chaos 17: heartbeat-driven primary failure and revival with nonce verification" {
  let p = mh_establish_pair()
  let (client, server) = (p.client, p.server)
  let c1 = mh_addr(10, 0, 0, 1)
  let b1 = mh_addr(192, 168, 1, 1)
  let b2 = mh_addr(192, 168, 1, 2)
  let mut t = mh_confirm_secondary(p, 30UL)
  // Phase A: primary silent (probes never answered), backup alive.
  let nonces : Array[Bytes] = []
  let mut inactive = false
  while !inactive && t < 30000UL {
    t = t + 5UL
    let evs = client.tick(t)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::PathInactive(s) =>
          if s == MH_B1_HEX {
            inactive = true
          }
        _ => ()
      }
    }
    let out = client.poll_outbound_routed()
    for k = 0; k < out.length(); k = k + 1 {
      if out[k].to == b1 {
        // No user data queued: the idle-path output towards the primary is
        // a single HEARTBEAT chunk (§8.3).
        let pkt = @packet.decode_packet(out[k].raw[:])
        assert_eq(pkt.chunks.length(), 1)
        match pkt.chunks[0] {
          @packet.Chunk::Heartbeat(info) => nonces.push(info)
          _ => abort("expected a HEARTBEAT chunk towards the primary")
        }
        // black-holed: never reaches the server.
      } else if out[k].to == b2 {
        let _ = server.handle_packet_from(out[k].raw[:], t, c1)
        let serv = server.poll_outbound_routed()
        for j = 0; j < serv.length(); j = j + 1 {
          let _ = client.handle_packet_from(serv[j].raw[:], t, b2)
        }
      }
    }
  }
  assert_true(inactive)
  // §5.4: each probe carries a fresh nonce derived from the per-association
  // counter — consecutive probes on the same path never repeat it.
  assert_true(nonces.length() >= 2)
  for i = 1; i < nonces.length(); i = i + 1 {
    assert_false(nonces[i] == nonces[i - 1])
  }
  assert_eq(mh_path(client, 0).state, @association.PathStateKind::Inactive)
  assert_eq(mh_path(client, 0).error_count, 6)
  assert_eq(mh_path(client, 1).state, @association.PathStateKind::Active)
  assert_eq(client.state(), @association.AssocState::Established)
  // Phase B: the link recovers — every probe (both paths) is answered now.
  let mut active = false
  while !active && t < 40000UL {
    t = t + 5UL
    let evs = client.tick(t)
    for k = 0; k < evs.length(); k = k + 1 {
      match evs[k] {
        @association.Event::PathActive(s) => if s == MH_B1_HEX { active = true }
        _ => ()
      }
    }
    let out = client.poll_outbound_routed()
    for k = 0; k < out.length(); k = k + 1 {
      let target = out[k].to
      let _ = server.handle_packet_from(out[k].raw[:], t, c1)
      let serv = server.poll_outbound_routed()
      for j = 0; j < serv.length(); j = j + 1 {
        // The reply rides the same link the probe went out on.
        let from_addr = if target == b1 { b1 } else { b2 }
        let revs = client.handle_packet_from(serv[j].raw[:], t, from_addr)
        for m = 0; m < revs.length(); m = m + 1 {
          match revs[m] {
            @association.Event::PathActive(s) =>
              if s == MH_B1_HEX {
                active = true
              }
            _ => ()
          }
        }
      }
    }
  }
  assert_true(active)
  // §8.3/§8.2 recovery: counter and probing backoff cleared, path ACTIVE.
  assert_eq(mh_path(client, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(client, 0).error_count, 0)
  assert_eq(mh_path(client, 0).hb_backoff, 0)
  // Phase C: silence the §8.3 engine; the revived primary carries new data.
  client.change_heartbeat(b1, 60000UL)
  client.change_heartbeat(b2, 60000UL)
  for i = 0; i < 2; i = i + 1 {
    mh_path(client, i).hb_deadline_ms = None
    mh_path(client, i).hb_sent_ms = None
  }
  let _ = client.poll_outbound_routed()
  client.send(
    b"chaos17-primary-restored",
    @association.SendOptions::reliable(0U),
    t,
  )
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, b1)
  let dev = server.handle_packet_from(out[0].raw[:], t, c1)
  assert_eq(dev.length(), 1)
  match dev[0] {
    @association.Event::Message(dm) =>
      assert_eq(dm.payload, b"chaos17-primary-restored")
    _ => abort("expected the message on the revived primary")
  }
}

///|
/// chaos 18 (§5.2.4 Action A restart, multi-homing edition): the peer
/// crashes and returns with a NEW Verification Tag and NEW Initial TSN while
/// holding both transport addresses. The TCB-holding endpoint answers per
/// §5.2.2, classifies the echoed cookie as Action A -> `Event::Restart`, the
/// path table is rebuilt from the restart handshake address, congestion
/// state resets to the §7.2.1 initial window, the old incarnation's fragments
/// (retired VTag, or old TSN space under the new VTag) never enter the new
/// reassembly, and the new incarnation delivers exactly once in both
/// directions.
test "chaos 18: §5.2.4 restart on a dual-address association - old fragments discarded, path table rebuilt" {
  let p = mh_establish_pair_cfg(60000UL, 1200)
  let (client1, server) = (p.client, p.server)
  let c1 = mh_addr(10, 0, 0, 1)
  let b1 = mh_addr(192, 168, 1, 1)
  let b2 = mh_addr(192, 168, 1, 2)
  assert_eq(client1.path_count(), 2)
  assert_eq(server.path_count(), 2)
  // Old incarnation: one bidirectional exchange; grow the server's
  // congestion state beyond the §7.2.1 initial window first (a fully
  // utilized 4-fragment message slow-starts its primary path to 5580).
  server.send(
    Bytes::make(4380, b'\x51'),
    @association.SendOptions::reliable(0U),
    30UL,
  )
  let pre = server.poll_outbound_routed()
  assert_eq(pre.length(), 4)
  for k = 0; k < pre.length(); k = k + 1 {
    assert_eq(pre[k].to, c1)
    let _ = client1.handle_packet_from(pre[k].raw[:], 40UL, b1)
  }
  let sacks = client1.poll_outbound_routed()
  assert_eq(sacks.length(), 4)
  for k = 0; k < sacks.length(); k = k + 1 {
    assert_eq(sacks[k].to, b1)
    let _ = server.handle_packet_from(sacks[k].raw[:], 45UL, c1)
  }
  let _ = server.poll_outbound_routed()
  assert_eq(mh_path(server, 0).cwnd, 5580)
  // The old incarnation also delivered a client->server message (TSN 1000,
  // the OLD Initial TSN space).
  client1.send(b"old-epoch-msg", @association.SendOptions::reliable(0U), 50UL)
  let old_data = client1.poll_outbound_routed()
  assert_eq(old_data.length(), 1)
  let old_evs = server.handle_packet_from(old_data[0].raw[:], 55UL, c1)
  assert_eq(old_evs.length(), 1)
  match old_evs[0] {
    @association.Event::Message(dm) => assert_eq(dm.payload, b"old-epoch-msg")
    _ => abort("expected the old-epoch message")
  }
  let old_sack = server.poll_outbound_routed()
  let _ = client1.handle_packet_from(old_sack[0].raw[:], 55UL, b1)
  assert_eq(server.stats().messages_delivered, 1)

  // A crashes and returns with a NEW tag (0x44556677) and NEW Initial TSN
  // (5000) while keeping both transport addresses.
  let c2_cfg : @association.Config = {
    ..@association.Config::default_client(5000U, 5001U, 0x44556677U, 5000U),
    local_addresses: [mh_addr(10, 0, 0, 1), mh_addr(10, 0, 0, 2)],
    hb_interval_ms: 60000UL,
    rto_initial_ms: 50UL,
    rto_min_ms: 50UL,
    max_payload_size: 1200,
  }
  let client2 = @association.Association::new_client(c2_cfg)
  let init2 = client2.connect(200UL)
  assert_eq(init2.length(), 1)
  // §5.2.2: the TCB-holding server answers with a NEW Initiate Tag and a
  // Tie-Tag-bearing cookie; its TCB (including the 2-path table) is
  // untouched.
  let init_evs = server.handle_packet_from(init2[0][:], 210UL, c1)
  assert_eq(init_evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  assert_eq(server.path_count(), 2)
  let ia2 = server.poll_outbound_routed()
  assert_eq(ia2.length(), 1)
  assert_eq(ia2[0].to, c1)
  let ia2_pkt = @packet.decode_packet(ia2[0].raw[:]) catch {
    _ => abort("decode §5.2.2 INIT_ACK failed")
  }
  let new_tag = match ia2_pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => {
      assert_true(ack.initiate_tag != 0xAABBCCDDU)
      assert_true(ack.initiate_tag != 0U)
      ack.initiate_tag
    }
    _ => abort("expected INIT_ACK")
  }
  // The §5.2.2 INIT ACK carries both server address TLVs; the fresh client
  // rebuilds a 2-path table from it (dedup: from + 2 TLVs -> 2 paths).
  let _ = client2.handle_packet_from(ia2[0].raw[:], 220UL, b1)
  assert_eq(client2.state(), @association.AssocState::CookieEchoed)
  assert_eq(client2.path_count(), 2)
  assert_eq(client2.primary_path_index(), 0)
  assert_eq(mh_path(client2, 0).token, b1)
  assert_eq(mh_path(client2, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(client2, 1).token, b2)
  assert_eq(mh_path(client2, 1).state, @association.PathStateKind::Unconfirmed)
  let ce2 = client2.poll_outbound_routed()
  assert_eq(ce2.length(), 1)
  assert_eq(ce2[0].to, b1)
  // Table 12 Action A (X/X + matching Tie-Tags): RESTART.
  let restart_evs = server.handle_packet_from(ce2[0].raw[:], 230UL, c1)
  assert_eq(restart_evs, [@association.Event::Restart])
  assert_eq(server.state(), @association.AssocState::Established)
  // The path table is rebuilt from the restart handshake address only.
  assert_eq(server.path_count(), 1)
  assert_eq(server.primary_path_index(), 0)
  assert_eq(mh_path(server, 0).token, c1)
  assert_eq(mh_path(server, 0).state, @association.PathStateKind::Active)
  // §7.2.1: congestion state reset to the initial window by the rebuild.
  assert_eq(mh_path(server, 0).cwnd, 4380)
  let ca2 = server.poll_outbound_routed()
  assert_eq(ca2.length(), 1)
  let c2_evs = client2.handle_packet_from(ca2[0].raw[:], 240UL, b1)
  assert_eq(c2_evs, [@association.Event::Connected])

  // Ghost 1: the OLD incarnation's fragment stream (B fragment of a message
  // under the retired VTag 0xAABBCCDD) is silently discarded by the §8.5
  // Verification Tag check — it never reaches the new reassembly.
  let ghost_b = encode_raw({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0xAABBCCDDU,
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
        payload: Bytes::make(1200, b'\x66'),
      }),
    ],
  })
  let g1 = server.handle_packet_from(ghost_b[:], 250UL, c1)
  assert_eq(g1.length(), 0)
  assert_eq(server.poll_outbound_routed().length(), 0)
  // Ghost 1b: its matching E fragment is dropped the same way; nothing
  // reassembles, nothing is delivered twice.
  let ghost_e = encode_raw({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0xAABBCCDDU,
    chunks: [
      @packet.Chunk::Data({
        tsn: 1001U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: false,
        ending: true,
        immediate: false,
        payload: b"old-incarnation-tail",
      }),
    ],
  })
  let g2 = server.handle_packet_from(ghost_e[:], 255UL, c1)
  assert_eq(g2.length(), 0)
  assert_eq(server.poll_outbound_routed().length(), 0)
  assert_eq(server.stats().messages_delivered, 1)
  // Ghost 2: an old TSN-space fragment (TSN 1001 << the new Initial TSN
  // 5000) under the NEW VTag is below the rebuilt receive baseline and is
  // discarded as an old duplicate — the new Initial TSN retires the old
  // TSN space.
  let ghost_old_tsn = encode_raw({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: new_tag,
    chunks: [
      @packet.Chunk::Data({
        tsn: 1001U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"old-tsn-space",
      }),
    ],
  })
  let g3 = server.handle_packet_from(ghost_old_tsn[:], 258UL, c1)
  let mut ghost_delivered = false
  for k = 0; k < g3.length(); k = k + 1 {
    match g3[k] {
      @association.Event::Message(_) => ghost_delivered = true
      _ => ()
    }
  }
  assert_false(ghost_delivered)
  let _ = server.poll_outbound_routed()
  assert_eq(server.stats().messages_delivered, 1)
  // New incarnation: the first new-space TSN is exactly the configured
  // Initial TSN, the fresh stream-0 message delivers exactly once, and the
  // reverse direction delivers exactly once.
  client2.send(
    b"new-epoch-hello",
    @association.SendOptions::reliable(0U),
    260UL,
  )
  let hello = client2.poll_outbound_routed()
  assert_eq(hello.length(), 1)
  let hello_pkt = @packet.decode_packet(hello[0].raw[:]) catch {
    _ => abort("decode new-epoch DATA failed")
  }
  match hello_pkt.chunks[0] {
    @packet.Chunk::Data(dc) => assert_eq(dc.tsn, 5000U)
    _ => abort("expected a DATA chunk")
  }
  let hello_evs = server.handle_packet_from(hello[0].raw[:], 270UL, c1)
  assert_eq(hello_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"new-epoch-hello",
    }),
  ])
  let hello_sack = server.poll_outbound_routed()
  let _ = client2.handle_packet_from(hello_sack[0].raw[:], 270UL, b1)
  let _ = client2.poll_outbound_routed()
  assert_eq(server.stats().messages_delivered, 2)
  server.send(b"new-epoch-reply", @association.SendOptions::reliable(0U), 280UL)
  let reply = server.poll_outbound_routed()
  assert_eq(reply.length(), 1)
  assert_eq(reply[0].to, c1)
  let reply_evs = client2.handle_packet_from(reply[0].raw[:], 290UL, b1)
  assert_eq(reply_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"new-epoch-reply",
    }),
  ])
  assert_eq(client2.stats().messages_delivered, 1)
}

///|
/// chaos 19 (§8.4, multi-homing dimension): the complete eight-step OOTB
/// matrix under a dual-address Config with byte-level response assertions
/// (reflected Verification Tag, T bit, chunk type, silent discards). The
/// SCTP wire packet carries no source transport address — the from-dimension
/// lives in the host demux — so identical wire bytes MUST produce identical
/// responses whichever peer transport address delivered them; the Config
/// dimension is observable in the stateless INIT ACK, which carries the
/// dual local-address TLVs.
test "chaos 19: §8.4 OOTB matrix under a dual-address config (vtag/T-bit/chunk-type + address TLVs)" {
  // handle_ootb validates the config as a server endpoint (the stateless
  // responder must be able to seal cookies), so both configs carry a cookie
  // secret.
  let secret = b"ootb-mh-cookie-secret-32-bytes!!"
  let mh_cfg : @association.Config = {
    ..@association.Config::default_server(
      7001U, 7000U, 0x0A0B0C0DU, 100U, secret,
    ),
    local_addresses: [mh_addr(10, 9, 9, 1), mh_addr(10, 9, 9, 2)],
  }
  let sp_cfg = @association.Config::default_server(
    7001U, 7000U, 0x0A0B0C0DU, 100U, secret,
  )
  fn expect_some(resp : Bytes?, what : String) -> Bytes {
    match resp {
      Some(r) => r
      None => abort("expected a response: " + what)
    }
  }
  fn expect_none(resp : Bytes?, what : String) -> Unit {
    match resp {
      None => ()
      Some(_) => abort("expected silent discard: " + what)
    }
  }
  fn expect_abort_t1(raw : Bytes, vtag : UInt32, what : String) -> Unit raise {
    let pkt = @packet.decode_packet(raw[:]) catch {
      _ => abort("decode failed: " + what)
    }
    assert_eq(pkt.verification_tag, vtag)
    assert_eq(pkt.chunks, [@packet.Chunk::Abort(true, [])])
  }
  // (1) §8.4 step 2: any ABORT chunk -> silently discarded.
  let abort_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110001U,
    chunks: [@packet.Chunk::Abort(false, [{ code: 12U, info: b"x", }])],
  })
  expect_none(@association.handle_ootb(mh_cfg, abort_ootb[:], 10UL), "abort")
  // (2) §8.4 step 3: INIT with Verification Tag 0 -> stateless INIT ACK.
  let init_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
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
  let init_resp = expect_some(
    @association.handle_ootb(mh_cfg, init_ootb[:], 10UL),
    "init",
  )
  let init_pkt = @packet.decode_packet(init_resp[:]) catch {
    _ => abort("decode INIT_ACK failed")
  }
  assert_eq(init_pkt.verification_tag, 0x07112233U)
  match init_pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => assert_eq(ack.initiate_tag, 0x0A0B0C0DU)
    _ => abort("expected INIT_ACK")
  }
  // Multi-homing dimension: the stateless INIT ACK advertises BOTH local
  // address TLVs; the single-path config advertises neither.
  assert_true(mh_wire_contains(init_resp, mh_v4_tlv(10, 9, 9, 1)))
  assert_true(mh_wire_contains(init_resp, mh_v4_tlv(10, 9, 9, 2)))
  let sp_resp = expect_some(
    @association.handle_ootb(sp_cfg, init_ootb[:], 10UL),
    "init single-path",
  )
  assert_false(mh_wire_contains(sp_resp, mh_v4_tlv(10, 9, 9, 1)))
  assert_false(mh_wire_contains(sp_resp, mh_v4_tlv(10, 9, 9, 2)))
  // §8.5.1(A): an INIT with a non-zero Verification Tag is not OOTB
  // processable -> silently discarded.
  let init_tagged = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110002U,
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
  expect_none(
    @association.handle_ootb(mh_cfg, init_tagged[:], 10UL),
    "init with tag",
  )
  // (3) §8.4 step 4/8: a lone COOKIE ECHO cannot create a TCB -> ABORT
  //     (T=1, reflected Verification Tag).
  let ce_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110003U,
    chunks: [@packet.Chunk::CookieEcho(b"\x00\x01\x02\x03")],
  })
  expect_abort_t1(
    expect_some(
      @association.handle_ootb(mh_cfg, ce_ootb[:], 10UL),
      "cookie echo",
    ),
    0x11110003U,
    "cookie echo",
  )
  // (4) §8.4 step 5: SHUTDOWN ACK -> SHUTDOWN COMPLETE (T=1, reflected tag).
  let sack_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110004U,
    chunks: [@packet.Chunk::ShutdownAck],
  })
  let sdc_resp = expect_some(
    @association.handle_ootb(mh_cfg, sack_ootb[:], 10UL),
    "shutdown ack",
  )
  let sdc_pkt = @packet.decode_packet(sdc_resp[:]) catch {
    _ => abort("decode SHUTDOWN_COMPLETE failed")
  }
  assert_eq(sdc_pkt.verification_tag, 0x11110004U)
  assert_eq(sdc_pkt.chunks, [@packet.Chunk::ShutdownComplete(true)])
  // (5) §8.4 step 6: SHUTDOWN COMPLETE -> silently discarded.
  let sdc_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110005U,
    chunks: [@packet.Chunk::ShutdownComplete(true)],
  })
  expect_none(
    @association.handle_ootb(mh_cfg, sdc_ootb[:], 10UL),
    "shutdown complete",
  )
  // (6) §8.4 step 7: ERROR (incl. Stale Cookie) -> silently discarded.
  let err_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110006U,
    chunks: [@packet.Chunk::Error([{ code: 3U, info: b"\x00\x00\x00\x00", }])],
  })
  expect_none(@association.handle_ootb(mh_cfg, err_ootb[:], 10UL), "error")
  // (7) §8.4 step 7: COOKIE ACK -> silently discarded.
  let ca_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110007U,
    chunks: [@packet.Chunk::CookieAck],
  })
  expect_none(@association.handle_ootb(mh_cfg, ca_ootb[:], 10UL), "cookie ack")
  // (8) §8.4 step 8: everything else -> ABORT (T=1, reflected tag). The
  //     remaining untested chunk classes: DATA, SACK, HEARTBEAT, HEARTBEAT
  //     ACK, FORWARD_TSN and SHUTDOWN.
  let data_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110008U,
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
  let data_resp1 = expect_some(
    @association.handle_ootb(mh_cfg, data_ootb[:], 10UL),
    "data",
  )
  expect_abort_t1(data_resp1, 0x11110008U, "data")
  // Source-address independence: the same wire bytes produce byte-identical
  // responses no matter which peer transport address delivered them (the
  // responder holds no per-address state).
  let data_resp2 = expect_some(
    @association.handle_ootb(mh_cfg, data_ootb[:], 10UL),
    "data replay",
  )
  assert_eq(data_resp2, data_resp1)
  let sackc_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x11110009U,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 9U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  expect_abort_t1(
    expect_some(@association.handle_ootb(mh_cfg, sackc_ootb[:], 10UL), "sack"),
    0x11110009U,
    "sack",
  )
  let hb_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x1111000AU,
    chunks: [@packet.Chunk::Heartbeat(b"\x11\x22\x33\x44\x55\x66\x77\x88")],
  })
  expect_abort_t1(
    expect_some(@association.handle_ootb(mh_cfg, hb_ootb[:], 10UL), "heartbeat"),
    0x1111000AU,
    "heartbeat",
  )
  let hba_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x1111000BU,
    chunks: [@packet.Chunk::HeartbeatAck(b"\x11\x22\x33\x44\x55\x66\x77\x88")],
  })
  expect_abort_t1(
    expect_some(
      @association.handle_ootb(mh_cfg, hba_ootb[:], 10UL),
      "heartbeat ack",
    ),
    0x1111000BU,
    "heartbeat ack",
  )
  let ftsn_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x1111000CU,
    chunks: [
      @packet.Chunk::ForwardTsn({
        new_cum_tsn: 9U,
        streams: [{ stream_id: 0U, stream_seq: 0U, }],
      }),
    ],
  })
  expect_abort_t1(
    expect_some(
      @association.handle_ootb(mh_cfg, ftsn_ootb[:], 10UL),
      "forward tsn",
    ),
    0x1111000CU,
    "forward tsn",
  )
  let sd_ootb = encode_raw({
    src_port: 7777U,
    dst_port: 7001U,
    verification_tag: 0x1111000DU,
    chunks: [@packet.Chunk::Shutdown(9U)],
  })
  expect_abort_t1(
    expect_some(@association.handle_ootb(mh_cfg, sd_ootb[:], 10UL), "shutdown"),
    0x1111000DU,
    "shutdown",
  )
}

///|
/// chaos 20 (§5.2.1 Item B + Table 12 Action B, dual addresses): two
/// dual-address endpoints connect to each other at the same time. Each
/// CookieWait endpoint answers the peer INIT with ORIGINAL parameters
/// (Item B); one endpoint receives the peer's COOKIE ECHO while still in
/// COOKIE-WAIT (peer tag unknown, M/0) and converges via Action B into a
/// SINGLE association; the late INIT ACK is discarded per §5.2.3. Address
/// combination dedup: from + 2 TLVs collapse into exactly 2 peer paths.
test "chaos 20: dual-address simultaneous connect converges via Item B + Action B into one association" {
  let a1 = mh_addr(10, 1, 0, 1)
  let a2 = mh_addr(10, 1, 0, 2)
  let z1 = mh_addr(10, 2, 0, 1)
  let z2 = mh_addr(10, 2, 0, 2)
  let a_cfg : @association.Config = {
    ..@association.Config::default_client(6000U, 6001U, 0xAAAA0001U, 3000U),
    local_addresses: [a1, a2],
  }
  let z_cfg : @association.Config = {
    ..@association.Config::default_client(6001U, 6000U, 0xBBBB0002U, 4000U),
    local_addresses: [z1, z2],
  }
  let a = @association.Association::new_client(a_cfg)
  let z = @association.Association::new_client(z_cfg)
  let a_init = a.connect(0UL)
  let z_init = z.connect(0UL)
  // Wire proof: each INIT advertises both local address TLVs (§5.1.2 rule A).
  assert_true(mh_wire_contains(a_init[0], mh_v4_tlv(10, 1, 0, 1)))
  assert_true(mh_wire_contains(a_init[0], mh_v4_tlv(10, 1, 0, 2)))
  assert_true(mh_wire_contains(z_init[0], mh_v4_tlv(10, 2, 0, 1)))
  assert_true(mh_wire_contains(z_init[0], mh_v4_tlv(10, 2, 0, 2)))
  assert_eq(a.state(), @association.AssocState::CookieWait)
  assert_eq(z.state(), @association.AssocState::CookieWait)
  // Cross-deliver the INITs: Item B answers with ORIGINAL parameters and
  // MUST NOT change the state (the peer tag stays unknown at both ends).
  let z_evs_init = z.handle_packet_from(a_init[0][:], 10UL, a1)
  assert_eq(z_evs_init.length(), 0)
  assert_eq(z.state(), @association.AssocState::CookieWait)
  let z_ia = z.poll_outbound_routed()
  assert_eq(z_ia.length(), 1)
  assert_eq(z_ia[0].to, a1)
  assert_true(mh_wire_contains(z_ia[0].raw, mh_v4_tlv(10, 2, 0, 1)))
  assert_true(mh_wire_contains(z_ia[0].raw, mh_v4_tlv(10, 2, 0, 2)))
  let a_evs_init = a.handle_packet_from(z_init[0][:], 20UL, z1)
  assert_eq(a_evs_init.length(), 0)
  assert_eq(a.state(), @association.AssocState::CookieWait)
  let a_ia = a.poll_outbound_routed()
  assert_eq(a_ia.length(), 1)
  assert_eq(a_ia[0].to, z1)
  // Only a processes the peer INIT ACK; z's copy is delivered late (step 6).
  let _ = a.handle_packet_from(z_ia[0].raw[:], 30UL, z1)
  assert_eq(a.state(), @association.AssocState::CookieEchoed)
  // Address combination dedup: from (z1) + TLVs [z1, z2] collapse into
  // exactly 2 peer paths, primary z1 confirmed.
  assert_eq(a.path_count(), 2)
  assert_eq(a.primary_path_index(), 0)
  assert_eq(mh_path(a, 0).token, z1)
  assert_eq(mh_path(a, 0).state, @association.PathStateKind::Active)
  assert_eq(mh_path(a, 1).token, z2)
  assert_eq(mh_path(a, 1).state, @association.PathStateKind::Unconfirmed)
  let a_ce = a.poll_outbound_routed()
  assert_eq(a_ce.length(), 1)
  assert_eq(a_ce[0].to, z1)
  // The COOKIE ECHO reaches z while z is still COOKIE-WAIT (its peer tag is
  // unknown: M/0) -> Table 12 Action B: adopt the peer tag from the cookie,
  // build the TCB, COOKIE ACK, ESTABLISHED.
  let z_evs_ce = z.handle_packet_from(a_ce[0].raw[:], 40UL, a1)
  assert_eq(z_evs_ce, [@association.Event::Connected])
  assert_eq(z.state(), @association.AssocState::Established)
  assert_eq(z.path_count(), 1)
  assert_eq(z.primary_path_index(), 0)
  assert_eq(mh_path(z, 0).token, a1)
  assert_eq(mh_path(z, 0).state, @association.PathStateKind::Active)
  let z_ack = z.poll_outbound_routed()
  assert_eq(z_ack.length(), 1)
  assert_eq(z_ack[0].to, a1)
  // The late INIT ACK arrives at the now-ESTABLISHED z: §5.2.3 silently
  // discarded — no second association, no duplicate TCB.
  let late_evs = z.handle_packet_from(a_ia[0].raw[:], 50UL, a1)
  assert_eq(late_evs.length(), 0)
  assert_eq(z.poll_outbound_routed().length(), 0)
  assert_eq(z.path_count(), 1)
  // a completes its handshake with the Action B COOKIE ACK.
  let a_evs = a.handle_packet_from(z_ack[0].raw[:], 60UL, z1)
  assert_eq(a_evs, [@association.Event::Connected])
  assert_eq(a.state(), @association.AssocState::Established)
  let _ = a.poll_outbound_routed()
  // Single association: messages flow in both directions exactly once.
  a.send(b"a-to-z-once", @association.SendOptions::reliable(0U), 70UL)
  let a_data = a.poll_outbound_routed()
  assert_eq(a_data.length(), 1)
  assert_eq(a_data[0].to, z1)
  let a_data_evs = z.handle_packet_from(a_data[0].raw[:], 80UL, a1)
  assert_eq(a_data_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"a-to-z-once",
    }),
  ])
  let z_sack = z.poll_outbound_routed()
  let _ = a.handle_packet_from(z_sack[0].raw[:], 85UL, z1)
  let _ = a.poll_outbound_routed()
  z.send(b"z-to-a-once", @association.SendOptions::reliable(0U), 90UL)
  let z_data = z.poll_outbound_routed()
  assert_eq(z_data.length(), 1)
  assert_eq(z_data[0].to, a1)
  let z_data_evs = a.handle_packet_from(z_data[0].raw[:], 100UL, z1)
  assert_eq(z_data_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"z-to-a-once",
    }),
  ])
  let a_sack = a.poll_outbound_routed()
  let _ = z.handle_packet_from(a_sack[0].raw[:], 105UL, a1)
  let _ = z.poll_outbound_routed()
  assert_eq(z.stats().messages_delivered, 1)
  assert_eq(a.stats().messages_delivered, 1)
}

///|
/// chaos 21 (§7.2.3 per-destination congestion control): a T3-rtx timeout on
/// the SECOND path collapses ONLY that path's window state (cwnd = PMDCS,
/// ssthresh = max(cwnd/2, 4*PMDCS), RTO backoff, error count); the FIRST
/// path's cwnd/ssthresh/RTO — grown independently by its own SACKs — remain
/// byte-for-byte unchanged, the pending chunks re-address to the first path
/// with their flightsize charge, and a later acknowledgement drains the
/// migrated charge without leaking any recovery into the timed-out path.
test "chaos 21: T3 on path 2 collapses only path 2; path 1 congestion state untouched" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  let b1 = mh_addr(192, 168, 1, 1)
  let b2 = mh_addr(192, 168, 1, 2)
  // Message 1 on path 2 (Set Primary), fully acknowledged: its cwnd slow
  // starts 4380 -> 5856 (fully utilized 4380-byte flight over 4 fragments).
  client.set_primary(b2)
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out1 = client.poll_outbound_routed()
  assert_eq(out1.length(), 4)
  for k = 0; k < out1.length(); k = k + 1 {
    assert_eq(out1[k].to, b2)
  }
  let _ = client.handle_packet_from(b3_sack(103U)[:], t, b2)
  let _ = client.poll_outbound_routed()
  assert_eq(mh_path(client, 1).cwnd, 5856)
  assert_eq(mh_path(client, 0).cwnd, 4380)
  // Message 2 on path 1, fully acknowledged: its cwnd grows 4380 -> 5856.
  client.set_primary(b1)
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out2 = client.poll_outbound_routed()
  assert_eq(out2.length(), 4)
  for k = 0; k < out2.length(); k = k + 1 {
    assert_eq(out2[k].to, b1)
  }
  let _ = client.handle_packet_from(b3_sack(107U)[:], t, b1)
  let _ = client.poll_outbound_routed()
  assert_eq(mh_path(client, 0).cwnd, 5856)
  // Message 3 on path 2, left outstanding: only path 2 will time out.
  client.set_primary(b2)
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out3 = client.poll_outbound_routed()
  assert_eq(out3.length(), 4)
  for k = 0; k < out3.length(); k = k + 1 {
    assert_eq(out3[k].to, b2)
  }
  assert_eq(mh_path(client, 1).flightsize, 4380)
  assert_eq(mh_path(client, 0).flightsize, 0)
  // Only path 2's T3-rtx expires (RTO 50 ms).
  let evs = client.tick(t + 55UL)
  assert_eq(evs.length(), 0)
  let rtx = client.poll_outbound_routed()
  assert_eq(rtx.length(), 4)
  for k = 0; k < rtx.length(); k = k + 1 {
    // §6.4 retransmission re-addressing: the burst moved to the ACTIVE
    // alternate (path 1).
    assert_eq(rtx[k].to, b1)
    let pkt = @packet.decode_packet(rtx[k].raw[:])
    assert_true(pkt.chunks[0] is @packet.Chunk::Data(_))
  }
  // §7.2.3 isolation: path 2 collapsed, path 1 untouched.
  let p1 = mh_path(client, 0)
  let p2 = mh_path(client, 1)
  assert_eq(p1.cwnd, 5856)
  assert_eq(p1.ssthresh, 2147483647)
  assert_eq(p1.rto_ms, 50UL)
  assert_eq(p1.error_count, 0)
  assert_eq(p1.flightsize, 4380)
  assert_eq(p2.cwnd, 1476)
  assert_eq(p2.ssthresh, 5904)
  assert_eq(p2.rto_ms, 100UL)
  assert_eq(p2.error_count, 1)
  assert_eq(p2.flightsize, 0)
  // The migrated charge is acknowledged on path 1; path 2 keeps its
  // collapsed state (no recovery leak across paths).
  let _ = client.handle_packet_from(b3_sack(111U)[:], t + 60UL, b1)
  let _ = client.poll_outbound_routed()
  assert_eq(p1.flightsize, 0)
  assert_eq(p1.cwnd, 5856)
  assert_eq(p1.error_count, 0)
  assert_eq(p2.cwnd, 1476)
  assert_eq(p2.error_count, 1)
  assert_eq(client.state(), @association.AssocState::Established)
}

///|
/// chaos 22 (§7.3 PMTU + §10 ICMP): a Packet Too Big hint downgrades ONLY
/// the quoted chunk's owning path (pmtu/pmdcs), AMDCS = min(PMDCS) governs
/// the fragmentation of subsequent messages, already-queued fragments are
/// re-emitted UNCHANGED (no re-fragmentation of queued fragments), a hint
/// larger than the current PMTU never raises it, hints below the §7.3 floor
/// clamp at MIN_PMTU = 512, and forged embedded packets (wrong Verification
/// Tag) are silently rejected.
test "chaos 22: PMTU downgrade/upgrade rules, AMDCS=min, queued fragments not re-fragmented, forged quotes rejected" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  let b1 = mh_addr(192, 168, 1, 1)
  let b2 = mh_addr(192, 168, 1, 2)
  // Message 1 to the primary: fragments 1200+1200+1200+780 (TSNs 100-103).
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 4)
  // Packet Too Big (1200) quoting out[0] (TSN 100 -> owning path b1).
  let evs = client.handle_icmp_hint(out[0].raw[:], false, Some(1200), t)
  assert_eq(evs.length(), 0)
  let p1 = mh_path(client, 0)
  let p2 = mh_path(client, 1)
  assert_eq(p1.pmtu, 1200)
  assert_eq(p1.pmdcs, 1176)
  assert_eq(p2.pmtu, 1500)
  assert_eq(p2.pmdcs, 1476)
  // Forged quote (wrong Verification Tag) with a smaller hint: silently
  // rejected — the PMTU is untouched.
  let forged = encode_raw({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0xDEADBEEFU,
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
        payload: b"forged",
      }),
    ],
  })
  let evs_f = client.handle_icmp_hint(forged[:], false, Some(900), t)
  assert_eq(evs_f.length(), 0)
  assert_eq(p1.pmtu, 1200)
  // A hint LARGER than the current PMTU never raises it (§7.3 conservative
  // rule: only a Packet Too Big may lower the cached PMTU).
  let evs_up = client.handle_icmp_hint(out[0].raw[:], false, Some(1400), t)
  assert_eq(evs_up.length(), 0)
  assert_eq(p1.pmtu, 1200)
  assert_eq(p1.pmdcs, 1176)
  // Queued unacknowledged fragments larger than the new PMDCS are marked
  // and re-emitted UNCHANGED (1200 bytes each) — no re-fragmentation of
  // already-queued fragments; the 780-byte tail is unaffected.
  let _ = client.tick(t + 1UL)
  let rtx = client.poll_outbound_routed()
  assert_eq(rtx.length(), 3)
  for k = 0; k < rtx.length(); k = k + 1 {
    assert_eq(rtx[k].to, b1)
    let pkt = @packet.decode_packet(rtx[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_eq(dc.payload.length(), 1200)
      _ => abort("expected a DATA chunk")
    }
  }
  let _ = client.handle_packet_from(b3_sack(103U)[:], t + 2UL, b1)
  let _ = client.poll_outbound_routed()
  // Subsequent messages fragment at AMDCS = min(PMDCS) = 1176 (the degraded
  // primary), every fragment compliant.
  client.set_primary(b2)
  client.send(
    Bytes::make(4380, b'\x44'),
    @association.SendOptions::reliable(0U),
    t + 3UL,
  )
  let out2 = client.poll_outbound_routed()
  assert_eq(out2.length(), 4)
  let mut am_dcs_seen = 0
  for k = 0; k < out2.length(); k = k + 1 {
    assert_eq(out2[k].to, b2)
    let pkt = @packet.decode_packet(out2[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => {
        assert_true(dc.payload.length() <= 1176)
        if dc.payload.length() > am_dcs_seen {
          am_dcs_seen = dc.payload.length()
        }
      }
      _ => abort("expected a DATA chunk")
    }
  }
  assert_eq(am_dcs_seen, 1176)
  // Packet Too Big (1000) quoting out2[0] (TSN 104 -> owning path b2): the
  // OTHER path downgrades independently.
  let evs2 = client.handle_icmp_hint(out2[0].raw[:], false, Some(1000), t + 4UL)
  assert_eq(evs2.length(), 0)
  assert_eq(p1.pmtu, 1200)
  assert_eq(p2.pmtu, 1000)
  assert_eq(p2.pmdcs, 976)
  // The queued 1176-byte fragments of message 2 re-emit unchanged; nothing
  // is re-fragmented to the new PMDCS.
  let _ = client.tick(t + 5UL)
  let rtx2 = client.poll_outbound_routed()
  assert_eq(rtx2.length(), 3)
  for k = 0; k < rtx2.length(); k = k + 1 {
    assert_eq(rtx2[k].to, b2)
    let pkt = @packet.decode_packet(rtx2[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_eq(dc.payload.length(), 1176)
      _ => abort("expected a DATA chunk")
    }
  }
  let _ = client.handle_packet_from(b3_sack(107U)[:], t + 6UL, b2)
  let _ = client.poll_outbound_routed()
  // AMDCS is now min(1176, 976) = 976: the next message fragments at 976.
  client.send(
    Bytes::make(2000, b'\x45'),
    @association.SendOptions::reliable(0U),
    t + 7UL,
  )
  let out3 = client.poll_outbound_routed()
  assert_eq(out3.length(), 3)
  for k = 0; k < out3.length(); k = k + 1 {
    let pkt = @packet.decode_packet(out3[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_true(dc.payload.length() <= 976)
      _ => abort("expected a DATA chunk")
    }
  }
  // §7.3 floor: hints below MIN_PMTU clamp at 512 (PMDCS 488).
  let evs3 = client.handle_icmp_hint(out3[0].raw[:], false, Some(100), t + 8UL)
  assert_eq(evs3.length(), 0)
  assert_eq(p2.pmtu, 512)
  assert_eq(p2.pmdcs, 488)
  assert_eq(p1.pmtu, 1200)
  assert_eq(client.state(), @association.AssocState::Established)
}
