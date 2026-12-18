///|
/// Phase-B step 3 tests (RFC 9260 §6.4/§6.4.1/§7.2/§7.3, §10, §11.1.6,
/// §11.1.9/§11.1.10, §14.3): routed send and retransmit, failover,
/// per-destination congestion accounting, PMTU handling and the path API
/// surface. Infrastructure is shared with multihoming_test.mbt (MhPair,
/// mh_addr, mh_path, mh_confirm_secondary).
///
/// Test addresses: client 10.0.0.1/10.0.0.2, server 192.168.1.1 (primary,
/// "b1") / 192.168.1.2 (secondary, "b2"). Fast timers: RTO 50 ms.

///|
/// A 4380-byte payload: with max_payload 1200 it fragments into
/// 1200+1200+1200+780 — exactly filling the §7.2.1 initial cwnd (4380), so
/// the whole message leaves in one flush and PathState.flightsize reaches
/// the fully-utilized threshold.
fn b3_payload_4380() -> Bytes {
  Bytes::make(4380, b'\x41')
}

///|
/// Crafted client-directed SACK packet (cumulative-only, no gaps).
fn b3_sack(cum_tsn : UInt32) -> Bytes raise {
  @packet.encode_packet({
    src_port: 5001U,
    dst_port: 5000U,
    verification_tag: 0x11223344U,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: cum_tsn,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
}

///|
/// Establishes the standard pair, confirms the secondary path through a
/// full §5.4/§8.3 HEARTBEAT exchange, then silences the heartbeat engine
/// (§11.1.9 Change Heartbeat to an interval beyond the test window, pending
/// deadlines cleared) so no probe packets interfere with routed-data
/// assertions; returns the pair and the current simulation time.
fn b3_quiet_confirmed() -> (MhPair, UInt64) raise {
  let p = mh_establish_pair()
  let t = mh_confirm_secondary(p, 30UL)
  p.client.change_heartbeat(mh_addr(192, 168, 1, 1), 60000UL)
  p.client.change_heartbeat(mh_addr(192, 168, 1, 2), 60000UL)
  for i = 0; i < p.client.path_count(); i = i + 1 {
    mh_path(p.client, i).hb_deadline_ms = None
    mh_path(p.client, i).hb_sent_ms = None
  }
  (p, t)
}

///|
/// r1 (§6.4/§6.4.1): with both paths CONFIRMED, new user data targets the
/// primary path; once the primary is INACTIVE, data fails over to the
/// confirmed secondary; with no ACTIVE destination left, emission is
/// suppressed (B-2 behavior preserved for the fully-down case).
test "b3-r1: routed send - primary first, failover to active alternate, suppression without alternates" {
  let p = mh_establish_pair()
  let t = mh_confirm_secondary(p, 30UL)
  // (a) Both paths confirmed: fresh data goes to the primary (192.168.1.1).
  p.client.send(b"b3-r1-primary", @association.SendOptions::reliable(0U), t)
  let out = p.client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, mh_addr(192, 168, 1, 1))
  let pkt = @packet.decode_packet(out[0].raw[:])
  match pkt.chunks[0] {
    @packet.Chunk::Data(dc) => assert_eq(dc.payload, b"b3-r1-primary")
    _ => abort("expected a DATA chunk")
  }
  // (b) Primary marked INACTIVE (§8.2 state): data fails over to the
  // confirmed secondary (192.168.1.2).
  mh_path(p.client, 0).mark_inactive()
  p.client.send(b"b3-r1-failover", @association.SendOptions::reliable(0U), t)
  let out2 = p.client.poll_outbound_routed()
  assert_eq(out2.length(), 1)
  assert_eq(out2[0].to, mh_addr(192, 168, 1, 2))
  let pkt2 = @packet.decode_packet(out2[0].raw[:])
  assert_true(pkt2.chunks[0] is @packet.Chunk::Data(_))
  // (c) No ACTIVE destination left: emission suppressed, message queued.
  mh_path(p.client, 1).mark_inactive()
  p.client.send(b"b3-r1-held", @association.SendOptions::reliable(0U), t)
  assert_eq(p.client.poll_outbound_routed().length(), 0)
}

///|
/// r2 (§7.2.4/§6.4): fast retransmit stays on the chunk's ORIGINAL path.
/// 438-byte fragments let eight chunks fill the initial window over two
/// sends; three gap-reporting SACKs from the real server drive TSN 100/101
/// to 3 missing reports and the FR retransmission goes back to 192.168.1.1.
test "b3-r2: fast retransmit retransmits on the original send path" {
  let p = mh_establish_pair_cfg(60000UL, 438)
  let (client, server) = (p.client, p.server)
  let payload = Bytes::make(4380, b'\x42')
  // Two sends: flushes emit TSN 100-103 and 110-113 (Max.Burst 4 per flush).
  client.send(payload, @association.SendOptions::reliable(0U), 100UL)
  client.send(payload, @association.SendOptions::reliable(0U), 100UL)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 8)
  for k = 0; k < out.length(); k = k + 1 {
    assert_eq(out[k].to, mh_addr(192, 168, 1, 1))
  }
  // Deliver TSN 102 to the server: SACK(cum 99, gap 102) -> miss 100,101 = 1.
  // (The ack also re-opens the window: the flush rides along fresh chunks.)
  let _ = server.handle_packet_from(out[2].raw[:], 110UL, mh_addr(10, 0, 0, 1))
  let s1 = server.poll_outbound_routed()
  assert_eq(s1.length(), 1)
  let _ = client.handle_packet_from(
    s1[0].raw[:],
    110UL,
    mh_addr(192, 168, 1, 1),
  )
  let _ = client.poll_outbound_routed()
  // Deliver TSN 103: SACK(cum 99, gaps 102-103) -> miss 100,101 = 2.
  let _ = server.handle_packet_from(out[3].raw[:], 120UL, mh_addr(10, 0, 0, 1))
  let s2 = server.poll_outbound_routed()
  let _ = client.handle_packet_from(
    s2[0].raw[:],
    120UL,
    mh_addr(192, 168, 1, 1),
  )
  let _ = client.poll_outbound_routed()
  // Deliver TSN 110: SACK(cum 99, gaps 102-103 + 110) -> miss 100,101 = 3
  // -> Fast Retransmit entry; the FR retransmission ignores cwnd and goes
  // to the ORIGINAL path; freshly unblocked chunks ride along.
  let _ = server.handle_packet_from(out[4].raw[:], 130UL, mh_addr(10, 0, 0, 1))
  let s3 = server.poll_outbound_routed()
  let _ = client.handle_packet_from(
    s3[0].raw[:],
    130UL,
    mh_addr(192, 168, 1, 1),
  )
  let rtx = client.poll_outbound_routed()
  // The FR pair leads the flush (retransmission loop precedes fresh data);
  // the ride-along count depends on the window arithmetic, so only the FR
  // contract is pinned: both fast-retransmitted chunks go to the ORIGINAL
  // path, and every packet of this flush stays on it.
  assert_true(rtx.length() >= 2)
  let tsns : Array[UInt32] = []
  for k = 0; k < rtx.length(); k = k + 1 {
    assert_eq(rtx[k].to, mh_addr(192, 168, 1, 1))
    let pkt = @packet.decode_packet(rtx[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => tsns.push(dc.tsn)
      _ => abort("expected a DATA chunk")
    }
  }
  assert_eq(tsns[0], 100U)
  assert_eq(tsns[1], 101U)
}

///|
/// r3 (§6.3.3/§7.2.3/§6.4): a T3-rtx timeout on the primary collapses ONLY
/// the primary's congestion state (per-destination) and re-addresses the
/// pending retransmissions to the ACTIVE alternate.
test "b3-r3: T3 timeout retransmits on the alternate path; per-destination congestion isolation" {
  let (p, t) = b3_quiet_confirmed()
  let (client, b1, b2) = (
    p.client,
    mh_addr(192, 168, 1, 1),
    mh_addr(192, 168, 1, 2),
  )
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 4)
  for k = 0; k < out.length(); k = k + 1 {
    assert_eq(out[k].to, b1)
  }
  // Advance past the primary's T3-rtx deadline (RTO 50 ms): the timeout
  // fires on path 0 only.
  let evs = client.tick(t + 55UL)
  assert_eq(evs.length(), 0)
  let rtx = client.poll_outbound_routed()
  assert_eq(rtx.length(), 4)
  for k = 0; k < rtx.length(); k = k + 1 {
    // §6.4 retransmission re-addressing: every retransmitted chunk went to
    // the ACTIVE alternate, not the primary.
    assert_eq(rtx[k].to, b2)
    let pkt = @packet.decode_packet(rtx[k].raw[:])
    assert_true(pkt.chunks[0] is @packet.Chunk::Data(_))
  }
  // Per-destination congestion response (§7.2.3): the timed-out path
  // collapsed, the alternate is untouched.
  let p1 = mh_path(client, 0)
  let p2 = mh_path(client, 1)
  assert_eq(p1.cwnd, 1476)
  assert_eq(p1.ssthresh, 5904)
  assert_eq(p1.rto_ms, 100UL)
  assert_eq(p1.error_count, 1)
  assert_eq(p2.cwnd, 4380)
  assert_eq(p2.ssthresh, 2147483647)
  assert_eq(p2.rto_ms, 50UL)
  assert_eq(p2.error_count, 0)
  // The alternate's T3 timer re-armed with ITS OWN RTO (§6.3.3 E4 / F1).
  assert_eq(p2.t3_deadline_ms, Some(t + 55UL + 50UL))
}

///|
/// r4 (§7.2/§14.3): SACK acknowledgements update the congestion window of
/// the path the acknowledged chunks were originally sent to — the two
/// paths' windows move independently.
test "b3-r4: SACK updates cwnd per owning path, independently" {
  let (p, t) = b3_quiet_confirmed()
  let (client, b1, b2) = (
    p.client,
    mh_addr(192, 168, 1, 1),
    mh_addr(192, 168, 1, 2),
  )
  // Message 1 on the primary path: fully utilized initial cwnd.
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out1 = client.poll_outbound_routed()
  assert_eq(out1.length(), 4)
  assert_eq(mh_path(client, 0).flightsize, 4380)
  // SACK for TSNs 100-103 arrives on the primary path.
  let _ = client.handle_packet_from(b3_sack(103U)[:], t, b1)
  assert_eq(client.poll_outbound_routed().length(), 0)
  // Slow start grew ONLY the primary path (fully utilized: 4380 >= 4380).
  assert_eq(mh_path(client, 0).cwnd, 5856)
  assert_eq(mh_path(client, 1).cwnd, 4380)
  // Message 2 with the secondary as primary (§11.1.6 Set Primary).
  client.set_primary(b2)
  assert_eq(client.primary_path_index(), 1)
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out2 = client.poll_outbound_routed()
  assert_eq(out2.length(), 4)
  for k = 0; k < out2.length(); k = k + 1 {
    assert_eq(out2[k].to, b2)
  }
  assert_eq(mh_path(client, 1).flightsize, 4380)
  // SACK for TSNs 104-107 arrives on the secondary path.
  let _ = client.handle_packet_from(b3_sack(107U)[:], t, b2)
  // The secondary grew; the primary was untouched by the secondary's SACK.
  assert_eq(mh_path(client, 1).cwnd, 5856)
  assert_eq(mh_path(client, 0).cwnd, 5856)
}

///|
/// r5 (§6.4): the flightsize charge follows the chunk across the
/// re-addressing — the per-path total stays conserved across timeout cycles
/// in both directions (round-robin over the alternates).
test "b3-r5: flightsize is conserved across T3 re-addressing cycles" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let _ = client.poll_outbound_routed()
  assert_eq(mh_path(client, 0).flightsize, 4380)
  assert_eq(mh_path(client, 1).flightsize, 0)
  // Cycle 1: primary times out -> the charge migrates to the alternate.
  let _ = client.tick(t + 55UL)
  let rtx1 = client.poll_outbound_routed()
  assert_eq(rtx1.length(), 4)
  for k = 0; k < rtx1.length(); k = k + 1 {
    assert_eq(rtx1[k].to, mh_addr(192, 168, 1, 2))
  }
  assert_eq(mh_path(client, 0).flightsize, 0)
  assert_eq(mh_path(client, 1).flightsize, 4380)
  // Cycle 2: the alternate times out -> the charge migrates back. The
  // retransmission burst towards the primary is gated by the primary's own
  // collapsed window (§7.2.3: cwnd = 1 x PMDCS after its cycle-1 timeout),
  // so exactly one fragment leaves per flush - the §6.4 charge migration
  // itself is independent of the emission gating.
  let _ = client.tick(t + 115UL)
  let rtx2 = client.poll_outbound_routed()
  assert_eq(rtx2.length(), 1)
  assert_eq(mh_path(client, 0).flightsize, 4380)
  assert_eq(mh_path(client, 1).flightsize, 0)
  for k = 0; k < rtx2.length(); k = k + 1 {
    assert_eq(rtx2[k].to, mh_addr(192, 168, 1, 1))
  }
}

///|
/// r6 (§7.3): an ICMP Packet Too Big hint downgrades the target path's
/// PMTU/PMDCS, marks the affected unacknowledged fragments for
/// retransmission, and AMDCS = min(PMDCS) governs the fragmentation of
/// subsequent messages. An ICMP unreachable tears the association down with
/// T=1-ABORT semantics.
test "b3-r6: PMTU downgrade via ICMP Packet Too Big; AMDCS = min(PMDCS); unreachable aborts" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 4)
  // Packet Too Big (quoted packet = out[0], a DATA packet sent to the
  // primary) with PMTU 1200.
  let evs = client.handle_icmp_hint(out[0].raw[:], false, Some(1200), t)
  assert_eq(evs.length(), 0)
  let p1 = mh_path(client, 0)
  let p2 = mh_path(client, 1)
  assert_eq(p1.pmtu, 1200)
  assert_eq(p1.pmdcs, 1176)
  assert_eq(p2.pmtu, 1500)
  assert_eq(p2.pmdcs, 1476)
  // The three 1200-byte fragments are larger than the new PMDCS and were
  // unacknowledged: the next flush retransmits them (the 780-byte tail
  // fragment is unaffected).
  let _ = client.tick(t + 1UL)
  let rtx = client.poll_outbound_routed()
  assert_eq(rtx.length(), 3)
  for k = 0; k < rtx.length(); k = k + 1 {
    assert_eq(rtx[k].to, mh_addr(192, 168, 1, 1))
    let pkt = @packet.decode_packet(rtx[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_eq(dc.payload.length(), 1200)
      _ => abort("expected a DATA chunk")
    }
  }
  // Acknowledge everything; the next message fragments at AMDCS = min over
  // the paths = 1176 (the degraded primary), never exceeding it.
  let _ = client.handle_packet_from(
    b3_sack(103U)[:],
    t + 2UL,
    mh_addr(192, 168, 1, 1),
  )
  let _ = client.poll_outbound_routed()
  client.send(
    Bytes::make(5000, b'\x43'),
    @association.SendOptions::reliable(0U),
    t + 3UL,
  )
  let out2 = client.poll_outbound_routed()
  assert_eq(out2.length(), 4)
  for k = 0; k < out2.length(); k = k + 1 {
    let pkt = @packet.decode_packet(out2[k].raw[:])
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) => assert_true(dc.payload.length() <= 1176)
      _ => abort("expected a DATA chunk")
    }
  }
  let pkt_first = @packet.decode_packet(out2[0].raw[:])
  match pkt_first.chunks[0] {
    @packet.Chunk::Data(dc) => assert_eq(dc.payload.length(), 1176)
    _ => abort("expected a DATA chunk")
  }
  // ICMP unreachable for the association: T=1-ABORT semantics - the TCB is
  // destroyed and a loss event is reported (no wire ABORT possible).
  let evs2 = client.handle_icmp_hint(out2[0].raw[:], true, None, t + 4UL)
  assert_eq(evs2.length(), 1)
  match evs2[0] {
    @association.Event::Aborted(reason) =>
      assert_true(reason.contains("icmp unreachable"))
    _ => abort("expected an Aborted event")
  }
  assert_eq(client.state(), @association.AssocState::Closed)
  // Idempotent on a Closed association; nothing further is emitted.
  let evs3 = client.handle_icmp_hint(out2[0].raw[:], true, None, t + 5UL)
  assert_eq(evs3.length(), 0)
}

///|
/// r7 (§11.1.6 Set Primary): a tracked address becomes the primary
/// (subsequent data follows it); a foreign address raises.
test "b3-r7: set_primary switches the primary path; unknown address rejected" {
  let (p, t) = b3_quiet_confirmed()
  let (client, b1, b2) = (
    p.client,
    mh_addr(192, 168, 1, 1),
    mh_addr(192, 168, 1, 2),
  )
  client.set_primary(b2)
  assert_eq(client.primary_path_index(), 1)
  client.send(b"b3-r7-via-b2", @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, b2)
  client.set_primary(b1)
  assert_eq(client.primary_path_index(), 0)
  client.send(b"b3-r7-via-b1", @association.SendOptions::reliable(0U), t)
  let out2 = client.poll_outbound_routed()
  assert_eq(out2.length(), 1)
  assert_eq(out2[0].to, b1)
  let mut rejected = false
  client.set_primary(mh_addr(9, 9, 9, 9)) catch {
    @association.InvalidState(_) => rejected = true
    _ => ()
  }
  assert_true(rejected)
  // The rejected call left the primary selection untouched.
  assert_eq(client.primary_path_index(), 0)
}

///|
/// r8 (§14.3 observation snapshot): paths() reports token, state name,
/// error count, RTO and cwnd per tracked destination path, and follows the
/// §5.4 confirmation and §8.2 failure transitions.
test "b3-r8: paths() snapshot tracks state, error count, RTO and cwnd" {
  let p = mh_establish_pair()
  // Before confirmation: primary active (handshake-confirmed), secondary
  // unconfirmed; RTO = RTO.Initial, cwnd = the §7.2.1 initial window.
  let snap1 = p.client.paths()
  assert_eq(snap1.length(), 2)
  assert_eq(snap1[0].0, mh_addr(192, 168, 1, 1))
  assert_eq(snap1[0].1, "active")
  assert_eq(snap1[0].2, 0)
  assert_eq(snap1[0].3, 50UL)
  assert_eq(snap1[0].4, 4380)
  assert_eq(snap1[1].0, mh_addr(192, 168, 1, 2))
  assert_eq(snap1[1].1, "unconfirmed")
  assert_eq(snap1[1].2, 0)
  assert_eq(snap1[1].3, 50UL)
  assert_eq(snap1[1].4, 4380)
  // After the §5.4 HEARTBEAT exchange the secondary is active (the 0-ms
  // RTT sample clamps the RTO back to RTO.Min = 50).
  let _ = mh_confirm_secondary(p, 30UL)
  let snap2 = p.client.paths()
  assert_eq(snap2[1].1, "active")
  assert_eq(snap2[1].2, 0)
  assert_eq(snap2[1].3, 50UL)
  // §8.2 failure transition shows up in the snapshot.
  mh_path(p.client, 1).mark_inactive()
  let snap3 = p.client.paths()
  assert_eq(snap3[1].1, "inactive")
}

///|
/// ICMP hint embedded-packet validation matrix: legitimate quotes are
/// located via ports + Verification Tag; forged quotes (wrong tag, wrong
/// ports, truncated) are silently discarded. Also pins the §7.3 minimum-PMTU
/// clamp and the no-hint no-op.
test "b3-icmp: embedded packet validation matrix (legit vs forged)" {
  let (p, t) = b3_quiet_confirmed()
  let client = p.client
  client.send(b3_payload_4380(), @association.SendOptions::reliable(0U), t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 4)
  // (1) Truncated below the SCTP common header: unusable, no effect.
  let evs1 = client.handle_icmp_hint(out[0].raw[:2], false, Some(1300), t)
  assert_eq(evs1.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 1500)
  // (2) Forged Verification Tag: silently discarded (§8.5).
  let forged = @packet.encode_packet({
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
  let evs2 = client.handle_icmp_hint(forged[:], false, Some(1300), t)
  assert_eq(evs2.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 1500)
  // (3) Forged destination port: not a packet this association sent.
  let forged_port = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 6000U,
    verification_tag: 0xAABBCCDDU,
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
  let evs3 = client.handle_icmp_hint(forged_port[:], false, Some(1300), t)
  assert_eq(evs3.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 1500)
  // (4) Header-only quote (8 bytes, the legal ICMP minimum): no DATA TSN
  //     available - falls back to the primary path and applies.
  let evs4 = client.handle_icmp_hint(out[0].raw[:8], false, Some(1300), t)
  assert_eq(evs4.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 1300)
  assert_eq(mh_path(client, 0).pmdcs, 1276)
  // (5) The §7.3 minimum-PMTU clamp: hints below 512 bytes floor at 512.
  let evs5 = client.handle_icmp_hint(out[0].raw[:], false, Some(100), t)
  assert_eq(evs5.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 512)
  assert_eq(mh_path(client, 0).pmdcs, 488)
  // (6) A hint without a size is a no-op.
  let evs6 = client.handle_icmp_hint(out[0].raw[:], false, None, t)
  assert_eq(evs6.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 512)
  // (7) A hint on an unknown destination address has no effect.
  let foreign = @packet.encode_packet({
    src_port: 5000U,
    dst_port: 5001U,
    verification_tag: 0xAABBCCDDU,
    chunks: [
      @packet.Chunk::Data({
        tsn: 9999U,
        stream_id: 0U,
        stream_seq: 0U,
        ppid: 0U,
        unordered: false,
        beginning: true,
        ending: true,
        immediate: false,
        payload: b"x",
      }),
    ],
  })
  let evs7 = client.handle_icmp_hint(foreign[:], false, Some(1300), t)
  assert_eq(evs7.length(), 0)
  assert_eq(mh_path(client, 0).pmtu, 512)
}

///|
/// §11.1.9/§11.1.10 Change Heartbeat / Request Heartbeat: the per-path
/// interval applies to the next §8.3 schedule and an explicit request
/// transmits a HEARTBEAT towards the requested destination immediately.
test "b3-hbapi: change_heartbeat and request_heartbeat on tracked paths" {
  let (p, t) = b3_quiet_confirmed()
  let (client, b2) = (p.client, mh_addr(192, 168, 1, 2))
  // §11.1.9: HB.interval change is validated and stored per path.
  client.change_heartbeat(b2, 7000UL)
  assert_eq(mh_path(client, 1).hb_interval_ms, 7000UL)
  assert_eq(mh_path(client, 0).hb_interval_ms, 60000UL)
  let mut zero_err = false
  client.change_heartbeat(b2, 0UL) catch {
    @association.InvalidConfig(_) => zero_err = true
    _ => ()
  }
  assert_true(zero_err)
  let mut unknown_err = false
  client.change_heartbeat(mh_addr(9, 9, 9, 9), 7000UL) catch {
    @association.InvalidState(_) => unknown_err = true
    _ => ()
  }
  assert_true(unknown_err)
  // §11.1.10: an explicit HEARTBEAT towards the secondary goes out on that
  // path and arms the §5.4 verification state.
  client.request_heartbeat(b2, t)
  let out = client.poll_outbound_routed()
  assert_eq(out.length(), 1)
  assert_eq(out[0].to, b2)
  let pkt = @packet.decode_packet(out[0].raw[:])
  let nonce = match pkt.chunks[0] {
    @packet.Chunk::Heartbeat(info) => info
    _ => abort("expected a HEARTBEAT chunk")
  }
  // The §8.3 deadline was re-armed from the changed interval (with jitter
  // bounded by +/- HB.interval around RTO + interval).
  match mh_path(client, 1).hb_deadline_ms {
    Some(d) => assert_true(d >= t + 50UL && d < t + 50UL + 2UL * 7000UL + 50UL)
    None => abort("hb deadline not armed")
  }
  // The server answers the probe; the HEARTBEAT ACK keeps the path active
  // (no PathActive event - the §5.4 confirmation already happened).
  let _ = p.server.handle_packet_from(out[0].raw[:], t, mh_addr(10, 0, 0, 1))
  let serv = p.server.poll_outbound_routed()
  assert_eq(serv.length(), 1)
  let evs = client.handle_packet_from(serv[0].raw[:], t, b2)
  assert_eq(evs, [@association.Event::HeartbeatAcked(nonce)])
  let mut hb_err = false
  client.request_heartbeat(mh_addr(9, 9, 9, 9), t) catch {
    @association.InvalidState(_) => hb_err = true
    _ => ()
  }
  assert_true(hb_err)
}
