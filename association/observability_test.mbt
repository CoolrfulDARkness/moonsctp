///|
fn obs_make_pair() -> (@association.Association, @association.Association) raise @association.AssocError {
  let c_cfg = @association.Config::default_client(
    5000U,
    5001U,
    0x11223344U,
    1000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let s_cfg = @association.Config::default_server(
    5001U,
    5000U,
    0x55667788U,
    2000U,
    b"observability-test-cookie-secret!",
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let c_cfg = c_cfg.with_rto(
    rto_initial_ms=100UL,
    rto_min_ms=100UL,
    rto_max_ms=2000UL,
  )
  let s_cfg = s_cfg.with_rto(
    rto_initial_ms=100UL,
    rto_min_ms=100UL,
    rto_max_ms=2000UL,
  )
  let cli = @association.Association::new_client(c_cfg)
  let srv = @association.Association::new_server(s_cfg)
  let init = cli.connect(1000UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init[0][:],
    1005UL,
  )
  ignore(cli.handle_packet(init_ack[:], 1010UL))
  let ce = cli.poll_outbound()
  ignore(srv.handle_packet(ce[0][:], 1015UL))
  let ca = srv.poll_outbound()
  ignore(cli.handle_packet(ca[0][:], 1020UL))
  (cli, srv)
}

///|
fn obs_payload(len : Int32, seed : Int32) -> Bytes {
  Bytes::makei(len, i => ((i * 37 + seed) & 0xFF).to_byte())
}

///|
test "observability snapshot exposes cwnd, RTO, stream backlog and reassembly latency" {
  let (cli, srv) = obs_make_pair()
  cli.enable_observability(capacity=128)
  srv.enable_observability(capacity=128)

  let snap0 = cli.observability_snapshot()
  assert_eq(snap0.state, @association.AssocState::Established)
  assert_true(snap0.cwnd > 0)
  assert_eq(snap0.stream_backlogs.length(), 4)
  assert_eq(snap0.reassembly.completed_messages, 0)
  assert_eq(snap0.recorded_events, 0)

  // 3-fragment ordered message (3000B / 1200B payload = 3 chunks).
  let msg = obs_payload(3000, 7)
  cli.send(msg, @association.SendOptions::reliable(0U), 2000UL)
  let pkts = cli.poll_outbound()
  assert_eq(pkts.length(), 3)

  // Deliver fragments 2 and 3 first, then fragment 1: reassembly latency is
  // measured from the first arriving fragment (t=2010) to delivery (t=2030).
  let evs2 = srv.handle_packet(pkts[1][:], 2010UL)
  assert_eq(evs2.length(), 0)
  let evs3 = srv.handle_packet(pkts[2][:], 2020UL)
  assert_eq(evs3.length(), 0)
  let snap_pending = srv.observability_snapshot()
  assert_eq(snap_pending.reassembly.pending_fragments, 2)
  assert_eq(snap_pending.reassembly.pending_bytes, 1800)
  assert_eq(snap_pending.stream_backlogs[0].inbound_pending_frags, 2)
  assert_eq(snap_pending.stream_backlogs[0].inbound_pending_bytes, 1800)

  let evs1 = srv.handle_packet(pkts[0][:], 2030UL)
  assert_eq(evs1.length(), 1)
  assert_true(evs1[0] is @association.Event::Message(m) && m.payload == msg)
  let snap_done = srv.observability_snapshot()
  assert_eq(snap_done.reassembly.completed_messages, 1)
  assert_eq(snap_done.reassembly.pending_fragments, 0)
  assert_eq(snap_done.reassembly.max_latency_ms, 20UL)
  assert_eq(snap_done.reassembly.avg_latency_ms, 20UL)
  assert_eq(snap_done.messages_delivered, 1)

  let srv_events = srv.drain_observability_events()
  let mut saw_reassembly = false
  for i = 0; i < srv_events.length(); i = i + 1 {
    match srv_events[i] {
      @association.ObservabilityEvent::ReassemblyCompleted(r) =>
        if r.stream_id == 0U &&
          r.fragments == 3 &&
          r.bytes == 3000 &&
          r.latency_ms == 20UL {
          saw_reassembly = true
        }
      _ => ()
    }
  }
  assert_true(saw_reassembly)
  assert_eq(srv.observability_event_count(), 0)

  // Server's SACK returns to the client: cwnd grows and an RTT sample is fed.
  let sack_pkts = srv.poll_outbound()
  assert_true(sack_pkts.length() >= 1)
  for i = 0; i < sack_pkts.length(); i = i + 1 {
    ignore(cli.handle_packet(sack_pkts[i][:], 2040UL))
  }
  let snap_cli = cli.observability_snapshot()
  assert_true(snap_cli.cwnd_changes >= 1)
  assert_true(snap_cli.rto_samples >= 1)
  assert_eq(snap_cli.last_rtt_sample_ms, Some(40UL))
  assert_true(snap_cli.cwnd > snap0.cwnd)

  let cli_events = cli.drain_observability_events()
  let mut saw_cwnd = false
  let mut saw_rto = false
  for i = 0; i < cli_events.length(); i = i + 1 {
    match cli_events[i] {
      @association.ObservabilityEvent::CwndChanged(c) =>
        if c.new_cwnd > c.old_cwnd && c.reason == "sack" {
          saw_cwnd = true
        }
      @association.ObservabilityEvent::RtoSampled(r) =>
        if r.sample_ms == 40UL && r.rto_ms >= 100UL {
          saw_rto = true
        }
      _ => ()
    }
  }
  assert_true(saw_cwnd)
  assert_true(saw_rto)
}

///|
test "observability stream backlog depth and bounded event ring" {
  let (cli, _srv) = obs_make_pair()
  cli.enable_observability(capacity=2)
  // 10000B -> 9 fragments; initial cwnd 4380 admits 3 chunks, 6 stay queued.
  let msg = obs_payload(10000, 11)
  cli.send(msg, @association.SendOptions::reliable(1U), 3000UL)
  let snap = cli.observability_snapshot()
  assert_eq(snap.stream_backlogs[1].outbound_queued_chunks, 9)
  assert_eq(snap.stream_backlogs[1].outbound_queued_bytes, 10000)
  assert_eq(snap.stream_backlogs[1].outbound_unsent_chunks, 6)
  assert_eq(snap.stream_backlogs[1].outbound_unsent_bytes, 6400)
  assert_eq(snap.stream_backlogs[1].outbound_in_flight_chunks, 3)
  assert_eq(snap.stream_backlogs[0].outbound_queued_chunks, 0)

  // Ring buffer capacity 2: more than two events must drop the oldest.
  cli.enable_observability(capacity=2)
  cli.send(obs_payload(1200, 1), @association.SendOptions::reliable(0U), 3100UL)
  cli.send(obs_payload(1200, 2), @association.SendOptions::reliable(0U), 3101UL)
  cli.send(obs_payload(1200, 3), @association.SendOptions::reliable(0U), 3102UL)
  // No SACK yet, so no events; force two T3 timeouts via tick.
  ignore(cli.tick(10000UL))
  ignore(cli.tick(20000UL))
  assert_eq(cli.observability_event_count(), 2)
  assert_eq(cli.observability_dropped_events(), 1)
  let drained = cli.drain_observability_events()
  assert_eq(drained.length(), 2)
  // The oldest event (tick 10000) was overwritten; the two remaining events
  // are the newest retransmission events in chronological order.
  match drained[0] {
    @association.ObservabilityEvent::Retransmitted(r) =>
      assert_eq(r.now_ms, 10000UL)
    _ => abort("expected Retransmitted at t=10000")
  }
  match drained[1] {
    @association.ObservabilityEvent::Retransmitted(r) =>
      assert_eq(r.now_ms, 20000UL)
    _ => abort("expected Retransmitted at t=20000")
  }
  cli.disable_observability()
  assert_eq(cli.observability_event_count(), 0)
  ignore(cli.tick(100000UL))
  assert_eq(cli.observability_event_count(), 0)
}

///|
test "observability: T3 retransmit events match protocol counter and PR-SCTP abandonment is not a retransmit" {
  let (cli, _srv) = obs_make_pair()
  cli.enable_observability(capacity=64)
  // Reliable message: drop the outbound packet, then let T3 fire once.
  cli.send(obs_payload(1200, 1), @association.SendOptions::reliable(0U), 2000UL)
  let dropped = cli.poll_outbound()
  assert_eq(dropped.length(), 1)
  ignore(cli.tick(2100UL))
  let snap = cli.observability_snapshot()
  assert_eq(snap.retransmissions, 1)
  let events = cli.drain_observability_events()
  let mut retx_sum = 0
  for i = 0; i < events.length(); i = i + 1 {
    match events[i] {
      @association.ObservabilityEvent::Retransmitted(r) =>
        retx_sum = retx_sum + r.count
      _ => ()
    }
  }
  assert_eq(retx_sum, snap.retransmissions)

  // PR-SCTP MaxRetransmits(0): T3 abandons the chunk instead of retransmitting.
  let (cli2, _srv2) = obs_make_pair()
  cli2.enable_observability(capacity=64)
  let pr_opts : @association.SendOptions = {
    stream_id: 0U,
    ppid: 0U,
    unordered: false,
    reliability: @association.ReliabilityPolicy::MaxRetransmits(0),
  }
  cli2.send(obs_payload(1200, 2), pr_opts, 3000UL)
  let dropped2 = cli2.poll_outbound()
  assert_eq(dropped2.length(), 1)
  ignore(cli2.tick(3100UL))
  let snap2 = cli2.observability_snapshot()
  assert_eq(snap2.retransmissions, 0)
  let events2 = cli2.drain_observability_events()
  let mut retx_after = 0
  let mut abandoned = 0
  let mut ft_abandoned = 0
  for i = 0; i < events2.length(); i = i + 1 {
    match events2[i] {
      @association.ObservabilityEvent::Retransmitted(r) =>
        retx_after = retx_after + r.count
      @association.ObservabilityEvent::Abandoned(a) =>
        abandoned = abandoned + a.count
      @association.ObservabilityEvent::ForwardTsnSent(f) =>
        ft_abandoned = ft_abandoned + f.abandoned_chunks
      _ => ()
    }
  }
  assert_eq(retx_after, 0)
  assert_eq(abandoned, 1)
  assert_eq(ft_abandoned, 1)
}

///|
test "observability: ForwardTsnEvent.abandoned_chunks is a per-event delta" {
  let (cli, _srv) = obs_make_pair()
  cli.enable_observability(capacity=64)
  let pr_opts : @association.SendOptions = {
    stream_id: 0U,
    ppid: 0U,
    unordered: false,
    reliability: @association.ReliabilityPolicy::MaxRetransmits(0),
  }
  // First abandonment -> first FORWARD_TSN with delta 1.
  cli.send(obs_payload(1200, 1), pr_opts, 2000UL)
  let _ = cli.poll_outbound()
  ignore(cli.tick(2100UL))
  // Second abandonment -> second FORWARD_TSN with delta 1 (not cumulative 2).
  // The first T3 timeout doubled RTO to 200 ms, so the second deadline is 3200.
  cli.send(obs_payload(1200, 2), pr_opts, 3000UL)
  let _ = cli.poll_outbound()
  ignore(cli.tick(3300UL))
  let events = cli.drain_observability_events()
  let deltas : Array[Int32] = []
  for i = 0; i < events.length(); i = i + 1 {
    match events[i] {
      @association.ObservabilityEvent::ForwardTsnSent(f) =>
        deltas.push(f.abandoned_chunks)
      _ => ()
    }
  }
  assert_eq(deltas.length(), 2)
  assert_eq(deltas[0], 1)
  assert_eq(deltas[1], 1)
}

///|
test "observability: multi-homing snapshot mirrors primary path and exposes per-path state" {
  let p = mh_establish_pair()
  let t = 30UL
  ignore(p.client.tick(t))
  let out = p.client.poll_outbound_routed()
  assert_eq(out.length(), 2)
  ignore(p.server.handle_packet_from(out[1].raw[:], t, mh_addr(10, 0, 0, 1)))
  let serv = p.server.poll_outbound_routed()
  assert_eq(serv.length(), 1)
  ignore(
    p.client.handle_packet_from(
      serv[0].raw[:],
      t + 10UL,
      mh_addr(192, 168, 1, 2),
    ),
  )
  let snap = p.client.observability_snapshot()
  assert_eq(snap.path_count, 2)
  assert_eq(snap.paths.length(), 2)
  let p0 = mh_path(p.client, 0)
  let p1 = mh_path(p.client, 1)
  assert_eq(p1.srtt_ms, 10UL)
  assert_eq(p1.rttvar_ms, 5UL)
  assert_eq(snap.ssthresh, p0.ssthresh)
  assert_eq(snap.rto_ms, p0.rto_ms)
  assert_eq(snap.srtt_ms, p0.srtt_ms)
  assert_eq(snap.rttvar_ms, p0.rttvar_ms)
  assert_eq(snap.paths[0].ssthresh, p0.ssthresh)
  assert_eq(snap.paths[0].rto_ms, p0.rto_ms)
  assert_eq(snap.paths[1].srtt_ms, p1.srtt_ms)
  assert_eq(snap.paths[1].rttvar_ms, p1.rttvar_ms)
  assert_eq(snap.paths[1].rto_ms, p1.rto_ms)
}

///|
test "observability: reassembly average latency excludes single-fragment messages" {
  let (cli, srv) = obs_make_pair()
  srv.enable_observability(capacity=64)
  // Single-fragment ordered message (latency 0).
  cli.send(obs_payload(200, 1), @association.SendOptions::reliable(0U), 2000UL)
  let p1 = cli.poll_outbound()
  assert_eq(p1.length(), 1)
  let ev1 = srv.handle_packet(p1[0][:], 2010UL)
  assert_eq(ev1.length(), 1)
  // Three-fragment ordered message delivered at t=2050 (first fragment t=2030).
  cli.send(obs_payload(3000, 2), @association.SendOptions::reliable(0U), 2020UL)
  let p2 = cli.poll_outbound()
  assert_eq(p2.length(), 3)
  ignore(srv.handle_packet(p2[1][:], 2030UL))
  ignore(srv.handle_packet(p2[2][:], 2040UL))
  let ev2 = srv.handle_packet(p2[0][:], 2050UL)
  assert_eq(ev2.length(), 1)
  let snap = srv.observability_snapshot()
  assert_eq(snap.reassembly.completed_messages, 2)
  assert_eq(snap.reassembly.latency_samples, 1)
  assert_eq(snap.reassembly.total_latency_ms, 20UL)
  assert_eq(snap.reassembly.max_latency_ms, 20UL)
  assert_eq(snap.reassembly.avg_latency_ms, 20UL)
}

///|
test "config debug redacts cookie secret" {
  let secret = b"super-secret-cookie-key-32bytes!"
  let cfg = @association.Config::default_server(1U, 2U, 3U, 4U, secret)
  let rendered = @debug.to_string(cfg)
  assert_true(rendered.contains("<redacted:32 bytes>"))
  assert_true(!rendered.contains("super-secret"))
}
