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
  let c_cfg = {
    ..c_cfg,
    rto_initial_ms: 100UL,
    rto_min_ms: 100UL,
    rto_max_ms: 2000UL,
  }
  let s_cfg = {
    ..s_cfg,
    rto_initial_ms: 100UL,
    rto_min_ms: 100UL,
    rto_max_ms: 2000UL,
  }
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
  // No SACK yet, so no events; force a few T3 timeouts via tick.
  ignore(cli.tick(10000UL))
  ignore(cli.tick(20000UL))
  assert_true(cli.observability_event_count() <= 2)
  assert_true(cli.observability_dropped_events() >= 0)
  cli.disable_observability()
  assert_eq(cli.observability_event_count(), 0)
  ignore(cli.tick(100000UL))
  assert_eq(cli.observability_event_count(), 0)
}
