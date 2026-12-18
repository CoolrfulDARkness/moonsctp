///|
priv struct ScheduledPacket {
  deliver_at_ms : UInt64
  to_server : Bool
  raw : Bytes
}

///|
/// Deterministic network chaos simulator supporting configurable packet loss,
/// random reordering via jitter, and packet duplication.
priv struct ChaosLink {
  mut rng : UInt32
  loss_pct : Int32
  dup_pct : Int32
  base_delay_ms : UInt64
  max_jitter_ms : UInt64
  queue : Array[ScheduledPacket]
  mut total_sent : Int32
  mut dropped : Int32
  mut duplicated : Int32
}

///|
fn ChaosLink::new(
  seed : UInt32,
  loss_pct : Int32,
  dup_pct : Int32,
  base_delay_ms : UInt64,
  max_jitter_ms : UInt64,
) -> ChaosLink {
  {
    rng: if seed == 0U {
      0x9E3779B9U
    } else {
      seed
    },
    loss_pct,
    dup_pct,
    base_delay_ms,
    max_jitter_ms,
    queue: [],
    total_sent: 0,
    dropped: 0,
    duplicated: 0,
  }
}

///|
fn ChaosLink::next_u32(self : ChaosLink) -> UInt32 {
  let mut x = self.rng
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.rng = x
  x
}

///|
fn ChaosLink::enqueue(
  self : ChaosLink,
  raw : Bytes,
  to_server : Bool,
  now_ms : UInt64,
) -> Unit {
  self.total_sent = self.total_sent + 1
  let roll = (self.next_u32() % 100U).reinterpret_as_int()
  if roll < self.loss_pct {
    self.dropped = self.dropped + 1
    return
  }
  let jitter = if self.max_jitter_ms == 0UL {
    0UL
  } else {
    self.next_u32().to_uint64() % (self.max_jitter_ms + 1UL)
  }
  self.queue.push({
    deliver_at_ms: now_ms + self.base_delay_ms + jitter,
    to_server,
    raw,
  })
  let dup_roll = (self.next_u32() % 100U).reinterpret_as_int()
  if dup_roll < self.dup_pct {
    self.duplicated = self.duplicated + 1
    let dup_jitter = if self.max_jitter_ms == 0UL {
      5UL
    } else {
      self.next_u32().to_uint64() % (self.max_jitter_ms + 1UL)
    }
    self.queue.push({
      deliver_at_ms: now_ms + self.base_delay_ms + dup_jitter,
      to_server,
      raw,
    })
  }
}

///|
fn ChaosLink::enqueue_all(
  self : ChaosLink,
  pkts : Array[Bytes],
  to_server : Bool,
  now_ms : UInt64,
) -> Unit {
  for i = 0; i < pkts.length(); i = i + 1 {
    self.enqueue(pkts[i], to_server, now_ms)
  }
}

///|
fn ChaosLink::deliver_due(
  self : ChaosLink,
  now_ms : UInt64,
  client : @association.Association,
  server : @association.Association,
  client_msgs : Array[@association.DeliveredMessage],
  server_msgs : Array[@association.DeliveredMessage],
) -> Unit raise @association.AssocError {
  let due : Array[ScheduledPacket] = []
  let later : Array[ScheduledPacket] = []
  for i = 0; i < self.queue.length(); i = i + 1 {
    if self.queue[i].deliver_at_ms <= now_ms {
      due.push(self.queue[i])
    } else {
      later.push(self.queue[i])
    }
  }
  self.queue.clear()
  for i = 0; i < later.length(); i = i + 1 {
    self.queue.push(later[i])
  }
  for i = 0; i < due.length(); i = i + 1 {
    let sp = due[i]
    if sp.to_server {
      let evs = server.handle_packet(sp.raw[:], now_ms)
      for j = 0; j < evs.length(); j = j + 1 {
        match evs[j] {
          @association.Event::Message(m) => server_msgs.push(m)
          _ => ()
        }
      }
      self.enqueue_all(server.poll_outbound(), false, now_ms)
    } else {
      let evs = client.handle_packet(sp.raw[:], now_ms)
      for j = 0; j < evs.length(); j = j + 1 {
        match evs[j] {
          @association.Event::Message(m) => client_msgs.push(m)
          _ => ()
        }
      }
      self.enqueue_all(client.poll_outbound(), true, now_ms)
    }
  }
}

///|
fn make_pattern_payload(tag : Int32, len : Int32) -> Bytes {
  let buf : FixedArray[Byte] = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    buf[i] = ((tag * 31 + i * 17 + 7) & 0xFF).to_byte()
  }
  Bytes::from_array(buf)
}

///|
fn establish_pair(
  client_tsn : UInt32,
  server_tsn : UInt32,
  num_streams : UInt32,
  now_ms : UInt64,
) -> (@association.Association, @association.Association) raise {
  let secret = b"moonsctp-test-secret-key-32bytes!"
  let client_cfg = @association.Config::default_client(
    5000U,
    5001U,
    0x11223344U,
    client_tsn,
    num_outbound_streams=num_streams,
    num_inbound_streams=num_streams,
  )
  let server_cfg = @association.Config::default_server(
    5001U,
    5000U,
    0xAABBCCDDU,
    server_tsn,
    secret,
    num_outbound_streams=num_streams,
    num_inbound_streams=num_streams,
  )
  let client = @association.Association::new_client(client_cfg)
  let init_pkts = client.connect(now_ms)
  assert_eq(init_pkts.length(), 1)
  assert_eq(client.state(), @association.AssocState::CookieWait)

  // Stateless server INIT handling (zero session allocation!)
  let init_ack = @association.Association::process_stateless_init(
    server_cfg,
    init_pkts[0][:],
    now_ms + 5UL,
  )

  let _ = client.handle_packet(init_ack[:], now_ms + 10UL)
  assert_eq(client.state(), @association.AssocState::CookieEchoed)
  let cookie_echo_pkts = client.poll_outbound()
  assert_eq(cookie_echo_pkts.length(), 1)

  // Server allocates session ONLY after receiving COOKIE_ECHO
  let server = @association.Association::new_server(server_cfg)
  let server_evs = server.handle_packet(cookie_echo_pkts[0][:], now_ms + 15UL)
  assert_eq(server_evs, [@association.Event::Connected])
  assert_eq(server.state(), @association.AssocState::Established)
  let cookie_ack_pkts = server.poll_outbound()
  assert_eq(cookie_ack_pkts.length(), 1)

  let client_evs = client.handle_packet(cookie_ack_pkts[0][:], now_ms + 20UL)
  assert_eq(client_evs, [@association.Event::Connected])
  assert_eq(client.state(), @association.AssocState::Established)

  (client, server)
}

///|
test "chaos 1: 4-way stateless cookie handshake, bidirectional messaging, heartbeat, and 3-way shutdown" {
  let (client, server) = establish_pair(1000U, 2000U, 8U, 100UL)

  // Bidirectional messaging (ordered + unordered)
  client.send(
    b"hello-from-client",
    @association.SendOptions::reliable(0U, ppid=42U),
    200UL,
  )
  server.send(
    b"hello-from-server",
    @association.SendOptions::unordered(3U, ppid=99U),
    200UL,
  )
  let c_out = client.poll_outbound()
  let s_out = server.poll_outbound()
  assert_eq(c_out.length(), 1)
  assert_eq(s_out.length(), 1)

  let s_ev = server.handle_packet(c_out[0][:], 210UL)
  assert_eq(s_ev, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 42U,
      unordered: false,
      payload: b"hello-from-client",
    }),
  ])
  let c_ev = client.handle_packet(s_out[0][:], 210UL)
  assert_eq(c_ev, [
    @association.Event::Message({
      stream_id: 3U,
      ppid: 99U,
      unordered: true,
      payload: b"hello-from-server",
    }),
  ])

  // Deliver SACKs so both send queues drain
  let s_sacks = server.poll_outbound()
  let c_sacks = client.poll_outbound()
  for i = 0; i < s_sacks.length(); i = i + 1 {
    let _ = client.handle_packet(s_sacks[i][:], 220UL)
  }
  for i = 0; i < c_sacks.length(); i = i + 1 {
    let _ = server.handle_packet(c_sacks[i][:], 220UL)
  }

  // Heartbeat roundtrip
  client.send_heartbeat(b"hb-nonce-77", 230UL)
  let hb_pkts = client.poll_outbound()
  assert_eq(hb_pkts.length(), 1)
  let _ = server.handle_packet(hb_pkts[0][:], 240UL)
  let hb_ack_pkts = server.poll_outbound()
  assert_eq(hb_ack_pkts.length(), 1)
  let hb_ev = client.handle_packet(hb_ack_pkts[0][:], 250UL)
  assert_eq(hb_ev, [@association.Event::HeartbeatAcked(b"hb-nonce-77")])

  // Graceful 3-way shutdown: SHUTDOWN -> SHUTDOWN_ACK -> SHUTDOWN_COMPLETE
  client.shutdown(300UL)
  assert_eq(client.state(), @association.AssocState::ShutdownSent)
  let sd_pkts = client.poll_outbound()
  assert_eq(sd_pkts.length(), 1)

  let s_sd_ev = server.handle_packet(sd_pkts[0][:], 310UL)
  assert_eq(s_sd_ev, [@association.Event::PeerShutdown])
  assert_eq(server.state(), @association.AssocState::ShutdownAckSent)
  let sd_ack_pkts = server.poll_outbound()
  assert_eq(sd_ack_pkts.length(), 1)

  let c_sd_ev = client.handle_packet(sd_ack_pkts[0][:], 320UL)
  assert_eq(c_sd_ev, [@association.Event::Closed])
  assert_eq(client.state(), @association.AssocState::Closed)
  let sd_comp_pkts = client.poll_outbound()
  assert_eq(sd_comp_pkts.length(), 1)

  let s_comp_ev = server.handle_packet(sd_comp_pkts[0][:], 330UL)
  assert_eq(s_comp_ev, [@association.Event::Closed])
  assert_eq(server.state(), @association.AssocState::Closed)
}

///|
test "chaos 2: HOL-blocking elimination proof across independent streams" {
  let (client, server) = establish_pair(5000U, 6000U, 4U, 0UL)

  // Send Stream 0 message and deliberately DROP its packet!
  client.send(
    b"stream0-lost-msg",
    @association.SendOptions::reliable(0U, ppid=10U),
    100UL,
  )
  let dropped_s0 = client.poll_outbound()
  assert_eq(dropped_s0.length(), 1)

  // Send 3 messages on Stream 1 and deliver all 3 immediately
  client.send(
    b"stream1-msg-1",
    @association.SendOptions::reliable(1U, ppid=11U),
    110UL,
  )
  client.send(
    b"stream1-msg-2",
    @association.SendOptions::reliable(1U, ppid=11U),
    115UL,
  )
  client.send(
    b"stream1-msg-3",
    @association.SendOptions::reliable(1U, ppid=11U),
    120UL,
  )
  let s1_pkts = client.poll_outbound()
  assert_eq(s1_pkts.length(), 3)

  let delivered_now : Array[@association.DeliveredMessage] = []
  for i = 0; i < s1_pkts.length(); i = i + 1 {
    let evs = server.handle_packet(s1_pkts[i][:], 130UL + i.to_uint64())
    for j = 0; j < evs.length(); j = j + 1 {
      match evs[j] {
        @association.Event::Message(m) => delivered_now.push(m)
        _ => ()
      }
    }
  }

  // Proof of zero cross-stream HOL blocking: all 3 Stream 1 messages delivered
  // IMMEDIATELY even though Stream 0's earlier TSN is still missing!
  assert_eq(delivered_now.length(), 3)
  assert_eq(delivered_now[0].stream_id, 1U)
  assert_eq(delivered_now[0].payload, b"stream1-msg-1")
  assert_eq(delivered_now[1].payload, b"stream1-msg-2")
  assert_eq(delivered_now[2].payload, b"stream1-msg-3")

  // Feed Server's 3 gap SACKs back to Client -> triggers RFC 9260 3-missing-report
  // fast retransmit of Stream 0's dropped packet!
  let sacks = server.poll_outbound()
  assert_eq(sacks.length(), 3)
  for i = 0; i < sacks.length(); i = i + 1 {
    let _ = client.handle_packet(sacks[i][:], 150UL + i.to_uint64())
  }
  let rtx_pkts = client.poll_outbound()
  assert_true(rtx_pkts.length() >= 1)
  assert_true(client.stats().retransmissions >= 1)

  // Deliver retransmitted Stream 0 packet -> Stream 0 now completes cleanly!
  let s0_delivered : Array[@association.DeliveredMessage] = []
  for i = 0; i < rtx_pkts.length(); i = i + 1 {
    let evs = server.handle_packet(rtx_pkts[i][:], 170UL + i.to_uint64())
    for j = 0; j < evs.length(); j = j + 1 {
      match evs[j] {
        @association.Event::Message(m) => s0_delivered.push(m)
        _ => ()
      }
    }
  }
  assert_eq(s0_delivered.length(), 1)
  assert_eq(s0_delivered[0].stream_id, 0U)
  assert_eq(s0_delivered[0].payload, b"stream0-lost-msg")
}

///|
test "chaos 3: 15% loss + random reordering + duplication across 4 streams and 30 multi-fragment messages" {
  let (client, server) = establish_pair(10000U, 20000U, 4U, 0UL)
  let link = ChaosLink::new(0xC0FFEE42U, 15, 12, 10UL, 60UL)

  let expected_per_stream : Array[Array[Bytes]] = [[], [], [], []]
  let total_messages = 30
  let mut now_ms = 100UL

  // Enqueue 30 messages across 4 streams, including large >3KB multi-fragment messages
  for i = 0; i < total_messages; i = i + 1 {
    let sid = i % 4
    let len = if i % 3 == 0 { 3600 + i * 37 } else { 400 + i * 53 }
    let payload = make_pattern_payload(i + 1, len)
    expected_per_stream[sid].push(payload)
    client.send(
      payload,
      @association.SendOptions::reliable(
        sid.reinterpret_as_uint(),
        ppid=i.reinterpret_as_uint(),
      ),
      now_ms,
    )
    link.enqueue_all(client.poll_outbound(), true, now_ms)
  }

  let client_msgs : Array[@association.DeliveredMessage] = []
  let server_msgs : Array[@association.DeliveredMessage] = []

  // Drive simulation up to 120 seconds in 25ms ticks
  let mut steps = 0
  while server_msgs.length() < total_messages && steps < 4800 {
    now_ms = now_ms + 25UL
    steps = steps + 1
    link.deliver_due(now_ms, client, server, client_msgs, server_msgs)
    let _ = client.tick(now_ms)
    link.enqueue_all(client.poll_outbound(), true, now_ms)
    let _ = server.tick(now_ms)
    link.enqueue_all(server.poll_outbound(), false, now_ms)
  }

  // Verify chaos actually exercised drops, duplications, and retransmissions
  assert_true(link.dropped > 0)
  assert_true(link.duplicated > 0)
  assert_true(client.stats().retransmissions > 0)

  // Verify 100% lossless byte-exact ordered delivery on every single stream
  assert_eq(server_msgs.length(), total_messages)
  let got_per_stream : Array[Array[Bytes]] = [[], [], [], []]
  for i = 0; i < server_msgs.length(); i = i + 1 {
    let m = server_msgs[i]
    got_per_stream[m.stream_id.reinterpret_as_int()].push(m.payload)
  }
  for sid = 0; sid < 4; sid = sid + 1 {
    assert_eq(got_per_stream[sid].length(), expected_per_stream[sid].length())
    for k = 0; k < expected_per_stream[sid].length(); k = k + 1 {
      assert_eq(got_per_stream[sid][k], expected_per_stream[sid][k])
    }
  }
}

///|
test "chaos 4: RFC 3758 PR-SCTP MaxRetransmits(1) and TimedMs skipping with FORWARD_TSN" {
  let (client, server) = establish_pair(30000U, 40000U, 4U, 0UL)

  // Part A: MaxRetransmits(1) on Stream 0
  // Transmission #1 (initial) -> deliberately DROPPED
  client.send(
    b"ephemeral-video-frame",
    {
      stream_id: 0U,
      ppid: 1U,
      unordered: false,
      reliability: @association.ReliabilityPolicy::MaxRetransmits(1),
    },
    100UL,
  )
  let tx1 = client.poll_outbound()
  assert_eq(tx1.length(), 1)

  // Follow-up reliable message on the SAME Stream 0 -> delivered to server
  client.send(
    b"reliable-keyframe",
    @association.SendOptions::reliable(0U, ppid=2U),
    120UL,
  )
  let reliable_pkt = client.poll_outbound()
  assert_eq(reliable_pkt.length(), 1)
  let ev_before_skip = server.handle_packet(reliable_pkt[0][:], 130UL)
  // Blocked behind the dropped SSN 0 on Stream 0!
  assert_eq(ev_before_skip.length(), 0)
  let sack1 = server.poll_outbound()
  for i = 0; i < sack1.length(); i = i + 1 {
    let _ = client.handle_packet(sack1[i][:], 140UL)
  }

  // First T3-rtx timeout -> retransmit #1 (transmission #2) -> deliberately DROPPED
  let _ = client.tick(1200UL)
  let tx2 = client.poll_outbound()
  assert_eq(tx2.length(), 1)
  assert_eq(client.stats().forward_tsn_sent, 0)

  // Second T3-rtx timeout -> MaxRetransmits(1) exhausted -> abandon & emit FORWARD_TSN!
  let _ = client.tick(3500UL)
  let ftsn_pkts = client.poll_outbound()
  assert_true(ftsn_pkts.length() >= 1)
  assert_true(client.stats().forward_tsn_sent >= 1)

  // Deliver FORWARD_TSN to server -> immediately unblocks and delivers "reliable-keyframe"!
  let unblocked : Array[@association.DeliveredMessage] = []
  for i = 0; i < ftsn_pkts.length(); i = i + 1 {
    let evs = server.handle_packet(ftsn_pkts[i][:], 3520UL)
    for j = 0; j < evs.length(); j = j + 1 {
      match evs[j] {
        @association.Event::Message(m) => unblocked.push(m)
        _ => ()
      }
    }
  }
  assert_eq(unblocked.length(), 1)
  assert_eq(unblocked[0].stream_id, 0U)
  assert_eq(unblocked[0].payload, b"reliable-keyframe")

  // Drain server SACK back to client
  let sack_after = server.poll_outbound()
  for i = 0; i < sack_after.length(); i = i + 1 {
    let _ = client.handle_packet(sack_after[i][:], 3540UL)
  }

  // Part B: TimedMs(150UL) on Stream 1
  client.send(
    b"timed-out-telemetry",
    {
      stream_id: 1U,
      ppid: 3U,
      unordered: false,
      reliability: @association.ReliabilityPolicy::TimedMs(150UL),
    },
    4000UL,
  )
  let _dropped_timed = client.poll_outbound()
  client.send(
    b"fresh-telemetry",
    @association.SendOptions::reliable(1U, ppid=4U),
    4010UL,
  )
  let fresh_pkt = client.poll_outbound()
  let ev_blocked_s1 = server.handle_packet(fresh_pkt[0][:], 4020UL)
  assert_eq(ev_blocked_s1.length(), 0)
  let s1_sacks = server.poll_outbound()
  for i = 0; i < s1_sacks.length(); i = i + 1 {
    let _ = client.handle_packet(s1_sacks[i][:], 4030UL)
  }

  // Advance clock past 150ms TTL -> client expires msg and emits FORWARD_TSN!
  let prev_ftsn = client.stats().forward_tsn_sent
  let _ = client.tick(4200UL)
  assert_true(client.stats().forward_tsn_sent > prev_ftsn)
  let timed_ftsn_pkts = client.poll_outbound()
  let unblocked_s1 : Array[@association.DeliveredMessage] = []
  for i = 0; i < timed_ftsn_pkts.length(); i = i + 1 {
    let evs = server.handle_packet(timed_ftsn_pkts[i][:], 4220UL)
    for j = 0; j < evs.length(); j = j + 1 {
      match evs[j] {
        @association.Event::Message(m) => unblocked_s1.push(m)
        _ => ()
      }
    }
  }
  assert_eq(unblocked_s1.length(), 1)
  assert_eq(unblocked_s1[0].stream_id, 1U)
  assert_eq(unblocked_s1[0].payload, b"fresh-telemetry")
}

///|
test "chaos 5: RFC 1982 32-bit TSN wraparound across 0xFFFFFFFF -> 0x00000000 with packet loss" {
  let (client, server) = establish_pair(0xFFFFFFFCU, 0xFFFFFFFEU, 4U, 0UL)
  let link = ChaosLink::new(0xDEADBEEFU, 20, 10, 10UL, 40UL)

  let expected : Array[Bytes] = []
  let total = 12
  let mut now_ms = 100UL
  for i = 0; i < total; i = i + 1 {
    let payload = make_pattern_payload(100 + i, 180 + i * 25)
    expected.push(payload)
    client.send(
      payload,
      @association.SendOptions::reliable(0U, ppid=i.reinterpret_as_uint()),
      now_ms,
    )
    link.enqueue_all(client.poll_outbound(), true, now_ms)
  }

  let client_msgs : Array[@association.DeliveredMessage] = []
  let server_msgs : Array[@association.DeliveredMessage] = []
  let mut steps = 0
  while server_msgs.length() < total && steps < 3000 {
    now_ms = now_ms + 25UL
    steps = steps + 1
    link.deliver_due(now_ms, client, server, client_msgs, server_msgs)
    let _ = client.tick(now_ms)
    link.enqueue_all(client.poll_outbound(), true, now_ms)
    let _ = server.tick(now_ms)
    link.enqueue_all(server.poll_outbound(), false, now_ms)
  }

  assert_true(link.dropped > 0)
  assert_true(client.stats().retransmissions > 0)
  assert_eq(server_msgs.length(), total)
  for i = 0; i < total; i = i + 1 {
    assert_eq(server_msgs[i].payload, expected[i])
  }
}

///|
test "chaos 6: COOKIE_ACK loss -> T1-cookie COOKIE_ECHO retransmit -> server re-answers per RFC 9260 Section 5.2.4 -> handshake completes with DATA" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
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
    0xAABBCCDDU,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    5UL,
  )
  let _ = client.handle_packet(init_ack[:], 10UL)
  assert_eq(client.state(), @association.AssocState::CookieEchoed)
  let cookie_echo = client.poll_outbound()
  assert_eq(cookie_echo.length(), 1)

  let server = @association.Association::new_server(s_cfg)
  let server_evs = server.handle_packet(cookie_echo[0][:], 15UL)
  assert_eq(server_evs, [@association.Event::Connected])
  assert_eq(server.state(), @association.AssocState::Established)
  // The server's first COOKIE_ACK is lost by the network (never delivered)
  let lost_ack = server.poll_outbound()
  assert_eq(lost_ack.length(), 1)

  // Client T1-cookie timer fires and retransmits the byte-identical COOKIE_ECHO
  let _ = client.tick(1010UL)
  let ce_retrans = client.poll_outbound()
  assert_eq(ce_retrans.length(), 1)
  assert_eq(ce_retrans[0], cookie_echo[0])
  assert_eq(client.stats().retransmissions, 1)

  // Server in Established re-answers COOKIE_ACK per RFC 9260 Section 5.2.4
  // (case E / Table 12 Action D): state kept, no duplicate Connected event,
  // no TSN/queue/congestion reset.
  let retx_evs = server.handle_packet(ce_retrans[0][:], 1015UL)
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
  assert_eq(ack_pkt.verification_tag, c_cfg.local_vtag)

  // Client completes the handshake with the re-answered COOKIE_ACK
  let client_evs = client.handle_packet(ack_again[0][:], 1020UL)
  assert_eq(client_evs, [@association.Event::Connected])
  assert_eq(client.state(), @association.AssocState::Established)

  // Bidirectional DATA flows on the recovered association
  client.send(
    b"after-loss-hello",
    @association.SendOptions::reliable(0U, ppid=7U),
    1030UL,
  )
  let c_out = client.poll_outbound()
  assert_eq(c_out.length(), 1)
  let s_evs = server.handle_packet(c_out[0][:], 1040UL)
  assert_eq(s_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 7U,
      unordered: false,
      payload: b"after-loss-hello",
    }),
  ])
  let s_sack = server.poll_outbound()
  for i = 0; i < s_sack.length(); i = i + 1 {
    let _ = client.handle_packet(s_sack[i][:], 1050UL)
  }
  server.send(
    b"after-loss-reply",
    @association.SendOptions::reliable(1U, ppid=8U),
    1060UL,
  )
  let s_out = server.poll_outbound()
  assert_eq(s_out.length(), 1)
  let c_evs = client.handle_packet(s_out[0][:], 1070UL)
  assert_eq(c_evs, [
    @association.Event::Message({
      stream_id: 1U,
      ppid: 8U,
      unordered: false,
      payload: b"after-loss-reply",
    }),
  ])
}

///|
test "chaos 7: expired-but-tag-matching COOKIE_ECHO retransmission accepted per RFC 9260 Section 5.2.4 case E" {
  // Same parameters as establish_pair(1000U, 2000U, 4U, 0UL)
  let secret = b"moonsctp-test-secret-key-32bytes!"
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
    0xAABBCCDDU,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let (client, server) = establish_pair(1000U, 2000U, 4U, 0UL)
  // Recreate the association's own state cookie with a timestamp far beyond
  // the 60s cookie lifetime: per Section 5.2.4 step 3 a State Cookie whose
  // Verification Tags match the current association stays valid even if the
  // lifespan is exceeded (client retransmitting after extreme T1-cookie
  // backoff).
  let stale_payload : @cookie.CookiePayload = {
    local_vtag: s_cfg.local_vtag,
    peer_vtag: c_cfg.local_vtag,
    local_tsn: s_cfg.initial_tsn,
    peer_tsn: c_cfg.initial_tsn,
    out_streams: 4U,
    in_streams: 4U,
    peer_arwnd: 65536U,
    created_ms: 0UL,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0U,
    peer_tie_tag: 0U,
  }
  let stale_cookie = @cookie.seal_cookie(s_cfg.cookie_secret, stale_payload)
  let stale_echo = encode_raw({
    src_port: c_cfg.local_port,
    dst_port: s_cfg.local_port,
    verification_tag: s_cfg.local_vtag,
    chunks: [@packet.Chunk::CookieEcho(stale_cookie)],
  })
  let now = 100UL + s_cfg.cookie_lifetime_ms + 5000UL
  let evs = server.handle_packet(stale_echo[:], now)
  assert_eq(evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let ca = server.poll_outbound()
  assert_eq(ca.length(), 1)
  let ack_pkt = @packet.decode_packet(ca[0][:]) catch {
    _ => abort("decode COOKIE_ACK failed")
  }
  match ack_pkt.chunks[0] {
    @packet.Chunk::CookieAck => ()
    _ => abort("expected COOKIE_ACK chunk")
  }
  // Session fully intact: DATA still flows afterwards
  client.send(
    b"post-stale-retx",
    @association.SendOptions::reliable(0U),
    now + 10UL,
  )
  let c_out = client.poll_outbound()
  assert_eq(c_out.length(), 1)
  let s_evs = server.handle_packet(c_out[0][:], now + 20UL)
  assert_eq(s_evs.length(), 1)
}

///|
test "chaos 8: COOKIE_ECHO retransmission during ShutdownPending keeps state; late duplicate COOKIE_ACK silently discarded per RFC 9260 Section 5.2.5" {
  // Same parameters as establish_pair(1000U, 2000U, 4U, 0UL)
  let secret = b"moonsctp-test-secret-key-32bytes!"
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
    0xAABBCCDDU,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let (client, server) = establish_pair(1000U, 2000U, 4U, 0UL)
  // Unacknowledged outstanding data parks the server in ShutdownPending
  server.send(b"drain-me", @association.SendOptions::reliable(0U), 100UL)
  let data_pkt = server.poll_outbound()
  assert_eq(data_pkt.length(), 1)
  server.shutdown(110UL)
  assert_eq(server.state(), @association.AssocState::ShutdownPending)

  // A stale/duplicated COOKIE_ECHO of the same association arrives
  let again_payload : @cookie.CookiePayload = {
    local_vtag: s_cfg.local_vtag,
    peer_vtag: c_cfg.local_vtag,
    local_tsn: s_cfg.initial_tsn,
    peer_tsn: c_cfg.initial_tsn,
    out_streams: 4U,
    in_streams: 4U,
    peer_arwnd: 65536U,
    created_ms: 50UL,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0U,
    peer_tie_tag: 0U,
  }
  let again_cookie = @cookie.seal_cookie(s_cfg.cookie_secret, again_payload)
  let again_echo = encode_raw({
    src_port: c_cfg.local_port,
    dst_port: s_cfg.local_port,
    verification_tag: s_cfg.local_vtag,
    chunks: [@packet.Chunk::CookieEcho(again_cookie)],
  })
  let retx_evs = server.handle_packet(again_echo[:], 120UL)
  assert_eq(retx_evs.length(), 0)
  // Shutdown state is preserved (RFC 9260 Section 5.2.4 Action D keeps the TCB)
  assert_eq(server.state(), @association.AssocState::ShutdownPending)
  let ca = server.poll_outbound()
  assert_eq(ca.length(), 1)

  // The already-Established client receives the late duplicate COOKIE_ACK:
  // silently discarded per RFC 9260 Section 5.2.5 (no violation, no events)
  let late_evs = client.handle_packet(ca[0][:], 130UL)
  assert_eq(late_evs.length(), 0)
  assert_eq(client.state(), @association.AssocState::Established)

  // The shutdown then completes normally once the outstanding data drains
  let data_evs = client.handle_packet(data_pkt[0][:], 140UL)
  assert_eq(data_evs.length(), 1)
  let sack = client.poll_outbound()
  for i = 0; i < sack.length(); i = i + 1 {
    let _ = server.handle_packet(sack[i][:], 150UL)
  }
  assert_eq(server.state(), @association.AssocState::ShutdownSent)
  let sd_pkts = server.poll_outbound()
  assert_eq(sd_pkts.length(), 1)
  let c_sd_evs = client.handle_packet(sd_pkts[0][:], 160UL)
  assert_eq(c_sd_evs, [@association.Event::PeerShutdown])
  assert_eq(client.state(), @association.AssocState::ShutdownAckSent)
  let sda_pkts = client.poll_outbound()
  assert_eq(sda_pkts.length(), 1)
  let s_sda_evs = server.handle_packet(sda_pkts[0][:], 170UL)
  assert_eq(s_sda_evs, [@association.Event::Closed])
  assert_eq(server.state(), @association.AssocState::Closed)
  let comp_pkts = server.poll_outbound()
  assert_eq(comp_pkts.length(), 1)
  let c_comp_evs = client.handle_packet(comp_pkts[0][:], 180UL)
  assert_eq(c_comp_evs, [@association.Event::Closed])
  assert_eq(client.state(), @association.AssocState::Closed)
}

///|
/// chaos 9 (RFC 9260 §5.2.4.1 / Table 12 Action A): endpoint A crashes and
/// restarts with a NEW Verification Tag and Initial TSN while Z still holds
/// the old TCB. Z answers the fresh INIT per §5.2.2 (new Initiate Tag +
/// Tie-Tags) and classifies the echoed cookie as Action A: RESTART event,
/// TCB rebuilt from the cookie, §7.2.1 initial congestion state, old
/// incarnation's packets silently dropped, and the new incarnation exchanges
/// data exactly once in both directions.
test "chaos 9: peer crash + fresh incarnation restarts the association with Event::Restart" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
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
    0xAABBCCDDU,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  // Original incarnation handshake.
  let client1 = @association.Association::new_client(c_cfg)
  let init1 = client1.connect(0UL)
  let ia1 = @association.Association::process_stateless_init(
    s_cfg,
    init1[0][:],
    5UL,
  )
  let _ = client1.handle_packet(ia1[:], 10UL)
  let ce1 = client1.poll_outbound()
  let server = @association.Association::new_server(s_cfg)
  let _ = server.handle_packet(ce1[0][:], 15UL)
  let ca1 = server.poll_outbound()
  let _ = client1.handle_packet(ca1[0][:], 20UL)
  // Grow the server's congestion state beyond the §7.2.1 initial values
  // (initial cwnd = 4380 for MTU 1200; a full-MTU SACK grows it by 1200).
  server.send(
    Bytes::make(1200, b'\x51'),
    @association.SendOptions::reliable(0U),
    30UL,
  )
  let pre = server.poll_outbound()
  let _ = client1.handle_packet(pre[0][:], 40UL)
  let _ = server.handle_packet(client1.poll_outbound()[0][:], 50UL)
  assert_eq(server.stats().cwnd, 5580)

  // A crashes and returns with a NEW tag (0x44556677) and NEW Initial TSN.
  let c2_cfg : @association.Config = {
    ..c_cfg,
    local_vtag: 0x44556677U,
    initial_tsn: 5000U,
  }
  let client2 = @association.Association::new_client(c2_cfg)
  let init2 = client2.connect(200UL)
  // §5.2.2: the TCB-holding server answers with a NEW Initiate Tag and
  // Tie-Tag-bearing cookie, TCB unchanged.
  let init_evs = server.handle_packet(init2[0][:], 210UL)
  assert_eq(init_evs.length(), 0)
  assert_eq(server.state(), @association.AssocState::Established)
  let ia2_pkts = server.poll_outbound()
  assert_eq(ia2_pkts.length(), 1)
  let ia2 = @packet.decode_packet(ia2_pkts[0][:]) catch {
    _ => abort("decode §5.2.2 INIT_ACK failed")
  }
  match ia2.chunks[0] {
    @packet.Chunk::InitAck(ack) => {
      assert_true(ack.initiate_tag != s_cfg.local_vtag)
      assert_true(ack.initiate_tag != 0U)
    }
    _ => abort("expected INIT_ACK")
  }
  let _ = client2.handle_packet(ia2_pkts[0][:], 220UL)
  assert_eq(client2.state(), @association.AssocState::CookieEchoed)
  let ce2 = client2.poll_outbound()
  assert_eq(ce2.length(), 1)
  // Table 12 Action A (X/X + matching Tie-Tags): RESTART.
  let restart_evs = server.handle_packet(ce2[0][:], 230UL)
  assert_eq(restart_evs, [@association.Event::Restart])
  assert_eq(server.state(), @association.AssocState::Established)
  // §7.2.1 initial congestion window restored after the restart (4380 for
  // MTU 1200; ssthresh and flightsize are rebuilt through the same
  // SendQueue::new initialization).
  assert_eq(server.stats().cwnd, 4380)
  let ca2 = server.poll_outbound()
  assert_eq(ca2.length(), 1)
  let ca2_pkt = @packet.decode_packet(ca2[0][:]) catch {
    _ => abort("decode restart COOKIE_ACK failed")
  }
  match ca2_pkt.chunks[0] {
    @packet.Chunk::CookieAck => ()
    _ => abort("expected COOKIE_ACK")
  }
  assert_eq(ca2_pkt.verification_tag, 0x44556677U)
  let c2_evs = client2.handle_packet(ca2[0][:], 240UL)
  assert_eq(c2_evs, [@association.Event::Connected])
  assert_eq(client2.state(), @association.AssocState::Established)

  // The old incarnation's in-flight DATA (VTag = the retired local tag) is
  // silently discarded after the tag changed.
  let ghost = encode_raw({
    src_port: c_cfg.local_port,
    dst_port: s_cfg.local_port,
    verification_tag: s_cfg.local_vtag,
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
        payload: b"old-incarnation-ghost",
      }),
    ],
  })
  let ghost_evs = server.handle_packet(ghost[:], 250UL)
  assert_eq(ghost_evs.length(), 0)
  assert_eq(server.poll_outbound().length(), 0)

  // New incarnation: bidirectional delivery, exactly once per direction.
  client2.send(
    b"new-epoch-hello",
    @association.SendOptions::reliable(0U),
    260UL,
  )
  let hello = client2.poll_outbound()
  assert_eq(hello.length(), 1)
  let hello_evs = server.handle_packet(hello[0][:], 270UL)
  assert_eq(hello_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"new-epoch-hello",
    }),
  ])
  let _ = server.poll_outbound()
  server.send(b"new-epoch-reply", @association.SendOptions::reliable(0U), 280UL)
  let reply = server.poll_outbound()
  assert_eq(reply.length(), 1)
  let reply_evs = client2.handle_packet(reply[0][:], 290UL)
  assert_eq(reply_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"new-epoch-reply",
    }),
  ])
  assert_eq(server.stats().messages_delivered, 1)
  assert_eq(client2.stats().messages_delivered, 1)
}

///|
/// chaos 10 (RFC 9260 §5.2.1 Item B): two endpoints connect to each other at
/// the same time. Each endpoint answers the peer's INIT with an INIT ACK
/// built from its ORIGINAL parameters (state and T1 untouched); the cross
/// exchanges then converge into a SINGLE association with both endpoints
/// Established and messages delivered exactly once.
test "chaos 10: simultaneous connect (Item B collision) converges into one association" {
  let a_cfg = @association.Config::default_client(
    6000U,
    6001U,
    0xAAAA0001U,
    3000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let z_cfg = @association.Config::default_client(
    6001U,
    6000U,
    0xBBBB0002U,
    4000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let a = @association.Association::new_client(a_cfg)
  let z = @association.Association::new_client(z_cfg)
  let a_init = a.connect(0UL)
  let z_init = z.connect(0UL)
  assert_eq(a.state(), @association.AssocState::CookieWait)
  assert_eq(z.state(), @association.AssocState::CookieWait)

  // Cross-deliver the INITs: Item B answers with original parameters.
  let z_evs_init = z.handle_packet(a_init[0][:], 10UL)
  assert_eq(z_evs_init.length(), 0)
  assert_eq(z.state(), @association.AssocState::CookieWait)
  let z_ia = z.poll_outbound()
  assert_eq(z_ia.length(), 1)
  let a_evs_init = a.handle_packet(z_init[0][:], 20UL)
  assert_eq(a_evs_init.length(), 0)
  assert_eq(a.state(), @association.AssocState::CookieWait)
  let a_ia = a.poll_outbound()
  assert_eq(a_ia.length(), 1)
  // The Item B INIT ACK carries the endpoint's ORIGINAL Initiate Tag.
  let z_ia_pkt = @packet.decode_packet(z_ia[0][:]) catch {
    _ => abort("decode z INIT_ACK failed")
  }
  match z_ia_pkt.chunks[0] {
    @packet.Chunk::InitAck(ack) => assert_eq(ack.initiate_tag, z_cfg.local_vtag)
    _ => abort("expected INIT_ACK")
  }

  // Each endpoint processes the peer's INIT ACK (its own handshake answer).
  let _ = a.handle_packet(z_ia[0][:], 30UL)
  assert_eq(a.state(), @association.AssocState::CookieEchoed)
  let a_ce = a.poll_outbound()
  assert_eq(a_ce.length(), 1)
  let _ = z.handle_packet(a_ia[0][:], 40UL)
  assert_eq(z.state(), @association.AssocState::CookieEchoed)
  let z_ce = z.poll_outbound()
  assert_eq(z_ce.length(), 1)

  // Cross-deliver the COOKIE ECHOs: Table 12 (M/M) -> Action D -> Established.
  let a_evs = a.handle_packet(z_ce[0][:], 50UL)
  assert_eq(a_evs, [@association.Event::Connected])
  assert_eq(a.state(), @association.AssocState::Established)
  let a_acks = a.poll_outbound()
  assert_eq(a_acks.length(), 1)
  let z_evs = z.handle_packet(a_ce[0][:], 60UL)
  assert_eq(z_evs, [@association.Event::Connected])
  assert_eq(z.state(), @association.AssocState::Established)
  let z_acks = z.poll_outbound()
  assert_eq(z_acks.length(), 1)
  // Drain the Action D COOKIE ACKs both endpoints emitted.
  let _ = z.handle_packet(a_acks[0][:], 65UL)
  let _ = a.handle_packet(z_acks[0][:], 66UL)
  let _ = a.poll_outbound()
  let _ = z.poll_outbound()

  // Single association: messages flow in both directions, exactly once.
  a.send(b"a-to-z-once", @association.SendOptions::reliable(0U), 70UL)
  let a_data = a.poll_outbound()
  assert_eq(a_data.length(), 1)
  let a_data_evs = z.handle_packet(a_data[0][:], 80UL)
  assert_eq(a_data_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"a-to-z-once",
    }),
  ])
  let z_ack = z.poll_outbound()
  assert_eq(z_ack.length(), 1)
  let _ = a.handle_packet(z_ack[0][:], 85UL)
  let _ = a.poll_outbound()
  z.send(b"z-to-a-once", @association.SendOptions::reliable(0U), 90UL)
  let z_data = z.poll_outbound()
  assert_eq(z_data.length(), 1)
  let z_data_evs = a.handle_packet(z_data[0][:], 100UL)
  assert_eq(z_data_evs, [
    @association.Event::Message({
      stream_id: 0U,
      ppid: 0U,
      unordered: false,
      payload: b"z-to-a-once",
    }),
  ])
  assert_eq(z.stats().messages_delivered, 1)
  assert_eq(a.stats().messages_delivered, 1)
}

///|
/// chaos 11 (RFC 9260 §5.1.4 / §16 Max.Init.Retransmits): eight consecutive
/// T1-init timeouts with no peer response terminate the handshake attempt
/// with an Aborted event and CLOSED state.
test "chaos 11: eight consecutive T1-init timeouts terminate the association" {
  let c_cfg : @association.Config = {
    ..@association.Config::default_client(5000U, 5001U, 0x11223344U, 1000U),
    rto_initial_ms: 10UL,
    rto_min_ms: 10UL,
    rto_max_ms: 1280UL,
  }
  let client = @association.Association::new_client(c_cfg)
  let _ = client.connect(0UL)
  assert_eq(client.state(), @association.AssocState::CookieWait)
  // Timeouts 1..7 retransmit the INIT with exponential backoff.
  let deadlines : Array[UInt64] = [
    10UL, 30UL, 70UL, 150UL, 310UL, 630UL, 1270UL,
  ]
  for i = 0; i < deadlines.length(); i = i + 1 {
    let evs = client.tick(deadlines[i])
    assert_eq(evs.length(), 0)
    assert_eq(client.poll_outbound().length(), 1)
  }
  assert_eq(client.stats().retransmissions, 7)
  // The 8th timeout reaches Max.Init.Retransmits -> automatic termination.
  let final_evs = client.tick(2550UL)
  assert_eq(final_evs.length(), 1)
  match final_evs[0] {
    @association.Event::Aborted(reason) =>
      assert_true(reason.contains("Max.Init.Retransmits"))
    _ => abort("expected Aborted event")
  }
  assert_eq(client.state(), @association.AssocState::Closed)
  assert_eq(client.poll_outbound().length(), 0)
}

///|
/// chaos 12 (RFC 9260 §9.2 / §16 Association.Max.Retrans): ten consecutive
/// T3-rtx timeouts close the association; a single SACK in between clears
/// the counter and prevents the shutdown.
test "chaos 12: ten consecutive T3 timeouts close; one SACK resets the counter" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
  let base_c_cfg = @association.Config::default_client(
    5000U,
    5001U,
    0x11223344U,
    3000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let s_cfg = @association.Config::default_server(
    5001U,
    5000U,
    0xAABBCCDDU,
    4000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  // Scenario A: 10 consecutive T3 timeouts -> association closes.
  let c_cfg_a : @association.Config = {
    ..base_c_cfg,
    rto_initial_ms: 20UL,
    rto_min_ms: 20UL,
    rto_max_ms: 10240UL,
  }
  let (client_a, _, _, _) = handshake_with(c_cfg_a, s_cfg)
  client_a.send(b"blackhole", @association.SendOptions::reliable(0U), 100UL)
  let _ = client_a.poll_outbound()
  let t3_deadlines : Array[UInt64] = [
    120UL, 160UL, 240UL, 400UL, 720UL, 1360UL, 2640UL, 5200UL, 10320UL,
  ]
  for i = 0; i < t3_deadlines.length(); i = i + 1 {
    let evs = client_a.tick(t3_deadlines[i])
    assert_eq(evs.length(), 0)
    assert_eq(client_a.state(), @association.AssocState::Established)
    let _ = client_a.poll_outbound()
  }
  let close_evs = client_a.tick(20560UL)
  assert_eq(close_evs.length(), 1)
  match close_evs[0] {
    @association.Event::Aborted(reason) =>
      assert_true(reason.contains("Association.Max.Retrans"))
    _ => abort("expected Aborted event")
  }
  assert_eq(client_a.state(), @association.AssocState::Closed)

  // Scenario B: one SACK after five timeouts clears the counter.
  let c_cfg_b : @association.Config = {
    ..base_c_cfg,
    rto_initial_ms: 20UL,
    rto_min_ms: 20UL,
    rto_max_ms: 10240UL,
  }
  let (client_b, server_b, c_cfg_b, s_cfg_b) = handshake_with(c_cfg_b, s_cfg)
  // Acknowledge the first message at the same clock tick as the send so the
  // RTT sample is zero and RTO stays at RTO.Initial (20ms) — the T3 deadline
  // arithmetic below then stays exactly on the listed ticks.
  client_b.send(b"acked-first", @association.SendOptions::reliable(0U), 100UL)
  let data = client_b.poll_outbound()
  let _ = server_b.handle_packet(data[0][:], 100UL)
  let sack0 = server_b.poll_outbound()
  let _ = client_b.handle_packet(sack0[0][:], 100UL)
  // Black-holed message starts the T3 timeout sequence.
  client_b.send(b"blackhole-2", @association.SendOptions::reliable(0U), 130UL)
  let _ = client_b.poll_outbound()
  let deadlines_b : Array[UInt64] = [150UL, 190UL, 270UL, 430UL, 750UL]
  for i = 0; i < deadlines_b.length(); i = i + 1 {
    let evs = client_b.tick(deadlines_b[i])
    assert_eq(evs.length(), 0)
    assert_eq(client_b.state(), @association.AssocState::Established)
    let _ = client_b.poll_outbound()
  }
  // A single SACK from the peer clears the consecutive-timeout counter
  // (RFC 9260 §9.2: reception of any packet clears the retransmission count).
  let reset_sack = encode_raw({
    src_port: s_cfg_b.local_port,
    dst_port: c_cfg_b.local_port,
    verification_tag: c_cfg_b.local_vtag,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 3001U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let _ = client_b.handle_packet(reset_sack[:], 760UL)
  // A fresh black-holed message restarts the T3 sequence from a cleared
  // counter: five timeouts later the association is still alive (scenario A
  // reached its limit at the same point in the sequence). The RTO backoff is
  // NOT reset by the SACK (RFC 9260 §6.3.2 E2 doubles RTO on each expiry and
  // nothing resets it; only the error counter is cleared) — it stands at
  // 640 ms after the five pre-reset timeouts, so the post-reset deadlines
  // continue from 770 + 640 = 1410.
  client_b.send(b"blackhole-3", @association.SendOptions::reliable(0U), 770UL)
  let _ = client_b.poll_outbound()
  let deadlines_b2 : Array[UInt64] = [1410UL, 2690UL, 5250UL, 10370UL, 20610UL]
  for i = 0; i < deadlines_b2.length(); i = i + 1 {
    let evs = client_b.tick(deadlines_b2[i])
    assert_eq(evs.length(), 0)
    assert_eq(client_b.state(), @association.AssocState::Established)
    let _ = client_b.poll_outbound()
  }
  // Reaching ten consecutive timeouts now finally closes the association:
  // RTO is capped at RTO.Max (10240 ms) from the 5th post-reset timeout on,
  // so the remaining deadlines step by exactly 10240 ms.
  let rest : Array[UInt64] = [30850UL, 41090UL, 51330UL, 61570UL]
  for i = 0; i < rest.length(); i = i + 1 {
    let evs = client_b.tick(rest[i])
    assert_eq(evs.length(), 0)
    let _ = client_b.poll_outbound()
  }
  let close_evs_b = client_b.tick(71810UL)
  assert_eq(close_evs_b.length(), 1)
  match close_evs_b[0] {
    @association.Event::Aborted(reason) =>
      assert_true(reason.contains("Association.Max.Retrans"))
    _ => abort("expected Aborted event")
  }
  assert_eq(client_b.state(), @association.AssocState::Closed)
}

///|
fn handshake_with(
  c_cfg : @association.Config,
  s_cfg : @association.Config,
) -> (
  @association.Association,
  @association.Association,
  @association.Config,
  @association.Config,
) raise {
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
/// chaos 13 (RFC 9260 §9.2 T5-shutdown-guard): a shutdown that cannot
/// complete because the peer stopped responding is converged by the
/// T5-shutdown-guard timer (5 × RTO.Max) — the endpoint aborts the
/// association with an ABORT chunk and an Aborted event.
test "chaos 13: T5-shutdown-guard (5 x RTO.Max) aborts a stalled shutdown" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
  let c_cfg : @association.Config = {
    ..@association.Config::default_client(
      5000U,
      5001U,
      0x11223344U,
      3000U,
      num_outbound_streams=4U,
      num_inbound_streams=4U,
    ),
    rto_initial_ms: 20UL,
    rto_min_ms: 20UL,
    rto_max_ms: 100UL,
  }
  let s_cfg : @association.Config = {
    ..@association.Config::default_server(
      5001U,
      5000U,
      0xAABBCCDDU,
      4000U,
      secret,
      num_outbound_streams=4U,
      num_inbound_streams=4U,
    ),
    rto_initial_ms: 20UL,
    rto_min_ms: 20UL,
    rto_max_ms: 100UL,
  }
  let (client, server, _, _) = handshake_with(c_cfg, s_cfg)
  // Server's data is delivered and acked so the shutdown can drain.
  server.send(b"drain-me", @association.SendOptions::reliable(0U), 100UL)
  let data = server.poll_outbound()
  let _ = client.handle_packet(data[0][:], 110UL)
  let _ = server.handle_packet(client.poll_outbound()[0][:], 120UL)
  // Graceful shutdown begins; T5 is armed at 120 + 5 x RTO.Max = 620.
  server.shutdown(120UL)
  assert_eq(server.state(), @association.AssocState::ShutdownSent)
  let _ = server.poll_outbound()
  // Black hole: the SHUTDOWN chunk (and every retransmission) never reaches
  // the peer. T2 retransmits a few times while T5 keeps running.
  let t2_ticks : Array[UInt64] = [140UL, 180UL, 260UL, 360UL, 460UL, 560UL]
  for i = 0; i < t2_ticks.length(); i = i + 1 {
    let evs = server.tick(t2_ticks[i])
    assert_eq(evs.length(), 0)
    assert_eq(server.state(), @association.AssocState::ShutdownSent)
    assert_eq(server.poll_outbound().length(), 1)
  }
  // T5 (5 x RTO.Max) expires -> ABORT + Aborted event + Closed.
  let guard_evs = server.tick(620UL)
  assert_eq(guard_evs.length(), 1)
  match guard_evs[0] {
    @association.Event::Aborted(reason) =>
      assert_true(reason.contains("T5-shutdown-guard"))
    _ => abort("expected Aborted event from T5 guard")
  }
  assert_eq(server.state(), @association.AssocState::Closed)
  let out = server.poll_outbound()
  assert_eq(out.length(), 1)
  let abort_pkt = @packet.decode_packet(out[0][:]) catch {
    _ => abort("decode T5 ABORT failed")
  }
  match abort_pkt.chunks[0] {
    @packet.Chunk::Abort(t_bit, _) => {
      assert_false(t_bit)
      assert_eq(abort_pkt.verification_tag, 0x11223344U)
    }
    _ => abort("expected ABORT chunk")
  }
}

///|
/// chaos 14 (RFC 9260 §7.2.1 zero-window probing): while the peer advertises
/// rwnd == 0, exactly one probe chunk is emitted per exponentially increasing
/// interval without counting towards any error counter; when the window
/// reopens, throughput resumes immediately.
test "chaos 14: zero-window probes back off exponentially and throughput resumes on reopen" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
  let c_cfg : @association.Config = {
    ..@association.Config::default_client(
      5000U,
      5001U,
      0x11223344U,
      3000U,
      num_outbound_streams=4U,
      num_inbound_streams=4U,
    ),
    rto_initial_ms: 20UL,
    rto_min_ms: 20UL,
    rto_max_ms: 200UL,
  }
  let s_cfg = @association.Config::default_server(
    5001U,
    5000U,
    0xAABBCCDDU,
    4000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let (client, server, c_cfg2, _) = handshake_with(c_cfg, s_cfg)
  // Drain the initial queue so nothing is in flight; SACKs are fed at the
  // send clock tick so RTT samples are zero and RTO stays at 20ms.
  for i = 0; i < 3; i = i + 1 {
    client.send(
      Bytes::make(600, b'\x41'),
      @association.SendOptions::reliable(0U),
      100UL,
    )
    let pkt = client.poll_outbound()
    let _ = server.handle_packet(pkt[0][:], 100UL)
    let sacks = server.poll_outbound()
    for j = 0; j < sacks.length(); j = j + 1 {
      let _ = client.handle_packet(sacks[j][:], 100UL)
    }
  }
  // The peer advertises a zero window (hand-crafted SACK).
  let zero_window_sack = encode_raw({
    src_port: s_cfg.local_port,
    dst_port: c_cfg2.local_port,
    verification_tag: c_cfg2.local_vtag,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 3002U,
        a_rwnd: 0U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let _ = client.handle_packet(zero_window_sack[:], 130UL)
  // Four fresh messages are now blocked by the zero window; the first probe
  // is scheduled at 135 + RTO(20) = 155.
  for i = 0; i < 4; i = i + 1 {
    client.send(
      Bytes::make(600, b'\x42'),
      @association.SendOptions::reliable(0U),
      135UL,
    )
  }
  assert_eq(client.poll_outbound().length(), 0)
  // Probes #1..#4 at 155 / 195 / 275 / 435 (RTO, 2xRTO, 4xRTO, 8xRTO gaps);
  // nothing is emitted between probe deadlines.
  let quiet_times : Array[UInt64] = [145UL, 175UL, 235UL, 350UL]
  let probe_times : Array[UInt64] = [155UL, 195UL, 275UL, 435UL]
  for i = 0; i < probe_times.length(); i = i + 1 {
    let _ = client.tick(quiet_times[i])
    assert_eq(client.poll_outbound().length(), 0)
    let evs = client.tick(probe_times[i])
    assert_eq(evs.length(), 0)
    let out = client.poll_outbound()
    assert_eq(out.length(), 1)
    let pkt = @packet.decode_packet(out[0][:]) catch {
      _ => abort("decode probe failed")
    }
    match pkt.chunks[0] {
      @packet.Chunk::Data(dc) =>
        assert_eq(dc.tsn, 3003U + i.reinterpret_as_uint())
      _ => abort("expected DATA probe chunk")
    }
  }
  // Probes are plain transmissions — the error counter stays at zero.
  assert_eq(client.stats().retransmissions, 0)
  // The window reopens: all probes are acknowledged, throughput resumes.
  let reopen_sack = encode_raw({
    src_port: s_cfg.local_port,
    dst_port: c_cfg2.local_port,
    verification_tag: c_cfg2.local_vtag,
    chunks: [
      @packet.Chunk::Sack({
        cum_tsn_ack: 3006U,
        a_rwnd: 65536U,
        gap_blocks: [],
        dup_tsns: [],
      }),
    ],
  })
  let _ = client.handle_packet(reopen_sack[:], 440UL)
  client.send(b"after-reopen", @association.SendOptions::reliable(0U), 450UL)
  let resumed = client.poll_outbound()
  assert_eq(resumed.length(), 1)
  match
    (@packet.decode_packet(resumed[0][:]) catch {
      _ => abort("decode resumed DATA failed")
    }).chunks[0] {
    @packet.Chunk::Data(dc) => assert_eq(dc.payload, b"after-reopen")
    _ => abort("expected DATA chunk after reopen")
  }
}

///|
/// chaos 15 (RFC 9260 §5.2.6): an ERROR chunk with the "Stale Cookie" cause
/// received while COOKIE-ECHOED is silently discarded (counted internally)
/// without touching the state or the T1-cookie timer — the pending COOKIE
/// ACK still completes the handshake.
test "chaos 15: Stale Cookie ERROR while COOKIE-ECHOED silently discarded, handshake completes" {
  let secret = b"moonsctp-test-secret-key-32bytes!"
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
    0xAABBCCDDU,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  )
  let client = @association.Association::new_client(c_cfg)
  let init_pkts = client.connect(0UL)
  let ia = @association.Association::process_stateless_init(
    s_cfg,
    init_pkts[0][:],
    5UL,
  )
  let _ = client.handle_packet(ia[:], 10UL)
  let ce = client.poll_outbound()
  let server = @association.Association::new_server(s_cfg)
  let _ = server.handle_packet(ce[0][:], 15UL)
  // The server's COOKIE ACK stays queued (in-flight) while an old
  // ERROR(Stale Cookie) arrives at the COOKIE-ECHOED client.
  assert_eq(client.state(), @association.AssocState::CookieEchoed)
  let stale_error = encode_raw({
    src_port: s_cfg.local_port,
    dst_port: c_cfg.local_port,
    verification_tag: c_cfg.local_vtag,
    chunks: [@packet.Chunk::Error([{ code: 3U, info: b"\x00\x00\x00\x00", }])],
  })
  let err_evs = client.handle_packet(stale_error[:], 20UL)
  assert_eq(err_evs.length(), 0)
  assert_eq(client.poll_outbound().length(), 0)
  assert_eq(client.state(), @association.AssocState::CookieEchoed)
  // The T1-cookie timer is untouched: a tick before its deadline emits
  // nothing; the real COOKIE ACK then completes the handshake.
  let _ = client.tick(25UL)
  assert_eq(client.poll_outbound().length(), 0)
  let ca = server.poll_outbound()
  assert_eq(ca.length(), 1)
  let ca_evs = client.handle_packet(ca[0][:], 30UL)
  assert_eq(ca_evs, [@association.Event::Connected])
  assert_eq(client.state(), @association.AssocState::Established)
  // Bidirectional data still flows on the established association.
  client.send(b"post-stale-error", @association.SendOptions::reliable(0U), 40UL)
  let data = client.poll_outbound()
  let data_evs = server.handle_packet(data[0][:], 50UL)
  assert_eq(data_evs.length(), 1)
}
