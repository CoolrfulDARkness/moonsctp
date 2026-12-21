///|
fn dcep_setup_pair() -> (@assoc.Association, @assoc.Association) raise {
  let secret = b"dcep-test-hmac-cookie-secret-32b!"
  let c_cfg = @assoc.Config::default_client(
    5000U,
    5000U,
    0x11223344U,
    1000U,
    num_outbound_streams=16U,
    num_inbound_streams=16U,
  )
  let s_cfg = @assoc.Config::default_server(
    5000U,
    5000U,
    0x55667788U,
    2000U,
    secret,
    num_outbound_streams=16U,
    num_inbound_streams=16U,
  )
  let client = @assoc.Association::new_client(c_cfg)
  let server = @assoc.Association::new_server(s_cfg)
  let mut to_server = client.connect(0UL)
  let mut to_client : Array[Bytes] = []
  let mut t = 10UL
  let mut rounds = 0
  while (
          client.state() != @assoc.Established ||
          server.state() != @assoc.Established
        ) &&
        rounds < 16 {
    rounds = rounds + 1
    for i = 0; i < to_server.length(); i = i + 1 {
      let _ = server.handle_packet(to_server[i][:], t)
      let out = server.poll_outbound()
      for j = 0; j < out.length(); j = j + 1 {
        to_client.push(out[j])
      }
      t = t + 5UL
    }
    to_server = []
    for i = 0; i < to_client.length(); i = i + 1 {
      let _ = client.handle_packet(to_client[i][:], t)
      let out = client.poll_outbound()
      for j = 0; j < out.length(); j = j + 1 {
        to_server.push(out[j])
      }
      t = t + 5UL
    }
    to_client = []
  }
  assert_eq(client.state(), @assoc.Established)
  assert_eq(server.state(), @assoc.Established)
  (client, server)
}

///|
fn dcep_deliver_all(
  src : @assoc.Association,
  dst : @assoc.Association,
  dst_mgr : @dcep.DataChannelManager,
  now_ms : UInt64,
) -> Array[@dcep.DataChannelEvent] raise {
  let out : Array[@dcep.DataChannelEvent] = []
  let pkts = src.poll_outbound()
  for i = 0; i < pkts.length(); i = i + 1 {
    let evs = dst.handle_packet(pkts[i][:], now_ms + i.to_uint64())
    for j = 0; j < evs.length(); j = j + 1 {
      match evs[j] {
        @assoc.Event::Message(m) => {
          let devs = dst_mgr.handle_message(dst, m, now_ms + i.to_uint64())
          for k = 0; k < devs.length(); k = k + 1 {
            out.push(devs[k])
          }
        }
        _ => ()
      }
    }
  }
  out
}

///|
test "RFC 8832 §5.1/§5.2 wire codecs: all 6 channel types, exact byte layout, and ACK" {
  // Exact byte-level check of DATA_CHANNEL_OPEN for RELIABLE ("chat", "json", priority=256)
  let spec0 = @dcep.ChannelSpec::reliable(
    b"chat",
    protocol=b"json",
    priority=256U,
  )
  let wire0 = @dcep.encode_open(spec0)
  assert_eq(
    wire0,
    Bytes::from_array([
      b'\x03', b'\x00', // type=OPEN (3), channel_type=RELIABLE (0x00)
       b'\x01', b'\x00', // priority=256
       b'\x00', b'\x00', b'\x00', b'\x00', // reliability_param=0
       b'\x00', b'\x04', // label_len=4
       b'\x00', b'\x04', // protocol_len=4
       b'c', b'h', b'a', b't', b'j', b's', b'o', b'n',
    ]),
  )
  assert_eq(@dcep.decode_dcep(wire0[:]), @dcep.DcepMessage::Open(spec0))

  // RFC 8832 §5.1: reliable channel MUST encode reliability_param=0 on wire even if non-zero passed
  let rel_nonzero : @dcep.ChannelSpec = {
    channel_type: @dcep.Reliable,
    priority: 512U,
    reliability_param: 999U,
    label: b"r",
    protocol: b"",
  }
  let rel_wire = @dcep.encode_open(rel_nonzero)
  assert_eq(rel_wire[4], b'\x00')
  assert_eq(rel_wire[5], b'\x00')
  assert_eq(rel_wire[6], b'\x00')
  assert_eq(rel_wire[7], b'\x00')

  // All 6 channel types round-trip with multi-byte UTF-8 label/protocol
  // UTF-8 "频道" = E9 A2 91 E9 81 93
  let utf8_label = Bytes::from_array([
    b'\xE9', b'\xA2', b'\x91', b'\xE9', b'\x81', b'\x93',
  ])
  let specs : Array[(@dcep.ChannelSpec, Byte)] = [
    (@dcep.ChannelSpec::reliable(b"rel-ord"), @dcep.CH_RELIABLE),
    (
      @dcep.ChannelSpec::reliable(utf8_label, unordered=true, priority=128U),
      @dcep.CH_RELIABLE_UNORDERED,
    ),
    (
      @dcep.ChannelSpec::partial_retransmit(b"pr-rtx", 3U, priority=512U),
      @dcep.CH_PARTIAL_RELIABLE_REXMIT,
    ),
    (
      @dcep.ChannelSpec::partial_retransmit(
        b"pr-rtx-u",
        0U,
        unordered=true,
        protocol=b"v1",
      ),
      @dcep.CH_PARTIAL_RELIABLE_REXMIT_UNORDERED,
    ),
    (
      @dcep.ChannelSpec::partial_timed(b"pr-time", 150U, priority=1024U),
      @dcep.CH_PARTIAL_RELIABLE_TIMED,
    ),
    (
      @dcep.ChannelSpec::partial_timed(
        b"pr-time-u",
        250U,
        unordered=true,
        protocol=b"game",
      ),
      @dcep.CH_PARTIAL_RELIABLE_TIMED_UNORDERED,
    ),
  ]
  for i = 0; i < specs.length(); i = i + 1 {
    let (sp, expected_byte) = specs[i]
    let w = @dcep.encode_dcep(@dcep.Open(sp))
    assert_eq(w[0], @dcep.MSG_DATA_CHANNEL_OPEN)
    assert_eq(w[1], expected_byte)
    assert_eq(@dcep.decode_dcep(w[:]), @dcep.Open(sp))
  }

  // DATA_CHANNEL_ACK exact 1-byte layout
  let ack = @dcep.encode_ack()
  assert_eq(ack, Bytes::from_array([b'\x02']))
  assert_eq(@dcep.decode_dcep(ack[:]), @dcep.Ack)
}

///|
test "RFC 8832 adversarial malformed DCEP frames and invalid UTF-8 strictly rejected" {
  // 1. Empty frame -> TooShort(0)
  let r_empty = try {
    ignore(@dcep.decode_dcep(b""[:]))
    false
  } catch {
    @dcep.TooShort(0) => true
    _ => false
  }
  assert_true(r_empty)

  // 2. ACK with trailing byte -> TrailingBytes(1)
  let r_ack_trail = try {
    ignore(@dcep.decode_dcep(Bytes::from_array([b'\x02', b'\x00'])[:]))
    false
  } catch {
    @dcep.TrailingBytes(1) => true
    _ => false
  }
  assert_true(r_ack_trail)

  // 3. Unknown message type (0x04) -> UnknownMessageType
  let r_msg_type = try {
    ignore(@dcep.decode_dcep(Bytes::from_array([b'\x04', b'\x00'])[:]))
    false
  } catch {
    @dcep.UnknownMessageType(b'\x04') => true
    _ => false
  }
  assert_true(r_msg_type)

  // 4. Truncated OPEN header (< 12 bytes) -> TooShort
  let r_short_hdr = try {
    ignore(@dcep.decode_dcep(Bytes::make(11, b'\x03')[:]))
    false
  } catch {
    @dcep.TooShort(11) => true
    _ => false
  }
  assert_true(r_short_hdr)

  // 5. Unknown channel type (0x03 / 0x7F) -> UnknownChannelType
  let bad_ct = Bytes::from_array([
    b'\x03', b'\x7F', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    b'\x00', b'\x00', b'\x00',
  ])
  let r_ct = try {
    ignore(@dcep.decode_dcep(bad_ct[:]))
    false
  } catch {
    @dcep.UnknownChannelType(b'\x7F') => true
    _ => false
  }
  assert_true(r_ct)

  // 6. Declared label_len exceeds frame length -> TooShort
  let trunc_label = Bytes::from_array([
    b'\x03', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    b'\x05', b'\x00', b'\x00', b'a', b'b',
  ])
  let r_tlabel = try {
    ignore(@dcep.decode_dcep(trunc_label[:]))
    false
  } catch {
    @dcep.TooShort(14) => true
    _ => false
  }
  assert_true(r_tlabel)

  // 7. Trailing garbage after label+protocol -> TrailingBytes(2)
  let extra = Bytes::from_array([
    b'\x03', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    b'\x01', b'\x00', b'\x00', b'x', b'\xDE', b'\xAD',
  ])
  let r_extra = try {
    ignore(@dcep.decode_dcep(extra[:]))
    false
  } catch {
    @dcep.TrailingBytes(2) => true
    _ => false
  }
  assert_true(r_extra)

  // 8. Invalid UTF-8 (overlong C0 AF, UTF-16 surrogate ED A0 80, lone continuation 80)
  assert_false(@dcep.is_valid_utf8(Bytes::from_array([b'\xC0', b'\xAF'])))
  assert_false(
    @dcep.is_valid_utf8(Bytes::from_array([b'\xED', b'\xA0', b'\x80'])),
  )
  assert_false(@dcep.is_valid_utf8(Bytes::from_array([b'\x80'])))
  let bad_utf8_open = Bytes::from_array([
    b'\x03', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    b'\x02', b'\x00', b'\x00', b'\xC0', b'\xAF',
  ])
  let r_utf8 = try {
    ignore(@dcep.decode_dcep(bad_utf8_open[:]))
    false
  } catch {
    @dcep.InvalidUtf8(_) => true
    _ => false
  }
  assert_true(r_utf8)

  // 9. Out-of-range priority (> 65535) rejected on encode
  let r_prio = try {
    ignore(
      @dcep.encode_open(@dcep.ChannelSpec::reliable(b"x", priority=70000U)),
    )
    false
  } catch {
    @dcep.InvalidField(_) => true
    _ => false
  }
  assert_true(r_prio)
}

///|
test "RFC 8832 §6 DTLS-role odd/even stream allocation, collision detection, and RFC 8831 §6.6 empty PPIDs" {
  let (client, server) = dcep_setup_pair()
  let c_mgr = @dcep.DataChannelManager::new(@dcep.Client, max_streams=6U)
  let s_mgr = @dcep.DataChannelManager::new(@dcep.Server, max_streams=6U)

  // Client allocates even streams 0, 2, 4; Server allocates odd streams 1, 3, 5
  let c0 = c_mgr.open_channel(client, @dcep.ChannelSpec::reliable(b"c0"), 100UL)
  let c2 = c_mgr.open_channel(client, @dcep.ChannelSpec::reliable(b"c2"), 105UL)
  let c4 = c_mgr.open_channel(client, @dcep.ChannelSpec::reliable(b"c4"), 110UL)
  assert_eq(c0, 0U)
  assert_eq(c2, 2U)
  assert_eq(c4, 4U)
  assert_eq(c_mgr.channel_state(0U), Some(@dcep.Connecting))
  // 4th client channel exhausts even slots < 6
  let exhausted = try {
    ignore(
      c_mgr.open_channel(client, @dcep.ChannelSpec::reliable(b"c6"), 115UL),
    )
    false
  } catch {
    @dcep.StreamExhausted => true
    _ => false
  }
  assert_true(exhausted)

  let s1 = s_mgr.open_channel(server, @dcep.ChannelSpec::reliable(b"s1"), 120UL)
  assert_eq(s1, 1U)

  // Deliver OPENs and ACKs both ways
  let srv_evs = dcep_deliver_all(client, server, s_mgr, 130UL)
  assert_eq(srv_evs.length(), 3)
  let cli_evs = dcep_deliver_all(server, client, c_mgr, 140UL)
  // Client receives s1 OPEN + ACKs for c0, c2, c4
  assert_eq(cli_evs.length(), 4)
  assert_eq(c_mgr.channel_state(0U), Some(@dcep.Open))
  assert_eq(c_mgr.channel_state(1U), Some(@dcep.Open))
  let srv_ack_s1 = dcep_deliver_all(client, server, s_mgr, 150UL)
  assert_eq(srv_ack_s1, [@dcep.ChannelAcked(1U)])
  assert_eq(s_mgr.channel_state(1U), Some(@dcep.Open))

  // Collision guard: injecting a duplicate peer-parity OPEN on active stream 1 raises StreamCollision
  let dup_open : @assoc.DeliveredMessage = {
    stream_id: 1U,
    ppid: @dcep.PPID_DCEP,
    unordered: false,
    payload: @dcep.encode_open(@dcep.ChannelSpec::reliable(b"glare")),
  }
  let collided = try {
    ignore(c_mgr.handle_message(client, dup_open, 160UL))
    false
  } catch {
    @dcep.StreamCollision(1U) => true
    _ => false
  }
  assert_true(collided)

  // RFC 8831 §6.6 empty string (PPID 56) & empty binary (PPID 57) wire round-trip
  c_mgr.send_string(client, 0U, b"", 200UL)
  c_mgr.send_binary(client, 0U, b"", 205UL)
  let empty_evs = dcep_deliver_all(client, server, s_mgr, 210UL)
  assert_eq(empty_evs, [
    @dcep.TextMessage(0U, b""),
    @dcep.BinaryMessage(0U, b""),
  ])

  // Closing channel blocks further sends
  c_mgr.close_channel(0U)
  assert_eq(c_mgr.channel_state(0U), Some(@dcep.Closed))
  let send_closed = try {
    c_mgr.send_string(client, 0U, b"nope", 220UL)
    false
  } catch {
    @dcep.InvalidChannelState(0U, _) => true
    _ => false
  }
  assert_true(send_closed)
}

///|
test "WebRTC multi-channel E2E over Association: reliable chat + PR-SCTP timed game-state + unordered binary with 0 cross-stream HOL stall" {
  let (client, server) = dcep_setup_pair()
  let c_mgr = @dcep.DataChannelManager::new(@dcep.Client, max_streams=16U)
  let s_mgr = @dcep.DataChannelManager::new(@dcep.Server, max_streams=16U)

  // Open 3 heterogeneous WebRTC DataChannels simultaneously:
  // - ch_chat (stream 0): Reliable ordered UTF-8 chat
  // - ch_game (stream 2): PartialReliableTimed(100ms) ordered game-state
  // - ch_bin  (stream 4): ReliableUnordered binary telemetry
  let ch_chat = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::reliable(b"chat", protocol=b"text/plain"),
    100UL,
  )
  let ch_game = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::partial_timed(b"game-state", 100U, protocol=b"state-v1"),
    105UL,
  )
  let ch_bin = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::reliable(b"telemetry", unordered=true),
    110UL,
  )
  assert_eq(ch_chat, 0U)
  assert_eq(ch_game, 2U)
  assert_eq(ch_bin, 4U)

  // Complete DCEP OPEN -> ACK handshake for all 3 channels
  let opened = dcep_deliver_all(client, server, s_mgr, 120UL)
  assert_eq(opened.length(), 3)
  let acked = dcep_deliver_all(server, client, c_mgr, 130UL)
  assert_eq(acked, [
    @dcep.ChannelAcked(0U),
    @dcep.ChannelAcked(2U),
    @dcep.ChannelAcked(4U),
  ])
  // Drain client SACKs for ACKs
  let _ = dcep_deliver_all(client, server, s_mgr, 140UL)

  // 1. Cross-stream HOL elimination: drop ch_chat's first message on wire,
  //    then send on ch_bin (unordered binary) -> MUST deliver IMMEDIATELY!
  c_mgr.send_string(client, ch_chat, b"chat-msg-1-dropped", 200UL)
  let _dropped_chat = client.poll_outbound()

  c_mgr.send_binary(client, ch_bin, b"\xDE\xAD\xBE\xEF", 205UL)
  c_mgr.send_binary(client, ch_bin, b"\xCA\xFE\xBA\xBE", 210UL)
  let bin_evs = dcep_deliver_all(client, server, s_mgr, 220UL)
  assert_eq(bin_evs, [
    @dcep.BinaryMessage(4U, b"\xDE\xAD\xBE\xEF"),
    @dcep.BinaryMessage(4U, b"\xCA\xFE\xBA\xBE"),
  ])

  // 2. Reliable ch_chat recovers via T3-rtx (never abandoned!) and is SACKed
  let _ = client.tick(1500UL)
  let recovered_evs = dcep_deliver_all(client, server, s_mgr, 1520UL)
  assert_eq(recovered_evs, [@dcep.TextMessage(0U, b"chat-msg-1-dropped")])
  let _ = dcep_deliver_all(server, client, c_mgr, 1540UL)

  // 3. PartialReliableTimed(100ms) on ch_game: drop stale frame, send fresh frame,
  //    advance clock past 100ms -> FORWARD_TSN skips stale frame and unblocks fresh frame!
  c_mgr.send_string(client, ch_game, b"stale-tick-1", 1600UL)
  let _dropped_game = client.poll_outbound()
  c_mgr.send_string(client, ch_game, b"fresh-tick-2", 1620UL)
  let blocked_evs = dcep_deliver_all(client, server, s_mgr, 1630UL)
  // Ordered on ch_game -> blocked behind missing stale-tick-1 until FORWARD_TSN
  assert_eq(blocked_evs.length(), 0)
  let _ = dcep_deliver_all(server, client, c_mgr, 1640UL)

  // Advance past 100ms TTL (created at 1600ms -> expires at 1700ms)
  let _ = client.tick(1750UL)
  let unblocked_evs = dcep_deliver_all(client, server, s_mgr, 1760UL)
  assert_true(client.stats().forward_tsn_sent > 0)
  assert_eq(unblocked_evs, [@dcep.TextMessage(2U, b"fresh-tick-2")])
}

///|
priv struct ChaosDcepPkt {
  deliver_at_ms : UInt64
  to_server : Bool
  raw : Bytes
}

///|
test "WebRTC DataChannel chaos simulation: 15% loss + reorder across reliable chat, timed game-state, and unordered binary" {
  let (client, server) = dcep_setup_pair()
  let c_mgr = @dcep.DataChannelManager::new(@dcep.Client, max_streams=16U)
  let s_mgr = @dcep.DataChannelManager::new(@dcep.Server, max_streams=16U)

  let ch_chat = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::reliable(b"chat"),
    100UL,
  )
  let ch_game = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::partial_timed(b"game-state", 180U),
    105UL,
  )
  let ch_bin = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::reliable(b"telemetry", unordered=true),
    110UL,
  )
  // Complete DCEP signaling cleanly before enabling chaos link
  let _ = dcep_deliver_all(client, server, s_mgr, 120UL)
  let _ = dcep_deliver_all(server, client, c_mgr, 130UL)
  let _ = dcep_deliver_all(client, server, s_mgr, 140UL)

  let mut rng : UInt32 = 0x20260600U
  let next_u32 = fn() -> UInt32 {
    let mut x = rng
    x = x ^ (x << 13)
    x = x ^ (x >> 17)
    x = x ^ (x << 5)
    rng = x
    x
  }
  let queue : Array[ChaosDcepPkt] = []
  let push_chaos = fn(pkts : Array[Bytes], to_server : Bool, now : UInt64) {
    for i = 0; i < pkts.length(); i = i + 1 {
      let r = (next_u32() % 100U).reinterpret_as_int()
      if r < 15 {
        continue
      }
      let jitter = next_u32().to_uint64() % 45UL
      queue.push({
        deliver_at_ms: now + 10UL + jitter,
        to_server,
        raw: pkts[i],
      })
    }
  }

  let expected_chat : Array[Bytes] = []
  let mut now_ms = 200UL
  for i = 0; i < 8; i = i + 1 {
    let msg = Bytes::from_array([
      b'C',
      b'H',
      b'A',
      b'T',
      b'-',
      (48 + i).to_byte(),
    ])
    expected_chat.push(msg)
    c_mgr.send_string(client, ch_chat, msg, now_ms)
    c_mgr.send_string(
      client,
      ch_game,
      Bytes::from_array([b'G', b'A', b'M', b'E', b'-', (48 + i).to_byte()]),
      now_ms,
    )
    c_mgr.send_binary(
      client,
      ch_bin,
      Bytes::from_array([b'\xB0', i.to_byte(), b'\xFF']),
      now_ms,
    )
    push_chaos(client.poll_outbound(), true, now_ms)
    now_ms = now_ms + 30UL
  }

  let got_chat : Array[Bytes] = []
  let got_game : Array[Bytes] = []
  let got_bin : Array[Bytes] = []
  let mut steps = 0
  while (got_chat.length() < 8 || got_bin.length() < 8) && steps < 4000 {
    now_ms = now_ms + 25UL
    steps = steps + 1
    let due : Array[ChaosDcepPkt] = []
    let keep : Array[ChaosDcepPkt] = []
    for i = 0; i < queue.length(); i = i + 1 {
      if queue[i].deliver_at_ms <= now_ms {
        due.push(queue[i])
      } else {
        keep.push(queue[i])
      }
    }
    queue.clear()
    for i = 0; i < keep.length(); i = i + 1 {
      queue.push(keep[i])
    }
    for i = 0; i < due.length(); i = i + 1 {
      if due[i].to_server {
        let evs = server.handle_packet(due[i].raw[:], now_ms)
        for j = 0; j < evs.length(); j = j + 1 {
          match evs[j] {
            @assoc.Event::Message(m) => {
              let devs = s_mgr.handle_message(server, m, now_ms)
              for k = 0; k < devs.length(); k = k + 1 {
                match devs[k] {
                  @dcep.TextMessage(sid, payload) =>
                    if sid == ch_chat {
                      got_chat.push(payload)
                    } else if sid == ch_game {
                      got_game.push(payload)
                    }
                  @dcep.BinaryMessage(sid, payload) =>
                    if sid == ch_bin {
                      got_bin.push(payload)
                    }
                  _ => ()
                }
              }
            }
            _ => ()
          }
        }
        push_chaos(server.poll_outbound(), false, now_ms)
      } else {
        let _ = client.handle_packet(due[i].raw[:], now_ms)
        push_chaos(client.poll_outbound(), true, now_ms)
      }
    }
    let _ = client.tick(now_ms)
    push_chaos(client.poll_outbound(), true, now_ms)
    let _ = server.tick(now_ms)
    push_chaos(server.poll_outbound(), false, now_ms)
  }

  // Reliable ordered chat delivers 8/8 in exact FIFO order; unordered binary delivers 8/8;
  // timed game-state delivers surviving frames without blocking chat or binary!
  assert_eq(got_chat, expected_chat)
  assert_eq(got_bin.length(), 8)
  assert_true(got_game.length() > 0)
}

///|
test "v0.6.1 Red-Team DCEP regressions: P1-1 Connecting U=0 & implicit open, P1-2 reuse/no-leak, P1-3 parity/U=0, P2-1 strict empty sentinels" {
  let (client, server) = dcep_setup_pair()
  let c_mgr = @dcep.DataChannelManager::new(@dcep.Client, max_streams=4U)
  let s_mgr = @dcep.DataChannelManager::new(@dcep.Server, max_streams=4U)

  // P1-2 (no leak on AssocFailed): opening on a Closed association fails
  // without consuming stream 0.
  let closed_c = @assoc.Association::new_client(
    @assoc.Config::default_client(5000U, 5000U, 0x99999999U, 1U),
  )
  let failed_open = try {
    ignore(
      c_mgr.open_channel(closed_c, @dcep.ChannelSpec::reliable(b"fail"), 1UL),
    )
    false
  } catch {
    @dcep.AssocFailed(_) => true
    _ => false
  }
  assert_true(failed_open)

  // Stream 0 must still be allocated next on the Established association!
  let u_spec = @dcep.ChannelSpec::reliable(b"unord", unordered=true)
  let s0 = c_mgr.open_channel(client, u_spec, 10UL)
  assert_eq(s0, 0U)
  assert_eq(c_mgr.channel_state(0U), Some(@dcep.Connecting))

  // P1-1: While Connecting, even an unordered channel MUST emit U=0 on wire!
  // Byte 13 of a single-DATA SCTP packet is the DATA chunk flags byte (bit 2 = 0x04 = U-bit).
  let _ = client.poll_outbound() // drain OPEN
  c_mgr.send_string(client, 0U, b"while-connecting", 11UL)
  let conn_pkts = client.poll_outbound()
  assert_eq(conn_pkts.length(), 1)
  assert_eq(conn_pkts[0][13].to_int() & 0x04, 0)

  // P1-1 implicit open: receiving peer user data on Connecting stream 0
  // transitions Connecting -> Open.
  let implicit_msg : @assoc.DeliveredMessage = {
    stream_id: 0U,
    ppid: @dcep.PPID_STRING,
    unordered: false,
    payload: b"peer-data-opens",
  }
  let imp_evs = c_mgr.handle_message(client, implicit_msg, 12UL)
  assert_eq(imp_evs, [@dcep.TextMessage(0U, b"peer-data-opens")])
  assert_eq(c_mgr.channel_state(0U), Some(@dcep.Open))

  // Once Open, unordered channel emits U=1 (bit 2 = 0x04) on wire!
  c_mgr.send_string(client, 0U, b"now-open", 13UL)
  let open_pkts = client.poll_outbound()
  assert_eq(open_pkts.length(), 1)
  assert_eq(open_pkts[0][13].to_int() & 0x04, 0x04)

  // P1-2 stream reuse: max_streams=4 gives Client {0, 2}. Open 2, close 0 & 2,
  // then re-open -> reuses stream 0 cleanly!
  let s2 = c_mgr.open_channel(client, @dcep.ChannelSpec::reliable(b"c2"), 14UL)
  assert_eq(s2, 2U)
  c_mgr.close_channel(0U)
  c_mgr.close_channel(2U)
  let reused = c_mgr.open_channel(
    client,
    @dcep.ChannelSpec::reliable(b"reused"),
    15UL,
  )
  assert_eq(reused, 0U)
  let _ = client.poll_outbound()

  // P1-3: reject U=1 on incoming PPID_DCEP and wrong DTLS-role parity on OPEN
  let u1_dcep : @assoc.DeliveredMessage = {
    stream_id: 1U,
    ppid: @dcep.PPID_DCEP,
    unordered: true,
    payload: @dcep.encode_open(@dcep.ChannelSpec::reliable(b"bad-u")),
  }
  let rejected_u1 = try {
    ignore(c_mgr.handle_message(client, u1_dcep, 20UL))
    false
  } catch {
    @dcep.InvalidField(_) => true
    _ => false
  }
  assert_true(rejected_u1)

  let wrong_parity : @assoc.DeliveredMessage = {
    stream_id: 2U, // even -> Client parity, invalid for incoming OPEN to Client
    ppid: @dcep.PPID_DCEP,
    unordered: false,
    payload: @dcep.encode_open(@dcep.ChannelSpec::reliable(b"wrong-parity")),
  }
  let rejected_parity = try {
    ignore(c_mgr.handle_message(client, wrong_parity, 21UL))
    false
  } catch {
    @dcep.InvalidField(_) => true
    _ => false
  }
  assert_true(rejected_parity)

  // P2-1: strict RFC 8831 §6.6 empty sentinels & non-empty PPID 51/53 checks
  ignore(
    s_mgr.handle_message(
      server,
      {
        stream_id: 0U,
        ppid: @dcep.PPID_DCEP,
        unordered: false,
        payload: @dcep.encode_open(@dcep.ChannelSpec::reliable(b"sentinel")),
      },
      22UL,
    ),
  )
  let bad_sentinels : Array[@assoc.DeliveredMessage] = [
    {
      stream_id: 0U,
      ppid: @dcep.PPID_EMPTY_STRING,
      unordered: false,
      payload: b"\x01",
    },
    {
      stream_id: 0U,
      ppid: @dcep.PPID_EMPTY_STRING,
      unordered: false,
      payload: b"\x00\x00",
    },
    {
      stream_id: 0U,
      ppid: @dcep.PPID_EMPTY_BINARY,
      unordered: false,
      payload: b"",
    },
    { stream_id: 0U, ppid: @dcep.PPID_STRING, unordered: false, payload: b"", },
    { stream_id: 0U, ppid: @dcep.PPID_BINARY, unordered: false, payload: b"", },
  ]
  for i = 0; i < bad_sentinels.length(); i = i + 1 {
    let rejected = try {
      ignore(
        s_mgr.handle_message(server, bad_sentinels[i], 30UL + i.to_uint64()),
      )
      false
    } catch {
      @dcep.InvalidField(_) => true
      _ => false
    }
    assert_true(rejected)
  }
}
