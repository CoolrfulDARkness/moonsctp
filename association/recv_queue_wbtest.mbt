///|
/// Deterministic xorshift32 PRNG for reproducible receive-queue fuzzing.
fn rq_next_u32(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
fn rq_payload(len : Int32, tag : Int32) -> Bytes {
  Bytes::makei(len, i => ((i * 29 + tag * 7 + 3) & 0xFF).to_byte())
}

///|
fn rq_data(
  tsn : UInt32,
  stream_id : UInt32,
  stream_seq : UInt32,
  unordered : Bool,
  beginning : Bool,
  ending : Bool,
  payload : Bytes,
) -> @packet.DataChunk {
  {
    tsn,
    stream_id,
    stream_seq,
    ppid: 53U,
    unordered,
    beginning,
    ending,
    immediate: false,
    payload,
  }
}

///|
fn rq_unordered_single(tsn : UInt32, stream_id : UInt32) -> @packet.DataChunk {
  rq_data(
    tsn,
    stream_id,
    0U,
    true,
    true,
    true,
    rq_payload(8, tsn.reinterpret_as_int()),
  )
}

///|
test "recv_queue: Gap Ack Block merging across contiguous OOO runs" {
  let rt = RecvTracker::new(1000U, 4U, 65536, 65536U)
  // cum_tsn starts at 999; leave 1000 missing so nothing advances.
  for tsn in [1001U, 1002U, 1004U, 1005U, 1006U, 1010U] {
    let msgs = rt.on_data(rq_unordered_single(tsn, 0U), 100UL) catch { _ => [] }
    assert_eq(msgs.length(), 1)
  }
  let sack = rt.build_sack()
  assert_eq(sack.cum_tsn_ack, 999U)
  assert_eq(sack.gap_blocks.length(), 3)
  assert_eq(sack.gap_blocks[0], { start: 2U, end: 3U, })
  assert_eq(sack.gap_blocks[1], { start: 5U, end: 7U, })
  assert_eq(sack.gap_blocks[2], { start: 11U, end: 11U, })

  // Filling 1000 advances the cumulative TSN through 1002 and re-bases gaps.
  let msgs = rt.on_data(rq_unordered_single(1000U, 0U), 200UL) catch { _ => [] }
  assert_eq(msgs.length(), 1)
  let sack2 = rt.build_sack()
  assert_eq(sack2.cum_tsn_ack, 1002U)
  assert_eq(sack2.gap_blocks.length(), 2)
  assert_eq(sack2.gap_blocks[0], { start: 2U, end: 4U, })
  assert_eq(sack2.gap_blocks[1], { start: 8U, end: 8U, })
}

///|
test "recv_queue: Gap Ack Block and duplicate TSN truncation bounds" {
  let rt = RecvTracker::new(1000U, 4U, 65536, 65536U)
  // 100 disjoint OOO TSNs -> only MAX_SACK_GAPS (64) blocks are emitted.
  for k = 0; k < 100; k = k + 1 {
    let tsn = 1002U + (k * 2).reinterpret_as_uint()
    ignore(rt.on_data(rq_unordered_single(tsn, 0U), 100UL) catch { _ => [] })
  }
  let sack = rt.build_sack()
  assert_eq(sack.gap_blocks.length(), 64)
  for i = 0; i < sack.gap_blocks.length(); i = i + 1 {
    let b = sack.gap_blocks[i]
    assert_true(b.start >= 1U)
    assert_true(b.end >= b.start)
    assert_true(b.end <= 65535U)
  }
  // Duplicate TSNs are capped at MAX_SACK_DUPS (64) and cleared on build.
  for _k = 0; _k < 100; _k = _k + 1 {
    ignore(rt.on_data(rq_unordered_single(999U, 0U), 200UL) catch { _ => [] })
  }
  let sack_dup = rt.build_sack()
  assert_eq(sack_dup.dup_tsns.length(), 64)
  let sack_dup2 = rt.build_sack()
  assert_eq(sack_dup2.dup_tsns.length(), 0)
}

///|
test "recv_queue: extreme advertised window and buffered-byte accounting" {
  let rt0 = RecvTracker::new(1000U, 2U, 65536, 0U)
  assert_eq(rt0.build_sack().a_rwnd, 0U)

  let rt = RecvTracker::new(1000U, 2U, 65536, 65536U)
  // Buffer three ordered messages (SSN 1, 2, 3) while SSN 0 is missing.
  for ssn = 1; ssn <= 3; ssn = ssn + 1 {
    let chunk = rq_data(
      1000U + ssn.reinterpret_as_uint(),
      0U,
      ssn.reinterpret_as_uint(),
      false,
      true,
      true,
      rq_payload(30000, ssn),
    )
    let msgs = rt.on_data(chunk, 100UL) catch { _ => [] }
    assert_eq(msgs.length(), 0)
  }
  assert_eq(rt.buffered_bytes, 90000)
  assert_eq(rt.build_sack().a_rwnd, 0U)
  // Deliver the missing SSN 0: all four messages drain in order.
  let first = rq_data(1000U, 0U, 0U, false, true, true, rq_payload(16, 0))
  let msgs = rt.on_data(first, 200UL) catch { _ => [] }
  assert_eq(msgs.length(), 4)
  assert_eq(msgs[0].stream_id, 0U)
  assert_eq(msgs[3].payload, rq_payload(30000, 3))
  assert_eq(rt.buffered_bytes, 0)
  assert_eq(rt.build_sack().a_rwnd, 65536U)
}

///|
test "recv_queue: boundary fragments, missing middle, duplicates and unordered reassembly" {
  let rt = RecvTracker::new(1000U, 2U, 65536, 65536U)
  let p0 = rq_payload(10, 0)
  let p1 = rq_payload(11, 1)
  let p2 = rq_payload(12, 2)
  // Ordered 3-fragment message SSN 0: deliver 1002, 1000, then 1001.
  let f0 = rq_data(1000U, 0U, 0U, false, true, false, p0)
  let f1 = rq_data(1001U, 0U, 0U, false, false, false, p1)
  let f2 = rq_data(1002U, 0U, 0U, false, false, true, p2)
  assert_eq((rt.on_data(f2, 100UL) catch { _ => [] }).length(), 0)
  assert_eq((rt.on_data(f0, 110UL) catch { _ => [] }).length(), 0)
  let dup = rt.on_data(f0, 115UL) catch { _ => [] }
  assert_eq(dup.length(), 0)
  let sack_mid = rt.build_sack()
  assert_eq(sack_mid.gap_blocks.length(), 1)
  assert_eq(sack_mid.gap_blocks[0], { start: 2U, end: 2U, })
  assert_eq(sack_mid.dup_tsns.length(), 1)
  let delivered = rt.on_data(f1, 120UL) catch { _ => [] }
  assert_eq(delivered.length(), 1)
  assert_eq(delivered[0].payload.length(), 33)
  assert_eq(delivered[0].payload[0], p0[0])
  assert_eq(delivered[0].payload[10], p1[0])
  assert_eq(delivered[0].payload[21], p2[0])

  // Unordered 2-fragment message: deliver the ending fragment first.
  let u0 = rq_data(1003U, 1U, 0U, true, true, false, p0)
  let u1 = rq_data(1004U, 1U, 0U, true, false, true, p1)
  assert_eq((rt.on_data(u1, 200UL) catch { _ => [] }).length(), 0)
  let ud = rt.on_data(u0, 210UL) catch { _ => [] }
  assert_eq(ud.length(), 1)
  assert_eq(ud[0].unordered, true)
  assert_eq(ud[0].payload.length(), 21)
}

///|
test "recv_queue: FORWARD_TSN prunes abandoned ordered fragments and unblocks next SSN" {
  let rt = RecvTracker::new(1000U, 2U, 65536, 65536U)
  let f0 = rq_data(1000U, 0U, 0U, false, true, false, rq_payload(10, 0))
  assert_eq((rt.on_data(f0, 100UL) catch { _ => [] }).length(), 0)
  let ft : @packet.ForwardTsnChunk = {
    new_cum_tsn: 1001U,
    streams: [{ stream_id: 0U, stream_seq: 0U, }],
  }
  let delivered = rt.on_forward_tsn(ft, 200UL)
  assert_eq(delivered.length(), 0)
  assert_eq(rt.cum_tsn, 1001U)
  assert_eq(rt.streams[0].next_ssn, 1U)
  assert_eq(rt.streams[0].pending_ordered.length(), 0)
  assert_eq(rt.buffered_bytes, 0)
  // The next ordered message on SSN 1 is delivered immediately.
  let next = rq_data(1002U, 0U, 1U, false, true, true, rq_payload(12, 1))
  let msgs = rt.on_data(next, 300UL) catch { _ => [] }
  assert_eq(msgs.length(), 1)
  assert_eq(msgs[0].payload, rq_payload(12, 1))
}

///|
test "recv_queue: lookahead, OOO and pending-ordered anti-OOM bounds" {
  let rt = RecvTracker::new(1000U, 2U, 65536, 65536U)
  // cum_tsn = 999; lookahead limit is 4096 -> TSN 5095 is accepted, 5096 is not.
  let far = rt.on_data(rq_unordered_single(5096U, 0U), 100UL) catch { _ => [] }
  assert_eq(far.length(), 0)
  assert_eq(rt.out_of_order_tsns.length(), 0)
  let edge = rt.on_data(rq_unordered_single(5095U, 0U), 100UL) catch { _ => [] }
  assert_eq(edge.length(), 1)
  assert_eq(rt.out_of_order_tsns.length(), 1)

  // MAX_OOO_TSNS = 1024: fill with disjoint TSNs, then the 1025th is dropped.
  let rt2 = RecvTracker::new(1000U, 2U, 65536, 65536U)
  for k = 0; k < 1024; k = k + 1 {
    let tsn = 1002U + (k * 2).reinterpret_as_uint()
    ignore(rt2.on_data(rq_unordered_single(tsn, 0U), 100UL) catch { _ => [] })
  }
  assert_eq(rt2.out_of_order_tsns.length(), 1024)
  let overflow = rt2.on_data(rq_unordered_single(3050U, 0U), 100UL) catch {
    _ => []
  }
  assert_eq(overflow.length(), 0)
  assert_eq(rt2.out_of_order_tsns.length(), 1024)

  // MAX_PENDING_ORDERED_PER_STREAM = 128: the 129th pending SSN is dropped.
  let rt3 = RecvTracker::new(1000U, 2U, 65536, 65536U)
  for ssn = 1; ssn <= 128; ssn = ssn + 1 {
    let chunk = rq_data(
      1000U + ssn.reinterpret_as_uint(),
      0U,
      ssn.reinterpret_as_uint(),
      false,
      true,
      true,
      rq_payload(4, ssn),
    )
    ignore(rt3.on_data(chunk, 100UL) catch { _ => [] })
  }
  assert_eq(rt3.streams[0].pending_ordered.length(), 128)
  let extra = rq_data(1200U, 0U, 129U, false, true, true, rq_payload(4, 129))
  let extra_msgs = rt3.on_data(extra, 100UL) catch { _ => [] }
  assert_eq(extra_msgs.length(), 0)
  assert_eq(rt3.streams[0].pending_ordered.length(), 128)
}

///|
test "recv_queue: oversized payload and receive-buffer limits raise without panic" {
  let rt = RecvTracker::new(1000U, 2U, 1500, 1500U)
  let too_big = rq_data(1000U, 0U, 0U, false, true, true, rq_payload(1501, 0))
  let mut raised = false
  let _ = rt.on_data(too_big, 100UL) catch {
    _ => {
      raised = true
      []
    }
  }
  assert_true(raised)
  // Invalid stream id raises InvalidStream.
  let bad_stream = rq_data(1000U, 9U, 0U, false, true, true, rq_payload(4, 0))
  let mut stream_raised = false
  let _ = rt.on_data(bad_stream, 100UL) catch {
    _ => {
      stream_raised = true
      []
    }
  }
  assert_true(stream_raised)
}

///|
test "recv_queue: obs_enabled gates observation allocation and single-frag latency" {
  let rt_off = RecvTracker::new(1000U, 2U, 65536, 65536U)
  let single = rq_data(1000U, 0U, 0U, false, true, true, rq_payload(16, 0))
  let msgs = rt_off.on_data(single, 100UL) catch { _ => [] }
  assert_eq(msgs.length(), 1)
  assert_eq(rt_off.reassembly_completed, 1)
  assert_eq(rt_off.reassembly_latency_samples, 0)
  assert_eq(rt_off.reassembly_total_latency_ms, 0UL)
  assert_eq(rt_off.pending_observations.length(), 0)

  let rt_on = RecvTracker::new(1000U, 2U, 65536, 65536U, obs_enabled=true)
  let f0 = rq_data(1000U, 0U, 0U, false, true, false, rq_payload(10, 0))
  let f1 = rq_data(1001U, 0U, 0U, false, false, true, rq_payload(10, 1))
  ignore(rt_on.on_data(f0, 100UL) catch { _ => [] })
  let delivered = rt_on.on_data(f1, 120UL) catch { _ => [] }
  assert_eq(delivered.length(), 1)
  assert_eq(rt_on.reassembly_completed, 1)
  assert_eq(rt_on.reassembly_latency_samples, 1)
  assert_eq(rt_on.reassembly_total_latency_ms, 20UL)
  assert_eq(rt_on.pending_observations.length(), 1)
  let obs = rt_on.take_observations()
  assert_eq(obs.length(), 1)
  assert_eq(obs[0].fragments, 2)
  assert_eq(obs[0].latency_ms, 20UL)
  assert_eq(rt_on.pending_observations.length(), 0)
}

///|
test "recv_queue: deterministic seeded fuzz keeps SACK and buffer invariants" {
  let mut seed = 0x5EED1234U
  let rt = RecvTracker::new(1000U, 4U, 65536, 65536U)
  let mut too_large = 0
  let mut unexpected_errors = 0
  for round = 0; round < 6000; round = round + 1 {
    seed = rq_next_u32(seed)
    let tsn = 995U + seed % 220U
    seed = rq_next_u32(seed)
    let stream_id = seed % 4U
    seed = rq_next_u32(seed)
    let stream_seq = seed % 9U
    seed = rq_next_u32(seed)
    let unordered = (seed & 1U) != 0U
    seed = rq_next_u32(seed)
    let beginning = (seed & 1U) != 0U
    seed = rq_next_u32(seed)
    let ending = (seed & 1U) != 0U
    seed = rq_next_u32(seed)
    let len = (seed % 1500U).reinterpret_as_int() + 1
    let chunk = rq_data(
      tsn,
      stream_id,
      stream_seq,
      unordered,
      beginning,
      ending,
      rq_payload(len, round),
    )
    ignore(
      rt.on_data(chunk, round.to_uint64()) catch {
        MessageTooLarge(_) => {
          too_large = too_large + 1
          []
        }
        _ => {
          unexpected_errors = unexpected_errors + 1
          []
        }
      },
    )
    if round % 97 == 0 {
      seed = rq_next_u32(seed)
      let new_cum = 995U + seed % 220U
      seed = rq_next_u32(seed)
      let sid = seed % 4U
      seed = rq_next_u32(seed)
      let ssn = seed % 9U
      let ft : @packet.ForwardTsnChunk = {
        new_cum_tsn: new_cum,
        streams: [{ stream_id: sid, stream_seq: ssn, }],
      }
      ignore(rt.on_forward_tsn(ft, round.to_uint64()))
    }
    let sack = rt.build_sack()
    assert_true(sack.gap_blocks.length() <= 64)
    assert_true(sack.dup_tsns.length() <= 64)
    for i = 0; i < sack.gap_blocks.length(); i = i + 1 {
      let b = sack.gap_blocks[i]
      assert_true(b.start >= 1U)
      assert_true(b.end >= b.start)
      assert_true(b.end <= 65535U)
    }
    assert_true(rt.buffered_bytes >= 0)
    let mut expected_buffered = 0
    for sid = 0; sid < rt.streams.length(); sid = sid + 1 {
      let st = rt.streams[sid]
      let mut unordered_bytes = 0
      for i = 0; i < st.pending_unordered.length(); i = i + 1 {
        unordered_bytes = unordered_bytes +
          st.pending_unordered[i].payload.length()
      }
      assert_eq(st.unordered_bytes, unordered_bytes)
      expected_buffered = expected_buffered + unordered_bytes
      for i = 0; i < st.pending_ordered.length(); i = i + 1 {
        let slot = st.pending_ordered[i]
        let mut slot_bytes = 0
        for j = 0; j < slot.frags.length(); j = j + 1 {
          slot_bytes = slot_bytes + slot.frags[j].payload.length()
        }
        assert_eq(slot.total_bytes, slot_bytes)
        expected_buffered = expected_buffered + slot_bytes
      }
    }
    assert_eq(rt.buffered_bytes, expected_buffered)
    for i = 0; i + 1 < rt.out_of_order_tsns.length(); i = i + 1 {
      assert_true(
        @packet.tsn_lt(rt.out_of_order_tsns[i], rt.out_of_order_tsns[i + 1]),
      )
    }
    for i = 0; i < rt.out_of_order_tsns.length(); i = i + 1 {
      assert_true(@packet.tsn_gt(rt.out_of_order_tsns[i], rt.cum_tsn))
    }
    for sid = 0; sid < rt.streams.length(); sid = sid + 1 {
      let st = rt.streams[sid]
      assert_true(st.pending_ordered.length() <= 128)
      assert_true(st.unordered_bytes >= 0)
    }
  }
  assert_eq(unexpected_errors, 0)
  assert_true(too_large >= 0)
}
