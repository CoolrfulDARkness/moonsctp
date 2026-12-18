///|
/// Unit tests for the RFC 9260 phase-B step-1 per-path state machine
/// (`association/path.mbt`): §7.2.1 initial values, §6.3.1 RTT/RTO
/// convergence (C2/C3/G1/C6), §6.3.2/§6.3.3 T3-rtx backoff (E1/E2/R1) and
/// §8.2/§8.3 heartbeat error accounting, plus §6.4 cross-path flightsize
/// migration.

///|
test "path initial values: §7.2.1 cwnd formula, PMTU 1500 / PMDCS 1476, C1 RTO" {
  let p = @association.path_new(b"p1", 100UL)
  assert_eq(p.token, b"p1")
  assert_eq(p.state, @association.PathStateKind::Unconfirmed)
  assert_eq(p.cwnd, 4380)
  assert_eq(p.ssthresh, 2147483647)
  assert_eq(p.pmtu, 1500)
  assert_eq(p.pmdcs, 1476)
  assert_eq(p.rto_ms, 1000UL)
  assert_eq(p.rto_min_ms, 1000UL)
  assert_eq(p.rto_max_ms, 60000UL)
  assert_eq(p.hb_interval_ms, 30000UL)
  assert_eq(p.error_threshold, 5)
  assert_eq(p.error_count, 0)
  assert_eq(p.flightsize, 0)
  assert_eq(p.partial_bytes_acked, 0)
  assert_eq(p.hb_backoff, 0)
  assert_false(p.has_rtt)
  assert_eq(p.t3_deadline_ms, None)
  assert_eq(p.hb_deadline_ms, None)
  assert_eq(p.last_sent_ms, None)
  // PMTU 600: cwnd = min(2400, max(1200, 4380)) = 2400, pmdcs = 600 - 24.
  let p600 = @association.path_new(b"p2", 0UL, pmtu=600)
  assert_eq(p600.cwnd, 2400)
  assert_eq(p600.pmdcs, 576)
  // PMTU 9000: cwnd = min(36000, max(18000, 4380)) = 18000.
  let p9000 = @association.path_new(b"p3", 0UL, pmtu=9000)
  assert_eq(p9000.cwnd, 18000)
  assert_eq(p9000.pmdcs, 8976)
}

///|
test "path RTO convergence: fixed samples follow C2/C3 integer math" {
  let p = @association.path_new(
    b"rtt",
    0UL,
    rto_min_ms=100UL,
    rto_max_ms=60000UL,
  )
  // C1: until a measurement is made, RTO stays RTO.Initial.
  assert_eq(p.rto_ms, 1000UL)
  assert_false(p.has_rtt)
  // First sample 100 ms: SRTT=100, RTTVAR=50, RTO=100+200=300 (C2).
  p.on_rtt_sample(100UL, 0UL)
  assert_eq(p.srtt_ms, 100UL)
  assert_eq(p.rttvar_ms, 50UL)
  assert_eq(p.rto_ms, 300UL)
  assert_true(p.has_rtt)
  // Sample 100 again: |SRTT-R|=0 -> RTTVAR=(3*50+0)/4=37; SRTT=100; RTO=248.
  p.on_rtt_sample(100UL, 0UL)
  assert_eq(p.rttvar_ms, 37UL)
  assert_eq(p.srtt_ms, 100UL)
  assert_eq(p.rto_ms, 248UL)
  // Sample 4: diff=96 -> RTTVAR=(111+96)/4=51; SRTT=(700+4)/8=88; RTO=292.
  p.on_rtt_sample(4UL, 0UL)
  assert_eq(p.rttvar_ms, 51UL)
  assert_eq(p.srtt_ms, 88UL)
  assert_eq(p.rto_ms, 292UL)
  // Sample 0: diff=88 -> RTTVAR=(153+88)/4=60; SRTT=616/8=77; RTO=317.
  p.on_rtt_sample(0UL, 0UL)
  assert_eq(p.rttvar_ms, 60UL)
  assert_eq(p.srtt_ms, 77UL)
  assert_eq(p.rto_ms, 317UL)
}

///|
test "path RTO bounds: C6 RTO.Min round-up, C7 RTO.Max cap, G1 RTTVAR granularity" {
  // Default bounds: any computed RTO below 1000 ms is rounded up (C6).
  let p = @association.path_new(b"clamp", 0UL)
  p.on_rtt_sample(50UL, 0UL)
  assert_eq(p.srtt_ms, 50UL)
  assert_eq(p.rttvar_ms, 25UL)
  assert_eq(p.rto_ms, 1000UL)
  // A fresh first sample of 0: RTTVAR = 0/2 = 0 -> G1 sets the 1 ms
  // clock granularity before the C6 clamp applies.
  let g = @association.path_new(b"g1", 0UL, rto_min_ms=10UL)
  g.on_rtt_sample(0UL, 0UL)
  assert_eq(g.srtt_ms, 0UL)
  assert_eq(g.rttvar_ms, 1UL)
  assert_eq(g.rto_ms, 10UL)
  // Repeated equal samples after G1 keep RTTVAR alive at the granularity:
  // RTTVAR=(3*1+0)/4=0 -> 1 again; RTO stays SRTT + 4.
  g.on_rtt_sample(0UL, 0UL)
  assert_eq(g.rttvar_ms, 1UL)
  assert_eq(g.srtt_ms, 0UL)
  assert_eq(g.rto_ms, 10UL)
  // C7 cap: a huge sample cannot exceed RTO.Max.
  let q = @association.path_new(b"c7", 0UL, rto_max_ms=60000UL)
  q.on_rtt_sample(5000000UL, 0UL)
  assert_eq(q.rttvar_ms, 2500000UL)
  assert_eq(q.rto_ms, 60000UL)
}

///|
test "path T3-rtx: R1 arm, E1 cwnd collapse, E2 backoff, E4 rearm" {
  let p = @association.path_new(b"t3", 0UL)
  p.on_packet_sent(1476, 0UL)
  assert_eq(p.flightsize, 1476)
  assert_eq(p.last_sent_ms, Some(0UL))
  // R1: T3 armed at now + RTO (backed-off value) when not running.
  assert_eq(p.t3_deadline_ms, Some(1000UL))
  p.on_packet_sent(1476, 100UL)
  // R1 keeps the already-running timer untouched.
  assert_eq(p.t3_deadline_ms, Some(1000UL))
  // Drain via SACK: R2 turns T3 off and resets partial_bytes_acked. Two
  // chunks are below the initial window, so slow start does not grow yet.
  p.on_cwnd_update(2952, 0)
  assert_eq(p.flightsize, 0)
  assert_eq(p.t3_deadline_ms, None)
  assert_eq(p.partial_bytes_acked, 0)
  assert_eq(p.cwnd, 4380)
  // Refill a full window; the fully-utilized ack grows cwnd by PMDCS.
  p.on_packet_sent(4380, 200UL)
  assert_eq(p.t3_deadline_ms, Some(1200UL))
  p.on_cwnd_update(1476, 0)
  assert_eq(p.cwnd, 5856)
  // E1/E2: ssthresh = max(cwnd/2, 4*PMDCS) = 5904; cwnd = PMDCS = 1476;
  // RTO doubled to 2000; error counter bumped (§8.2); T3 disarmed.
  p.on_t3_timeout(1000UL)
  assert_eq(p.ssthresh, 5904)
  assert_eq(p.cwnd, 1476)
  assert_eq(p.partial_bytes_acked, 0)
  assert_eq(p.rto_ms, 2000UL)
  assert_eq(p.error_count, 1)
  assert_eq(p.t3_deadline_ms, None)
  // E4/R1: retransmission re-arms T3 with the backed-off RTO.
  p.on_t3_retransmit_sent(1000UL)
  assert_eq(p.t3_deadline_ms, Some(3000UL))
  assert_eq(p.last_sent_ms, Some(1000UL))
  // Repeated timeouts keep doubling the RTO.
  p.on_t3_timeout(3000UL)
  assert_eq(p.rto_ms, 4000UL)
  p.on_t3_retransmit_sent(3000UL)
  assert_eq(p.t3_deadline_ms, Some(7000UL))
}

///|
test "path §8.2: error counter exceeding Path.Max.Retrans marks INACTIVE, HB ack recovers" {
  let p = @association.path_new(b"down", 0UL, error_threshold=3)
  // 3 errors == threshold: not yet inactive (only *exceeding* marks down).
  for _i = 0; _i < 3; _i = _i + 1 {
    p.on_t3_timeout(0UL)
  }
  assert_eq(p.error_count, 3)
  assert_eq(p.state, @association.PathStateKind::Unconfirmed)
  // 4th error exceeds Path.Max.Retrans=3 -> INACTIVE.
  p.on_t3_timeout(0UL)
  assert_eq(p.error_count, 4)
  assert_eq(p.state, @association.PathStateKind::Inactive)
  // §8.3: once inactive, heartbeats keep being scheduled but the error
  // counter stops increasing.
  p.on_hb_send(0UL, 0)
  p.on_hb_timeout(0UL)
  assert_eq(p.error_count, 4)
  assert_eq(p.state, @association.PathStateKind::Inactive)
  // Explicit marks.
  p.mark_active()
  assert_eq(p.state, @association.PathStateKind::Active)
  p.mark_inactive()
  assert_eq(p.state, @association.PathStateKind::Inactive)
  // HEARTBEAT ACK clears the counter and marks the path active (§8.3).
  p.on_hb_send(1000UL, 0)
  p.on_hb_ack(1250UL)
  assert_eq(p.state, @association.PathStateKind::Active)
  assert_eq(p.error_count, 0)
  assert_eq(p.hb_backoff, 0)
  assert_eq(p.hb_deadline_ms, None)
}

///|
test "path cwnd: §7.2.1 slow start with utilization gate" {
  let p = @association.path_new(b"ss", 0UL)
  // Send one full initial window; the SACK acknowledging all of it grows
  // cwnd by min(acked, PMDCS) = 1476.
  p.on_packet_sent(4380, 0UL)
  p.on_cwnd_update(1476, 0)
  assert_eq(p.cwnd, 5856)
  assert_eq(p.flightsize, 2904)
  // Under-utilized window (app-limited): no slow-start growth.
  p.on_cwnd_update(1476, 0)
  assert_eq(p.cwnd, 5856)
  assert_eq(p.flightsize, 1428)
  // Batched re-fill through the `bytes_sent` parameter puts the window
  // back above cwnd; the fully-utilized ack grows cwnd again.
  p.on_cwnd_update(1476, 5000)
  assert_eq(p.cwnd, 7332)
  assert_eq(p.flightsize, 4952)
}

///|
test "path cwnd: §7.2.2 partial_bytes_acked congestion avoidance both clauses" {
  let p = @association.path_new(b"ca", 0UL)
  // Force congestion-avoidance mode by lowering ssthresh below cwnd.
  p.ssthresh = 4000
  p.on_packet_sent(8780, 0UL)
  // Accumulate below cwnd: no growth.
  p.on_cwnd_update(2000, 0)
  assert_eq(p.partial_bytes_acked, 2000)
  assert_eq(p.cwnd, 4380)
  // Crossing cwnd with a fully-utilized window: cwnd += PMDCS, remainder
  // stays in partial_bytes_acked.
  p.on_cwnd_update(3000, 0)
  assert_eq(p.partial_bytes_acked, 620)
  assert_eq(p.cwnd, 5856)
  // Under-utilized overflow (pre-SACK flightsize < cwnd): accumulator is
  // clamped to cwnd and cwnd must NOT grow. The path is not fully drained
  // (50 bytes stay outstanding), so no R2 reset interferes.
  p.flightsize = 100
  p.partial_bytes_acked = 6000
  p.on_cwnd_update(50, 0)
  assert_eq(p.partial_bytes_acked, 5856)
  assert_eq(p.cwnd, 5856)
  assert_eq(p.flightsize, 50)
  // Draining everything: partial_bytes_acked re-initialized, T3 off (R2).
  p.on_cwnd_update(50, 0)
  assert_eq(p.flightsize, 0)
  assert_eq(p.partial_bytes_acked, 0)
  assert_eq(p.t3_deadline_ms, None)
}

///|
test "path heartbeat: deadline schedule with ±50% jitter clamp and probing backoff" {
  let p = @association.path_new(b"hb", 1000UL)
  // deadline = now + max(RTO, RTO.Min) + HB.interval (+ jitter, no backoff):
  // 1000 + 1000 + 30000 = 32000.
  p.on_hb_send(1000UL, 0)
  assert_eq(p.hb_deadline_ms, Some(32000UL))
  p.on_hb_send(1000UL, 15000)
  assert_eq(p.hb_deadline_ms, Some(47000UL))
  p.on_hb_send(1000UL, -15000)
  assert_eq(p.hb_deadline_ms, Some(17000UL))
  // Jitter beyond ±HB.interval is clamped to the boundary: the +clamp
  // case lands at now + base + interval + HB.interval = 62000, the -clamp
  // case at the floor now + max(RTO, RTO.Min) = 2000.
  p.on_hb_send(1000UL, 999999)
  assert_eq(p.hb_deadline_ms, Some(62000UL))
  p.on_hb_send(1000UL, -999999)
  assert_eq(p.hb_deadline_ms, Some(2000UL))
  // Timeout: error counted, backoff level raised, deadline disarmed.
  p.on_hb_timeout(17000UL)
  assert_eq(p.error_count, 1)
  assert_eq(p.hb_backoff, 1)
  assert_eq(p.hb_deadline_ms, None)
  // Backoff doubles the probe interval for the next send.
  p.on_hb_send(17000UL, 0)
  assert_eq(p.hb_deadline_ms, Some(78000UL))
  // ACK: clears counters, marks active, and turns the exchange into an
  // RTT sample (now - hb_sent_ms = 17500 - 17000 = 500 ms).
  p.on_hb_ack(17500UL)
  assert_eq(p.error_count, 0)
  assert_eq(p.hb_backoff, 0)
  assert_eq(p.state, @association.PathStateKind::Active)
  assert_eq(p.srtt_ms, 500UL)
  assert_eq(p.rttvar_ms, 250UL)
  assert_eq(p.rto_ms, 1500UL)
  assert_eq(p.hb_deadline_ms, None)
  assert_eq(p.hb_sent_ms, None)
}

///|
test "path heartbeat: negative jitter floors at now + max(RTO, RTO.Min)" {
  let p = @association.path_new(
    b"floor",
    0UL,
    hb_interval_ms=100UL,
    rto_min_ms=5000UL,
  )
  // RTO=1000 < RTO.Min=5000 -> base = 5000; interval 100; jitter clamped
  // to -100 -> floor at now + base (never earlier than the HB RTO window).
  p.on_hb_send(0UL, -999999)
  assert_eq(p.hb_deadline_ms, Some(5000UL))
  // Backoff shifts the interval component only: 5000 + 5000 + (100 << 1).
  p.on_hb_timeout(5000UL)
  p.on_hb_send(5000UL, 0)
  assert_eq(p.hb_deadline_ms, Some(10200UL))
}

///|
test "path §6.4: flightsize migration conservation across two paths" {
  let a = @association.path_new(b"old", 0UL)
  let b = @association.path_new(b"new", 0UL)
  a.on_packet_sent(1476, 10UL)
  assert_eq(a.flightsize, 1476)
  assert_eq(a.t3_deadline_ms, Some(1010UL))
  assert_eq(b.flightsize, 0)
  // Move 1000 bytes of outstanding data from path a to path b.
  a.on_flightsize_change(-1000)
  b.on_flightsize_change(1000)
  assert_eq(a.flightsize, 476)
  assert_eq(b.flightsize, 1000)
  // Conservation: 1476 == 476 + 1000.
  assert_eq(a.flightsize + b.flightsize, 1476)
  // Migration does not touch timers (rule F1: timers keep running).
  assert_eq(a.t3_deadline_ms, Some(1010UL))
  assert_eq(b.t3_deadline_ms, None)
  // Floor at zero on over-debits.
  a.on_flightsize_change(-5000)
  assert_eq(a.flightsize, 0)
  // Acknowledging migrated data on b obeys its own utilization gate.
  b.on_cwnd_update(1000, 0)
  assert_eq(b.flightsize, 0)
  assert_eq(b.cwnd, 4380)
  assert_eq(b.t3_deadline_ms, None)
  assert_eq(b.partial_bytes_acked, 0)
}
