///|
/// RFC 9260 phase-B step 1: per-destination-path state machine.
///
/// This file implements the RFC 9260 §14.3 "Per Transport Address Data"
/// state for one peer destination transport address: the §6.3.1 Jacobson/
/// Karels RTT/RTO estimator (C1-C7/G1), the §6.3.2/§6.3.3 T3-rtx timer
/// hooks (R1/E1/E2/E4), the §7.2.1/§7.2.2 congestion window (slow start +
/// partial_bytes_acked congestion avoidance), the §6.4 cross-path
/// flightsize accounting, and the §8.2/§8.3 heartbeat-driven reachability
/// (error counting, exponential probing backoff, ACTIVE/INACTIVE marks).
///
/// The state machine is pure and deterministic: no global state, no I/O,
/// no wall clock — every mutation is driven by an explicit `now_ms` and
/// caller-supplied jitter, so unit tests fix the timeline exactly.

///|
/// Reachability state of one destination transport address
/// (RFC 9260 §14.3 `state`: UNCONFIRMED / ACTIVE / INACTIVE).
#derive(Debug, Eq)
pub(all) enum PathStateKind {
  /// Learned address not yet confirmed by a HEARTBEAT ACK or a DATA
  /// acknowledgement (RFC 9260 §5.4 path verification pending).
  Unconfirmed
  /// Confirmed reachable destination transport address.
  Active
  /// Marked down after the error counter exceeded the threshold (§8.2).
  Inactive
}

///|
/// Per-path state (RFC 9260 §14.3 fields plus the RTO bounds / HB interval
/// configuration needed to keep C6/C7 clamps and the §8.3 schedule
/// self-contained). All times are caller-supplied milliseconds.
#derive(Debug, Eq)
pub(all) struct PathState {
  /// Opaque caller identity (address key / HEARTBEAT nonce base).
  token : Bytes
  /// §14.3 `state`: UNCONFIRMED / ACTIVE / INACTIVE.
  mut state : PathStateKind
  /// §14.3 Error Count (§8.2 T3 expiries + §8.3 unanswered heartbeats).
  mut error_count : Int32
  /// §14.3 Error Threshold (default Path.Max.Retrans = 5, §16).
  mut error_threshold : Int32
  /// §7.2 congestion window in bytes.
  mut cwnd : Int32
  /// §7.2 slow-start threshold in bytes.
  mut ssthresh : Int32
  /// §7.2.2 partial_bytes_acked congestion-avoidance accumulator.
  mut partial_bytes_acked : Int32
  /// §6.3.1 SRTT (rules C2/C3).
  mut srtt_ms : UInt64
  /// §6.3.1 RTTVAR (rules C2/C3, G1).
  mut rttvar_ms : UInt64
  /// §6.3.1 RTO (C1/C6/C7, E2 backoff).
  mut rto_ms : UInt64
  /// C1 gate: has an RTT measurement ever been applied to this path?
  mut has_rtt : Bool
  /// Current Sans-I/O SCTP-layer path MTU in bytes (IP header overhead is
  /// accounted for by the host; default 1500 gives PMDCS = 1472).
  mut pmtu : Int32
  /// PMDCS = PMTU - 12 (SCTP common header) - 16 (DATA chunk header, RFC 9260 §3.3.1).
  mut pmdcs : Int32
  /// T3-rtx deadline (rule R1) or `None` when disarmed (R2, post-E3).
  mut t3_deadline_ms : UInt64?
  /// Next HEARTBEAT deadline (§8.3) or `None` when not scheduled.
  mut hb_deadline_ms : UInt64?
  /// Consecutive unanswered-HEARTBEAT probing backoff level (§8.3).
  mut hb_backoff : Int32
  /// §14.3 `last-time`: when the last chunk went out on this path.
  mut last_sent_ms : UInt64?
  /// Outstanding bytes charged to this path (§6.4 migration accounting).
  mut flightsize : Int32
  /// RTO.Initial (§16: 1000 ms; rule C1 before the first RTT sample).
  rto_initial_ms : UInt64
  /// RTO.Min (rule C6 clamp, §16: 1000 ms).
  rto_min_ms : UInt64
  /// RTO.Max (rules C6/C7 and E2 cap, §16: 60000 ms).
  rto_max_ms : UInt64
  /// HB.interval (§16: 30000 ms).
  hb_interval_ms : UInt64
  /// Time the outstanding HEARTBEAT was sent (feeds the §8.3 RTT sample).
  mut hb_sent_ms : UInt64?
}

///|
/// Creates a fresh path in the UNCONFIRMED state with the §7.2.1 initial
/// congestion window `min(4 * MTU, max(2 * MTU, 4380))` (MTU = PMTU,
/// default 1500 -> cwnd = ssthresh = 4380), `pmdcs = pmtu - 12 - 16` (SCTP
/// common header + 16B DATA chunk header per RFC 9260 §3.3.1), `ssthresh` arbitrarily high
/// (§7.2.1: "e.g. the size of the largest-possible advertised window") and
/// RTO = RTO.Initial per rule C1. All RFC 9260 §16 defaults can be
/// overridden through the optional parameters.
pub fn path_new(
  token : Bytes,
  now_ms : UInt64,
  pmtu~ : Int32 = 1500,
  error_threshold~ : Int32 = 5,
  rto_initial_ms~ : UInt64 = 1000UL,
  rto_min_ms~ : UInt64 = 1000UL,
  rto_max_ms~ : UInt64 = 60000UL,
  hb_interval_ms~ : UInt64 = 30000UL,
) -> PathState {
  ignore(now_ms)
  let init_cwnd = min_int(4 * pmtu, max_int(2 * pmtu, 4380))
  {
    token,
    state: Unconfirmed,
    error_count: 0,
    error_threshold,
    cwnd: init_cwnd,
    ssthresh: 2147483647,
    partial_bytes_acked: 0,
    srtt_ms: 0UL,
    rttvar_ms: 0UL,
    rto_ms: rto_initial_ms,
    has_rtt: false,
    pmtu,
    pmdcs: max_int(pmtu - 28, 4),
    t3_deadline_ms: None,
    hb_deadline_ms: None,
    hb_backoff: 0,
    last_sent_ms: None,
    flightsize: 0,
    rto_initial_ms,
    rto_min_ms,
    rto_max_ms,
    hb_interval_ms,
    hb_sent_ms: None,
  }
}

///|
fn clamp_rto(rto : UInt64, rto_min : UInt64, rto_max : UInt64) -> UInt64 {
  let mut v = if rto < rto_min { rto_min } else { rto }
  if v > rto_max {
    v = rto_max
  }
  v
}

///|
/// Applies one RTT sample (RFC 9260 §6.3.1). First sample: rule C2
/// (`SRTT = R`, `RTTVAR = R/2`); later samples: rule C3 with RTO.Alpha =
/// 1/8 and RTO.Beta = 1/4 in integer arithmetic, using the pre-update
/// SRTT for RTTVAR; then `RTO = SRTT + 4 * RTTVAR` clamped to
/// [RTO.Min, RTO.Max] (rules C6/C7). Rule G1: whenever a computed RTTVAR
/// is 0 it is adjusted to the 1 ms clock granularity. Rules C4 (at most
/// one measurement per round trip) and C5 (Karn: never sample
/// retransmissions) are enforced by the caller choosing which samples to
/// feed in; `on_hb_ack` feeds the HEARTBEAT-derived sample.
pub fn PathState::on_rtt_sample(
  self : PathState,
  sample_ms : UInt64,
  now_ms : UInt64,
) -> Unit {
  ignore(now_ms)
  if self.has_rtt {
    let diff = if self.srtt_ms > sample_ms {
      self.srtt_ms - sample_ms
    } else {
      sample_ms - self.srtt_ms
    }
    let rttvar = (3UL * self.rttvar_ms + diff) / 4UL
    self.rttvar_ms = if rttvar == 0UL { 1UL } else { rttvar }
    self.srtt_ms = (7UL * self.srtt_ms + sample_ms) / 8UL
  } else {
    self.has_rtt = true
    self.srtt_ms = sample_ms
    self.rttvar_ms = sample_ms / 2UL
    if self.rttvar_ms == 0UL {
      self.rttvar_ms = 1UL
    }
  }
  self.rto_ms = clamp_rto(
    self.srtt_ms + 4UL * self.rttvar_ms,
    self.rto_min_ms,
    self.rto_max_ms,
  )
}

///|
/// Charges `bytes` of DATA to this path and applies timer rule R1: if the
/// T3-rtx timer of this address is not running, start it so it expires
/// after the current (possibly back-off doubled) RTO.
pub fn PathState::on_packet_sent(
  self : PathState,
  bytes : Int32,
  now_ms : UInt64,
) -> Unit {
  self.flightsize = self.flightsize + bytes
  self.last_sent_ms = Some(now_ms)
  if self.t3_deadline_ms is None {
    self.t3_deadline_ms = Some(now_ms + self.rto_ms)
  }
}

///|
/// Moves `delta` bytes of outstanding data onto (positive) or off
/// (negative) this path — the §6.4 cross-path migration hook. Flightsize
/// is floored at 0; T3-rtx state is left untouched (rule F1: retransmission
/// timers keep running when the endpoint switches addresses).
pub fn PathState::on_flightsize_change(self : PathState, delta : Int32) -> Unit {
  self.flightsize = max_int(self.flightsize + delta, 0)
}

///|
/// Applies one SACK-driven congestion-window update (§7.2.1 slow start +
/// §7.2.2 congestion avoidance). `bytes_acked` is the total size of DATA
/// chunks newly acknowledged on this path; `bytes_sent` batches DATA bytes
/// transmitted to this path since the previous update (0 when the caller
/// already charged them via `on_packet_sent`). The pre-ack flightsize
/// (§7.2.2 "before the arrival of the SACK chunk") drives the
/// fully-utilized checks: slow start grows `cwnd` by
/// `min(bytes_acked, PMDCS)` only while `cwnd <= ssthresh` and the window
/// was fully utilized; congestion avoidance accumulates
/// `partial_bytes_acked` and grows `cwnd` by PMDCS once it reaches `cwnd`,
/// clamping the accumulator instead when the window was under-utilized.
/// Any acknowledgement clears the §8.2 path error counter. When the update
/// drains all outstanding data, T3-rtx is turned off (rule R2) and
/// `partial_bytes_acked` is re-initialized (§7.2.2).
pub fn PathState::on_cwnd_update(
  self : PathState,
  bytes_acked : Int32,
  bytes_sent : Int32,
) -> Unit {
  let pre_flight = self.flightsize + bytes_sent
  self.flightsize = max_int(pre_flight - bytes_acked, 0)
  if bytes_acked > 0 {
    self.error_count = 0
    if self.cwnd <= self.ssthresh {
      // §7.2.1 slow start: grow by min(acked bytes, L * PMDCS) with L = 1,
      // only when the congestion window was fully utilized.
      if pre_flight >= self.cwnd {
        self.cwnd = self.cwnd + min_int(bytes_acked, self.pmdcs)
      }
    } else {
      // §7.2.2 congestion avoidance via partial_bytes_acked.
      self.partial_bytes_acked = self.partial_bytes_acked + bytes_acked
      if self.partial_bytes_acked > self.cwnd && pre_flight < self.cwnd {
        // Under-utilized sender: clamp the accumulator, no growth.
        self.partial_bytes_acked = self.cwnd
      } else if self.partial_bytes_acked >= self.cwnd && pre_flight >= self.cwnd {
        self.partial_bytes_acked = self.partial_bytes_acked - self.cwnd
        self.cwnd = self.cwnd + self.pmdcs
      }
    }
  }
  if self.flightsize == 0 {
    // RFC 9260 §6.3.2 R2 + §7.2.2: all outstanding data acknowledged.
    self.t3_deadline_ms = None
    self.partial_bytes_acked = 0
  }
}

///|
/// RFC 9260 §6.3.3 E1/E2 + §8.2: the T3-rtx timer expired on this path.
/// Collapses `ssthresh = max(cwnd / 2, 4 * PMDCS)` and `cwnd = PMDCS`
/// (E1 / §7.2.3), resets partial_bytes_acked, doubles RTO capped at
/// RTO.Max (E2), counts one path error (§8.2) and disarms T3; the
/// retransmission re-arms it via `on_t3_retransmit_sent` / `on_packet_sent`
/// (rules E4/R1).
pub fn PathState::on_t3_timeout(self : PathState, now_ms : UInt64) -> Unit {
  ignore(now_ms)
  self.ssthresh = max_int(self.cwnd / 2, 4 * self.pmdcs)
  self.cwnd = self.pmdcs
  self.partial_bytes_acked = 0
  let doubled = self.rto_ms * 2UL
  self.rto_ms = if doubled > self.rto_max_ms {
    self.rto_max_ms
  } else {
    doubled
  }
  self.note_error()
  self.t3_deadline_ms = None
}

///|
/// RFC 9260 §6.3.3 E3/E4 with rule R1: the post-timeout retransmission
/// packet went out on this path; re-arm T3-rtx with the already backed-off
/// current RTO.
pub fn PathState::on_t3_retransmit_sent(
  self : PathState,
  now_ms : UInt64,
) -> Unit {
  self.t3_deadline_ms = Some(now_ms + self.rto_ms)
  self.last_sent_ms = Some(now_ms)
}

///|
/// §8.2/§8.3 shared error accounting: increments the path error counter
/// and marks the path INACTIVE once the count exceeds the threshold
/// (§8.2: "when the value in the error counter exceeds ... 'Path.Max.Retrans'").
/// While INACTIVE the counter stops increasing (§8.3).
fn PathState::note_error(self : PathState) -> Unit {
  if self.state is Inactive {
    return
  }
  self.error_count = self.error_count + 1
  if self.error_count > self.error_threshold {
    self.state = Inactive
  }
}

///|
/// Sends a HEARTBEAT (§8.3). Schedules the next HEARTBEAT deadline at
/// `now + max(RTO, RTO.Min) + HB.interval * 2^min(hb_backoff, 6) + jitter`
/// where `jitter_ms` is the caller-supplied ±50% HB.interval randomization
/// (values beyond ±HB.interval are clamped, and the jitter can never move
/// the deadline earlier than `now + max(RTO, RTO.Min)`). Consecutive
/// unanswered heartbeats widen the probing interval exponentially via
/// `hb_backoff` ("HB 退避"); a HEARTBEAT ACK resets it.
pub fn PathState::on_hb_send(
  self : PathState,
  now_ms : UInt64,
  jitter_ms : Int32,
) -> Unit {
  self.hb_sent_ms = Some(now_ms)
  let base = if self.rto_ms > self.rto_min_ms {
    self.rto_ms
  } else {
    self.rto_min_ms
  }
  let backoff = min_int(self.hb_backoff, 6)
  let interval = self.hb_interval_ms << backoff
  let hb_cap = if self.hb_interval_ms > 2147483647UL {
    2147483647
  } else {
    self.hb_interval_ms.to_int()
  }
  let jit = if jitter_ms > hb_cap {
    hb_cap
  } else if jitter_ms < -hb_cap {
    -hb_cap
  } else {
    jitter_ms
  }
  let deadline = now_ms + base + interval
  self.hb_deadline_ms = Some(
    if jit >= 0 {
      deadline + jit.to_uint64()
    } else {
      let sub = (-jit).to_uint64()
      let floor = now_ms + base
      if interval > sub {
        deadline - sub
      } else {
        floor
      }
    },
  )
}

///|
/// A HEARTBEAT was not acknowledged within one RTO (§8.3): count one path
/// error (INACTIVE paths stop counting per §8.3), raise the probing
/// backoff level and disarm the expired deadline. The next probe is
/// scheduled by the following `on_hb_send`.
pub fn PathState::on_hb_timeout(self : PathState, now_ms : UInt64) -> Unit {
  ignore(now_ms)
  self.note_error()
  self.hb_backoff = self.hb_backoff + 1
  self.hb_deadline_ms = None
}

///|
/// HEARTBEAT ACK received (§8.3): clear the error counter and the probing
/// backoff, mark the destination transport address as active, disarm the
/// pending HEARTBEAT deadline and take the RTT sample carried by the
/// exchange (`now - hb_sent_ms`) through the §6.3.1 estimator.
pub fn PathState::on_hb_ack(self : PathState, now_ms : UInt64) -> Unit {
  self.error_count = 0
  self.hb_backoff = 0
  self.hb_deadline_ms = None
  self.state = Active
  match self.hb_sent_ms {
    Some(sent) => {
      let sample = if now_ms > sent { now_ms - sent } else { 0UL }
      self.on_rtt_sample(sample, now_ms)
      self.hb_sent_ms = None
    }
    None => ()
  }
}

///|
/// Marks the path INACTIVE (§8.2 threshold exceeded / ULP request).
pub fn PathState::mark_inactive(self : PathState) -> Unit {
  self.state = Inactive
}

///|
/// Marks the path ACTIVE (path verification succeeded / ULP request).
pub fn PathState::mark_active(self : PathState) -> Unit {
  self.state = Active
}
