///|
/// A queued outbound DATA chunk tracked through transmission, SACK, retransmit,
/// and RFC 3758 PR-SCTP abandonment.
priv struct OutChunk {
  msg_id : Int32
  chunk : @packet.DataChunk
  reliability : ReliabilityPolicy
  created_ms : UInt64
  mut sent : Bool
  mut acked : Bool
  mut abandoned : Bool
  mut in_flight : Bool
  mut tx_count : Int32
  mut last_sent_ms : UInt64
  mut missing_reports : Int32
  mut needs_retransmit : Bool
  // RFC 9260 §7.2.4 step 5: the chunk was fast retransmitted and is
  // ineligible for a subsequent Fast Retransmit until T3 re-arms it.
  mut fast_rtx_done : Bool
  // Phase-B step 3 (RFC 9260 §6.4): destination path token of the last
  // transmission ("" before the first transmission). Drives the per-path
  // flightsize/cwnd accounting, the SACK-by-ownership updates and the
  // retransmission routing (fast retransmit stays on the original path).
  mut last_dest : Bytes
  // True while the chunk is marked for a §6.3.3 E4 T3-rtx retransmission:
  // the flush re-arms the destination path's timer with that path's own
  // (backed-off) RTO. False for fast-retransmit marks — §7.2.4 does not
  // touch the T3-rtx timer.
  mut rtx_is_t3 : Bool
}

///|
/// Result returned when flushing outbound data / PR-SCTP control chunks.
priv struct FlushBatch {
  chunks : Array[@packet.Chunk]
  retransmitted : Int32
  // A14 (RFC 9260 §3.3.1 / §6.1 / §6.2 I-bit; RFC 7053): true when the flush
  // stopped early because the congestion window / peer rwnd was exhausted —
  // the last DATA chunk is marked with the I-bit requesting an immediate SACK.
  window_limited : Bool
  // Phase-B step 3 (§6.4 routed flush): per-chunk destination token, first-
  // transmission marker and T3-re-arm marker, parallel to `chunks`.
  dests : Array[Bytes]
  retx : Array[Bool]
  t3_rearm : Array[Bool]
  // Number of PR-SCTP-abandoned chunks newly covered by the FORWARD_TSN
  // emitted in this batch (delta for ForwardTsnEvent.abandoned_chunks).
  forward_tsn_abandoned : Int32
}

///|
/// Sender-side transmission queue, RFC 9260 congestion control, Jacobson/Karels
/// RTT/RTO estimator, and RFC 3758 PR-SCTP abandonment engine.
priv struct SendQueue {
  mut next_tsn : UInt32
  mut peer_cum_tsn_ack : UInt32
  mut advanced_peer_ack_point : UInt32
  mut forward_tsn_dirty : Bool
  mut next_msg_id : Int32
  out_stream_ssn : Array[UInt32]
  queue : Array[OutChunk]
  mtu : Int32
  max_message_size : Int32
  mut peer_rwnd : UInt32
  mut cwnd : Int32
  mut ssthresh : Int32
  mut partial_bytes_acked : Int32
  mut srtt_ms : UInt64
  mut rttvar_ms : UInt64
  mut has_rtt : Bool
  mut rto_ms : UInt64
  rto_min_ms : UInt64
  rto_max_ms : UInt64
  mut t3_deadline_ms : UInt64?
  // RFC 9260 §7.2.4 Fast Recovery exit point (highest outstanding TSN at
  // FR entry). None when not in Fast Recovery.
  mut fast_recovery_exit : UInt32?
  // RFC 9260 §16 Association.Max.Retrans bookkeeping: consecutive T3-rtx
  // timeouts; cleared by any processed SACK (§9.2 / §6.3.2).
  mut t3_timeout_count : Int32
  // RFC 9260 §7.2.1 zero-window probing: exponential-backoff schedule for the
  // single probe chunk sent while the peer advertises rwnd == 0.
  mut probe_deadline_ms : UInt64?
  mut probe_backoff_ms : UInt64
  // Phase-B step 3 (RFC 9260 §1.3/§7.3): Association Maximum DATA Chunk
  // Size = min(PMDCS) over the destination paths. Set by the association
  // before every user-message enqueue; fragmentation uses
  // min(max_payload_size, AMDCS), so the single-path default (the PMDCS of
  // the default 1500-byte PMTU) never changes v0.4.0 chunking.
  mut am_dcs : Int32
  // Flightsize charges (destination token, bytes) released by PR-SCTP
  // abandonments since the last drain — the association applies them to the
  // owning PathStates (`on_flightsize_change(-bytes)`, §6.4 accounting).
  mut pending_abandoned : Array[(Bytes, Int32)]
  // Total DATA chunks abandoned by PR-SCTP (observability counter).
  mut abandoned_chunks : Int32
  // Last abandoned_chunks value reported to the observability event stream.
  mut reported_abandoned : Int32
  // Highest cumulative TSN covered by a previously emitted FORWARD_TSN.
  mut last_ft_cum_tsn : UInt32?
}

///|
fn u32_to_i32_sat(v : UInt32) -> Int32 {
  if v > 0x7FFFFFFFU {
    0x7FFFFFFF
  } else {
    v.reinterpret_as_int()
  }
}

///|
fn SendQueue::new(
  initial_tsn : UInt32,
  num_out_streams : UInt32,
  mtu : Int32,
  max_message_size : Int32,
  peer_rwnd : UInt32,
  rto_initial_ms : UInt64,
  rto_min_ms : UInt64,
  rto_max_ms : UInt64,
) -> SendQueue {
  let count = num_out_streams.reinterpret_as_int()
  let out_stream_ssn : Array[UInt32] = Array(capacity=count)
  for i = 0; i < count; i = i + 1 {
    out_stream_ssn.push(0U)
  }
  // RFC 9260 §7.2.1 initial congestion window and ssthresh
  let init_cwnd = min_int(4 * mtu, max_int(2 * mtu, 4380))
  let init_ssthresh = max_int(u32_to_i32_sat(peer_rwnd), 4 * mtu)
  let rto_min = if rto_min_ms < rto_initial_ms {
    rto_min_ms
  } else {
    rto_initial_ms
  }
  {
    next_tsn: initial_tsn,
    peer_cum_tsn_ack: initial_tsn - 1U,
    advanced_peer_ack_point: initial_tsn - 1U,
    forward_tsn_dirty: false,
    next_msg_id: 1,
    out_stream_ssn,
    queue: [],
    mtu,
    max_message_size,
    peer_rwnd,
    cwnd: init_cwnd,
    ssthresh: init_ssthresh,
    partial_bytes_acked: 0,
    srtt_ms: 0UL,
    rttvar_ms: 0UL,
    has_rtt: false,
    rto_ms: rto_initial_ms,
    rto_min_ms: rto_min,
    rto_max_ms,
    t3_deadline_ms: None,
    fast_recovery_exit: None,
    t3_timeout_count: 0,
    probe_deadline_ms: None,
    probe_backoff_ms: rto_initial_ms,
    am_dcs: DEFAULT_AM_DCS,
    pending_abandoned: [],
    abandoned_chunks: 0,
    reported_abandoned: 0,
    last_ft_cum_tsn: None,
  }
}

///|
fn SendQueue::is_empty(self : SendQueue) -> Bool {
  self.queue.length() == 0
}

///|
fn SendQueue::flight_bytes(self : SendQueue) -> Int32 {
  let mut total = 0
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.in_flight && !c.acked && !c.abandoned {
      total = total + max_int(1, c.chunk.payload.length())
    }
  }
  total
}

///|
/// Splits a user message into MTU-bounded DATA chunks and appends them to the queue.
fn SendQueue::enqueue_message(
  self : SendQueue,
  payload : Bytes,
  opts : SendOptions,
  now_ms : UInt64,
) -> Unit raise AssocError {
  if opts.stream_id >= self.out_stream_ssn.length().reinterpret_as_uint() {
    raise InvalidStream(opts.stream_id)
  }
  if payload.length() > self.max_message_size {
    raise MessageTooLarge(payload.length())
  }
  let sid = opts.stream_id.reinterpret_as_int()
  let ssn = if opts.unordered {
    0U
  } else {
    let cur = self.out_stream_ssn[sid]
    self.out_stream_ssn[sid] = @packet.ssn_inc(cur)
    cur
  }
  let msg_id = self.next_msg_id
  self.next_msg_id = self.next_msg_id + 1

  let total_len = payload.length()
  if total_len == 0 {
    raise PacketError(
      "RFC 9260 §3.3.1: DATA chunk user payload must not be empty",
    )
  }

  let mut offset = 0
  // RFC 9260 §1.3/§7.3: fragments are bounded by the AMDCS — the smallest
  // PMDCS over the destination paths — capped by the configured
  // max_payload_size. Single-path mode: AMDCS defaults to the PMDCS of the
  // 1500-byte PMTU, so min() keeps the v0.4.0 chunk size.
  let frag_size = min_int(self.mtu, self.am_dcs)
  while offset < total_len {
    let end = min_int(offset + frag_size, total_len)
    let frag_payload = payload[offset:end].to_owned()
    let tsn = self.next_tsn
    self.next_tsn = self.next_tsn + 1U
    self.queue.push({
      msg_id,
      chunk: {
        tsn,
        stream_id: opts.stream_id,
        stream_seq: ssn,
        ppid: opts.ppid,
        unordered: opts.unordered,
        beginning: offset == 0,
        ending: end == total_len,
        immediate: false,
        payload: frag_payload,
      },
      reliability: opts.reliability,
      created_ms: now_ms,
      sent: false,
      acked: false,
      abandoned: false,
      in_flight: false,
      tx_count: 0,
      last_sent_ms: 0UL,
      missing_reports: 0,
      needs_retransmit: false,
      fast_rtx_done: false,
      last_dest: b"",
      rtx_is_t3: false,
    })
    offset = end
  }
}

///|
fn SendQueue::abandon_message(self : SendQueue, msg_id : Int32) -> Unit {
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.msg_id == msg_id && !c.acked && !c.abandoned {
      // Phase-B step 3 (§6.4): a chunk abandoned while outstanding keeps
      // its flightsize charge on its owning path forever unless reported —
      // record the charge so the association can release it from the
      // PathState. Unsent chunks were never charged.
      if c.sent {
        self.pending_abandoned.push(
          (c.last_dest, max_int(1, c.chunk.payload.length())),
        )
      }
      c.abandoned = true
      c.in_flight = false
      c.needs_retransmit = false
      self.abandoned_chunks = self.abandoned_chunks + 1
    }
  }
}

///|
fn SendQueue::should_abandon_on_rtx(c : OutChunk, now_ms : UInt64) -> Bool {
  match c.reliability {
    Reliable => false
    MaxRetransmits(max_r) => {
      let limit = if max_r < 0 { 0 } else { max_r }
      c.tx_count > limit
    }
    TimedMs(ttl) => now_ms >= c.created_ms && now_ms - c.created_ms >= ttl
  }
}

///|
/// Checks TimedMs policies across all queued chunks and updates the PR-SCTP
/// advanced peer ack point.
fn SendQueue::check_timed_abandonments(
  self : SendQueue,
  now_ms : UInt64,
) -> Unit {
  let to_abandon : Array[Int32] = []
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if !c.acked && !c.abandoned {
      match c.reliability {
        TimedMs(ttl) =>
          if now_ms >= c.created_ms && now_ms - c.created_ms >= ttl {
            to_abandon.push(c.msg_id)
          }
        _ => ()
      }
    }
  }
  for i = 0; i < to_abandon.length(); i = i + 1 {
    self.abandon_message(to_abandon[i])
  }
  self.recompute_advanced_ack_point()
}

///|
fn SendQueue::recompute_advanced_ack_point(self : SendQueue) -> Unit {
  let mut adv = self.peer_cum_tsn_ack
  let mut saw_abandoned = false
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.chunk.tsn == adv + 1U && (c.acked || c.abandoned) {
      adv = c.chunk.tsn
      if c.abandoned {
        saw_abandoned = true
      }
    } else if @packet.tsn_le(c.chunk.tsn, adv) {
      if c.abandoned {
        saw_abandoned = true
      }
    } else {
      break
    }
  }
  if saw_abandoned && @packet.tsn_gt(adv, self.advanced_peer_ack_point) {
    self.advanced_peer_ack_point = adv
    self.forward_tsn_dirty = true
  } else if @packet.tsn_gt(self.peer_cum_tsn_ack, self.advanced_peer_ack_point) {
    self.advanced_peer_ack_point = self.peer_cum_tsn_ack
  }
}

///|
fn SendQueue::build_forward_tsn(
  self : SendQueue,
) -> (@packet.ForwardTsnChunk, Int32)? {
  if !@packet.tsn_gt(self.advanced_peer_ack_point, self.peer_cum_tsn_ack) {
    return None
  }
  let streams : Array[@packet.ForwardTsnStream] = []
  let mut newly_abandoned = 0
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.abandoned && @packet.tsn_le(c.chunk.tsn, self.advanced_peer_ack_point) {
      let already_reported = match self.last_ft_cum_tsn {
        Some(prev) => @packet.tsn_le(c.chunk.tsn, prev)
        None => false
      }
      if !already_reported {
        newly_abandoned = newly_abandoned + 1
      }
    }
    if c.abandoned &&
      !c.chunk.unordered &&
      @packet.tsn_le(c.chunk.tsn, self.advanced_peer_ack_point) {
      let mut found = false
      for j = 0; j < streams.length(); j = j + 1 {
        if streams[j].stream_id == c.chunk.stream_id {
          if @packet.ssn_lt(streams[j].stream_seq, c.chunk.stream_seq) {
            streams[j] = {
              stream_id: c.chunk.stream_id,
              stream_seq: c.chunk.stream_seq,
            }
          }
          found = true
          break
        }
      }
      if !found {
        streams.push({
          stream_id: c.chunk.stream_id,
          stream_seq: c.chunk.stream_seq,
        })
      }
    }
  }
  self.last_ft_cum_tsn = Some(self.advanced_peer_ack_point)
  Some(
    ({ new_cum_tsn: self.advanced_peer_ack_point, streams, }, newly_abandoned),
  )
}

///|
fn SendQueue::update_rto(self : SendQueue, sample_ms : UInt64) -> Unit {
  if !self.has_rtt {
    self.srtt_ms = sample_ms
    self.rttvar_ms = sample_ms / 2UL
    self.has_rtt = true
  } else {
    let diff = if self.srtt_ms >= sample_ms {
      self.srtt_ms - sample_ms
    } else {
      sample_ms - self.srtt_ms
    }
    self.rttvar_ms = (3UL * self.rttvar_ms + diff) / 4UL
    self.srtt_ms = (7UL * self.srtt_ms + sample_ms) / 8UL
  }
  let mut next_rto = self.srtt_ms + 4UL * self.rttvar_ms
  if next_rto < self.rto_min_ms {
    next_rto = self.rto_min_ms
  }
  if next_rto > self.rto_max_ms {
    next_rto = self.rto_max_ms
  }
  self.rto_ms = next_rto
}

///|
/// Returns the number of consecutive T3-rtx timeouts without peer response
/// (RFC 9260 §16 Association.Max.Retrans enforcement input).
fn SendQueue::timeout_count(self : SendQueue) -> Int32 {
  self.t3_timeout_count
}

///|
/// Acknowledges all queued chunks up to peer_cum_tsn (e.g., from SHUTDOWN chunk).
/// Rejects future TSNs >= self.next_tsn to prevent premature pruning of unsent chunks.
/// Returns the (destination token, bytes) pairs of implicitly acknowledged
/// outstanding chunks so the association can release their per-path
/// flightsize charges (RFC 9260 §6.4).
fn SendQueue::ack_up_to(
  self : SendQueue,
  cum_tsn : UInt32,
) -> Array[(Bytes, Int32)] {
  let by_path : Array[(Bytes, Int32)] = []
  if !@packet.tsn_lt(cum_tsn, self.next_tsn) {
    return by_path
  }
  if @packet.tsn_gt(cum_tsn, self.peer_cum_tsn_ack) {
    for i = 0; i < self.queue.length(); i = i + 1 {
      let c = self.queue[i]
      if !c.acked && !c.abandoned && @packet.tsn_le(c.chunk.tsn, cum_tsn) {
        c.acked = true
        c.in_flight = false
        if c.sent {
          by_path.push((c.last_dest, max_int(1, c.chunk.payload.length())))
        }
      }
    }
    self.peer_cum_tsn_ack = cum_tsn
    if @packet.tsn_gt(cum_tsn, self.advanced_peer_ack_point) {
      self.advanced_peer_ack_point = cum_tsn
      self.forward_tsn_dirty = false
    }
    self.prune_acked()
  }
  by_path
}

///|
fn SendQueue::prune_acked(self : SendQueue) -> Unit {
  let kept : Array[OutChunk] = []
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if @packet.tsn_gt(c.chunk.tsn, self.peer_cum_tsn_ack) {
      kept.push(c)
    }
  }
  self.queue.clear()
  for i = 0; i < kept.length(); i = i + 1 {
    self.queue.push(kept[i])
  }
  if self.queue.length() == 0 {
    self.t3_deadline_ms = None
    self.forward_tsn_dirty = false
  }
}

///|
/// Phase-B step 3: what a processed SACK contributes to the per-path
/// (§6.4/§14.3) accounting — the flightsize charges released by the newly
/// acknowledged chunks, keyed by the path the chunks were originally sent
/// to, plus the destination paths whose chunks entered Fast Retransmit
/// (§7.2.4 step 2 per-destination window cut).
priv struct SackOutcome {
  by_path : Array[(Bytes, Int32)]
  fast_rtx_paths : Array[Bytes]
  rtt_sample : UInt64?
  cwnd_before : Int32
  cwnd_after : Int32
  ssthresh_after : Int32
  fast_rtx_triggered : Bool
}

///|
/// Processes an incoming SACK chunk: updates cumulative/gap acknowledgements,
/// triggers 3-missing-report fast retransmit with the RFC 9260 §7.2.4 Fast
/// Recovery state machine, updates cwnd and RTO, clears the consecutive
/// T3-timeout counter (§9.2), and resets zero-window probing when the window
/// reopens. Returns the per-path contribution (see `SackOutcome`).
fn SendQueue::on_sack(
  self : SendQueue,
  sack : @packet.SackChunk,
  now_ms : UInt64,
) -> SackOutcome {
  let acked_by_path : Array[(Bytes, Int32)] = []
  let fr_marked_paths : Array[Bytes] = []
  let cwnd_before = self.cwnd
  if @packet.tsn_lt(sack.cum_tsn_ack, self.peer_cum_tsn_ack) ||
    !@packet.tsn_lt(sack.cum_tsn_ack, self.next_tsn) {
    return {
      by_path: acked_by_path,
      fast_rtx_paths: fr_marked_paths,
      rtt_sample: None,
      cwnd_before,
      cwnd_after: self.cwnd,
      ssthresh_after: self.ssthresh,
      fast_rtx_triggered: false,
    }
  }
  self.peer_rwnd = sack.a_rwnd

  // RFC 9260 §9.2 / §6.3.2: reception of a packet from the peer clears the
  // retransmission error counter.
  self.t3_timeout_count = 0

  // RFC 9260 §7.2.1: the advertised window reopened — stop zero-window
  // probing and restore normal (full-throughput) transmission.
  if sack.a_rwnd > 0U {
    self.probe_deadline_ms = None
    self.probe_backoff_ms = self.rto_ms
  }

  let cum_advanced = @packet.tsn_gt(sack.cum_tsn_ack, self.peer_cum_tsn_ack)
  let mut bytes_newly_acked = 0
  let mut highest_newly_acked : UInt32? = None
  let mut rtt_sample : UInt64? = None

  // 1. Cumulative acks
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if @packet.tsn_le(c.chunk.tsn, sack.cum_tsn_ack) {
      if !c.acked {
        c.acked = true
        c.needs_retransmit = false
        let was_in_flight = c.in_flight
        c.in_flight = false
        if was_in_flight {
          bytes_newly_acked = bytes_newly_acked +
            max_int(1, c.chunk.payload.length())
        }
        // RFC 9260 §6.4 flightsize conservation: every chunk with
        // `c.sent && !c.abandoned` holds exactly one charge on `c.last_dest`,
        // even if temporarily marked `needs_retransmit = true` (which clears
        // `in_flight` without decrementing PathState.flightsize). Release that
        // charge unconditionally upon first acknowledgement.
        if c.sent && !c.abandoned {
          acked_by_path.push(
            (c.last_dest, max_int(1, c.chunk.payload.length())),
          )
        }
        if c.tx_count == 1 && !c.abandoned && now_ms >= c.last_sent_ms {
          rtt_sample = Some(now_ms - c.last_sent_ms)
        }
        highest_newly_acked = match highest_newly_acked {
          None => Some(c.chunk.tsn)
          Some(prev) =>
            if @packet.tsn_gt(c.chunk.tsn, prev) {
              Some(c.chunk.tsn)
            } else {
              Some(prev)
            }
        }
      }
    }
  }

  // 2. Gap Ack Blocks
  for g = 0; g < sack.gap_blocks.length(); g = g + 1 {
    let blk = sack.gap_blocks[g]
    if blk.start == 0U || blk.end < blk.start {
      continue
    }
    let gap_start = sack.cum_tsn_ack + blk.start
    let gap_end = sack.cum_tsn_ack + blk.end
    if !@packet.tsn_lt(gap_end, self.next_tsn) {
      continue
    }
    for i = 0; i < self.queue.length(); i = i + 1 {
      let c = self.queue[i]
      if @packet.tsn_ge(c.chunk.tsn, gap_start) &&
        @packet.tsn_le(c.chunk.tsn, gap_end) {
        if !c.acked {
          c.acked = true
          c.needs_retransmit = false
          let was_in_flight = c.in_flight
          c.in_flight = false
          if was_in_flight {
            bytes_newly_acked = bytes_newly_acked +
              max_int(1, c.chunk.payload.length())
          }
          if c.sent && !c.abandoned {
            acked_by_path.push(
              (c.last_dest, max_int(1, c.chunk.payload.length())),
            )
          }
          if c.tx_count == 1 && !c.abandoned && now_ms >= c.last_sent_ms {
            rtt_sample = Some(now_ms - c.last_sent_ms)
          }
          highest_newly_acked = match highest_newly_acked {
            None => Some(c.chunk.tsn)
            Some(prev) =>
              if @packet.tsn_gt(c.chunk.tsn, prev) {
                Some(c.chunk.tsn)
              } else {
                Some(prev)
              }
          }
        }
      }
    }
  }

  // 3. RFC 9260 §7.2.4 Fast Retransmit (3 missing reports, HTNA algorithm).
  // While in Fast Recovery: no further cwnd reduction (step 6), chunks once
  // fast retransmitted are ineligible (step 5), and newly-detected missing
  // chunks are retransmitted immediately ignoring cwnd (step 3).
  let mut fast_rtx_triggered = false
  let mut hna : UInt32? = None
  match highest_newly_acked {
    Some(hi) => {
      hna = Some(hi)
      let to_abandon : Array[Int32] = []
      for i = 0; i < self.queue.length(); i = i + 1 {
        let c = self.queue[i]
        if c.sent && !c.acked && !c.abandoned && @packet.tsn_lt(c.chunk.tsn, hi) {
          if !c.fast_rtx_done {
            c.missing_reports = c.missing_reports + 1
            if c.missing_reports >= 3 {
              if SendQueue::should_abandon_on_rtx(c, now_ms) {
                to_abandon.push(c.msg_id)
              } else {
                c.needs_retransmit = true
                c.in_flight = false
                c.missing_reports = 0
                c.fast_rtx_done = true
                fast_rtx_triggered = true
                push_unique_path(fr_marked_paths, c.last_dest)
              }
            }
          }
        }
      }
      for i = 0; i < to_abandon.length(); i = i + 1 {
        self.abandon_message(to_abandon[i])
      }
    }
    None => ()
  }

  // RFC 9260 §7.2.4: while in Fast Recovery, a SACK chunk that advances the
  // Cumulative TSN Ack Point increments the miss indications for ALL TSNs
  // reported missing in the SACK (not only those prior to the HTNA). A third
  // report re-marks the chunk for the FR-period retransmission (sent ignoring
  // cwnd) without any further cwnd reduction. Chunks already fast
  // retransmitted stay ineligible (step 5) until T3 re-arms them.
  if self.fast_recovery_exit is Some(_) && cum_advanced {
    // Highest TSN the SACK reports about: the furthest Gap Ack Block end
    // (TSNs beyond it are unknown to the receiver, not "reported missing").
    let mut reported_upper : UInt32 = sack.cum_tsn_ack
    for g = 0; g < sack.gap_blocks.length(); g = g + 1 {
      let blk = sack.gap_blocks[g]
      if blk.start == 0U || blk.end < blk.start {
        continue
      }
      let gap_end = sack.cum_tsn_ack + blk.end
      if @packet.tsn_gt(gap_end, reported_upper) &&
        @packet.tsn_lt(gap_end, self.next_tsn) {
        reported_upper = gap_end
      }
    }
    let to_abandon_fr : Array[Int32] = []
    for i = 0; i < self.queue.length(); i = i + 1 {
      let c = self.queue[i]
      if c.sent &&
        !c.acked &&
        !c.abandoned &&
        @packet.tsn_gt(c.chunk.tsn, sack.cum_tsn_ack) &&
        @packet.tsn_lt(c.chunk.tsn, reported_upper) {
        if !c.fast_rtx_done {
          c.missing_reports = c.missing_reports + 1
          if c.missing_reports >= 3 {
            if SendQueue::should_abandon_on_rtx(c, now_ms) {
              to_abandon_fr.push(c.msg_id)
            } else {
              c.needs_retransmit = true
              c.in_flight = false
              c.missing_reports = 0
              c.fast_rtx_done = true
            }
          }
        }
      }
    }
    for i = 0; i < to_abandon_fr.length(); i = i + 1 {
      self.abandon_message(to_abandon_fr[i])
    }
  }

  if cum_advanced {
    self.peer_cum_tsn_ack = sack.cum_tsn_ack
    if @packet.tsn_ge(self.peer_cum_tsn_ack, self.advanced_peer_ack_point) {
      self.advanced_peer_ack_point = self.peer_cum_tsn_ack
      self.forward_tsn_dirty = false
    }
  }
  self.prune_acked()
  self.recompute_advanced_ack_point()

  // RFC 9260 §7.2.4 step 6: when a SACK acknowledges all TSNs up to and
  // including the Fast Recovery exit point, Fast Recovery is exited.
  match self.fast_recovery_exit {
    Some(exit_tsn) =>
      if @packet.tsn_ge(self.peer_cum_tsn_ack, exit_tsn) {
        self.fast_recovery_exit = None
      }
    None => ()
  }

  match rtt_sample {
    Some(r) => self.update_rto(r)
    None => ()
  }

  // 4. Congestion control (RFC 9260 Section 7.2)
  let mut fr_cut_applied = false
  if fast_rtx_triggered {
    // RFC 9260 §7.2.4 step 2/6: reduce ssthresh/cwnd only when NOT already
    // in Fast Recovery; inside FR the window stays untouched.
    if self.fast_recovery_exit is None {
      self.ssthresh = max_int(self.cwnd / 2, 4 * self.mtu)
      self.cwnd = self.ssthresh
      self.partial_bytes_acked = 0
      fr_cut_applied = true
      // Step 6: enter Fast Recovery; the exit point is the highest
      // outstanding TSN at this moment.
      let mut highest_out : UInt32? = None
      for i = 0; i < self.queue.length(); i = i + 1 {
        let c = self.queue[i]
        if c.sent && !c.acked && !c.abandoned {
          highest_out = match highest_out {
            None => Some(c.chunk.tsn)
            Some(prev) =>
              if @packet.tsn_gt(c.chunk.tsn, prev) {
                Some(c.chunk.tsn)
              } else {
                Some(prev)
              }
          }
        }
      }
      self.fast_recovery_exit = match highest_out {
        Some(t) => Some(t)
        None => hna
      }
    }
  } else if bytes_newly_acked > 0 && cum_advanced {
    // RFC 9260 §7.2.4: while in Fast Recovery the ssthresh and cwnd stay
    // frozen; normal §7.2.1/§7.2.2 growth resumes only after Fast Recovery
    // exits (cumulative ack passes the exit point).
    if self.fast_recovery_exit is None {
      if self.cwnd <= self.ssthresh {
        // Slow Start
        self.cwnd = self.cwnd + min_int(bytes_newly_acked, self.mtu)
      } else {
        // Congestion Avoidance
        self.partial_bytes_acked = self.partial_bytes_acked + bytes_newly_acked
        if self.partial_bytes_acked >= self.cwnd {
          self.partial_bytes_acked = self.partial_bytes_acked - self.cwnd
          self.cwnd = self.cwnd + self.mtu
        }
      }
    }
  }

  // RFC 9260 §6.3.2: restart T3-rtx only when unacked data is still in
  // flight — a SACK that drains everything (or leaves only zero-window
  // blocked fresh data) must not keep T3 running.
  if self.flight_bytes() > 0 && cum_advanced {
    self.t3_deadline_ms = Some(now_ms + self.rto_ms)
  }

  {
    by_path: acked_by_path,
    fast_rtx_paths: if fr_cut_applied {
      fr_marked_paths
    } else {
      []
    },
    rtt_sample,
    cwnd_before,
    cwnd_after: self.cwnd,
    ssthresh_after: self.ssthresh,
    fast_rtx_triggered,
  }
}

///|
/// Appends `tok` to `out` unless already present (byte equality) — path-token
/// dedupe helper for the Fast-Retransmit window-cut report.
fn push_unique_path(out : Array[Bytes], tok : Bytes) -> Unit {
  for i = 0; i < out.length(); i = i + 1 {
    if out[i] == tok {
      return
    }
  }
  out.push(tok)
}

///|
/// Handles T3-rtx timeout: exponential RTO backoff, cwnd collapse to 1 MTU,
/// PR-SCTP abandonment checks, and marking unacked chunks for retransmission.
/// A T3 timeout terminates Fast Recovery (RFC 9260 §7.2.4) and re-arms the
/// fast-retransmit ineligibility markers, and increments the consecutive
/// timeout counter used by Association.Max.Retrans enforcement (§9.2 / §16).
fn SendQueue::on_t3_timeout(self : SendQueue, now_ms : UInt64) -> Unit {
  self.t3_timeout_count = self.t3_timeout_count + 1
  self.fast_recovery_exit = None
  let next_rto = self.rto_ms * 2UL
  self.rto_ms = if next_rto > self.rto_max_ms {
    self.rto_max_ms
  } else {
    next_rto
  }
  self.ssthresh = max_int(self.cwnd / 2, 4 * self.mtu)
  self.cwnd = self.mtu
  self.partial_bytes_acked = 0

  let to_abandon : Array[Int32] = []
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if !c.acked && !c.abandoned {
      if SendQueue::should_abandon_on_rtx(c, now_ms) {
        to_abandon.push(c.msg_id)
      } else if c.sent {
        c.needs_retransmit = true
        c.in_flight = false
        c.missing_reports = 0
        // T3 retransmission re-arms fast-retransmit eligibility (§7.2.4).
        c.fast_rtx_done = false
      }
    }
  }
  for i = 0; i < to_abandon.length(); i = i + 1 {
    self.abandon_message(to_abandon[i])
  }
  self.recompute_advanced_ack_point()

  if @packet.tsn_gt(self.advanced_peer_ack_point, self.peer_cum_tsn_ack) {
    self.forward_tsn_dirty = true
  }

  // After a T3 timeout the marked chunks leave the in-flight accounting
  // (they are re-sent by the next flush, which re-arms T3); nothing stays
  // in flight right now, so T3 is disarmed here.
  self.t3_deadline_ms = None
}

///|
/// Legacy (single-path) flush collection — the untouched v0.4.0 engine.
fn SendQueue::collect_outbound(self : SendQueue, now_ms : UInt64) -> FlushBatch {
  self.collect_outbound_ex(now_ms, false, b"", fn(_tok) { (0, 0) })
}

///|
/// Collects eligible outbound FORWARD_TSN and DATA chunks respecting cwnd and
/// peer_rwnd, the RFC 9260 §16 Max.Burst=4 clamp, Fast Recovery
/// (§7.2.4: cwnd-ignoring retransmission while FR is active), and
/// zero-window probing (§7.2.1).
///
/// Phase-B step 3 routed mode (`routed = true`): `dest` is the §6.4.1-selected
/// send path token — fresh chunks are labelled with it, retransmissions keep
/// their recorded `last_dest` (§6.4 SHOULD: fast retransmit stays on the
/// original path), and every window gate is evaluated per chunk against the
/// gate of the chunk's own destination path (`gate(token) -> (cwnd, flight)`
/// supplied by the association). Association-level T3-rtx arming is skipped in
/// routed mode: per-path T3 deadlines live in PathState (armed by
/// `on_packet_sent` / `on_t3_retransmit_sent`, disarmed by `on_cwnd_update`).
fn SendQueue::collect_outbound_ex(
  self : SendQueue,
  now_ms : UInt64,
  routed : Bool,
  dest : Bytes,
  gate : (Bytes) -> (Int32, Int32),
) -> FlushBatch {
  let chunks : Array[@packet.Chunk] = []
  let dests : Array[Bytes] = []
  let retx : Array[Bool] = []
  let t3_rearm : Array[Bool] = []
  let mut retransmitted = 0
  let mut data_sent = 0
  let mut window_limited = false
  let mut ft_abandoned = 0
  let in_fast_recovery = self.fast_recovery_exit is Some(_)

  self.check_timed_abandonments(now_ms)

  if self.forward_tsn_dirty {
    match self.build_forward_tsn() {
      Some((ft, newly_abandoned)) => {
        chunks.push(@packet.Chunk::ForwardTsn(ft))
        dests.push(dest)
        retx.push(false)
        t3_rearm.push(false)
        ft_abandoned = newly_abandoned
        self.forward_tsn_dirty = false
        if !routed && self.t3_deadline_ms is None {
          self.t3_deadline_ms = Some(now_ms + self.rto_ms)
        }
      }
      None => self.forward_tsn_dirty = false
    }
  }

  let mut flight = if routed {
    self.flight_bytes_for(dest)
  } else {
    self.flight_bytes()
  }
  let rwnd_limit = u32_to_i32_sat(self.peer_rwnd)

  // 1. Retransmissions first. While Fast Recovery is active the sender
  //    retransmits the marked missing chunks immediately ignoring cwnd
  //    (RFC 9260 §7.2.4 step 3: "the sender SHOULD ignore the value of cwnd").
  //    Routed mode gates each chunk against its own destination path.
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.needs_retransmit && !c.acked && !c.abandoned {
      let sz = max_int(1, c.chunk.payload.length())
      let (gate_cwnd, gate_flight) = if routed {
        gate(c.last_dest)
      } else {
        (self.cwnd, flight)
      }
      if (gate_flight == 0 || gate_flight + sz <= gate_cwnd || in_fast_recovery) &&
        data_sent < DEFAULT_MAX_BURST {
        c.needs_retransmit = false
        c.in_flight = true
        c.sent = true
        c.tx_count = c.tx_count + 1
        c.last_sent_ms = now_ms
        flight = flight + sz
        retransmitted = retransmitted + 1
        data_sent = data_sent + 1
        chunks.push(@packet.Chunk::Data(c.chunk))
        dests.push(c.last_dest)
        retx.push(true)
        t3_rearm.push(c.rtx_is_t3)
        c.rtx_is_t3 = false
      } else {
        window_limited = true
      }
    }
  }

  // 2. Fresh unsent DATA chunks within min(cwnd, peer_rwnd). A zero peer
  //    window blocks fresh data entirely; RFC 9260 §7.2.1 zero-window
  //    probing below then transmits one probe chunk per exponential interval.
  //    Routed mode: fresh chunks take the §6.4.1-selected destination and
  //    the per-path flight of that destination.
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if !c.sent && !c.acked && !c.abandoned {
      let sz = max_int(1, c.chunk.payload.length())
      let effective_wnd = min_int(self.cwnd, rwnd_limit)
      let path_flight = if routed {
        self.flight_bytes_for(dest)
      } else {
        flight
      }
      if effective_wnd > 0 &&
        (path_flight == 0 || path_flight + sz <= effective_wnd) &&
        data_sent < DEFAULT_MAX_BURST {
        c.sent = true
        c.in_flight = true
        c.tx_count = 1
        c.last_sent_ms = now_ms
        c.last_dest = dest
        flight = flight + sz
        data_sent = data_sent + 1
        chunks.push(@packet.Chunk::Data(c.chunk))
        dests.push(dest)
        retx.push(false)
        t3_rearm.push(false)
      } else {
        window_limited = true
        break
      }
    }
  }

  // 3. Zero-window probe (RFC 9260 §7.2.1): one chunk per exponentially
  //    increasing interval while the peer advertises rwnd == 0. Probes are
  //    plain first transmissions — they never count towards error counters.
  if rwnd_limit == 0 {
    // The probe targets the FIRST unacked chunk (sent or unsent).
    let mut has_probe_target = false
    for i = 0; i < self.queue.length(); i = i + 1 {
      let c = self.queue[i]
      if !c.acked && !c.abandoned {
        has_probe_target = true
        break
      }
    }
    if has_probe_target {
      match self.probe_deadline_ms {
        None => {
          self.probe_backoff_ms = self.rto_ms
          self.probe_deadline_ms = Some(now_ms + self.probe_backoff_ms)
        }
        Some(d) =>
          if now_ms >= d {
            // Probe target (RFC 9260 §6.1 rule A): the probe walks forward
            // through the queue — each interval transmits the next not-yet-
            // transmitted chunk as the probe so probed TSNs line up with the
            // normal DATA stream (a reopened window acknowledges them in
            // order). When every queued chunk has already been probed, the
            // first still-unacknowledged chunk is re-probed (persist style).
            // Probe activity never counts towards the retransmission error
            // counters.
            let mut target : OutChunk? = None
            for i = 0; i < self.queue.length(); i = i + 1 {
              let c = self.queue[i]
              if !c.acked && !c.abandoned && !c.sent {
                target = Some(c)
                break
              }
            }
            if target is None {
              for i = 0; i < self.queue.length(); i = i + 1 {
                let c = self.queue[i]
                if !c.acked && !c.abandoned {
                  target = Some(c)
                  break
                }
              }
            }
            match target {
              Some(c) => {
                let was_sent = c.sent
                if !c.sent {
                  c.sent = true
                  c.in_flight = true
                  c.tx_count = 1
                  c.last_dest = dest
                } else {
                  c.in_flight = true
                  c.tx_count = c.tx_count + 1
                }
                c.last_sent_ms = now_ms
                chunks.push(@packet.Chunk::Data(c.chunk))
                dests.push(c.last_dest)
                retx.push(was_sent)
                t3_rearm.push(false)
                let next_backoff = self.probe_backoff_ms * 2UL
                self.probe_backoff_ms = if next_backoff > self.rto_max_ms {
                  self.rto_max_ms
                } else {
                  next_backoff
                }
                self.probe_deadline_ms = Some(now_ms + self.probe_backoff_ms)
              }
              None => ()
            }
          }
      }
    }
  } else {
    // Window open again — stop probing and restore throughput immediately.
    self.probe_deadline_ms = None
    self.probe_backoff_ms = self.rto_ms
  }

  // T3-rtx arming: only for real data emissions while the peer window is
  // open (zero-window probing runs on its own exponential schedule), or for
  // genuine retransmissions of in-flight data. Routed mode skips the
  // association-level timer — PathState owns the per-path T3 deadlines.
  if !routed &&
    chunks.length() > 0 &&
    self.t3_deadline_ms is None &&
    (rwnd_limit > 0 || retransmitted > 0) {
    self.t3_deadline_ms = Some(now_ms + self.rto_ms)
  }

  {
    chunks,
    retransmitted,
    window_limited,
    dests,
    retx,
    t3_rearm,
    forward_tsn_abandoned: ft_abandoned,
  }
}

///|
/// Flightsize (bytes) currently in flight towards ONE destination path
/// token (RFC 9260 §6.4 per-destination accounting, §14.3) — the routed-mode
/// counterpart of `flight_bytes`.
fn SendQueue::flight_bytes_for(self : SendQueue, token : Bytes) -> Int32 {
  let mut total = 0
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.in_flight && !c.acked && !c.abandoned && c.last_dest == token {
      total = total + max_int(1, c.chunk.payload.length())
    }
  }
  total
}

///|
/// Destination token the outstanding chunk with TSN `tsn` was last sent to
/// (`None` when the TSN is unknown) — used to map quoted DATA chunks of an
/// ICMP hint onto their owning paths (§6.4/§10).
fn SendQueue::dest_of_tsn(self : SendQueue, tsn : UInt32) -> Bytes? {
  for i = 0; i < self.queue.length(); i = i + 1 {
    if self.queue[i].chunk.tsn == tsn {
      return Some(self.queue[i].last_dest)
    }
  }
  None
}

///|
/// Marks every sent-but-unacknowledged chunk belonging to the destination
/// path `token` for T3-rtx retransmission (RFC 9260 §6.3.3 E3/E4), with
/// PR-SCTP abandonment checks mirroring the association-wide `on_t3_timeout`
/// scoped to that one path (§7.2.3 per-destination congestion response).
/// Marks are tagged `rtx_is_t3` so the flush re-arms the destination timer
/// with that path's own RTO (E4), and Fast-Retransmit ineligibility is
/// re-armed (§7.2.4). Returns the number of chunks marked; the caller clears
/// the Fast Recovery state (§7.2.4: a T3 timeout terminates Fast Recovery).
fn SendQueue::mark_path_chunks_for_retransmit(
  self : SendQueue,
  token : Bytes,
  now_ms : UInt64,
) -> Int32 {
  let mut marked = 0
  let to_abandon : Array[Int32] = []
  for i = 0; i < self.queue.length(); i = i + 1 {
    let c = self.queue[i]
    if c.last_dest == token && !c.acked && !c.abandoned && c.sent {
      if SendQueue::should_abandon_on_rtx(c, now_ms) {
        to_abandon.push(c.msg_id)
      } else {
        c.needs_retransmit = true
        c.in_flight = false
        c.missing_reports = 0
        // T3 retransmission re-arms fast-retransmit eligibility (§7.2.4).
        c.fast_rtx_done = false
        c.rtx_is_t3 = true
        marked = marked + 1
      }
    }
  }
  for i = 0; i < to_abandon.length(); i = i + 1 {
    self.abandon_message(to_abandon[i])
  }
  self.recompute_advanced_ack_point()
  if @packet.tsn_gt(self.advanced_peer_ack_point, self.peer_cum_tsn_ack) {
    self.forward_tsn_dirty = true
  }
  marked
}

///|
/// Takes the (destination token, bytes) flightsize charges released by
/// PR-SCTP abandonments since the previous drain — the association applies
/// them to the owning PathStates (`on_flightsize_change(-bytes)`, §6.4).
fn SendQueue::take_abandoned_flight(self : SendQueue) -> Array[(Bytes, Int32)] {
  let out = self.pending_abandoned
  self.pending_abandoned = []
  out
}
