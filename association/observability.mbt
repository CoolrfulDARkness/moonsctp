///|
/// Observability for the Sans-I/O association state machine.
///
/// The protocol engine never reads these fields: they are pure side-channel
/// counters and an opt-in bounded event ring buffer. `observability_snapshot`
/// works even when event recording is disabled; `enable_observability` turns
/// on event capture without changing wire behavior or the public ABI.
///
/// Hot-path cost when event recording is disabled: no event objects are
/// allocated and no pending-observation array is populated; the receive
/// tracker still stores one 8-byte arrival timestamp per fragment/message
/// slot so snapshot reassembly latency remains available.
///
/// Complexity: `observability_snapshot` is O(streams + queued chunks) and
/// allocates one `StreamBacklog` per negotiated stream; ring-buffer overwrite
/// is O(1) via a head index.

///|
/// Per-path point-in-time snapshot (RFC 9260 §14.3 fields).
#derive(Debug, Eq)
pub(all) struct PathSnapshot {
  token : Bytes
  state : PathStateKind
  cwnd : Int32
  ssthresh : Int32
  rto_ms : UInt64
  srtt_ms : UInt64
  rttvar_ms : UInt64
  flightsize : Int32
  error_count : Int32
  pmtu : Int32
  pmdcs : Int32
}

///|
/// Per-stream queue depth snapshot (outbound queued DATA chunks/bytes and
/// inbound reassembly fragments/bytes).
#derive(Debug, Eq)
pub(all) struct StreamBacklog {
  stream_id : UInt32
  outbound_queued_chunks : Int32
  outbound_queued_bytes : Int32
  outbound_unsent_chunks : Int32
  outbound_unsent_bytes : Int32
  outbound_in_flight_chunks : Int32
  outbound_in_flight_bytes : Int32
  inbound_pending_frags : Int32
  inbound_pending_bytes : Int32
}

///|
/// Reassembly latency and pending-fragment counters.
#derive(Debug, Eq)
pub(all) struct ReassemblyStats {
  completed_messages : Int32
  pending_fragments : Int32
  pending_bytes : Int32
  max_latency_ms : UInt64
  total_latency_ms : UInt64
  avg_latency_ms : UInt64
  /// Number of multi-fragment messages contributing to the latency stats
  /// (single-fragment messages are excluded from the average).
  latency_samples : Int32
}

///|
/// Point-in-time observability snapshot of an association.
#derive(Debug, Eq)
pub(all) struct ObservabilitySnapshot {
  state : AssocState
  cwnd : Int32
  ssthresh : Int32
  rto_ms : UInt64
  srtt_ms : UInt64
  rttvar_ms : UInt64
  flightsize : Int32
  peer_rwnd : UInt32
  packets_sent : Int32
  packets_recv : Int32
  retransmissions : Int32
  forward_tsn_sent : Int32
  messages_delivered : Int32
  rto_samples : Int32
  last_rtt_sample_ms : UInt64?
  cwnd_changes : Int32
  stream_backlogs : Array[StreamBacklog]
  reassembly : ReassemblyStats
  path_count : Int32
  active_paths : Int32
  paths : Array[PathSnapshot]
  recorded_events : Int32
  dropped_events : Int32
}

///|
/// Congestion-window transition event.
#derive(Debug, Eq)
pub(all) struct CwndChangeEvent {
  now_ms : UInt64
  old_cwnd : Int32
  new_cwnd : Int32
  ssthresh : Int32
  reason : String
}

///|
/// RTT/RTO estimator sample event.
#derive(Debug, Eq)
pub(all) struct RtoSampleEvent {
  now_ms : UInt64
  sample_ms : UInt64
  srtt_ms : UInt64
  rttvar_ms : UInt64
  rto_ms : UInt64
}

///|
/// Retransmission burst event (fast retransmit or T3-rtx).
#derive(Debug, Eq)
pub(all) struct RetransmitEvent {
  now_ms : UInt64
  count : Int32
  reason : String
}

///|
/// PR-SCTP abandonment event (chunks dropped by `MaxRetransmits`/`TimedMs`).
#derive(Debug, Eq)
pub(all) struct AbandonEvent {
  now_ms : UInt64
  count : Int32
  reason : String
}

///|
/// Completed message reassembly event with fragment count and latency.
#derive(Debug, Eq)
pub(all) struct ReassemblyEvent {
  now_ms : UInt64
  stream_id : UInt32
  ppid : UInt32
  unordered : Bool
  fragments : Int32
  bytes : Int32
  latency_ms : UInt64
}

///|
/// RFC 3758 FORWARD_TSN emission event.
#derive(Debug, Eq)
pub(all) struct ForwardTsnEvent {
  now_ms : UInt64
  new_cum_tsn : UInt32
  abandoned_chunks : Int32
}

///|
/// Multi-homing path state transition event.
#derive(Debug, Eq)
pub(all) struct PathChangeEvent {
  now_ms : UInt64
  token : Bytes
  from : PathStateKind
  to : PathStateKind
}

///|
/// Opt-in observability event stream.
#derive(Debug, Eq)
pub(all) enum ObservabilityEvent {
  CwndChanged(CwndChangeEvent)
  RtoSampled(RtoSampleEvent)
  Retransmitted(RetransmitEvent)
  Abandoned(AbandonEvent)
  ReassemblyCompleted(ReassemblyEvent)
  ForwardTsnSent(ForwardTsnEvent)
  PathChanged(PathChangeEvent)
}

///|
/// Enables bounded event recording. `capacity` is clamped to 1..=4096.
pub fn Association::enable_observability(
  self : Association,
  capacity~ : Int32 = 256,
) -> Unit {
  let cap = if capacity < 1 {
    1
  } else if capacity > 4096 {
    4096
  } else {
    capacity
  }
  // Normalize the ring into logical order before changing its capacity.
  let n = self.obs_events.length()
  if n > 0 && self.obs_head != 0 {
    let ordered : Array[ObservabilityEvent] = Array(capacity=n)
    for i = 0; i < n; i = i + 1 {
      ordered.push(self.obs_events[(self.obs_head + i) % n])
    }
    self.obs_events = ordered
    self.obs_head = 0
  }
  if self.obs_events.length() > cap {
    let keep = self.obs_events.length() - cap
    let trimmed : Array[ObservabilityEvent] = Array(capacity=cap)
    for i = keep; i < self.obs_events.length(); i = i + 1 {
      trimmed.push(self.obs_events[i])
    }
    self.obs_events = trimmed
  }
  self.obs_capacity = cap
  self.obs_head = 0
  match self.recv_t {
    Some(rt) => rt.obs_enabled = true
    None => ()
  }
}

///|
/// Disables event recording (counters and snapshots remain available).
pub fn Association::disable_observability(self : Association) -> Unit {
  self.obs_capacity = 0
  self.obs_events.clear()
  self.obs_head = 0
  match self.recv_t {
    Some(rt) => rt.obs_enabled = false
    None => ()
  }
}

///|
/// Number of events currently buffered for `drain_observability_events`.
pub fn Association::observability_event_count(self : Association) -> Int32 {
  self.obs_events.length()
}

///|
/// Number of events dropped because the ring buffer was full.
pub fn Association::observability_dropped_events(self : Association) -> Int32 {
  self.obs_dropped
}

///|
/// Returns and clears all buffered observability events in chronological order.
pub fn Association::drain_observability_events(
  self : Association,
) -> Array[ObservabilityEvent] {
  let n = self.obs_events.length()
  let out : Array[ObservabilityEvent] = Array(capacity=n)
  for i = 0; i < n; i = i + 1 {
    out.push(self.obs_events[(self.obs_head + i) % n])
  }
  self.obs_events = []
  self.obs_head = 0
  out
}

///|
fn Association::record_obs_event(
  self : Association,
  ev : ObservabilityEvent,
) -> Unit {
  if self.obs_capacity <= 0 {
    return
  }
  if self.obs_events.length() < self.obs_capacity {
    self.obs_events.push(ev)
  } else {
    // O(1) ring overwrite of the oldest event.
    self.obs_events[self.obs_head] = ev
    self.obs_head = (self.obs_head + 1) % self.obs_events.length()
    self.obs_dropped = self.obs_dropped + 1
  }
}

///|
fn Association::record_cwnd_change(
  self : Association,
  now_ms : UInt64,
  old_cwnd : Int32,
  new_cwnd : Int32,
  ssthresh : Int32,
  reason : String,
) -> Unit {
  if old_cwnd == new_cwnd {
    return
  }
  self.obs_cwnd_changes = self.obs_cwnd_changes + 1
  self.record_obs_event(
    ObservabilityEvent::CwndChanged({
      now_ms,
      old_cwnd,
      new_cwnd,
      ssthresh,
      reason,
    }),
  )
}

///|
fn Association::record_rto_sample(
  self : Association,
  now_ms : UInt64,
  sample_ms : UInt64,
  srtt_ms : UInt64,
  rttvar_ms : UInt64,
  rto_ms : UInt64,
) -> Unit {
  self.obs_rto_samples = self.obs_rto_samples + 1
  self.obs_last_rtt_sample_ms = Some(sample_ms)
  self.record_obs_event(
    ObservabilityEvent::RtoSampled({
      now_ms,
      sample_ms,
      srtt_ms,
      rttvar_ms,
      rto_ms,
    }),
  )
}

///|
fn Association::record_retransmit(
  self : Association,
  now_ms : UInt64,
  count : Int32,
  reason : String,
) -> Unit {
  if count <= 0 {
    return
  }
  self.record_obs_event(
    ObservabilityEvent::Retransmitted({ now_ms, count, reason, }),
  )
}

///|
fn Association::record_abandoned(
  self : Association,
  now_ms : UInt64,
  count : Int32,
  reason : String,
) -> Unit {
  if count <= 0 {
    return
  }
  self.record_obs_event(
    ObservabilityEvent::Abandoned({ now_ms, count, reason, }),
  )
}

///|
fn Association::record_forward_tsn(
  self : Association,
  now_ms : UInt64,
  new_cum_tsn : UInt32,
  abandoned_chunks : Int32,
) -> Unit {
  self.record_obs_event(
    ObservabilityEvent::ForwardTsnSent({
      now_ms,
      new_cum_tsn,
      abandoned_chunks,
    }),
  )
}

///|
fn Association::record_reassembly(
  self : Association,
  now_ms : UInt64,
  obs : DeliveryObservation,
) -> Unit {
  self.record_obs_event(
    ObservabilityEvent::ReassemblyCompleted({
      now_ms,
      stream_id: obs.stream_id,
      ppid: obs.ppid,
      unordered: obs.unordered,
      fragments: obs.fragments,
      bytes: obs.bytes,
      latency_ms: obs.latency_ms,
    }),
  )
}

///|
fn Association::record_path_change(
  self : Association,
  now_ms : UInt64,
  token : Bytes,
  from : PathStateKind,
  to : PathStateKind,
) -> Unit {
  if from == to {
    return
  }
  self.record_obs_event(
    ObservabilityEvent::PathChanged({ now_ms, token, from, to, }),
  )
}

///|
/// Drains the private reassembly observations produced by the receive tracker
/// into the opt-in event stream.
fn Association::drain_reassembly_observations(
  self : Association,
  now_ms : UInt64,
) -> Unit {
  if self.obs_capacity <= 0 {
    return
  }
  match self.recv_t {
    Some(rt) => {
      let obs = rt.take_observations()
      for i = 0; i < obs.length(); i = i + 1 {
        self.record_reassembly(now_ms, obs[i])
      }
    }
    None => ()
  }
}

///|
/// Captures a point-in-time snapshot of congestion, RTO, stream backlog,
/// reassembly, and path state without mutating the association.
pub fn Association::observability_snapshot(
  self : Association,
) -> ObservabilitySnapshot {
  let base = match self.send_q {
    Some(sq) =>
      (
        sq.cwnd,
        sq.ssthresh,
        sq.rto_ms,
        sq.srtt_ms,
        sq.rttvar_ms,
        sq.flight_bytes(),
        sq.peer_rwnd,
      )
    None => (0, 0, self.ctrl_rto_ms, 0UL, 0UL, 0, 0U)
  }
  let mut cwnd = base.0
  let mut ssthresh = base.1
  let mut rto_ms = base.2
  let mut srtt_ms = base.3
  let mut rttvar_ms = base.4
  let mut flightsize = base.5
  let peer_rwnd = base.6
  // Multi-homing mode: the association-level snapshot mirrors the primary
  // path so RTO/SRTT/RTTVAR/ssthresh/flightsize agree with the path actually
  // carrying traffic. Per-path values are exposed in `paths`.
  if self.multihomed() {
    match self.primary_path() {
      Some(p) => {
        cwnd = p.cwnd
        ssthresh = p.ssthresh
        rto_ms = p.rto_ms
        srtt_ms = p.srtt_ms
        rttvar_ms = p.rttvar_ms
        flightsize = p.flightsize
      }
      None => ()
    }
  }
  let paths : Array[PathSnapshot] = Array(capacity=self.paths.length())
  let mut active_paths = 0
  for i = 0; i < self.paths.length(); i = i + 1 {
    let p = self.paths[i]
    if p.state is Active {
      active_paths = active_paths + 1
    }
    paths.push({
      token: p.token,
      state: p.state,
      cwnd: p.cwnd,
      ssthresh: p.ssthresh,
      rto_ms: p.rto_ms,
      srtt_ms: p.srtt_ms,
      rttvar_ms: p.rttvar_ms,
      flightsize: p.flightsize,
      error_count: p.error_count,
      pmtu: p.pmtu,
      pmdcs: p.pmdcs,
    })
  }
  let out_n = self.negotiated_out_streams.reinterpret_as_int()
  let in_n = self.negotiated_in_streams.reinterpret_as_int()
  let stream_n = if out_n > in_n { out_n } else { in_n }
  // Single-pass accumulation: O(streams + queued chunks + pending fragments)
  // instead of scanning the whole send queue once per stream.
  let out_chunks : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let out_bytes : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let unsent_chunks : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let unsent_bytes : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let inflight_chunks : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let inflight_bytes : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let in_frags : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  let in_bytes : FixedArray[Int32] = FixedArray::make(stream_n, 0)
  match self.send_q {
    Some(sq) =>
      for i = 0; i < sq.queue.length(); i = i + 1 {
        let c = sq.queue[i]
        if !c.acked && !c.abandoned {
          let sid = c.chunk.stream_id.reinterpret_as_int()
          if sid >= 0 && sid < stream_n {
            let sz = c.chunk.payload.length()
            out_chunks[sid] = out_chunks[sid] + 1
            out_bytes[sid] = out_bytes[sid] + sz
            if !c.sent {
              unsent_chunks[sid] = unsent_chunks[sid] + 1
              unsent_bytes[sid] = unsent_bytes[sid] + sz
            } else if c.in_flight {
              inflight_chunks[sid] = inflight_chunks[sid] + 1
              inflight_bytes[sid] = inflight_bytes[sid] + sz
            }
          }
        }
      }
    None => ()
  }
  let mut pending_frags = 0
  let mut pending_bytes = 0
  let mut completed = 0
  let mut max_lat = 0UL
  let mut total_lat = 0UL
  let mut latency_samples = 0
  match self.recv_t {
    Some(rt) => {
      completed = rt.reassembly_completed
      max_lat = rt.reassembly_max_latency_ms
      total_lat = rt.reassembly_total_latency_ms
      latency_samples = rt.reassembly_latency_samples
      let n_streams = rt.streams.length()
      for sid = 0; sid < n_streams; sid = sid + 1 {
        let st = rt.streams[sid]
        let mut f = 0
        let mut b = 0
        for i = 0; i < st.pending_ordered.length(); i = i + 1 {
          let slot = st.pending_ordered[i]
          f = f + slot.frags.length()
          b = b + slot.total_bytes
        }
        f = f + st.pending_unordered.length()
        for i = 0; i < st.pending_unordered.length(); i = i + 1 {
          b = b + st.pending_unordered[i].payload.length()
        }
        pending_frags = pending_frags + f
        pending_bytes = pending_bytes + b
        if sid < stream_n {
          in_frags[sid] = f
          in_bytes[sid] = b
        }
      }
    }
    None => ()
  }
  let backlogs : Array[StreamBacklog] = Array(capacity=stream_n)
  for sid = 0; sid < stream_n; sid = sid + 1 {
    backlogs.push({
      stream_id: sid.reinterpret_as_uint(),
      outbound_queued_chunks: out_chunks[sid],
      outbound_queued_bytes: out_bytes[sid],
      outbound_unsent_chunks: unsent_chunks[sid],
      outbound_unsent_bytes: unsent_bytes[sid],
      outbound_in_flight_chunks: inflight_chunks[sid],
      outbound_in_flight_bytes: inflight_bytes[sid],
      inbound_pending_frags: in_frags[sid],
      inbound_pending_bytes: in_bytes[sid],
    })
  }
  let avg_lat = if latency_samples > 0 {
    total_lat / latency_samples.to_uint64()
  } else {
    0UL
  }
  {
    state: self.assoc_state,
    cwnd,
    ssthresh,
    rto_ms,
    srtt_ms,
    rttvar_ms,
    flightsize,
    peer_rwnd,
    packets_sent: self.packets_sent,
    packets_recv: self.packets_recv,
    retransmissions: self.retransmissions,
    forward_tsn_sent: self.forward_tsn_sent,
    messages_delivered: self.messages_delivered,
    rto_samples: self.obs_rto_samples,
    last_rtt_sample_ms: self.obs_last_rtt_sample_ms,
    cwnd_changes: self.obs_cwnd_changes,
    stream_backlogs: backlogs,
    reassembly: {
      completed_messages: completed,
      pending_fragments: pending_frags,
      pending_bytes,
      max_latency_ms: max_lat,
      total_latency_ms: total_lat,
      avg_latency_ms: avg_lat,
      latency_samples,
    },
    path_count: self.paths.length(),
    active_paths,
    paths,
    recorded_events: self.obs_events.length(),
    dropped_events: self.obs_dropped,
  }
}
