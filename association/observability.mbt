///|
/// Zero-intrusion observability for the Sans-I/O association state machine.
///
/// The protocol engine never reads these fields: they are pure side-channel
/// counters and an opt-in bounded event ring buffer. `observability_snapshot`
/// works even when event recording is disabled; `enable_observability` turns
/// on event capture without changing wire behavior or the public ABI.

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
  self.obs_capacity = cap
  while self.obs_events.length() > cap {
    let _ = self.obs_events.remove(0)
  }
}

///|
/// Disables event recording (counters and snapshots remain available).
pub fn Association::disable_observability(self : Association) -> Unit {
  self.obs_capacity = 0
  self.obs_events.clear()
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
/// Returns and clears all buffered observability events.
pub fn Association::drain_observability_events(
  self : Association,
) -> Array[ObservabilityEvent] {
  let out = self.obs_events
  self.obs_events = []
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
  if self.obs_events.length() >= self.obs_capacity {
    let _ = self.obs_events.remove(0)
    self.obs_dropped = self.obs_dropped + 1
  }
  self.obs_events.push(ev)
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
  let (cwnd, ssthresh, rto_ms, srtt_ms, rttvar_ms, flightsize, peer_rwnd) = match
    self.send_q {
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
  let out_n = self.negotiated_out_streams.reinterpret_as_int()
  let in_n = self.negotiated_in_streams.reinterpret_as_int()
  let stream_n = if out_n > in_n { out_n } else { in_n }
  let backlogs : Array[StreamBacklog] = Array(capacity=stream_n)
  for sid = 0; sid < stream_n; sid = sid + 1 {
    let sid_u = sid.reinterpret_as_uint()
    let mut out_chunks = 0
    let mut out_bytes = 0
    let mut unsent_chunks = 0
    let mut unsent_bytes = 0
    let mut inflight_chunks = 0
    let mut inflight_bytes = 0
    match self.send_q {
      Some(sq) =>
        for i = 0; i < sq.queue.length(); i = i + 1 {
          let c = sq.queue[i]
          if c.chunk.stream_id == sid_u && !c.acked && !c.abandoned {
            let sz = c.chunk.payload.length()
            out_chunks = out_chunks + 1
            out_bytes = out_bytes + sz
            if !c.sent {
              unsent_chunks = unsent_chunks + 1
              unsent_bytes = unsent_bytes + sz
            } else if c.in_flight {
              inflight_chunks = inflight_chunks + 1
              inflight_bytes = inflight_bytes + sz
            }
          }
        }
      None => ()
    }
    let mut in_frags = 0
    let mut in_bytes = 0
    match self.recv_t {
      Some(rt) =>
        if sid < rt.streams.length() {
          let st = rt.streams[sid]
          for i = 0; i < st.pending_ordered.length(); i = i + 1 {
            let slot = st.pending_ordered[i]
            in_frags = in_frags + slot.frags.length()
            in_bytes = in_bytes + slot.total_bytes
          }
          in_frags = in_frags + st.pending_unordered.length()
          for i = 0; i < st.pending_unordered.length(); i = i + 1 {
            in_bytes = in_bytes + st.pending_unordered[i].payload.length()
          }
        }
      None => ()
    }
    backlogs.push({
      stream_id: sid_u,
      outbound_queued_chunks: out_chunks,
      outbound_queued_bytes: out_bytes,
      outbound_unsent_chunks: unsent_chunks,
      outbound_unsent_bytes: unsent_bytes,
      outbound_in_flight_chunks: inflight_chunks,
      outbound_in_flight_bytes: inflight_bytes,
      inbound_pending_frags: in_frags,
      inbound_pending_bytes: in_bytes,
    })
  }
  let mut pending_frags = 0
  let mut pending_bytes = 0
  let mut completed = 0
  let mut max_lat = 0UL
  let mut total_lat = 0UL
  match self.recv_t {
    Some(rt) => {
      completed = rt.reassembly_completed
      max_lat = rt.reassembly_max_latency_ms
      total_lat = rt.reassembly_total_latency_ms
      for sid = 0; sid < rt.streams.length(); sid = sid + 1 {
        let st = rt.streams[sid]
        for i = 0; i < st.pending_ordered.length(); i = i + 1 {
          let slot = st.pending_ordered[i]
          pending_frags = pending_frags + slot.frags.length()
          pending_bytes = pending_bytes + slot.total_bytes
        }
        pending_frags = pending_frags + st.pending_unordered.length()
        for i = 0; i < st.pending_unordered.length(); i = i + 1 {
          pending_bytes = pending_bytes +
            st.pending_unordered[i].payload.length()
        }
      }
    }
    None => ()
  }
  let avg_lat = if completed > 0 {
    total_lat / completed.to_uint64()
  } else {
    0UL
  }
  let mut active_paths = 0
  for i = 0; i < self.paths.length(); i = i + 1 {
    if self.paths[i].state is Active {
      active_paths = active_paths + 1
    }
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
    },
    path_count: self.paths.length(),
    active_paths,
    recorded_events: self.obs_events.length(),
    dropped_events: self.obs_dropped,
  }
}
