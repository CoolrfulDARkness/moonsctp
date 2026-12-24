///|
/// RFC 9260 phase-B step 3: routed send / retransmit, §6.4.1 failover,
/// §7.3 PMTU handling (AMDCS + ICMP hints) and the §11 ULP path API.
///
/// Routing model (§6.4): every DATA chunk carries the destination transport
/// address token of its last transmission (`OutChunk.last_dest`). First
/// transmissions take the §6.4.1-selected path and charge that path's
/// flightsize via `PathState::on_packet_sent`; fast retransmissions stay on
/// the original path (§6.4 SHOULD) with no additional charge (a
/// retransmitted chunk counts once in outstanding data, §1.3); T3-rtx
/// retransmissions re-address across the ACTIVE alternates (usrsctp-style
/// round-robin) and migrate the flightsize charge with the chunk. SACK
/// acknowledgements update the congestion window of the path the chunks
/// were originally sent to (per-destination cwnd, §7.2/§14.3).

///|
/// §6.4.1 send-path selection: the primary path while it is ACTIVE; on
/// failure of the primary, the first ACTIVE alternate destination transport
/// address. `None` = no ACTIVE destination is available and user-data
/// emission stays suppressed (§6.4: "the sender MUST NOT ... send user
/// messages to an inactive destination"; recovery is driven by §8.2/§8.3).
///
/// "Most divergent" routing approximation: a full divergence metric between
/// the primary path and the alternates needs topology knowledge a Sans-I/O
/// engine does not have; the deterministic phase-B approximation takes the
/// first other ACTIVE path in table order (the peer address list order is
/// the handshake address first, so the alternates rotate only across
/// retransmission re-addressing below).
fn Association::select_data_path(self : Association) -> Int32? {
  if !self.multihomed() || self.paths.length() == 0 {
    return None
  }
  match self.primary_path() {
    Some(p) => if p.state is Active { return Some(self.primary_path_idx) }
    None => ()
  }
  for i = 0; i < self.paths.length(); i = i + 1 {
    if i != self.primary_path_idx && self.paths[i].state is Active {
      return Some(i)
    }
  }
  None
}

///|
/// Routed flush (multi-homing mode). Selects the §6.4.1 send path, gates the
/// flush against that path's own cwnd/flightsize (replacing the association
/// level cwnd of the single-path engine), emits each DATA chunk towards its
/// own destination token and applies the per-path transmission accounting:
/// first transmissions charge `on_packet_sent` (flightsize + rule R1 T3
/// arming), T3-driven retransmissions re-arm the destination timer with that
/// path's own backed-off RTO (`on_t3_retransmit_sent`, §6.3.3 E4), fast
/// retransmissions touch neither (§7.2.4).
fn Association::flush_send_queue_routed(
  self : Association,
  sq : SendQueue,
  now_ms : UInt64,
) -> Unit {
  match self.select_data_path() {
    None =>
      // §6.4 / §6.4.1: no ACTIVE destination available — suppress emission
      // until a path recovers (B-2 behavior for the fully-down case).
      ()
    Some(sel) => {
      let dest = self.paths[sel].token
      // Per-destination congestion window (§7.2): the flush window gate is
      // the selected path's own cwnd.
      sq.cwnd = self.paths[sel].cwnd
      let batch = sq.collect_outbound_ex(now_ms, true, dest, fn(tok) {
        match self.find_path_idx(tok) {
          Some(i) => (self.paths[i].cwnd, sq.flight_bytes_for(tok))
          None => (0, 0)
        }
      })
      self.retransmissions = self.retransmissions + batch.retransmitted
      self.record_retransmit(now_ms, batch.retransmitted, "flush")
      let abandoned_delta = sq.abandoned_chunks - sq.reported_abandoned
      if abandoned_delta > 0 {
        sq.reported_abandoned = sq.abandoned_chunks
        self.record_abandoned(now_ms, abandoned_delta, "prsctp")
      }
      let n = batch.chunks.length()
      let mut last_data_idx = -1
      for k = 0; k < n; k = k + 1 {
        if batch.chunks[k] is @packet.Chunk::Data(_) {
          last_data_idx = k
        }
      }
      for k = 0; k < n; k = k + 1 {
        match batch.chunks[k] {
          @packet.Chunk::ForwardTsn(ft) =>
            if self.peer_forward_tsn {
              self.forward_tsn_sent = self.forward_tsn_sent + 1
              self.record_forward_tsn(
                now_ms,
                ft.new_cum_tsn,
                batch.forward_tsn_abandoned,
              )
              self.encode_and_queue_infallible_to(dest, self.peer_vtag, [
                batch.chunks[k],
              ])
              // §6.3.2 rule R1: the FORWARD_TSN must be acknowledged —
              // arm the selected path's T3 while it is idle (zero-byte
              // charge keeps the flightsize untouched).
              if self.paths[sel].t3_deadline_ms is None {
                self.paths[sel].on_packet_sent(0, now_ms)
              }
            }
          @packet.Chunk::Data(dc) => {
            // RFC 9260 §3.3.1 / §6.1 / §6.2 (I-bit; RFC 7053): request an
            // immediate SACK when draining in SHUTDOWN-PENDING or when the
            // send window was exhausted.
            let immediate = self.assoc_state == ShutdownPending ||
              (batch.window_limited && k == last_data_idx)
            let dc2 = if immediate { { ..dc, immediate: true, } } else { dc }
            let to = batch.dests[k]
            self.encode_and_queue_infallible_to(to, self.peer_vtag, [
              @packet.Chunk::Data(dc2),
            ])
            if batch.retx[k] {
              // Retransmission: the flightsize charge already sits on the
              // chunk's owning path (a retransmitted chunk counts once,
              // §1.3). §6.3.3 E4: a T3-driven retransmission re-arms the
              // destination's T3 timer with that path's own RTO — the new
              // address uses the new path's timer (rule F1 keeps the
              // original path's backed-off RTO untouched).
              if batch.t3_rearm[k] {
                match self.find_path_idx(to) {
                  Some(i) => self.paths[i].on_t3_retransmit_sent(now_ms)
                  None => ()
                }
              }
            } else {
              // First transmission on `to`: charge the destination path
              // (flightsize + last-sent note + rule R1 T3 arming).
              match self.find_path_idx(to) {
                Some(i) =>
                  self.paths[i].on_packet_sent(
                    max_int(1, dc2.payload.length()),
                    now_ms,
                  )
                None => ()
              }
            }
          }
          other =>
            self.encode_and_queue_infallible_to(dest, self.peer_vtag, [other])
        }
      }
      self.drain_abandoned_flight(sq)
    }
  }
}

///|
/// Applies the flightsize charges released by PR-SCTP abandonments to the
/// owning paths (§6.4: an abandoned chunk's bytes leave the outstanding
/// accounting of its destination).
fn Association::drain_abandoned_flight(
  self : Association,
  sq : SendQueue,
) -> Unit {
  let drops = sq.take_abandoned_flight()
  for i = 0; i < drops.length(); i = i + 1 {
    let (tok, size) = drops[i]
    match self.find_path_idx(tok) {
      Some(j) => {
        self.paths[j].on_flightsize_change(-size)
        if self.paths[j].flightsize == 0 {
          self.paths[j].t3_deadline_ms = None
          self.paths[j].partial_bytes_acked = 0
        }
      }
      None => ()
    }
  }
}

///|
/// Applies a processed SACK to the per-path congestion state: every newly
/// acknowledged chunk updates the cwnd/flightsize of the path it was
/// originally sent to (`on_cwnd_update(bytes_acked, 0)` — the charge was
/// applied once by `on_packet_sent` at first transmission), and the §7.2.4
/// Fast-Retransmit window cut is applied to the destination paths of the
/// triggering chunks (§7.2.3 per-destination congestion response). Any
/// acknowledgement also clears the owning path's §8.2 error counter inside
/// `on_cwnd_update`, which replaces the B-2 approximation of clearing the
/// SACK source path unconditionally.
fn Association::apply_sack_outcome(
  self : Association,
  sq : SendQueue,
  outcome : SackOutcome,
  now_ms : UInt64,
) -> Unit {
  // Batch the newly-acked bytes per destination path: one SACK drives ONE
  // congestion-window update per path (mirroring the association-level
  // batched update of the single-path engine).
  let batched : Array[(Bytes, Int32)] = []
  for i = 0; i < outcome.by_path.length(); i = i + 1 {
    let (tok, bytes) = outcome.by_path[i]
    let mut merged = false
    for j = 0; j < batched.length(); j = j + 1 {
      let (btok, bbytes) = batched[j]
      if btok == tok {
        batched[j] = (btok, bbytes + bytes)
        merged = true
        break
      }
    }
    if !merged {
      batched.push((tok, bytes))
    }
  }
  for i = 0; i < batched.length(); i = i + 1 {
    let (tok, bytes) = batched[i]
    if bytes > 0 {
      match self.find_path_idx(tok) {
        Some(j) => {
          let p = self.paths[j]
          let old_cwnd = p.cwnd
          p.on_cwnd_update(bytes, 0)
          self.record_cwnd_change(
            now_ms,
            old_cwnd,
            p.cwnd,
            p.ssthresh,
            "path_sack",
          )
        }
        None => ()
      }
    }
  }
  for i = 0; i < outcome.fast_rtx_paths.length(); i = i + 1 {
    match self.find_path_idx(outcome.fast_rtx_paths[i]) {
      Some(j) => {
        let p = self.paths[j]
        let old_cwnd = p.cwnd
        p.ssthresh = max_int(p.cwnd / 2, 4 * p.pmdcs)
        p.cwnd = p.ssthresh
        p.partial_bytes_acked = 0
        self.record_cwnd_change(
          now_ms,
          old_cwnd,
          p.cwnd,
          p.ssthresh,
          "path_fast_retransmit",
        )
      }
      None => ()
    }
  }
  self.drain_abandoned_flight(sq)
}

///|
/// RFC 9260 §6.3.3 E1/E2/E3/E4 + §7.2.3 + §8.2 for ONE destination path: the
/// T3-rtx timer expired on path `idx`. Collapses that path's
/// ssthresh/cwnd/RTO (per-destination congestion response), charges its §8.2
/// error counter, marks its outstanding chunks for retransmission and
/// re-addresses them across the ACTIVE alternate destinations (§6.4
/// retransmission re-addressing, usrsctp-style round-robin over the
/// alternates). Chunks migrate with their flightsize charge; without an
/// ACTIVE alternate they stay on their path and wait for recovery. The
/// retransmitting destination's timer re-arms at the flush with that path's
/// own RTO (rule F1: the timed-out path keeps its backed-off RTO).
fn Association::handle_path_t3_expiry(
  self : Association,
  sq : SendQueue,
  idx : Int32,
  now_ms : UInt64,
  events : Array[Event],
) -> Unit {
  let p = self.paths[idx]
  let was = p.state
  let old_cwnd = p.cwnd
  p.on_t3_timeout(now_ms)
  note_path_transition(p, was, events)
  self.record_cwnd_change(
    now_ms,
    old_cwnd,
    p.cwnd,
    p.ssthresh,
    "path_t3_timeout",
  )
  self.record_path_change(now_ms, p.token, was, p.state)
  // Retransmission events are recorded by the routed flush from the actual
  // `batch.retransmitted` count (PR-SCTP abandonments emit no retransmit).
  // §9.2/§16: the consecutive-timeout ledger driving
  // Association.Max.Retrans stays association-wide.
  sq.t3_timeout_count = sq.t3_timeout_count + 1
  // §7.2.4: a T3 timeout terminates Fast Recovery.
  sq.fast_recovery_exit = None
  let marked = sq.mark_path_chunks_for_retransmit(p.token, now_ms)
  if marked > 0 {
    let alts : Array[Int32] = []
    for i = 0; i < self.paths.length(); i = i + 1 {
      if i != idx && self.paths[i].state is Active {
        alts.push(i)
      }
    }
    if alts.length() > 0 {
      // Round-robin over the ACTIVE alternates; the seed rotates with each
      // association-wide timeout so successive timeouts cycle destinations.
      let seed = sq.t3_timeout_count
      let mut n = 0
      for i = 0; i < sq.queue.length(); i = i + 1 {
        let c = sq.queue[i]
        if c.last_dest == p.token &&
          c.needs_retransmit &&
          !c.acked &&
          !c.abandoned {
          let size = max_int(1, c.chunk.payload.length())
          let tgt = self.paths[alts[(seed + n) % alts.length()]]
          n = n + 1
          // §6.4 cross-path flightsize migration: the charge follows the
          // chunk to its new destination.
          p.on_flightsize_change(-size)
          tgt.on_flightsize_change(size)
          c.last_dest = tgt.token
        }
      }
    }
  }
  self.drain_abandoned_flight(sq)
}

///|
/// be16 read of a raw embedded packet header (big endian).
fn be16_view(b : BytesView, off : Int32) -> Int32 {
  (b[off].to_int() << 8) | b[off + 1].to_int()
}

///|
/// be32 read of a raw embedded packet header (big endian).
fn be32_view(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
/// Maps the DATA chunks quoted in an ICMP-embedded packet onto their owning
/// destination paths through the send queue (§6.4 TSN ownership). Returns the
/// first resolvable destination token, or `None`.
fn Association::quoted_data_target(
  self : Association,
  pkt : @packet.Packet,
) -> Bytes? {
  match self.send_q {
    Some(sq) =>
      for i = 0; i < pkt.chunks.length(); i = i + 1 {
        match pkt.chunks[i] {
          @packet.Chunk::Data(dc) =>
            match sq.dest_of_tsn(dc.tsn) {
              Some(tok) => return Some(tok)
              None => ()
            }
          _ => ()
        }
      }
    None => ()
  }
  None
}

///|
/// AMDCS (RFC 9260 §1.3/§7.3): the smallest PMDCS over the tracked
/// destination paths; the default PMDCS (PMTU 1500) when no path table
/// exists, so single-path fragmentation is unchanged.
fn Association::am_dcs_value(self : Association) -> Int32 {
  if self.paths.length() == 0 {
    return DEFAULT_AM_DCS
  }
  let mut m = self.paths[0].pmdcs
  for i = 1; i < self.paths.length(); i = i + 1 {
    if self.paths[i].pmdcs < m {
      m = self.paths[i].pmdcs
    }
  }
  m
}

///|
/// RFC 9260 §10 ICMP handling for phase-B step 3. The host decodes the ICMP
/// message and hands over the embedded original packet (the packet this
/// association sent, IP header already stripped) plus the ICMP class:
///
/// - `dest_unreachable = true` — a Destination/Protocol Unreachable that
///   located this association: the peer transport is not serving SCTP at all.
///   Per the phase contract this maps to T=1-ABORT semantics: the TCB is
///   destroyed and an `Event::Aborted` is produced; no wire ABORT is emitted
///   (the destination is unreachable).
/// - `dest_unreachable = false` with `pmtu_hint = Some(h)` — a Packet Too
///   Big: the target path's PMTU drops to `h` (never below `MIN_PMTU`, §7.3),
///   PMDCS is recomputed, and the affected unacknowledged fragments larger
///   than the new PMDCS are marked for retransmission.
///
/// Embedded-packet validation: the quote must carry at least the SCTP common
/// header (8 bytes) so ports and the Verification Tag can locate the
/// association; a port or Verification Tag mismatch is silently discarded
/// (§8.5). A CRC-valid full decode resolves the target path through the
/// quoted DATA TSNs; truncated quotes fall back to the primary path.
pub fn Association::handle_icmp_hint(
  self : Association,
  embedded : BytesView,
  dest_unreachable : Bool,
  pmtu_hint : Int32?,
  now_ms : UInt64,
) -> Array[Event] {
  ignore(now_ms)
  let events : Array[Event] = []
  if self.assoc_state == Closed {
    return events
  }
  // §10: unusable quote (shorter than the SCTP common header).
  if embedded.length() < 8 {
    return events
  }
  let src_port = be16_view(embedded, 0)
  let dst_port = be16_view(embedded, 2)
  let vtag = be32_view(embedded, 4)
  // Port demux: the quoted packet is one this association sent.
  if src_port.reinterpret_as_uint() != self.cfg.local_port ||
    dst_port.reinterpret_as_uint() != self.cfg.remote_port {
    return events
  }
  // Verification Tag demux (§8.5): the packets we send carry the peer's
  // tag; mismatching (or unknown) tags are silently discarded.
  if self.peer_vtag == 0U || vtag != self.peer_vtag {
    return events
  }
  // Target path resolution: a CRC-valid quote maps its DATA TSNs through
  // the send queue; a truncated quote (ICMP quotes may legally carry only
  // the first 8 bytes) falls back to the primary path.
  let mut target = self.primary_token()
  if embedded.length() >= 12 {
    let decoded : @packet.Packet? = Some(@packet.decode_packet(embedded)) catch {
      _ => None
    }
    match decoded {
      Some(pkt) =>
        match self.quoted_data_target(pkt) {
          Some(tok) => target = tok
          None => ()
        }
      None => ()
    }
  }
  if dest_unreachable {
    // Protocol/Destination Unreachable for this association: T=1-ABORT
    // semantics — destroy the TCB, report the loss. Nothing is sent on the
    // wire (the destination cannot receive it).
    self.assoc_state = Closed
    self.t1_deadline_ms = None
    self.t2_deadline_ms = None
    self.t5_deadline_ms = None
    self.send_q = None
    self.recv_t = None
    self.hb_outstanding = []
    events.push(
      Event::Aborted("icmp unreachable reported for this association"),
    )
    return events
  }
  match pmtu_hint {
    None => return events
    Some(hint) => {
      if !self.multihomed() {
        // §7.3 PMTU bookkeeping lives on the per-path path table; the
        // single-path degenerate mode keeps the v0.4.0 behavior.
        return events
      }
      match self.find_path_idx(target) {
        None => return events
        Some(idx) => {
          let p = self.paths[idx]
          let hinted = if hint < MIN_PMTU { MIN_PMTU } else { hint }
          if hinted < p.pmtu {
            p.pmtu = hinted
            // PMDCS = PMTU - 12 (SCTP common header) - 16 (DATA chunk header, RFC 9260 §3.3.1).
            p.pmdcs = max_int(p.pmtu - 28, 4)
            // Mark the affected unacknowledged fragments (payload larger
            // than the new PMDCS) for retransmission (§7.3). Queued
            // fragments are not re-fragmented in this phase — the flush
            // re-emits them unchanged (documented phase limitation).
            match self.send_q {
              Some(sq) =>
                for i = 0; i < sq.queue.length(); i = i + 1 {
                  let c = sq.queue[i]
                  if c.last_dest == p.token &&
                    c.sent &&
                    !c.acked &&
                    !c.abandoned &&
                    max_int(1, c.chunk.payload.length()) > p.pmdcs {
                    c.needs_retransmit = true
                    c.in_flight = false
                    c.rtx_is_t3 = false
                  }
                }
              None => ()
            }
          }
        }
      }
    }
  }
  events
}

///|
/// RFC 9260 §11.1.6 Set Primary: selects `dest` as the primary destination
/// transport address (the default target of new user data and of the
/// primary-token emission sites). Unknown addresses are rejected.
pub fn Association::set_primary(
  self : Association,
  dest : Bytes,
) -> Unit raise AssocError {
  match self.find_path_idx(dest) {
    Some(i) => self.primary_path_idx = i
    None =>
      raise InvalidState(
        "set_primary: address is not a tracked peer transport address",
      )
  }
}

///|
/// RFC 9260 §14.3 observation snapshot: one tuple per tracked destination
/// path — (token, state name, error count, current RTO, current cwnd).
pub fn Association::paths(
  self : Association,
) -> Array[(Bytes, String, Int32, UInt64, Int32)] {
  let out : Array[(Bytes, String, Int32, UInt64, Int32)] = []
  for i = 0; i < self.paths.length(); i = i + 1 {
    let p = self.paths[i]
    let name = match p.state {
      Unconfirmed => "unconfirmed"
      Active => "active"
      Inactive => "inactive"
    }
    out.push((p.token, name, p.error_count, p.rto_ms, p.cwnd))
  }
  out
}

///|
/// RFC 9260 §11.1.9 Change Heartbeat: adjusts HB.interval for one tracked
/// destination path. The next §8.3 transmission of that path uses the new
/// interval (PathState::on_hb_send re-arms from the per-path interval).
pub fn Association::change_heartbeat(
  self : Association,
  dest : Bytes,
  interval_ms : UInt64,
) -> Unit raise AssocError {
  if interval_ms == 0UL {
    raise InvalidConfig("hb interval must be > 0")
  }
  if !self.multihomed() {
    raise InvalidState("change_heartbeat requires multi-homing mode")
  }
  match self.find_path_idx(dest) {
    Some(i) => self.paths[i] = { ..self.paths[i], hb_interval_ms: interval_ms, }
    None => raise InvalidState("change_heartbeat: unknown destination address")
  }
}

///|
/// RFC 9260 §11.1.10 Request Heartbeat: transmits a HEARTBEAT on the given
/// destination path immediately (the §8.3 deadline is re-armed by the
/// transmission itself, and the §5.4 nonce verification applies as usual).
pub fn Association::request_heartbeat(
  self : Association,
  dest : Bytes,
  now_ms : UInt64,
) -> Unit raise AssocError {
  if !self.multihomed() {
    raise InvalidState("request_heartbeat requires multi-homing mode")
  }
  match self.find_path_idx(dest) {
    Some(i) => self.hb_send_path(i, now_ms)
    None => raise InvalidState("request_heartbeat: unknown destination address")
  }
}
