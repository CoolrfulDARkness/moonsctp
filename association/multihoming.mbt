///|
/// RFC 9260 phase-B step 2: multi-homing association core.
///
/// This file wires the B-1 `PathState` per-destination machine into the
/// association: the §5.1.2 address-parameter handling (rules A-D), the §5.4
/// path-verification lifecycle (UNCONFIRMED → CONFIRMED via nonce-checked
/// HEARTBEAT exchanges), the §6.4 reply-path routing (INIT_ACK / COOKIE_ACK /
/// HEARTBEAT ACK to the incoming path, SACK to the DATA source), the §8.1
/// association-wide error ledger, the §8.2 per-path failure detection, and
/// the §8.3 heartbeat engine (periodic probing with deterministic jitter,
/// HB-ACK timeout error accounting, exponential backoff via PathState).
///
/// Path token convention: in multi-homing mode a path token is the peer
/// transport address bytes themselves (4-byte IPv4 / 16-byte IPv6); the
/// single-path degenerate mode (`Config::local_addresses` empty) uses the
/// empty token `b""` and behaves exactly like v0.4.0 — no heartbeat engine,
/// no path learning, no new events.

///|
/// Outbound routing label (§5.1.2 rule D TLV-hit determination): does
/// `addr_bytes` denote one of the peer transport addresses tracked in this
/// association's TCB? In single-path mode no peer address is ever listed in
/// the TCB, so the helper reports `false`.
pub fn Association::matches_tcb(self : Association, addr_bytes : Bytes) -> Bool {
  for i = 0; i < self.paths.length(); i = i + 1 {
    if self.paths[i].token == addr_bytes {
      return true
    }
  }
  false
}

///|
/// Number of peer destination paths currently tracked by the association
/// (observability helper for multi-homing hosts and tests).
pub fn Association::path_count(self : Association) -> Int32 {
  self.paths.length()
}

///|
/// Index of the primary path in the path table (RFC 9260 §14.2 `primary
/// path`); -1 while no path table exists (before the handshake completes).
pub fn Association::primary_path_index(self : Association) -> Int32 {
  self.primary_path_idx
}

///|
/// Snapshot accessor for one tracked path (RFC 9260 §14.3 per-transport-
/// address data). Returns `None` for an out-of-range index.
pub fn Association::path_at(self : Association, idx : Int32) -> PathState? {
  if idx >= 0 && idx < self.paths.length() {
    Some(self.paths[idx])
  } else {
    None
  }
}

///|
/// Drains the outbound queue keeping the per-packet destination path tokens
/// (RFC 9260 §6.4): each record tells the Sans-I/O host which peer transport
/// address the packet must be sent to. The empty token denotes the implicit
/// single-path destination. Exactly one of `poll_outbound` /
/// `poll_outbound_routed` must be called per drain (both empty the queue).
pub fn Association::poll_outbound_routed(
  self : Association,
) -> Array[RoutedPacket] {
  let out : Array[RoutedPacket] = Array(capacity=self.outbound.length())
  for i = 0; i < self.outbound.length(); i = i + 1 {
    out.push({ to: self.outbound[i].1, raw: self.outbound[i].0, })
  }
  self.outbound.clear()
  out
}

///|
/// Processes an incoming wire SCTP packet delivered from the peer transport
/// address `from` (raw address bytes: 4 = IPv4, 16 = IPv6, empty = unknown /
/// implicit). Implements the RFC 9260 §6.4 from-dimension: reply chunks are
/// routed back to the incoming path, SACK chunks follow the DATA source, and
/// previously unseen peer addresses join the path table as UNCONFIRMED
/// (§5.4 path verification pending). The legacy `handle_packet` delegates
/// here with `from` = primary path token.
pub fn Association::handle_packet_from(
  self : Association,
  raw : BytesView,
  now_ms : UInt64,
  from : Bytes,
) -> Array[Event] raise AssocError {
  let from_eff = if self.cfg.local_addresses.length() == 0 {
    // Single-path degenerate mode: the source dimension is ignored so the
    // association behaves exactly like v0.4.0.
    b""
  } else {
    let n = from.length()
    if n == 0 || n == 4 || n == 16 {
      from
    } else {
      raise PacketError(
        "invalid source transport address length: " + n.to_string(),
      )
    }
  }
  self.handle_packet_ex(raw, now_ms, from_eff)
}

///|
/// Multi-homing mode selector: `Config::local_addresses` non-empty. In
/// single-path mode every multi-homing code path is inert.
fn Association::multihomed(self : Association) -> Bool {
  self.cfg.local_addresses.length() > 0
}

///|
/// The primary destination path (RFC 9260 §14.2) or `None` when the
/// association has no path table yet (handshake in progress).
fn Association::primary_path(self : Association) -> PathState? {
  if self.primary_path_idx >= 0 && self.primary_path_idx < self.paths.length() {
    Some(self.paths[self.primary_path_idx])
  } else {
    None
  }
}

///|
/// Destination token used by all legacy emission sites: the primary path
/// token in multi-homing mode, the empty token otherwise.
fn Association::primary_token(self : Association) -> Bytes {
  match self.primary_path() {
    Some(p) => p.token
    None => b""
  }
}

///|
/// Locates the path index whose token equals `token` (address bytes are the
/// tokens; constant-time compare keeps the address set opaque).
fn Association::find_path_idx(self : Association, token : Bytes) -> Int32? {
  for i = 0; i < self.paths.length(); i = i + 1 {
    if @cookie.ct_eq(self.paths[i].token, token) {
      return Some(i)
    }
  }
  None
}

///|
/// Appends `b` to `out` unless it is already present (byte equality) or is
/// not a usable transport address (must be empty / 4 / 16 bytes). Returns
/// whether the entry was appended.
fn push_unique_addr(out : Array[Bytes], b : Bytes) -> Bool {
  let n = b.length()
  if n != 0 && n != 4 && n != 16 {
    return false
  }
  for i = 0; i < out.length(); i = i + 1 {
    if out[i] == b {
      return false
    }
  }
  out.push(b)
  true
}

///|
/// Merges the peer transport-address set (RFC 9260 §5.1.2 rules A/C/D):
/// the packet source address `from` leads the list (it is the confirmed
/// handshake address), the INIT/INIT ACK address TLVs follow, duplicates are
/// dropped, unusable entries are skipped, and the result is capped at
/// `MAX_PATHS`. An empty result falls back to the implicit single-path
/// token `b""`.
fn merge_peer_addrs(from : Bytes, tlvs : Array[Bytes]) -> Array[Bytes] {
  let out : Array[Bytes] = []
  if from.length() > 0 {
    let _ = push_unique_addr(out, from)
  }
  for i = 0; i < tlvs.length(); i = i + 1 {
    let _ = push_unique_addr(out, tlvs[i])
  }
  if out.length() == 0 {
    out.push(b"")
  }
  if out.length() > MAX_PATHS {
    let cut : Array[Bytes] = []
    for i = 0; i < MAX_PATHS; i = i + 1 {
      cut.push(out[i])
    }
    return cut
  }
  out
}

///|
/// (Re)builds the peer path table from a handshake completion point (client
/// INIT ACK processing, server COOKIE ECHO processing, Table 12 Action A
/// restart). The first merged address is the handshake transport address and
/// becomes the CONFIRMED/ACTIVE primary path (RFC 9260 §5.4: the address the
/// handshake was performed on needs no HEARTBEAT verification); every
/// further peer address stays UNCONFIRMED until a nonce-checked HEARTBEAT
/// exchange confirms it. Initial §8.3 heartbeat deadlines are armed at
/// `now + HB.interval` for every path.
fn Association::init_path_table(
  self : Association,
  from : Bytes,
  tlvs : Array[Bytes],
  now_ms : UInt64,
) -> Unit {
  let merged = merge_peer_addrs(from, tlvs)
  self.paths.clear()
  self.hb_outstanding = []
  for i = 0; i < merged.length(); i = i + 1 {
    self.paths.push(
      path_new(
        merged[i],
        now_ms,
        error_threshold=self.cfg.path_max_retrans,
        rto_initial_ms=self.cfg.rto_initial_ms,
        rto_min_ms=self.cfg.rto_min_ms,
        rto_max_ms=self.cfg.rto_max_ms,
        hb_interval_ms=self.cfg.hb_interval_ms,
      ),
    )
  }
  self.primary_path_idx = 0
  if self.paths.length() > 0 {
    self.paths[0].mark_active()
    // §8.3: arm the first heartbeat deadline per path (jitter is applied by
    // PathState::on_hb_send at each actual transmission).
    for i = 0; i < self.paths.length(); i = i + 1 {
      self.paths[i].hb_deadline_ms = Some(now_ms + self.paths[i].hb_interval_ms)
    }
  }
}

///|
/// §5.4 / §6.4: a packet arrived from a peer transport address that is not
/// tracked yet — append it as an UNCONFIRMED path. The address is only
/// usable once a HEARTBEAT exchange (§5.4) confirms it; until then nothing
/// but HEARTBEAT-related chunks may target it.
fn Association::learn_path(
  self : Association,
  token : Bytes,
  now_ms : UInt64,
) -> Unit {
  if !self.multihomed() || token.length() == 0 {
    return
  }
  if self.paths.length() >= MAX_PATHS {
    return
  }
  match self.find_path_idx(token) {
    Some(_) => return
    None => ()
  }
  let p = path_new(
    token,
    now_ms,
    error_threshold=self.cfg.path_max_retrans,
    rto_initial_ms=self.cfg.rto_initial_ms,
    rto_min_ms=self.cfg.rto_min_ms,
    rto_max_ms=self.cfg.rto_max_ms,
    hb_interval_ms=self.cfg.hb_interval_ms,
  )
  self.paths.push(p)
  p.hb_deadline_ms = Some(now_ms + p.hb_interval_ms)
}

///|
/// §5.4 data gate: user data may only target CONFIRMED paths. The primary
/// path is CONFIRMED by the handshake itself; if it has since dropped to
/// UNCONFIRMED/INACTIVE, data emission is suppressed until phase-B step 3
/// brings the full §6.4.1 failover routing. Single-path mode always allows.
fn Association::data_path_allowed(self : Association) -> Bool {
  if !self.multihomed() {
    return true
  }
  match self.primary_path() {
    Some(p) => p.state is Active
    None => true
  }
}

///|
/// §8.3 deterministic pseudo-random hook: `jitter = (hash(now, token) mod
/// 2*HB.interval) - HB.interval`, FNV-1a over the path token and the 64-bit
/// big-endian timestamp. Pure and deterministic so tests can pin schedules.
fn Association::hb_jitter_ms(
  self : Association,
  token : Bytes,
  now_ms : UInt64,
) -> Int32 {
  let interval = self.cfg.hb_interval_ms
  let iv : Int32 = if interval > 1073741823UL {
    1073741823
  } else {
    interval.to_int()
  }
  if iv <= 0 {
    return 0
  }
  let span : Int32 = 2 * iv
  let h = fnv1a64(token, now_ms)
  let m : Int32 = (h % span.to_uint64()).to_int()
  m - iv
}

///|
/// FNV-1a 64-bit over `token || be64(now_ms)`.
fn fnv1a64(token : Bytes, now_ms : UInt64) -> UInt64 {
  let mut h = 0xCBF29CE484222325UL
  for i = 0; i < token.length(); i = i + 1 {
    h = (h ^ token[i].to_uint64()) * 0x100000001B3UL
  }
  let mut sh = 56
  while sh >= 0 {
    h = (h ^ ((now_ms >> sh) & 0xFFUL)) * 0x100000001B3UL
    sh = sh - 8
  }
  h
}

///|
/// §5.4 path-verification nonce: `HMAC-SHA256(cookie_key, token || be64
/// (hb_counter))[0..8]` — 64 bits as mandated, derived from the same HMAC
/// machinery the State Cookie uses, and deterministic (no RNG) so simulation
/// tests stay reproducible.
fn Association::derive_hb_nonce(
  self : Association,
  token : Bytes,
  counter : UInt64,
) -> Bytes {
  let n = token.length() + 8
  let buf = FixedArray::make(n, b'\x00')
  for i = 0; i < token.length(); i = i + 1 {
    buf[i] = token[i]
  }
  let off = token.length()
  let mut sh = 56
  let mut k = 0
  while sh >= 0 {
    buf[off + k] = ((counter >> sh) & 0xFFUL).to_byte()
    sh = sh - 8
    k = k + 1
  }
  let mac = @cookie.hmac_sha256(self.cookie_key(), Bytes::from_array(buf))
  let out = FixedArray::make(8, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    out[i] = mac[i]
  }
  Bytes::from_array(out)
}

///|
/// Transmits one HEARTBEAT on path `idx` (§8.3): mint the 64-bit nonce,
/// register it in the outstanding list for §5.4 verification, queue the
/// chunk bound to the path token and let PathState::on_hb_send schedule the
/// next deadline (RTO base + backoff-widened HB.interval + jitter).
fn Association::hb_send_path(
  self : Association,
  idx : Int32,
  now_ms : UInt64,
) -> Unit {
  let p = self.paths[idx]
  let nonce = self.derive_hb_nonce(p.token, self.hb_counter)
  self.hb_counter = self.hb_counter + 1UL
  self.encode_and_queue_infallible_to(p.token, self.peer_vtag, [
    @packet.Chunk::Heartbeat(nonce),
  ])
  self.hb_outstanding.push((p.token, nonce))
  if self.hb_outstanding.length() > 64 {
    let _ = self.hb_outstanding.remove(0)
  }
  p.on_hb_send(now_ms, self.hb_jitter_ms(p.token, now_ms))
}

///|
/// §8.3 heartbeat engine for the established data phase: per path, first
/// charge a §8.2 error when an outstanding HEARTBEAT exceeded one RTO
/// (PathState::on_hb_timeout also raises the probing backoff and re-arms),
/// then transmit any due periodic HEARTBEAT. When the §8.1 association
/// ledger exceeds `Association.Max.Retrans` the association is terminated
/// and the caller must stop processing (`true` return). Single-path mode is
/// inert and never reports termination.
fn Association::hb_engine(
  self : Association,
  now_ms : UInt64,
  events : Array[Event],
) -> Bool {
  if !self.multihomed() {
    return false
  }
  for i = 0; i < self.paths.length(); i = i + 1 {
    let p = self.paths[i]
    match p.hb_sent_ms {
      Some(sent) =>
        if now_ms >= sent + p.rto_ms {
          let was = p.state
          p.on_hb_timeout(now_ms)
          self.assoc_error_count = self.assoc_error_count + 1
          if !(was is Inactive) && p.state is Inactive {
            events.push(Event::PathInactive(token_hex(p.token)))
          }
          // §8.3: the expired probe immediately re-transmits with the raised
          // backoff; PathState::on_hb_send re-arms the next deadline.
          self.hb_send_path(i, now_ms)
          if self.assoc_error_count > self.cfg.assoc_max_retransmits {
            self.terminate(
              "association error counter exceeded (Association.Max.Retrans)", false,
              events,
            )
            return true
          }
        }
      None => ()
    }
    match p.hb_deadline_ms {
      Some(d) => if now_ms >= d { self.hb_send_path(i, now_ms) }
      None => ()
    }
  }
  false
}

///|
/// §5.4 / §8.1: a HEARTBEAT ACK arrived. Any valid HEARTBEAT ACK clears the
/// §8.1 association error ledger; when the echoed Info matches an
/// outstanding 64-bit verification nonce, the corresponding path becomes
/// CONFIRMED/ACTIVE (RFC 9260 §5.4) with a `PathActive` event on the
/// UNCONFIRMED→ACTIVE or INACTIVE→ACTIVE transitions (§8.2 recovery), the
/// path error counter is cleared and the RTT sample taken, and the next
/// §8.3 probe is scheduled at `now + HB.interval + deterministic jitter`.
fn Association::on_heartbeat_ack(
  self : Association,
  info : Bytes,
  now_ms : UInt64,
  events : Array[Event],
) -> Unit {
  self.assoc_error_count = 0
  if !self.multihomed() || info.length() != 8 {
    return
  }
  let mut matched : Int32 = -1
  for k = 0; k < self.hb_outstanding.length(); k = k + 1 {
    if @cookie.ct_eq(self.hb_outstanding[k].1, info) {
      matched = k
      break
    }
  }
  if matched < 0 {
    return
  }
  let (tok, _) = self.hb_outstanding[matched]
  let _ = self.hb_outstanding.remove(matched)
  match self.find_path_idx(tok) {
    Some(i) => {
      let p = self.paths[i]
      let was = p.state
      p.on_hb_ack(now_ms)
      if !(was is Active) {
        events.push(Event::PathActive(token_hex(p.token)))
      }
      let j = self.hb_jitter_ms(p.token, now_ms)
      let add = if j > 0 { j.to_uint64() } else { 0UL }
      p.hb_deadline_ms = Some(now_ms + p.hb_interval_ms + add)
    }
    None => ()
  }
}

///|
/// §8.2 helper: after a per-path error increment, emit `PathInactive` on the
/// ACTIVE/UNCONFIRMED → INACTIVE transition.
fn note_path_transition(
  p : PathState,
  was : PathStateKind,
  events : Array[Event],
) -> Unit {
  if !(was is Inactive) && p.state is Inactive {
    events.push(Event::PathInactive(token_hex(p.token)))
  }
}

///|
/// Lowercase hex label of a path token (address bytes) used as the payload
/// of `Event::PathActive` / `Event::PathInactive`.
fn token_hex(b : Bytes) -> String {
  let buf = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    let v = b[i].to_int()
    buf.write_char(hex_digit((v >> 4) & 0xF))
    buf.write_char(hex_digit(v & 0xF))
  }
  buf.to_string()
}

///|
fn hex_digit(d : Int32) -> Char {
  Int32::unsafe_to_char(if d < 10 { 48 + d } else { 87 + d })
}

///|
/// Walks the chunk list of a raw SCTP packet and returns the parameter area
/// of the first chunk whose type equals `expect` (INIT or INIT ACK), i.e.
/// everything after the 16-byte fixed part. `None` when absent/malformed.
fn extract_init_param_area(raw : BytesView, expect : Byte) -> Bytes? {
  let n = raw.length()
  let mut pos = 12
  while pos + 4 <= n {
    let clen = (raw[pos + 2].to_int() << 8) | raw[pos + 3].to_int()
    if clen < 4 || pos + clen > n {
      return None
    }
    if raw[pos] == expect {
      if clen < 20 {
        return None
      }
      let area = FixedArray::make(clen - 20, b'\x00')
      for i = 0; i < clen - 20; i = i + 1 {
        area[i] = raw[pos + 20 + i]
      }
      return Some(Bytes::from_array(area))
    }
    pos = pos + (clen + 3) / 4 * 4
  }
  None
}

///|
/// Peer address TLV extraction of an INIT / INIT ACK packet via the B-1
/// `parse_address_params` walker (RFC 9260 §3.3.2.1.1/.2: IPv4/IPv6 values).
fn init_address_params(raw : BytesView, expect : Byte) -> Array[Bytes] {
  match extract_init_param_area(raw, expect) {
    Some(area) => @packet.parse_address_params(area)
    None => []
  }
}

///|
/// Bytes → FixedArray[Byte] adapter for the B-1 TLV encoders.
fn bytes_to_fixed(b : Bytes) -> FixedArray[Byte] {
  let out = FixedArray::make(b.length(), b'\x00')
  for i = 0; i < b.length(); i = i + 1 {
    out[i] = b[i]
  }
  out
}

///|
/// Encodes the local transport addresses as IPv4/IPv6 address parameter TLVs
/// (RFC 9260 §3.3.2.1.1/.2) using the B-1 encoders. Unusable lengths are
/// skipped defensively (`validate_config` already rejects them).
fn encode_address_tlvs(addrs : Array[Bytes]) -> Bytes {
  let out : Array[Byte] = []
  for i = 0; i < addrs.length(); i = i + 1 {
    let a = addrs[i]
    let tlv : Bytes = if a.length() == 4 {
      @packet.encode_ipv4_address_param(bytes_to_fixed(a)) catch {
        _ => b""
      }
    } else if a.length() == 16 {
      @packet.encode_ipv6_address_param(bytes_to_fixed(a)) catch {
        _ => b""
      }
    } else {
      b""
    }
    for k = 0; k < tlv.length(); k = k + 1 {
      out.push(tlv[k])
    }
  }
  Bytes::from_array(out)
}

///|
/// Splices local address TLVs into an already-encoded single-chunk INIT /
/// INIT ACK packet: the TLVs are appended to the end of the chunk parameter
/// area (RFC 9260 §3.3.2.1/§3.3.3.1 allow any parameter order after the
/// fixed fields), the chunk length is adjusted and the CRC-32C recomputed.
/// Anything but a lone INIT/INIT ACK chunk passes through unchanged, so
/// single-path packets are byte-identical to v0.4.0.
fn append_address_tlvs(pkt : Bytes, addrs : Array[Bytes]) -> Bytes {
  if addrs.length() == 0 {
    return pkt
  }
  let tlvs = encode_address_tlvs(addrs)
  if tlvs.length() == 0 {
    return pkt
  }
  if pkt.length() < 16 {
    return pkt
  }
  let ctype = pkt[12]
  if ctype != @packet.CHUNK_INIT && ctype != @packet.CHUNK_INIT_ACK {
    return pkt
  }
  let clen = (pkt[14].to_int() << 8) | pkt[15].to_int()
  if clen < 20 {
    return pkt
  }
  let body_end = 12 + clen
  if body_end > pkt.length() {
    return pkt
  }
  // Only a lone chunk may be re-spliced: the trailing bytes must be padding.
  for i = body_end; i < pkt.length(); i = i + 1 {
    if pkt[i] != b'\x00' {
      return pkt
    }
  }
  let new_clen = clen + tlvs.length()
  if new_clen > 65535 {
    return pkt
  }
  let padded = (12 + new_clen + 3) / 4 * 4
  let buf = FixedArray::make(padded, b'\x00')
  for i = 0; i < 12; i = i + 1 {
    buf[i] = pkt[i]
  }
  buf[12] = ctype
  buf[13] = pkt[13]
  buf[14] = ((new_clen >> 8) & 0xFF).to_byte()
  buf[15] = (new_clen & 0xFF).to_byte()
  for i = 16; i < body_end; i = i + 1 {
    buf[i] = pkt[i]
  }
  for i = 0; i < tlvs.length(); i = i + 1 {
    buf[body_end + i] = tlvs[i]
  }
  let pre = Bytes::from_array(buf)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  // RFC 9260 §6.8: little-endian CRC-32C at bytes 8..12 (as encode_packet).
  buf[8] = (crc & 0xFFU).to_byte()
  buf[9] = ((crc >> 8) & 0xFFU).to_byte()
  buf[10] = ((crc >> 16) & 0xFFU).to_byte()
  buf[11] = ((crc >> 24) & 0xFFU).to_byte()
  Bytes::from_array(buf)
}
