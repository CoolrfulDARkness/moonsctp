///|
/// Sans-I/O RFC 9260 SCTP + RFC 3758 PR-SCTP Association State Machine.
/// All internal state and cryptographic secrets are strictly private.
struct Association {
  cfg : Config
  is_server : Bool
  mut assoc_state : AssocState
  // RFC 9260 §5.2.4 Table 12 Action A: the local Verification Tag is mutable —
  // an association restart adopts the new Initiate Tag minted by the §5.2.2
  // INIT ACK response into the restart State Cookie.
  mut local_vtag : UInt32
  // RFC 9260 §5.2.2 Tie-Tags: a 64-bit nonce stored in the TCB and inside
  // restart State Cookies linking a restarting peer to this TCB without
  // revealing the real Verification Tags.
  local_tie_tag : UInt32
  peer_tie_tag : UInt32
  mut peer_vtag : UInt32
  mut negotiated_out_streams : UInt32
  mut negotiated_in_streams : UInt32
  mut peer_forward_tsn : Bool
  mut send_q : SendQueue?
  mut recv_t : RecvTracker?
  outbound : Array[(Bytes, Bytes)]
  consumed_cookies : Array[Bytes]
  mut saved_cookie : Bytes?
  mut ctrl_rto_ms : UInt64
  mut t1_deadline_ms : UInt64?
  mut t2_deadline_ms : UInt64?
  // RFC 9260 §9.2 T5-shutdown-guard (5 × RTO.Max) bounding the whole
  // shutdown sequence.
  mut t5_deadline_ms : UInt64?
  // RFC 9260 §5.1.4/§16 Max.Init.Retransmits budget (T1-init + T1-cookie).
  mut t1_retransmits : Int32
  // RFC 9260 §9.2/§16 Association.Max.Retrans budget (T2-shutdown).
  mut t2_retransmits : Int32
  // RFC 9260 §5.2.6 Stale Cookie ERROR counter while COOKIE-ECHOED.
  mut stale_cookie_errors : Int32
  mut packets_sent : Int32
  mut packets_recv : Int32
  mut retransmissions : Int32
  mut forward_tsn_sent : Int32
  mut messages_delivered : Int32
  // Phase-B step 2 multi-homing state (RFC 9260 §5.1.2/§5.4/§6.4/§8.1-8.3).
  // `paths` holds one PathState per peer destination transport address; the
  // token is the peer address bytes (multi-homing) or b"" (single-path
  // degenerate mode, where the table stays empty and the engine is inert).
  paths : Array[PathState]
  mut primary_path_idx : Int32
  // RFC 9260 §6.4: source address of the last received DATA chunk; SACK
  // replies follow the DATA source.
  mut last_data_src : Bytes
  // RFC 9260 §8.1 association-wide error ledger (HB-driven; cleared by any
  // valid SACK / HEARTBEAT ACK).
  mut assoc_error_count : Int32
  // §5.4 HEARTBEAT verification nonce counter + outstanding (token, nonce)
  // pairs awaited in HEARTBEAT ACKs.
  mut hb_counter : UInt64
  mut hb_outstanding : Array[(Bytes, Bytes)]
  // Server side: peer addresses advertised by the remembered INIT (§5.1.2
  // rules C/D), consumed when the COOKIE ECHO builds the path table.
  mut pending_peer_addrs : Array[Bytes]
  // v0.7.0 observability (protocol behavior unchanged; opt-in event ring + counters).
  mut obs_capacity : Int32
  mut obs_events : Array[ObservabilityEvent]
  mut obs_head : Int32
  mut obs_dropped : Int32
  mut obs_rto_samples : Int32
  mut obs_last_rtt_sample_ms : UInt64?
  mut obs_cwnd_changes : Int32
}

///|
fn write_be32_fa(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = ((v >> 24) & 0xFFU).to_byte()
  buf[off + 1] = ((v >> 16) & 0xFFU).to_byte()
  buf[off + 2] = ((v >> 8) & 0xFFU).to_byte()
  buf[off + 3] = (v & 0xFFU).to_byte()
}

///|
fn write_be16_fa(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = ((v >> 8) & 0xFFU).to_byte()
  buf[off + 1] = (v & 0xFFU).to_byte()
}

///|
fn read_be32_bytes(b : Bytes, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn ascii_bytes(s : String) -> Bytes {
  let out : FixedArray[Byte] = FixedArray::make(s.length(), b'\x00')
  let mut i = 0
  for ch in s {
    let c = ch.to_int()
    out[i] = if c >= 0 && c <= 0x7F { c.to_byte() } else { b'?' }
    i = i + 1
  }
  Bytes::from_array(out)
}

///|
/// Deterministic domain-separated derivation of the client-side cookie MAC
/// key. Clients do not carry a configured `cookie_secret` but still mint
/// HMAC-protected State Cookies for their own RFC 9260 §5.2.1 (Item B)
/// collision responses, so a non-empty key is derived from the association
/// identity fields.
fn derive_client_cookie_key(cfg : Config) -> Bytes {
  if cfg.cookie_secret.length() > 0 {
    cfg.cookie_secret
  } else {
    let prefix : Bytes = b"moonsctp-client-cookie-key-v1"
    let buf = FixedArray::make(prefix.length() + 20, b'\x00')
    for i = 0; i < prefix.length(); i = i + 1 {
      buf[i] = prefix[i]
    }
    let off = prefix.length()
    write_be32_fa(buf, off, cfg.local_port)
    write_be32_fa(buf, off + 4, cfg.remote_port)
    write_be32_fa(buf, off + 8, cfg.local_vtag)
    write_be32_fa(buf, off + 12, cfg.initial_tsn)
    write_be16_fa(buf, off + 16, cfg.num_outbound_streams)
    write_be16_fa(buf, off + 18, cfg.num_inbound_streams)
    @cookie.sha256(Bytes::from_array(buf))
  }
}

///|
/// Deterministic Tie-Tag derivation (RFC 9260 §5.2.2: two 32-bit values
/// stored in the TCB and inside restart State Cookies). Non-zero by
/// construction; value 0 means "no Tie-Tag" per Table 12.
fn derive_tie_tags(cfg : Config) -> (UInt32, UInt32) {
  let prefix : Bytes = b"moonsctp-tie-tag-v1"
  let buf = FixedArray::make(prefix.length() + 20, b'\x00')
  for i = 0; i < prefix.length(); i = i + 1 {
    buf[i] = prefix[i]
  }
  let off = prefix.length()
  write_be32_fa(buf, off, cfg.local_port)
  write_be32_fa(buf, off + 4, cfg.remote_port)
  write_be32_fa(buf, off + 8, cfg.local_vtag)
  write_be32_fa(buf, off + 12, cfg.initial_tsn)
  write_be16_fa(buf, off + 16, cfg.num_outbound_streams)
  write_be16_fa(buf, off + 18, cfg.num_inbound_streams)
  let h = @cookie.sha256(Bytes::from_array(buf))
  let l = read_be32_bytes(h, 0)
  let p = read_be32_bytes(h, 4)
  let local_tie = if l == 0U { 0x4D4F4F31U } else { l }
  let peer_tie = if p == 0U { 0x4D4F4F32U } else { p }
  (local_tie, peer_tie)
}

///|
fn assoc_build(cfg : Config, is_server : Bool) -> Association raise AssocError {
  validate_config(cfg, is_server)
  let (local_tie, peer_tie) = derive_tie_tags(cfg)
  {
    cfg,
    is_server,
    assoc_state: Closed,
    local_vtag: cfg.local_vtag,
    local_tie_tag: local_tie,
    peer_tie_tag: peer_tie,
    peer_vtag: 0U,
    negotiated_out_streams: cfg.num_outbound_streams,
    negotiated_in_streams: cfg.num_inbound_streams,
    peer_forward_tsn: false,
    send_q: None,
    recv_t: None,
    outbound: [],
    consumed_cookies: [],
    saved_cookie: None,
    ctrl_rto_ms: cfg.rto_initial_ms,
    t1_deadline_ms: None,
    t2_deadline_ms: None,
    t5_deadline_ms: None,
    t1_retransmits: 0,
    t2_retransmits: 0,
    stale_cookie_errors: 0,
    packets_sent: 0,
    packets_recv: 0,
    retransmissions: 0,
    forward_tsn_sent: 0,
    messages_delivered: 0,
    paths: [],
    primary_path_idx: -1,
    last_data_src: b"",
    assoc_error_count: 0,
    hb_counter: 1UL,
    hb_outstanding: [],
    pending_peer_addrs: [],
    obs_capacity: 0,
    obs_events: [],
    obs_head: 0,
    obs_dropped: 0,
    obs_rto_samples: 0,
    obs_last_rtt_sample_ms: None,
    obs_cwnd_changes: 0,
  }
}

///|
/// Creates a new client-side SCTP association in the `Closed` state.
pub fn Association::new_client(cfg : Config) -> Association raise AssocError {
  assoc_build(cfg, false)
}

///|
/// Creates a new server-side SCTP association in the `Closed` state.
pub fn Association::new_server(cfg : Config) -> Association raise AssocError {
  assoc_build(cfg, true)
}

///|
const MAX_CONSUMED_COOKIES : Int32 = 256

///|
/// HMAC key used to seal/open this association's own State Cookies.
fn Association::cookie_key(self : Association) -> Bytes {
  derive_client_cookie_key(self.cfg)
}

///|
/// RFC 9260 §5.2.2: the INIT ACK answering an unexpected INIT while a TCB
/// exists MUST carry a new Initiate Tag. Derived deterministically from the
/// association identity and the response time (Sans-I/O pure function model).
fn Association::derive_new_initiate_tag(
  self : Association,
  now_ms : UInt64,
) -> UInt32 {
  let key = self.cookie_key()
  let prefix : Bytes = b"moonsctp-new-initiate-tag-v1"
  let buf = FixedArray::make(key.length() + prefix.length() + 24, b'\x00')
  for i = 0; i < key.length(); i = i + 1 {
    buf[i] = key[i]
  }
  let off = key.length()
  for i = 0; i < prefix.length(); i = i + 1 {
    buf[off + i] = prefix[i]
  }
  let off = off + prefix.length()
  write_be32_fa(buf, off, self.local_vtag)
  write_be32_fa(buf, off + 4, self.peer_vtag)
  write_be32_fa(buf, off + 8, self.local_tie_tag)
  write_be32_fa(buf, off + 12, self.peer_tie_tag)
  write_be32_fa(buf, off + 16, (now_ms >> 32).to_uint())
  write_be32_fa(buf, off + 20, (now_ms & 0xFFFFFFFFUL).to_uint())
  let h = @cookie.sha256(Bytes::from_array(buf))
  let mut v = read_be32_bytes(h, 0)
  if v == 0U || v == self.local_vtag {
    v = read_be32_bytes(h, 4)
  }
  if v == 0U || v == self.local_vtag {
    v = v ^ 0x5A5A5A5AU
  }
  if v == 0U {
    v = 0x00000001U
  }
  v
}

///|
/// Empty deprecated Host Name Address TLV used as the "Unresolvable Address"
/// error cause payload (RFC 9260 §3.3.10.5 / §3.3.2.1.4).
fn hostname_tlv_info() -> Bytes {
  Bytes::from_array([b'\x00', b'\x0B', b'\x00', b'\x04'])
}

///|
/// RFC 9260 §3.3.10.1 Invalid Stream Identifier cause payload:
/// Stream Identifier (2B, network byte order) + reserved (2B).
fn invalid_stream_cause_info(stream_id : UInt32) -> Bytes {
  let buf = FixedArray::make(4, b'\x00')
  write_be16_fa(buf, 0, stream_id)
  Bytes::from_array(buf)
}

///|
/// RFC 9260 §3.3.10.3 Stale Cookie cause payload: Measure of Staleness in
/// microseconds; zero per §3.3.10.3 when the sender chooses not to report it.
fn stale_cookie_cause_info() -> Bytes {
  Bytes::from_array([b'\x00', b'\x00', b'\x00', b'\x00'])
}

///|
fn decode_verified_packet(raw : BytesView) -> @packet.Packet raise AssocError {
  @packet.decode_packet(raw) catch {
    @packet.BadChecksum(_, _) =>
      raise SecurityViolation("CRC-32C checksum mismatch")
    err => raise PacketError(packet_error_message(err))
  }
}

///|
fn encode_packet_checked(pkt : @packet.Packet) -> Bytes raise AssocError {
  @packet.encode_packet(pkt) catch {
    err => raise PacketError(packet_error_message(err))
  }
}

///|
fn Association::encode_and_queue(
  self : Association,
  vtag : UInt32,
  chunks : Array[@packet.Chunk],
) -> Unit raise AssocError {
  self.encode_and_queue_to(self.primary_token(), vtag, chunks)
}

///|
/// Encodes and queues `chunks` bound to the destination path token `to`
/// (RFC 9260 §6.4 reply routing; the Sans-I/O host reads the tokens back
/// via `poll_outbound_routed`). In multi-homing mode a lone INIT / INIT ACK
/// chunk is augmented with the local address TLVs (§5.1.2 rule A).
fn Association::encode_and_queue_to(
  self : Association,
  to : Bytes,
  vtag : UInt32,
  chunks : Array[@packet.Chunk],
) -> Unit raise AssocError {
  let bytes = encode_packet_checked({
    src_port: self.cfg.local_port,
    dst_port: self.cfg.remote_port,
    verification_tag: vtag,
    chunks,
  })
  let routed = if self.multihomed() {
    append_address_tlvs(bytes, self.cfg.local_addresses)
  } else {
    bytes
  }
  self.outbound.push((routed, to))
  self.packets_sent = self.packets_sent + 1
}

///|
fn Association::encode_and_queue_infallible(
  self : Association,
  vtag : UInt32,
  chunks : Array[@packet.Chunk],
) -> Unit {
  self.encode_and_queue_infallible_to(self.primary_token(), vtag, chunks)
}

///|
fn Association::encode_and_queue_infallible_to(
  self : Association,
  to : Bytes,
  vtag : UInt32,
  chunks : Array[@packet.Chunk],
) -> Unit {
  let encoded : Bytes? = Some(
    @packet.encode_packet({
      src_port: self.cfg.local_port,
      dst_port: self.cfg.remote_port,
      verification_tag: vtag,
      chunks,
    }),
  ) catch {
    _ => None
  }
  match encoded {
    Some(bytes) => {
      let routed = if self.multihomed() {
        append_address_tlvs(bytes, self.cfg.local_addresses)
      } else {
        bytes
      }
      self.outbound.push((routed, to))
      self.packets_sent = self.packets_sent + 1
    }
    None => ()
  }
}

///|
fn Association::make_init_packet(self : Association) -> @packet.Packet {
  {
    src_port: self.cfg.local_port,
    dst_port: self.cfg.remote_port,
    verification_tag: 0U,
    chunks: [
      @packet.Chunk::Init({
        initiate_tag: self.cfg.local_vtag,
        a_rwnd: self.cfg.a_rwnd,
        num_outbound_streams: self.cfg.num_outbound_streams,
        num_inbound_streams: self.cfg.num_inbound_streams,
        initial_tsn: self.cfg.initial_tsn,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: [],
      }),
    ],
  }
}

///|
/// Stateless SYN-flood resistant `INIT` responder (RFC 9260 Section 5.1.3).
/// Allocates zero per-client session state and signs a 76-byte HMAC-SHA256
/// format-v2 cookie. An INIT carrying the deprecated Host Name Address
/// parameter (§3.3.2.1.4) is answered with an ABORT (Unresolvable Address,
/// cause 5). Unknown reportable parameters (§3.2.1 action bits 01/11) are
/// echoed back inside the INIT ACK "Unrecognized Parameter" TLV (§3.2.2).
pub fn Association::process_stateless_init(
  cfg : Config,
  raw_pkt : BytesView,
  now_ms : UInt64,
) -> Bytes raise AssocError {
  validate_config(cfg, true)
  let pkt = decode_verified_packet(raw_pkt)
  if pkt.dst_port != cfg.local_port || pkt.src_port == 0U {
    raise SecurityViolation("INIT packet port mismatch")
  }
  if pkt.verification_tag != 0U {
    raise SecurityViolation("INIT packet must carry zero Verification Tag")
  }
  if pkt.chunks.length() != 1 {
    raise SecurityViolation("INIT chunk must not be bundled with other chunks")
  }
  let init = match pkt.chunks[0] {
    @packet.Chunk::Init(ic) => ic
    _ => raise SecurityViolation("expected INIT chunk")
  }
  if init.initiate_tag == 0U {
    raise SecurityViolation("INIT initiate_tag must not be zero")
  }
  if init.num_outbound_streams == 0U || init.num_inbound_streams == 0U {
    raise SecurityViolation("INIT stream counts must be non-zero")
  }
  if init.a_rwnd < 1500U {
    raise SecurityViolation("INIT a_rwnd below RFC 9260 minimum (1500)")
  }
  if init.has_hostname {
    // RFC 9260 §3.3.2.1.4: ABORT with an "Unresolvable Address" error cause.
    return encode_packet_checked({
      src_port: cfg.local_port,
      dst_port: pkt.src_port,
      verification_tag: init.initiate_tag,
      chunks: [
        @packet.Chunk::Abort(false, [{ code: 5U, info: hostname_tlv_info(), }]),
      ],
    })
  }
  let out_streams = min_u32(cfg.num_outbound_streams, init.num_inbound_streams)
  let in_streams = min_u32(cfg.num_inbound_streams, init.num_outbound_streams)
  let cookie_payload : @cookie.CookiePayload = {
    local_vtag: cfg.local_vtag,
    peer_vtag: init.initiate_tag,
    local_tsn: cfg.initial_tsn,
    peer_tsn: init.initial_tsn,
    out_streams,
    in_streams,
    peer_arwnd: init.a_rwnd,
    created_ms: now_ms,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: 0U,
    peer_tie_tag: 0U,
  }
  // RFC 9260 §5.2.2: for a normal association INIT (CLOSED state, no TCB)
  // the Tie-Tags MUST be 0 ("no previous TCB existed").
  let state_cookie = @cookie.seal_cookie(cfg.cookie_secret, cookie_payload)
  let ack_bytes = encode_packet_checked({
    src_port: cfg.local_port,
    dst_port: pkt.src_port,
    verification_tag: init.initiate_tag,
    chunks: [
      @packet.Chunk::InitAck({
        initiate_tag: cfg.local_vtag,
        a_rwnd: cfg.a_rwnd,
        num_outbound_streams: cfg.num_outbound_streams,
        num_inbound_streams: cfg.num_inbound_streams,
        initial_tsn: cfg.initial_tsn,
        state_cookie,
        forward_tsn_supported: true,
        has_hostname: false,
        unrecognized_params: init.unrecognized_params,
      }),
    ],
  })
  // RFC 9260 §5.1.2 rule A: a multi-homed responder lists its local
  // transport addresses as IPv4/IPv6 TLVs in the INIT ACK.
  append_address_tlvs(ack_bytes, cfg.local_addresses)
}

///|
/// RFC 9260 §5.2.1 (Item B): an INIT received while this endpoint is in
/// COOKIE-WAIT or COOKIE-ECHOED (initialization collision). The endpoint
/// responds with an INIT ACK built from its ORIGINAL parameters (Initiate Tag
/// unchanged) plus a State Cookie minted from the received INIT. The state
/// and the T1-init timer MUST NOT change. In COOKIE-ECHOED the TCB Tie-Tags
/// are populated inside the State Cookie (§5.2.1 last paragraph).
fn Association::respond_init_item_b(
  self : Association,
  init : @packet.InitChunk,
  now_ms : UInt64,
  from : Bytes,
) -> Unit raise AssocError {
  if init.a_rwnd < 1500U {
    return
  }
  let cookie_echoed = self.assoc_state == CookieEchoed
  let cookie_payload : @cookie.CookiePayload = {
    local_vtag: self.local_vtag,
    peer_vtag: init.initiate_tag,
    local_tsn: self.cfg.initial_tsn,
    peer_tsn: init.initial_tsn,
    out_streams: min_u32(
      self.cfg.num_outbound_streams,
      init.num_inbound_streams,
    ),
    in_streams: min_u32(self.cfg.num_inbound_streams, init.num_outbound_streams),
    peer_arwnd: init.a_rwnd,
    created_ms: now_ms,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: if cookie_echoed {
      self.local_tie_tag
    } else {
      0U
    },
    peer_tie_tag: if cookie_echoed {
      self.peer_tie_tag
    } else {
      0U
    },
  }
  let state_cookie = @cookie.seal_cookie(self.cookie_key(), cookie_payload)
  self.encode_and_queue_to(from, init.initiate_tag, [
    @packet.Chunk::InitAck({
      initiate_tag: self.local_vtag,
      a_rwnd: self.cfg.a_rwnd,
      num_outbound_streams: self.cfg.num_outbound_streams,
      num_inbound_streams: self.cfg.num_inbound_streams,
      initial_tsn: self.cfg.initial_tsn,
      state_cookie,
      forward_tsn_supported: true,
      has_hostname: false,
      unrecognized_params: init.unrecognized_params,
    }),
  ])
}

///|
/// RFC 9260 §5.2.2: an unexpected INIT for an existing association (states
/// other than CLOSED, COOKIE-WAIT, COOKIE-ECHOED and SHUTDOWN-ACK-SENT). The
/// INIT ACK MUST carry a new Initiate Tag and copy the current Tie-Tags into
/// the State Cookie; the existing association and its TCB MUST NOT change.
fn Association::respond_init_tcb_exists(
  self : Association,
  init : @packet.InitChunk,
  now_ms : UInt64,
  from : Bytes,
) -> Unit raise AssocError {
  if init.a_rwnd < 1500U {
    return
  }
  let new_tag = self.derive_new_initiate_tag(now_ms)
  let cookie_payload : @cookie.CookiePayload = {
    local_vtag: new_tag,
    peer_vtag: init.initiate_tag,
    local_tsn: self.cfg.initial_tsn,
    peer_tsn: init.initial_tsn,
    out_streams: min_u32(
      self.cfg.num_outbound_streams,
      init.num_inbound_streams,
    ),
    in_streams: min_u32(self.cfg.num_inbound_streams, init.num_outbound_streams),
    peer_arwnd: init.a_rwnd,
    created_ms: now_ms,
    format_version: @cookie.COOKIE_FORMAT_V2,
    local_tie_tag: self.local_tie_tag,
    peer_tie_tag: self.peer_tie_tag,
  }
  let state_cookie = @cookie.seal_cookie(self.cookie_key(), cookie_payload)
  self.encode_and_queue_to(from, init.initiate_tag, [
    @packet.Chunk::InitAck({
      initiate_tag: new_tag,
      a_rwnd: self.cfg.a_rwnd,
      num_outbound_streams: self.cfg.num_outbound_streams,
      num_inbound_streams: self.cfg.num_inbound_streams,
      initial_tsn: self.cfg.initial_tsn,
      state_cookie,
      forward_tsn_supported: true,
      has_hostname: false,
      unrecognized_params: init.unrecognized_params,
    }),
  ])
}

///|
/// Initiates the 4-way handshake by emitting an `INIT` packet and transitioning
/// `Closed -> CookieWait`.
pub fn Association::connect(
  self : Association,
  now_ms : UInt64,
) -> Array[Bytes] raise AssocError {
  if self.is_server {
    raise InvalidState("server association cannot initiate connect()")
  }
  if self.assoc_state != Closed {
    raise InvalidState("connect() requires Closed state")
  }
  // RFC 9260 §5.1.2 rule A: a multi-homing initiator advertises its local
  // transport addresses as IPv4/IPv6 TLVs in the INIT.
  let init_bytes = append_address_tlvs(
    encode_packet_checked(self.make_init_packet()),
    self.cfg.local_addresses,
  )
  self.assoc_state = CookieWait
  self.ctrl_rto_ms = self.cfg.rto_initial_ms
  self.t1_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
  self.t1_retransmits = 0
  self.packets_sent = self.packets_sent + 1
  [init_bytes]
}

///|
fn Association::is_cookie_consumed(self : Association, digest : Bytes) -> Bool {
  for i = 0; i < self.consumed_cookies.length(); i = i + 1 {
    if @cookie.ct_eq(self.consumed_cookies[i], digest) {
      return true
    }
  }
  false
}

///|
/// Comparison result of one State Cookie tag against the current TCB
/// (RFC 9260 §5.2.4 Table 12 legend: M = matches, X = does not match,
/// 0 = not known yet).
priv enum TagCompare {
  TagMatch
  TagMismatch
  TagUnknown
}

///|
/// RFC 9260 §5.2.4 "Handle a COOKIE ECHO Chunk When a TCB Exists" — full
/// Table 12 dispatch. Steps 1-2 authenticate the cookie (§5.1.5), step 3
/// applies the lifespan rule (expired cookies whose tags both match stay
/// valid per case E; expired cookies with mismatching tags are answered with
/// ERROR(Stale Cookie, cause 3) and discarded), then Table 12 decides:
///
/// - Action A (`X/X` + matching Tie-Tags): peer restart — rebuild the TCB
///   from the cookie (new tags, new Initial TSN, §7.2.1 initial cwnd /
///   ssthresh / flightsize), emit `Event::Restart`, enter ESTABLISHED.
///   SHUTDOWN-ACK-SENT exception: no new association — resend SHUTDOWN ACK
///   + ERROR("Cookie Received While Shutting Down", cause 10).
/// - Action B (`M/X` or `M/0`): simultaneous-open collision — update the
///   peer Verification Tag from the cookie, stop T1, COOKIE ACK, enter/stay
///   ESTABLISHED.
/// - Action C (`X/M` with no Tie-Tags): late own cookie — silently discard,
///   state and timers untouched.
/// - Action D (`M/M`): legitimate T1-cookie retransmission — re-answer
///   COOKIE ACK; enter ESTABLISHED if still COOKIE-ECHOED; otherwise the
///   TCB (state, TSNs, queues, congestion state) is left untouched.
/// - Any combination not listed in Table 12: silently discarded.
///
/// Returns `true` iff the COOKIE ECHO succeeded into an active association
/// whose `local_vtag` equals `pkt_vtag` (allowing trailing bundled chunks to
/// be processed). Any rejection, silent discard, stale-cookie error, Action C,
/// or SHUTDOWN-ACK-SENT refusal returns `false` so the caller halts immediately.
fn no_user_data_cause_info(tsn : UInt32) -> Bytes {
  Bytes::from_array([
    ((tsn >> 24) & 0xFFU).to_byte(),
    ((tsn >> 16) & 0xFFU).to_byte(),
    ((tsn >> 8) & 0xFFU).to_byte(),
    (tsn & 0xFFU).to_byte(),
  ])
}

///|
fn Association::handle_cookie_echo_tcb(
  self : Association,
  pkt_vtag : UInt32,
  cookie_bytes : Bytes,
  now_ms : UInt64,
  from : Bytes,
  events : Array[Event],
) -> Bool raise AssocError {
  // Steps 1-2 (§5.1.5): constant-time MAC + format authentication.
  let opened : @cookie.CookiePayload = @cookie.open_cookie(
    self.cookie_key(),
    cookie_bytes,
    now_ms,
    self.cfg.cookie_lifetime_ms,
  ) catch {
    @cookie.Expired(_) => {
      // Step 3: re-open with an unlimited lifetime to read the payload for
      // the tag comparison. Case E: "If both Verification Tags in the State
      // Cookie match the Verification Tags of the current association,
      // consider the State Cookie valid, even if the lifespan is exceeded."
      let p2 = @cookie.open_cookie(
        self.cookie_key(),
        cookie_bytes,
        now_ms,
        0xFFFFFFFFFFFFFFFFUL,
      ) catch {
        err => raise SecurityViolation(cookie_error_message(err))
      }
      if p2.local_vtag == self.local_vtag &&
        self.peer_vtag != 0U &&
        p2.peer_vtag == self.peer_vtag {
        p2
      } else {
        // Expired cookie with tags that do not both match: discard the
        // COOKIE ECHO and transmit ERROR(Stale Cookie) (§5.2.4 step 3).
        let reply_vtag = if self.peer_vtag != 0U {
          self.peer_vtag
        } else {
          pkt_vtag
        }
        self.encode_and_queue_infallible_to(from, reply_vtag, [
          @packet.Chunk::Error([{ code: 3U, info: stale_cookie_cause_info(), }]),
        ])
        return false
      }
    }
    err => raise SecurityViolation(cookie_error_message(err))
  }
  if opened.peer_vtag == 0U ||
    opened.out_streams == 0U ||
    opened.in_streams == 0U {
    raise SecurityViolation("malformed cookie payload")
  }
  // §5.1.5 step 3: the packet Verification Tag must equal the cookie's local
  // tag (the COOKIE ECHO sender addresses us with our own tag).
  if pkt_vtag == 0U || pkt_vtag != opened.local_vtag {
    return false
  }

  let m_local = opened.local_vtag == self.local_vtag
  let m_peer : TagCompare = if self.peer_vtag == 0U {
    TagUnknown
  } else if opened.peer_vtag == self.peer_vtag {
    TagMatch
  } else {
    TagMismatch
  }
  let tie_local_ok = opened.local_tie_tag != 0U &&
    opened.local_tie_tag == self.local_tie_tag
  let tie_peer_ok = opened.peer_tie_tag != 0U &&
    opened.peer_tie_tag == self.peer_tie_tag
  let ties_absent = opened.local_tie_tag == 0U && opened.peer_tie_tag == 0U

  match m_peer {
    TagMatch =>
      if m_local {
        // Action D: legitimate retransmission (case E / Table 12 row 5).
        if self.assoc_state == CookieEchoed {
          self.assoc_state = Established
          self.saved_cookie = None
          self.t1_deadline_ms = None
          self.t1_retransmits = 0
          events.push(Event::Connected)
        }
        self.encode_and_queue_to(from, self.peer_vtag, [
          @packet.Chunk::CookieAck,
        ])
        return true
      } else if ties_absent {
        // Table 12 row 4 (`X/M/0/0`) — Action C: the local endpoint's own
        // cookie arrived late. Discard silently; keep state and timers.
        return false
      } else {
        // `X/M` with Tie-Tags present is not listed in Table 12 → discard.
        return false
      }
    TagMismatch | TagUnknown =>
      if m_local {
        // Action B: simultaneous-open collision — the peer picked a new tag
        // (or this endpoint had not recorded one yet). Update the peer
        // Verification Tag from the State Cookie, stop T1, COOKIE ACK, and
        // stay in or enter ESTABLISHED.
        if self.send_q is None && self.recv_t is None {
          // Embryonic TCB without transmit/receive state (Item B collision):
          // initialize both from the State Cookie parameters.
          self.negotiated_out_streams = min_u32(
            self.cfg.num_outbound_streams,
            opened.out_streams,
          )
          self.negotiated_in_streams = min_u32(
            self.cfg.num_inbound_streams,
            opened.in_streams,
          )
          self.peer_forward_tsn = true
          self.send_q = Some(
            SendQueue::new(
              opened.local_tsn,
              self.negotiated_out_streams,
              self.cfg.max_payload_size,
              self.cfg.max_message_size,
              opened.peer_arwnd,
              self.cfg.rto_initial_ms,
              self.cfg.rto_min_ms,
              self.cfg.rto_max_ms,
            ),
          )
          self.recv_t = Some(
            RecvTracker::new(
              opened.peer_tsn,
              self.negotiated_in_streams,
              self.cfg.max_message_size,
              self.cfg.a_rwnd,
              obs_enabled=self.obs_capacity > 0,
            ),
          )
        }
        self.peer_vtag = opened.peer_vtag
        self.t1_deadline_ms = None
        self.t1_retransmits = 0
        self.saved_cookie = None
        // §5.1.2: on a collision the embryonic peer address set starts from
        // the COOKIE ECHO source when the association is multi-homed.
        if self.multihomed() && self.paths.length() == 0 {
          self.init_path_table(from, [], now_ms)
        }
        self.encode_and_queue_to(from, self.peer_vtag, [
          @packet.Chunk::CookieAck,
        ])
        match self.assoc_state {
          CookieWait | CookieEchoed => {
            self.assoc_state = Established
            events.push(Event::Connected)
          }
          _ => ()
        }
        return true
      } else if tie_local_ok && tie_peer_ok {
        // Action A (`X/X` + matching Tie-Tags): the peer restarted.
        if self.assoc_state == ShutdownAckSent {
          // §5.2.4 Action A SHUTDOWN-ACK-SENT exception: do NOT set up a new
          // association — resend SHUTDOWN ACK + ERROR("Cookie Received While
          // Shutting Down", cause 10).
          self.encode_and_queue(self.peer_vtag, [@packet.Chunk::ShutdownAck])
          self.encode_and_queue(self.peer_vtag, [
            @packet.Chunk::Error([{ code: 10U, info: b"", }]),
          ])
          return false
        }
        // Treat the existing session as if it received an ABORT followed by
        // a new COOKIE ECHO: rebuild the TCB from the cookie parameters with
        // congestion control reset to its §7.2.1 initial values.
        self.local_vtag = opened.local_vtag
        self.peer_vtag = opened.peer_vtag
        self.negotiated_out_streams = min_u32(
          self.cfg.num_outbound_streams,
          opened.out_streams,
        )
        self.negotiated_in_streams = min_u32(
          self.cfg.num_inbound_streams,
          opened.in_streams,
        )
        self.peer_forward_tsn = true
        self.send_q = Some(
          SendQueue::new(
            opened.local_tsn,
            self.negotiated_out_streams,
            self.cfg.max_payload_size,
            self.cfg.max_message_size,
            opened.peer_arwnd,
            self.cfg.rto_initial_ms,
            self.cfg.rto_min_ms,
            self.cfg.rto_max_ms,
          ),
        )
        self.recv_t = Some(
          RecvTracker::new(
            opened.peer_tsn,
            self.negotiated_in_streams,
            self.cfg.max_message_size,
            self.cfg.a_rwnd,
            obs_enabled=self.obs_capacity > 0,
          ),
        )
        self.saved_cookie = None
        self.t1_deadline_ms = None
        self.t2_deadline_ms = None
        self.t5_deadline_ms = None
        self.t1_retransmits = 0
        self.t2_retransmits = 0
        // §5.2.4 Action A restart: the peer transport address set is rebuilt
        // from the COOKIE ECHO source (the restart handshake address).
        if self.multihomed() {
          self.init_path_table(from, [], now_ms)
        }
        events.push(Event::Restart)
        self.assoc_state = Established
        self.encode_and_queue_to(from, self.peer_vtag, [
          @packet.Chunk::CookieAck,
        ])
        return true
      } else {
        // Combination not listed in Table 12 → silently discarded.
        return false
      }
  }
}

///|
fn Association::flush_send_queue(self : Association, now_ms : UInt64) -> Unit {
  match self.send_q {
    Some(sq) =>
      if self.multihomed() {
        // Phase-B step 3 (RFC 9260 §6.4/§6.4.1): routed flush — §6.4.1 path
        // selection, per-path cwnd/flightsize gating, per-path T3-rtx
        // accounting and retransmission re-addressing (multihoming_send.mbt).
        self.flush_send_queue_routed(sq, now_ms)
      } else {
        // Single-path degenerate mode: the untouched v0.4.0 engine.
        let batch = sq.collect_outbound(now_ms)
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
                self.encode_and_queue_infallible(self.peer_vtag, [
                  batch.chunks[k],
                ])
              }
            @packet.Chunk::Data(dc) => {
              // RFC 9260 §3.3.1 / §6.1 / §6.2 (I-bit; RFC 7053): request an
              // immediate SACK when draining in SHUTDOWN-PENDING or when the
              // send window was exhausted.
              let immediate = self.assoc_state == ShutdownPending ||
                (batch.window_limited && k == last_data_idx)
              if immediate {
                self.encode_and_queue_infallible(self.peer_vtag, [
                  @packet.Chunk::Data({ ..dc, immediate: true, }),
                ])
              } else {
                self.encode_and_queue_infallible(self.peer_vtag, [
                  @packet.Chunk::Data(dc),
                ])
              }
            }
            other => self.encode_and_queue_infallible(self.peer_vtag, [other])
          }
        }
      }
    None => ()
  }
}

///|
/// Arms the RFC 9260 §9.2 T5-shutdown-guard timer (5 × RTO.Max) if not
/// already running.
fn Association::arm_t5(self : Association, now_ms : UInt64) -> Unit {
  match self.t5_deadline_ms {
    None => self.t5_deadline_ms = Some(now_ms + 5UL * self.cfg.rto_max_ms)
    Some(_) => ()
  }
}

///|
fn Association::check_shutdown_drain(
  self : Association,
  now_ms : UInt64,
) -> Unit {
  let empty = match self.send_q {
    Some(sq) => sq.is_empty()
    None => true
  }
  if !empty {
    return
  }
  match self.assoc_state {
    ShutdownPending => {
      let cum_tsn = match self.recv_t {
        Some(rt) => rt.cum_tsn
        None => 0U
      }
      self.encode_and_queue_infallible(self.peer_vtag, [
        @packet.Chunk::Shutdown(cum_tsn),
      ])
      self.assoc_state = ShutdownSent
      self.ctrl_rto_ms = self.cfg.rto_initial_ms
      self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
      self.t2_retransmits = 0
      self.arm_t5(now_ms)
    }
    ShutdownReceived => {
      self.encode_and_queue_infallible(self.peer_vtag, [
        @packet.Chunk::ShutdownAck,
      ])
      self.assoc_state = ShutdownAckSent
      self.ctrl_rto_ms = self.cfg.rto_initial_ms
      self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
      self.t2_retransmits = 0
      self.arm_t5(now_ms)
    }
    _ => ()
  }
}

///|
/// Terminates the association: optionally emits an ABORT chunk on the wire
/// (RFC 9260 §9.2 T5 guard), destroys the TCB and reports `Event::Aborted`.
fn Association::terminate(
  self : Association,
  reason : String,
  send_abort : Bool,
  events : Array[Event],
) -> Unit {
  if send_abort {
    self.abort(ascii_bytes(reason))
  } else {
    self.assoc_state = Closed
    self.t1_deadline_ms = None
    self.t2_deadline_ms = None
    self.t5_deadline_ms = None
    self.send_q = None
    self.recv_t = None
  }
  // §8.3: no further heartbeat exchanges on a dead association.
  self.hb_outstanding = []
  events.push(Event::Aborted(reason))
}

///|
/// Processes an incoming wire SCTP packet, verifying CRC-32C, Verification Tag,
/// HMAC cookies, state transitions, multi-stream reassembly, SACK, and PR-SCTP.
pub fn Association::handle_packet(
  self : Association,
  raw : BytesView,
  now_ms : UInt64,
) -> Array[Event] raise AssocError {
  // Legacy entry point: the source transport address is assumed to be the
  // primary path (RFC 9260 §6.4 from-dimension; the multi-homing-aware
  // entry point is `handle_packet_from`).
  self.handle_packet_from(raw, now_ms, self.primary_token())
}

///|
/// From-aware packet processing core (RFC 9260 §6.4): `from` is the peer
/// transport address the host demuxed the packet from — reply chunks are
/// routed back to this path and previously unseen addresses join the path
/// table as UNCONFIRMED (§5.4).
fn Association::handle_packet_ex(
  self : Association,
  raw : BytesView,
  now_ms : UInt64,
  from : Bytes,
) -> Array[Event] raise AssocError {
  let pkt = decode_verified_packet(raw)
  if pkt.chunks.length() == 0 {
    raise PacketError("SCTP packet contains no chunks")
  }
  if pkt.dst_port != self.cfg.local_port ||
    (self.cfg.remote_port != 0U && pkt.src_port != self.cfg.remote_port) {
    raise SecurityViolation("packet port mismatch")
  }
  self.packets_recv = self.packets_recv + 1

  let events : Array[Event] = []
  let mut need_sack = false
  // RFC 9260 §3.3.10.1 Invalid Stream Identifier causes collected while
  // processing DATA chunks in this packet (bundled with the SACK reply).
  let stream_errors : Array[@packet.ErrorCause] = []

  // Packet-level Verification Tag checks (RFC 9260 §8.5 / §8.5.1).
  // Mismatched packets are silently discarded per §8.5 ("the receiver MUST
  // silently discard the packet and MUST NOT process it any further").
  let first = pkt.chunks[0]
  match first {
    @packet.Chunk::Init(init) => {
      // §8.5.1(A): INIT packets MUST carry Verification Tag 0 and contain
      // only the INIT chunk; otherwise silently discard.
      if pkt.verification_tag != 0U || pkt.chunks.length() != 1 {
        return events
      }
      // §3.3.2.1.4: deprecated Host Name Address parameter → ABORT.
      if init.has_hostname {
        self.encode_and_queue_infallible_to(from, init.initiate_tag, [
          @packet.Chunk::Abort(false, [{ code: 5U, info: hostname_tlv_info(), }]),
        ])
        return events
      }
      // §9.2: INIT in SHUTDOWN-ACK-SENT → discard the INIT and retransmit
      // the SHUTDOWN ACK.
      if self.assoc_state == ShutdownAckSent {
        self.encode_and_queue_infallible(self.peer_vtag, [
          @packet.Chunk::ShutdownAck,
        ])
        return events
      }
      if !self.is_server && self.assoc_state == Closed {
        raise SecurityViolation("client does not accept INIT")
      }
      match self.assoc_state {
        CookieWait | CookieEchoed => {
          // §5.2.1 (Item B): respond with original parameters; the state and
          // the T1-init timer MUST NOT change.
          self.respond_init_item_b(init, now_ms, from)
          return events
        }
        Closed => {
          // Stateless response without mutating association state. The peer
          // address set the INIT advertises (§5.1.2 rules C/D) is remembered
          // so the COOKIE ECHO can build the multi-homing path table.
          if self.multihomed() {
            let tlvs = init_address_params(raw, @packet.CHUNK_INIT)
            self.pending_peer_addrs = merge_peer_addrs(from, tlvs)
          }
          let ack_bytes = Association::process_stateless_init(
            self.cfg,
            raw,
            now_ms,
          )
          self.outbound.push((ack_bytes, from))
          self.packets_sent = self.packets_sent + 1
          return events
        }
        _ => {
          // §5.2.2: unexpected INIT while a TCB exists — INIT ACK with a new
          // Initiate Tag and the current Tie-Tags; TCB unchanged.
          self.respond_init_tcb_exists(init, now_ms, from)
          return events
        }
      }
    }
    @packet.Chunk::Abort(t_bit, causes) => {
      let valid_vtag = if t_bit {
        self.peer_vtag != 0U && pkt.verification_tag == self.peer_vtag
      } else {
        pkt.verification_tag == self.local_vtag
      }
      if !valid_vtag {
        // RFC 9260 §8.5.1: silently ignore ABORT with mismatched VTag.
        return events
      }
      let reason = if causes.length() > 0 && causes[0].info.length() > 0 {
        bytes_to_ascii_lossy(causes[0].info)
      } else {
        "peer aborted"
      }
      self.assoc_state = Closed
      self.t1_deadline_ms = None
      self.t2_deadline_ms = None
      self.t5_deadline_ms = None
      self.send_q = None
      self.recv_t = None
      self.hb_outstanding = []
      events.push(Event::Aborted(reason))
      return events
    }
    @packet.Chunk::ShutdownComplete(t_bit) => {
      let valid_vtag = if t_bit {
        self.peer_vtag != 0U && pkt.verification_tag == self.peer_vtag
      } else {
        pkt.verification_tag != 0U && pkt.verification_tag == self.local_vtag
      }
      if !valid_vtag {
        // RFC 9260 §8.5.1(C): silently discard.
        return events
      }
      // RFC 9260 §8.5.1(C) / §9.2: handle SHUTDOWN COMPLETE directly and stop
      // processing the packet so a T=1 peer_vtag match can never authorize
      // arbitrary bundled trailing chunks.
      if self.assoc_state == ShutdownAckSent {
        self.assoc_state = Closed
        self.t1_deadline_ms = None
        self.t2_deadline_ms = None
        self.t5_deadline_ms = None
        events.push(Event::Closed)
      }
      return events
    }
    @packet.Chunk::ShutdownAck =>
      // RFC 9260 §8.5.1(E): a SHUTDOWN ACK received in COOKIE-WAIT or
      // COOKIE-ECHOED is treated as an OOTB packet (§8.4 step 5) — respond
      // with SHUTDOWN COMPLETE (T=1, reflected Verification Tag).
      match self.assoc_state {
        CookieWait | CookieEchoed => {
          self.encode_and_queue_infallible(pkt.verification_tag, [
            @packet.Chunk::ShutdownComplete(true),
          ])
          return events
        }
        _ => if pkt.verification_tag != self.local_vtag { return events }
      }
    // COOKIE ECHO packets are exempt from the strict §8.5 tag rule
    // (§8.5.1(D): "the receiver of a COOKIE ECHO chunk follows the
    // procedures in Section 5"); the cookie paths validate tags themselves.
    @packet.Chunk::CookieEcho(_) => ()
    _ =>
      if pkt.verification_tag == 0U || pkt.verification_tag != self.local_vtag {
        return events
      }
  }

  // RFC 9260 §5.4/§6.4: packets arriving from a peer transport address that
  // is not yet a tracked destination add an UNCONFIRMED path (verified by a
  // HEARTBEAT exchange before any user data may target it). Defer path
  // learning for COOKIE ECHO packets until the cookie & Verification Tag are
  // authenticated so unauthenticated off-path COOKIE ECHO packets cannot
  // pollute the path table.
  if self.multihomed() && !(first is @packet.Chunk::CookieEcho(_)) {
    match self.assoc_state {
      Established
      | ShutdownPending
      | ShutdownSent
      | ShutdownReceived
      | ShutdownAckSent => self.learn_path(from, now_ms)
      _ => ()
    }
  }

  for i = 0; i < pkt.chunks.length(); i = i + 1 {
    match pkt.chunks[i] {
      @packet.Chunk::Init(_) =>
        // §8.5.1(A): a tag-0 packet must contain only the INIT chunk; any
        // other bundling is silently discarded.
        return events
      @packet.Chunk::InitAck(ack) =>
        // RFC 9260 §5.2.3: an INIT ACK in any state other than COOKIE-WAIT
        // is silently discarded (old or duplicated INIT processing).
        if self.is_server || self.assoc_state != CookieWait {
          ()
        } else if ack.has_hostname {
          // §3.3.3 Table 8 Note 3: INIT ACK with Host Name Address → ABORT.
          self.encode_and_queue_infallible(ack.initiate_tag, [
            @packet.Chunk::Abort(false, [
              { code: 5U, info: hostname_tlv_info(), },
            ]),
          ])
        } else if ack.initiate_tag == 0U {
          raise SecurityViolation("INIT_ACK initiate_tag must not be zero")
        } else if ack.num_outbound_streams == 0U ||
          ack.num_inbound_streams == 0U {
          raise SecurityViolation("INIT_ACK stream counts must be non-zero")
        } else if ack.a_rwnd < 1500U {
          raise SecurityViolation("INIT_ACK a_rwnd below minimum")
        } else if ack.state_cookie.length() == 0 {
          raise SecurityViolation("INIT_ACK missing state cookie")
        } else {
          self.peer_vtag = ack.initiate_tag
          self.negotiated_out_streams = min_u32(
            self.cfg.num_outbound_streams,
            ack.num_inbound_streams,
          )
          self.negotiated_in_streams = min_u32(
            self.cfg.num_inbound_streams,
            ack.num_outbound_streams,
          )
          self.peer_forward_tsn = ack.forward_tsn_supported
          self.send_q = Some(
            SendQueue::new(
              self.cfg.initial_tsn,
              self.negotiated_out_streams,
              self.cfg.max_payload_size,
              self.cfg.max_message_size,
              ack.a_rwnd,
              self.cfg.rto_initial_ms,
              self.cfg.rto_min_ms,
              self.cfg.rto_max_ms,
            ),
          )
          self.recv_t = Some(
            RecvTracker::new(
              ack.initial_tsn,
              self.negotiated_in_streams,
              self.cfg.max_message_size,
              self.cfg.a_rwnd,
              obs_enabled=self.obs_capacity > 0,
            ),
          )
          self.saved_cookie = Some(ack.state_cookie)
          // §5.1.2 rules A/C/D: the peer transport-address set = the INIT ACK
          // address TLVs merged with the packet source address; the source
          // (handshake) address becomes the CONFIRMED primary path.
          if self.multihomed() {
            let tlvs = init_address_params(raw, @packet.CHUNK_INIT_ACK)
            self.init_path_table(from, tlvs, now_ms)
          }
          self.encode_and_queue(self.peer_vtag, [
            @packet.Chunk::CookieEcho(ack.state_cookie),
          ])
          // The T1-cookie phase starts a fresh Max.Init.Retransmits budget.
          self.t1_retransmits = 0
          self.assoc_state = CookieEchoed
          self.ctrl_rto_ms = self.cfg.rto_initial_ms
          self.t1_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
        }
      @packet.Chunk::CookieEcho(cookie_bytes) => {
        // RFC 9260 §5.1.5 / §8.5.1(D): COOKIE ECHO MUST be the first chunk.
        if i != 0 {
          return events
        }
        if self.assoc_state != Closed {
          // RFC 9260 §5.2.4 "Handle a COOKIE ECHO Chunk When a TCB Exists":
          // authenticate (§5.1.5 steps 1-2), apply the lifespan rule
          // (step 3), then dispatch on Table 12 (Actions A-D; unlisted
          // combinations are silently discarded). Only continue processing
          // trailing bundled chunks if COOKIE ECHO succeeded AND the packet's
          // Verification Tag matches our active `local_vtag`.
          let accepted = self.handle_cookie_echo_tcb(
            pkt.verification_tag,
            cookie_bytes,
            now_ms,
            from,
            events,
          )
          if !accepted ||
            pkt.verification_tag == 0U ||
            pkt.verification_tag != self.local_vtag {
            return events
          }
          if self.multihomed() {
            self.learn_path(from, now_ms)
          }
        } else {
          let payload = @cookie.open_cookie(
            self.cookie_key(),
            cookie_bytes,
            now_ms,
            self.cfg.cookie_lifetime_ms,
          ) catch {
            err => raise SecurityViolation(cookie_error_message(err))
          }
          if payload.local_vtag != self.cfg.local_vtag {
            raise SecurityViolation("cookie local_vtag mismatch")
          }
          // RFC 9260 §5.1.5 step 3: the packet Verification Tag MUST equal the
          // local Verification Tag carried in the State Cookie (reject vtag=0
          // or mismatched VTag before consuming the cookie or creating a TCB).
          if pkt.verification_tag == 0U ||
            pkt.verification_tag != payload.local_vtag {
            return events
          }
          if payload.peer_vtag == 0U ||
            payload.out_streams == 0U ||
            payload.in_streams == 0U {
            raise SecurityViolation("malformed cookie payload")
          }
          let digest = @cookie.sha256(cookie_bytes)
          if self.is_cookie_consumed(digest) {
            raise SecurityViolation("replayed state cookie rejected")
          }
          if self.consumed_cookies.length() >= MAX_CONSUMED_COOKIES {
            let _ = self.consumed_cookies.remove(0)
          }
          self.consumed_cookies.push(digest)

          self.peer_vtag = payload.peer_vtag
          self.negotiated_out_streams = min_u32(
            self.cfg.num_outbound_streams,
            payload.out_streams,
          )
          self.negotiated_in_streams = min_u32(
            self.cfg.num_inbound_streams,
            payload.in_streams,
          )
          self.peer_forward_tsn = true
          self.send_q = Some(
            SendQueue::new(
              payload.local_tsn,
              self.negotiated_out_streams,
              self.cfg.max_payload_size,
              self.cfg.max_message_size,
              payload.peer_arwnd,
              self.cfg.rto_initial_ms,
              self.cfg.rto_min_ms,
              self.cfg.rto_max_ms,
            ),
          )
          self.recv_t = Some(
            RecvTracker::new(
              payload.peer_tsn,
              self.negotiated_in_streams,
              self.cfg.max_message_size,
              self.cfg.a_rwnd,
              obs_enabled=self.obs_capacity > 0,
            ),
          )
          // §5.1.2 rules A/C/D: the peer transport-address set = the INIT
          // address TLVs remembered during stateless processing merged with
          // the COOKIE ECHO source address (the CONFIRMED handshake path).
          if self.multihomed() {
            self.init_path_table(from, self.pending_peer_addrs, now_ms)
          }
          self.pending_peer_addrs = []
          self.encode_and_queue_to(from, self.peer_vtag, [
            @packet.Chunk::CookieAck,
          ])
          self.assoc_state = Established
          events.push(Event::Connected)
        }
      }
      @packet.Chunk::CookieAck => {
        // RFC 9260 Section 5.2.5: a COOKIE ACK received after the
        // COOKIE-ECHOED stage is silently discarded. This is reachable now
        // that Section 5.2.4 re-answers every retransmitted COOKIE_ECHO: a
        // client that retransmitted more than once legitimately receives
        // duplicate COOKIE ACKs while Established or shutting down. Premature
        // COOKIE_ACK injection in Closed/CookieWait stays a SecurityViolation.
        let discard_late = match self.assoc_state {
          Established
          | ShutdownPending
          | ShutdownSent
          | ShutdownReceived
          | ShutdownAckSent => true
          _ => false
        }
        if self.is_server || self.assoc_state != CookieEchoed {
          if !discard_late {
            raise SecurityViolation("unexpected COOKIE_ACK in current state")
          }
        } else {
          self.assoc_state = Established
          self.saved_cookie = None
          self.t1_deadline_ms = None
          self.t1_retransmits = 0
          events.push(Event::Connected)
        }
      }
      @packet.Chunk::Data(dc) => {
        let can_recv_data = match self.assoc_state {
          Established | ShutdownPending | ShutdownSent | ShutdownReceived =>
            true
          _ => false
        }
        if !can_recv_data {
          if self.assoc_state == ShutdownAckSent {
            // RFC 9260 §9.2: in SHUTDOWN-ACK-SENT only SHUTDOWN COMPLETE is
            // meaningful; ignore other chunks so a bundled SHUTDOWN COMPLETE
            // can still be processed.
            continue
          }
          raise SecurityViolation("DATA chunk rejected before Established")
        }
        // RFC 9260 §3.3.1 / §3.3.10.9: a DATA chunk with 0 bytes of user data
        // is a fatal protocol error — send ABORT with Cause 9 ("No User Data",
        // carrying the 4-byte TSN) and tear down the association.
        if dc.payload.length() == 0 {
          if self.peer_vtag != 0U {
            self.encode_and_queue_infallible_to(from, self.peer_vtag, [
              @packet.Chunk::Abort(false, [
                { code: 9U, info: no_user_data_cause_info(dc.tsn), },
              ]),
            ])
          }
          self.assoc_state = Closed
          self.t1_deadline_ms = None
          self.t2_deadline_ms = None
          self.t5_deadline_ms = None
          self.send_q = None
          self.recv_t = None
          self.hb_outstanding = []
          events.push(Event::Aborted("no user data in DATA chunk"))
          return events
        }
        // RFC 9260 §6.4: remember the DATA source; SACK replies follow it.
        self.last_data_src = from
        // RFC 9260 §3.3.1 / §6.1 / §6.2 (I-bit; RFC 7053): an I=1 DATA chunk
        // requests an immediate SACK. This implementation acknowledges every
        // DATA chunk immediately (need_sack below), which already satisfies
        // the I-bit contract; the flag is therefore accepted without extra
        // buffering.
        match self.recv_t {
          Some(rt) =>
            if !rt.has_stream(dc.stream_id) {
              // RFC 9260 §3.3.10.1: DATA on a nonexistent stream — the
              // chunk is dropped but the packet is not: the TSN is still
              // acknowledged and ERROR(Invalid Stream Identifier) is sent.
              rt.ack_invalid_stream(dc)
              stream_errors.push({
                code: 1U,
                info: invalid_stream_cause_info(dc.stream_id),
              })
              need_sack = true
            } else {
              let msgs = rt.on_data(dc, now_ms)
              self.drain_reassembly_observations(now_ms)
              for k = 0; k < msgs.length(); k = k + 1 {
                self.messages_delivered = self.messages_delivered + 1
                events.push(Event::Message(msgs[k]))
              }
              need_sack = true
            }
          None => raise InvalidState("receive tracker uninitialized")
        }
      }
      @packet.Chunk::Sack(sack) => {
        let can_recv_sack = match self.assoc_state {
          Established | ShutdownPending | ShutdownSent | ShutdownReceived =>
            true
          _ => false
        }
        if !can_recv_sack {
          if self.assoc_state == ShutdownAckSent {
            // RFC 9260 §9.2: ignore SACK in SHUTDOWN-ACK-SENT (e.g. a delayed
            // SACK bundled with SHUTDOWN COMPLETE) instead of aborting packet
            // processing before the SHUTDOWN COMPLETE chunk is seen.
            continue
          }
          raise SecurityViolation("SACK chunk rejected in current state")
        }
        match self.send_q {
          Some(sq) => {
            let outcome = sq.on_sack(sack, now_ms)
            if !self.multihomed() {
              self.record_cwnd_change(
                now_ms,
                outcome.cwnd_before,
                outcome.cwnd_after,
                outcome.ssthresh_after,
                if outcome.fast_rtx_triggered {
                  "fast_retransmit"
                } else {
                  "sack"
                },
              )
            }
            match outcome.rtt_sample {
              Some(sample) =>
                self.record_rto_sample(
                  now_ms,
                  sample,
                  sq.srtt_ms,
                  sq.rttvar_ms,
                  sq.rto_ms,
                )
              None => ()
            }
            if self.multihomed() {
              // Phase-B step 3 (§7.2/§14.3): acknowledgements update the
              // congestion state of the paths the chunks were originally
              // sent to; the §7.2.4 FR window cut applies per destination.
              self.apply_sack_outcome(sq, outcome, now_ms)
            }
          }
          None => ()
        }
        // RFC 9260 §8.1: any valid SACK clears the association error ledger.
        self.assoc_error_count = 0
        // (The B-2 approximation of clearing the SACK source path's error
        // counter unconditionally is replaced by the per-ownership updates
        // in apply_sack_outcome: only acknowledgements of data sent on a
        // path clear that path's §8.2 counter.)
      }
      @packet.Chunk::ForwardTsn(ft) => {
        let can_recv_ft = match self.assoc_state {
          Established | ShutdownPending | ShutdownSent => true
          _ => false
        }
        if !can_recv_ft {
          raise SecurityViolation("FORWARD_TSN rejected in current state")
        }
        match self.recv_t {
          Some(rt) => {
            let msgs = rt.on_forward_tsn(ft, now_ms)
            self.drain_reassembly_observations(now_ms)
            for k = 0; k < msgs.length(); k = k + 1 {
              self.messages_delivered = self.messages_delivered + 1
              events.push(Event::Message(msgs[k]))
            }
            need_sack = true
          }
          None => raise InvalidState("receive tracker uninitialized")
        }
      }
      @packet.Chunk::Heartbeat(info) => {
        if self.assoc_state == Closed || self.peer_vtag == 0U {
          raise SecurityViolation("HEARTBEAT rejected before handshake")
        }
        // RFC 9260 §6.4 / §3.3.6: a HEARTBEAT ACK is always returned to the
        // source transport address of the packet carrying the HEARTBEAT.
        self.encode_and_queue_to(from, self.peer_vtag, [
          @packet.Chunk::HeartbeatAck(info),
        ])
      }
      @packet.Chunk::HeartbeatAck(info) => {
        if self.assoc_state == Closed || self.peer_vtag == 0U {
          raise SecurityViolation("HEARTBEAT_ACK rejected before handshake")
        }
        events.push(Event::HeartbeatAcked(info))
        self.on_heartbeat_ack(info, now_ms, events)
      }
      @packet.Chunk::Shutdown(peer_cum_tsn) =>
        match self.assoc_state {
          Established | ShutdownPending => {
            match self.send_q {
              Some(sq) => {
                let outcome = sq.ack_up_to(peer_cum_tsn)
                if self.multihomed() {
                  self.apply_sack_outcome(
                    sq,
                    {
                      by_path: outcome,
                      fast_rtx_paths: [],
                      rtt_sample: None,
                      cwnd_before: sq.cwnd,
                      cwnd_after: sq.cwnd,
                      ssthresh_after: sq.ssthresh,
                      fast_rtx_triggered: false,
                    },
                    now_ms,
                  )
                }
              }
              None => ()
            }
            events.push(Event::PeerShutdown)
            self.assoc_state = ShutdownReceived
            self.arm_t5(now_ms)
            self.check_shutdown_drain(now_ms)
          }
          ShutdownSent => {
            match self.send_q {
              Some(sq) => {
                let outcome = sq.ack_up_to(peer_cum_tsn)
                if self.multihomed() {
                  self.apply_sack_outcome(
                    sq,
                    {
                      by_path: outcome,
                      fast_rtx_paths: [],
                      rtt_sample: None,
                      cwnd_before: sq.cwnd,
                      cwnd_after: sq.cwnd,
                      ssthresh_after: sq.ssthresh,
                      fast_rtx_triggered: false,
                    },
                    now_ms,
                  )
                }
              }
              None => ()
            }
            events.push(Event::PeerShutdown)
            self.encode_and_queue(self.peer_vtag, [@packet.Chunk::ShutdownAck])
            self.assoc_state = ShutdownAckSent
            self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
            self.arm_t5(now_ms)
          }
          ShutdownReceived => {
            match self.send_q {
              Some(sq) => {
                let outcome = sq.ack_up_to(peer_cum_tsn)
                if self.multihomed() {
                  self.apply_sack_outcome(
                    sq,
                    {
                      by_path: outcome,
                      fast_rtx_paths: [],
                      rtt_sample: None,
                      cwnd_before: sq.cwnd,
                      cwnd_after: sq.cwnd,
                      ssthresh_after: sq.ssthresh,
                      fast_rtx_triggered: false,
                    },
                    now_ms,
                  )
                }
              }
              None => ()
            }
            self.check_shutdown_drain(now_ms)
          }
          ShutdownAckSent =>
            self.encode_and_queue(self.peer_vtag, [@packet.Chunk::ShutdownAck])
          // RFC 9260 §9.2: a SHUTDOWN arriving while the handshake is still
          // in progress (embryonic TCB) is silently discarded — there is no
          // established association to shut down yet.
          CookieWait | CookieEchoed => ()
          Closed =>
            raise SecurityViolation("SHUTDOWN rejected before Established")
        }
      @packet.Chunk::ShutdownAck =>
        match self.assoc_state {
          ShutdownSent | ShutdownAckSent => {
            self.encode_and_queue(self.peer_vtag, [
              @packet.Chunk::ShutdownComplete(false),
            ])
            self.assoc_state = Closed
            self.t1_deadline_ms = None
            self.t2_deadline_ms = None
            self.t5_deadline_ms = None
            events.push(Event::Closed)
          }
          // RFC 9260 §8.5.1(E): other states either handled at packet level
          // (OOTB response) or silently discard the unexpected chunk.
          _ => ()
        }
      @packet.Chunk::ShutdownComplete(_) =>
        // RFC 9260 §8.5.1(C) / §9.2: only SHUTDOWN-ACK-SENT consumes a
        // SHUTDOWN COMPLETE; every other state silently discards it.
        if self.assoc_state == ShutdownAckSent {
          self.assoc_state = Closed
          self.t1_deadline_ms = None
          self.t2_deadline_ms = None
          self.t5_deadline_ms = None
          events.push(Event::Closed)
        }
      @packet.Chunk::Abort(t_bit, causes) => {
        let valid_vtag = if t_bit {
          self.peer_vtag != 0U && pkt.verification_tag == self.peer_vtag
        } else {
          pkt.verification_tag != 0U && pkt.verification_tag == self.local_vtag
        }
        if !valid_vtag {
          return events
        }
        let reason = if causes.length() > 0 && causes[0].info.length() > 0 {
          bytes_to_ascii_lossy(causes[0].info)
        } else {
          "peer aborted"
        }
        self.assoc_state = Closed
        self.t1_deadline_ms = None
        self.t2_deadline_ms = None
        self.t5_deadline_ms = None
        self.send_q = None
        self.recv_t = None
        self.hb_outstanding = []
        events.push(Event::Aborted(reason))
        return events
      }
      @packet.Chunk::Error(causes) => {
        // RFC 9260 §5.2.6: an ERROR with the "Stale Cookie" cause is silently
        // discarded in every state; while COOKIE-ECHOED it is counted.
        let mut stale = false
        for k = 0; k < causes.length(); k = k + 1 {
          if causes[k].code == 3U {
            stale = true
          }
        }
        if stale && self.assoc_state == CookieEchoed {
          self.stale_cookie_errors = self.stale_cookie_errors + 1
        }
      }
    }
  }

  if need_sack {
    match self.recv_t {
      Some(rt) => {
        // RFC 9260 §6.4: the SACK goes to the source address of the packet
        // containing the acknowledged DATA chunks (last_data_src). A source
        // whose path is still UNCONFIRMED may not receive it (§5.4) — the
        // primary path is used instead until §6.4.1 failover lands in step 3.
        let mut sack_to = if self.last_data_src.length() > 0 {
          self.last_data_src
        } else {
          from
        }
        if self.multihomed() {
          match self.find_path_idx(sack_to) {
            Some(i) =>
              if self.paths[i].state is Unconfirmed {
                sack_to = self.primary_token()
              }
            None => ()
          }
        }
        let sack = rt.build_sack()
        if self.assoc_state == ShutdownSent {
          // RFC 9260 §9.2: while SHUTDOWN-SENT, respond to each received
          // packet containing DATA chunks with a SHUTDOWN chunk (updated
          // Cumulative TSN Ack), bundling a SACK for gaps/duplicates, and
          // restart the T2-shutdown timer.
          let chunks : Array[@packet.Chunk] = [
            @packet.Chunk::Shutdown(rt.cum_tsn),
          ]
          if stream_errors.length() > 0 {
            chunks.push(@packet.Chunk::Error(stream_errors))
          }
          chunks.push(@packet.Chunk::Sack(sack))
          self.encode_and_queue_to(sack_to, self.peer_vtag, chunks)
          self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
        } else if stream_errors.length() > 0 {
          self.encode_and_queue_to(sack_to, self.peer_vtag, [
            @packet.Chunk::Error(stream_errors),
            @packet.Chunk::Sack(sack),
          ])
        } else {
          self.encode_and_queue_to(sack_to, self.peer_vtag, [
            @packet.Chunk::Sack(sack),
          ])
        }
      }
      None => ()
    }
  }

  match self.assoc_state {
    Established | ShutdownPending | ShutdownReceived => {
      self.flush_send_queue(now_ms)
      self.check_shutdown_drain(now_ms)
    }
    _ => ()
  }

  events
}

///|
/// Enqueues a user message on the specified stream, automatically fragmenting
/// by `max_payload_size` with B/E flags and transmitting eligible chunks.
pub fn Association::send(
  self : Association,
  payload : Bytes,
  opts : SendOptions,
  now_ms : UInt64,
) -> Unit raise AssocError {
  if self.assoc_state != Established {
    raise InvalidState("send() requires Established state")
  }
  match self.send_q {
    Some(sq) => {
      // RFC 9260 §1.3/§7.3: fragment user messages by AMDCS — the smallest
      // PMDCS over the destination paths (single-path mode: the default
      // PMDCS; the configured max_payload_size cap still applies).
      sq.am_dcs = self.am_dcs_value()
      sq.enqueue_message(payload, opts, now_ms)
      self.flush_send_queue(now_ms)
    }
    None => raise InvalidState("send queue uninitialized")
  }
}

///|
/// Sends an RFC 9260 `HEARTBEAT` chunk carrying caller-provided opaque info.
pub fn Association::send_heartbeat(
  self : Association,
  info : Bytes,
  _now_ms : UInt64,
) -> Unit raise AssocError {
  if self.assoc_state != Established {
    raise InvalidState("send_heartbeat() requires Established state")
  }
  self.encode_and_queue(self.peer_vtag, [@packet.Chunk::Heartbeat(info)])
}

///|
/// Initiates a graceful RFC 9260 3-way shutdown (`SHUTDOWN` -> `SHUTDOWN_ACK` ->
/// `SHUTDOWN_COMPLETE`), draining any queued outbound data first.
pub fn Association::shutdown(
  self : Association,
  now_ms : UInt64,
) -> Unit raise AssocError {
  if self.assoc_state != Established {
    raise InvalidState("shutdown() requires Established state")
  }
  self.assoc_state = ShutdownPending
  self.arm_t5(now_ms)
  self.check_shutdown_drain(now_ms)
}

///|
/// Immediately aborts the association by queueing an `ABORT` chunk and
/// transitioning to `Closed`.
pub fn Association::abort(self : Association, reason : Bytes) -> Unit {
  if self.assoc_state == Closed {
    return
  }
  let (vtag, t_bit) = if self.peer_vtag != 0U {
    (self.peer_vtag, false)
  } else {
    (self.local_vtag, true)
  }
  let causes : Array[@packet.ErrorCause] = if reason.length() > 0 {
    [{ code: 0x000CU, info: reason, }]
  } else {
    []
  }
  self.encode_and_queue_infallible(vtag, [@packet.Chunk::Abort(t_bit, causes)])
  self.assoc_state = Closed
  self.t1_deadline_ms = None
  self.t2_deadline_ms = None
  self.t5_deadline_ms = None
  self.send_q = None
  self.recv_t = None
  self.hb_outstanding = []
}

///|
/// Advances protocol timers: T1-init/T1-cookie, T3-rtx timeout with exponential
/// RTO backoff, PR-SCTP timed/max-retransmit abandonment + FORWARD_TSN,
/// T2-shutdown retransmissions, the RFC 9260 §9.2 T5-shutdown-guard, and the
/// RFC 9260 §16 Max.Init.Retransmits / Association.Max.Retrans failure limits.
pub fn Association::tick(self : Association, now_ms : UInt64) -> Array[Event] {
  let events : Array[Event] = []
  // RFC 9260 §9.2 T5-shutdown-guard: bounds the whole shutdown sequence;
  // expiry aborts the association (ABORT + COMMUNICATION LOST style event).
  match self.t5_deadline_ms {
    Some(deadline) =>
      if now_ms >= deadline {
        match self.assoc_state {
          ShutdownSent | ShutdownAckSent | ShutdownReceived => {
            self.terminate(
              "T5-shutdown-guard expired (5 x RTO.Max)", true, events,
            )
            return events
          }
          _ => self.t5_deadline_ms = None
        }
      }
    None => ()
  }
  match self.assoc_state {
    CookieWait =>
      match self.t1_deadline_ms {
        Some(deadline) =>
          if now_ms >= deadline {
            self.t1_retransmits = self.t1_retransmits + 1
            // RFC 9260 §5.1.4/§16: retransmit until Max.Init.Retransmits is
            // reached, then mark the peer unreachable (association CLOSED).
            if self.t1_retransmits >= self.cfg.max_init_retransmits {
              self.terminate(
                "T1-init retransmission limit exceeded (Max.Init.Retransmits)", false,
                events,
              )
              return events
            }
            let next_rto = self.ctrl_rto_ms * 2UL
            self.ctrl_rto_ms = if next_rto > self.cfg.rto_max_ms {
              self.cfg.rto_max_ms
            } else {
              next_rto
            }
            self.t1_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
            self.retransmissions = self.retransmissions + 1
            self.record_retransmit(now_ms, 1, "t1_init")
            let pkt = self.make_init_packet()
            self.encode_and_queue_infallible(pkt.verification_tag, pkt.chunks)
          }
        None => ()
      }
    CookieEchoed =>
      match self.t1_deadline_ms {
        Some(deadline) =>
          if now_ms >= deadline {
            self.t1_retransmits = self.t1_retransmits + 1
            if self.t1_retransmits >= self.cfg.max_init_retransmits {
              self.terminate(
                "T1-cookie retransmission limit exceeded (Max.Init.Retransmits)",
                false, events,
              )
              return events
            }
            let next_rto = self.ctrl_rto_ms * 2UL
            self.ctrl_rto_ms = if next_rto > self.cfg.rto_max_ms {
              self.cfg.rto_max_ms
            } else {
              next_rto
            }
            self.t1_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
            match self.saved_cookie {
              Some(ck) => {
                self.retransmissions = self.retransmissions + 1
                self.record_retransmit(now_ms, 1, "t1_cookie")
                self.encode_and_queue_infallible(self.peer_vtag, [
                  @packet.Chunk::CookieEcho(ck),
                ])
              }
              None => ()
            }
          }
        None => ()
      }
    Established | ShutdownPending | ShutdownReceived => {
      // RFC 9260 §8.3 heartbeat engine + §8.1 association failure detection
      // (multi-homing mode only; single-path is inert).
      if self.hb_engine(now_ms, events) {
        return events
      }
      match self.send_q {
        Some(sq) => {
          sq.check_timed_abandonments(now_ms)
          self.drain_abandoned_flight(sq)
          if self.multihomed() {
            // Phase-B step 3: per-path T3-rtx deadlines (RFC 9260 §6.3.3 /
            // §7.2.3 per-destination congestion response, §6.4 retransmission
            // re-addressing). The association-level timer below stays the
            // single-path engine.
            for i = 0; i < self.paths.length(); i = i + 1 {
              match self.paths[i].t3_deadline_ms {
                Some(deadline) =>
                  if now_ms >= deadline {
                    self.handle_path_t3_expiry(sq, i, now_ms, events)
                    // RFC 9260 §9.2/§16 Association.Max.Retrans: consecutive
                    // T3 timeouts without peer response destroy the TCB. Any
                    // SACK from the peer clears the counter (chaos 12).
                    if sq.timeout_count() >= self.cfg.assoc_max_retransmits {
                      self.terminate(
                        "T3-rtx retransmission limit exceeded (Association.Max.Retrans)",
                        false, events,
                      )
                      return events
                    }
                  }
                None => ()
              }
            }
          } else {
            match sq.t3_deadline_ms {
              Some(deadline) =>
                if now_ms >= deadline {
                  let old_cwnd = sq.cwnd
                  sq.on_t3_timeout(now_ms)
                  self.record_cwnd_change(
                    now_ms,
                    old_cwnd,
                    sq.cwnd,
                    sq.ssthresh,
                    "t3_timeout",
                  )
                  // Retransmission events are recorded by the following
                  // flush from the actual `batch.retransmitted` count, so a
                  // PR-SCTP abandonment (zero retransmissions) is never
                  // reported as a retransmission.
                  // RFC 9260 §9.2/§16 Association.Max.Retrans: consecutive T3
                  // timeouts without peer response destroy the TCB. Any SACK
                  // from the peer clears the counter (chaos 12).
                  if sq.timeout_count() >= self.cfg.assoc_max_retransmits {
                    self.terminate(
                      "T3-rtx retransmission limit exceeded (Association.Max.Retrans)",
                      false, events,
                    )
                    return events
                  }
                }
              None => ()
            }
          }
        }
        None => ()
      }
      self.flush_send_queue(now_ms)
      self.check_shutdown_drain(now_ms)
    }
    ShutdownSent =>
      match self.t2_deadline_ms {
        Some(deadline) =>
          if now_ms >= deadline {
            self.t2_retransmits = self.t2_retransmits + 1
            // RFC 9260 §9.2/§16: limit SHUTDOWN retransmissions to
            // Association.Max.Retrans, then destroy the TCB.
            if self.t2_retransmits >= self.cfg.assoc_max_retransmits {
              self.terminate(
                "T2-shutdown retransmission limit exceeded (Association.Max.Retrans)",
                false, events,
              )
              return events
            }
            let next_rto = self.ctrl_rto_ms * 2UL
            self.ctrl_rto_ms = if next_rto > self.cfg.rto_max_ms {
              self.cfg.rto_max_ms
            } else {
              next_rto
            }
            self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
            self.retransmissions = self.retransmissions + 1
            self.record_retransmit(now_ms, 1, "t2_shutdown")
            let cum_tsn = match self.recv_t {
              Some(rt) => rt.cum_tsn
              None => 0U
            }
            self.encode_and_queue_infallible(self.peer_vtag, [
              @packet.Chunk::Shutdown(cum_tsn),
            ])
          }
        None => ()
      }
    ShutdownAckSent =>
      match self.t2_deadline_ms {
        Some(deadline) =>
          if now_ms >= deadline {
            self.t2_retransmits = self.t2_retransmits + 1
            if self.t2_retransmits >= self.cfg.assoc_max_retransmits {
              self.terminate(
                "T2-shutdown retransmission limit exceeded (Association.Max.Retrans)",
                false, events,
              )
              return events
            }
            let next_rto = self.ctrl_rto_ms * 2UL
            self.ctrl_rto_ms = if next_rto > self.cfg.rto_max_ms {
              self.cfg.rto_max_ms
            } else {
              next_rto
            }
            self.t2_deadline_ms = Some(now_ms + self.ctrl_rto_ms)
            self.retransmissions = self.retransmissions + 1
            self.record_retransmit(now_ms, 1, "t2_shutdown")
            self.encode_and_queue_infallible(self.peer_vtag, [
              @packet.Chunk::ShutdownAck,
            ])
          }
        None => ()
      }
    Closed => ()
  }
  events
}

///|
/// Drains and returns all pending outbound wire SCTP packets. Multi-homing
/// routing metadata is dropped; `poll_outbound_routed` returns it.
pub fn Association::poll_outbound(self : Association) -> Array[Bytes] {
  let out : Array[Bytes] = Array(capacity=self.outbound.length())
  for i = 0; i < self.outbound.length(); i = i + 1 {
    out.push(self.outbound[i].0)
  }
  self.outbound.clear()
  out
}

///|
/// Returns the current RFC 9260 association state.
pub fn Association::state(self : Association) -> AssocState {
  self.assoc_state
}

///|
/// Returns a snapshot of congestion, timing, and traffic statistics.
pub fn Association::stats(self : Association) -> AssocStats {
  let (cwnd, rto_ms) = match self.send_q {
    Some(sq) => (sq.cwnd, sq.rto_ms)
    None => (0, self.ctrl_rto_ms)
  }
  {
    cwnd,
    rto_ms,
    packets_sent: self.packets_sent,
    packets_recv: self.packets_recv,
    retransmissions: self.retransmissions,
    forward_tsn_sent: self.forward_tsn_sent,
    messages_delivered: self.messages_delivered,
  }
}
