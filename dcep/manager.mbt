///|
/// Sans-I/O RFC 8832 WebRTC DataChannel manager layered cleanly on top of
/// `@association.Association` (zero external dependencies, 3-target parity).

///|
priv struct ManagedChannel {
  stream_id : UInt32
  spec : ChannelSpec
  mut state : ChannelState
}

///|
/// Sans-I/O WebRTC DataChannel lifecycle manager implementing RFC 8832 §6
/// odd/even DTLS-role stream allocation, automatic `DATA_CHANNEL_OPEN`/`ACK`
/// signaling, RFC 8831 §6.6 empty-message PPID 56/57 handling, and automatic
/// reliability-policy mapping into `@association.Association`.
pub struct DataChannelManager {
  priv role : DtlsRole
  priv max_streams : UInt32
  priv mut next_local_stream : UInt32
  priv channels : Array[ManagedChannel]
}

///|
/// Creates a new `DataChannelManager` for the given DTLS role and negotiated
/// SCTP stream count (`max_streams`, clamped to `1..=65535`).
pub fn DataChannelManager::new(
  role : DtlsRole,
  max_streams~ : UInt32 = 16U,
) -> DataChannelManager {
  let limit = if max_streams == 0U {
    1U
  } else if max_streams > 65535U {
    65535U
  } else {
    max_streams
  }
  let start = match role {
    Client => 0U
    Server => 1U
  }
  { role, max_streams: limit, next_local_stream: start, channels: [], }
}

///|
/// Returns the configured DTLS role (`Client` = even streams, `Server` = odd streams).
pub fn DataChannelManager::role(self : DataChannelManager) -> DtlsRole {
  self.role
}

///|
/// Returns the number of tracked channels (in any state).
pub fn DataChannelManager::channel_count(self : DataChannelManager) -> Int32 {
  self.channels.length()
}

///|
fn DataChannelManager::find_idx(
  self : DataChannelManager,
  stream_id : UInt32,
) -> Int32? {
  for i = 0; i < self.channels.length(); i = i + 1 {
    if self.channels[i].stream_id == stream_id {
      return Some(i)
    }
  }
  None
}

///|
/// Returns a snapshot of the channel metadata for `stream_id`, if tracked.
pub fn DataChannelManager::channel_info(
  self : DataChannelManager,
  stream_id : UInt32,
) -> ChannelInfo? {
  match self.find_idx(stream_id) {
    Some(i) => {
      let c = self.channels[i]
      Some({ stream_id: c.stream_id, spec: c.spec, state: c.state, })
    }
    None => None
  }
}

///|
/// Returns the current lifecycle state of `stream_id`, if tracked.
pub fn DataChannelManager::channel_state(
  self : DataChannelManager,
  stream_id : UInt32,
) -> ChannelState? {
  match self.find_idx(stream_id) {
    Some(i) => Some(self.channels[i].state)
    None => None
  }
}

///|
fn DataChannelManager::is_stream_active(
  self : DataChannelManager,
  stream_id : UInt32,
) -> Bool {
  match self.find_idx(stream_id) {
    Some(i) => self.channels[i].state != Closed
    None => false
  }
}

///|
fn DataChannelManager::role_start_stream(self : DataChannelManager) -> UInt32 {
  match self.role {
    Client => 0U
    Server => 1U
  }
}

///|
/// Finds the next available local-parity stream ID (wrapping around to reuse
/// `Closed` slots) without mutating `next_local_stream` until `send_via_assoc`
/// succeeds.
fn DataChannelManager::allocate_stream(
  self : DataChannelManager,
) -> UInt32 raise DcepError {
  let start = self.role_start_stream()
  let mut candidate = if self.next_local_stream < self.max_streams {
    self.next_local_stream
  } else {
    start
  }
  while candidate < self.max_streams {
    if !self.is_stream_active(candidate) {
      return candidate
    }
    candidate = candidate + 2U
  }
  // Wrap around from the role's starting parity to reuse Closed streams.
  let wrap_end = if self.next_local_stream < self.max_streams {
    self.next_local_stream
  } else {
    start
  }
  candidate = start
  while candidate < wrap_end {
    if !self.is_stream_active(candidate) {
      return candidate
    }
    candidate = candidate + 2U
  }
  raise StreamExhausted
}

///|
fn assoc_error_string(err : @assoc.AssocError) -> String {
  match err {
    @assoc.InvalidState(m) => "InvalidState: " + m
    @assoc.InvalidStream(id) => "InvalidStream: " + id.to_string()
    @assoc.MessageTooLarge(n) => "MessageTooLarge: " + n.to_string()
    @assoc.PacketError(m) => "PacketError: " + m
    @assoc.SecurityViolation(m) => "SecurityViolation: " + m
    @assoc.InvalidConfig(m) => "InvalidConfig: " + m
  }
}

///|
fn send_via_assoc(
  assoc : @assoc.Association,
  payload : Bytes,
  opts : @assoc.SendOptions,
  now_ms : UInt64,
) -> Unit raise DcepError {
  assoc.send(payload, opts, now_ms) catch {
    err => raise AssocFailed(assoc_error_string(err))
  }
}

///|
/// Allocates the next available even (Client) or odd (Server) SCTP stream ID
/// per RFC 8832 §6, transmits an ordered reliable `DATA_CHANNEL_OPEN` control
/// message (`PPID = 50`) via `assoc`, registers the channel as `Connecting`,
/// and returns the assigned stream ID.
pub fn DataChannelManager::open_channel(
  self : DataChannelManager,
  assoc : @assoc.Association,
  spec : ChannelSpec,
  now_ms : UInt64,
) -> UInt32 raise DcepError {
  let wire = encode_open(spec)
  let stream_id = self.allocate_stream()
  // RFC 8832 §6: DATA_CHANNEL_OPEN MUST be sent ordered and reliable with PPID 50.
  send_via_assoc(
    assoc,
    wire,
    @assoc.SendOptions::reliable(stream_id, ppid=PPID_DCEP),
    now_ms,
  )
  let next = stream_id + 2U
  self.next_local_stream = if next < self.max_streams {
    next
  } else {
    self.role_start_stream()
  }
  match self.find_idx(stream_id) {
    Some(i) => self.channels[i] = { stream_id, spec, state: Connecting, }
    None => self.channels.push({ stream_id, spec, state: Connecting, })
  }
  stream_id
}

///|
/// Processes one delivered SCTP message from `@association.Association`.
/// - `PPID_DCEP (50)`: decodes `DATA_CHANNEL_OPEN` (registering channel as
///   `Open` and automatically sending `DATA_CHANNEL_ACK` on the same stream) or
///   `DATA_CHANNEL_ACK` (transitioning `Connecting -> Open`). Detects
///   stream-ID collisions on active channels.
/// - `PPID_STRING (51)` / `PPID_EMPTY_STRING (56)`: delivers `TextMessage`
///   (stripping the 1-byte RFC 8831 §6.6 zero sentinel for PPID 56).
/// - `PPID_BINARY (53)` / `PPID_EMPTY_BINARY (57)`: delivers `BinaryMessage`
///   (stripping the 1-byte RFC 8831 §6.6 zero sentinel for PPID 57).
pub fn DataChannelManager::handle_message(
  self : DataChannelManager,
  assoc : @assoc.Association,
  msg : @assoc.DeliveredMessage,
  now_ms : UInt64,
) -> Array[DataChannelEvent] raise DcepError {
  let sid = msg.stream_id
  if msg.ppid == PPID_DCEP {
    // RFC 8832 §6: DCEP control messages MUST be sent ordered and reliable (U=0).
    if msg.unordered {
      raise InvalidField("DCEP control message must be sent ordered (U=0)")
    }
    let decoded = decode_dcep(msg.payload[:])
    match decoded {
      Open(spec) => {
        // RFC 8832 §6: peer-initiated DATA_CHANNEL_OPEN must carry the peer's
        // DTLS-role stream parity (Client receives odd, Server receives even).
        let expected_peer_parity = match self.role {
          Client => 1U
          Server => 0U
        }
        if sid % 2U != expected_peer_parity {
          raise InvalidField(
            "incoming DATA_CHANNEL_OPEN violates RFC 8832 §6 DTLS stream parity",
          )
        }
        if self.is_stream_active(sid) {
          raise StreamCollision(sid)
        }
        // RFC 8832 §6: respond with ordered reliable DATA_CHANNEL_ACK (PPID 50).
        send_via_assoc(
          assoc,
          encode_ack(),
          @assoc.SendOptions::reliable(sid, ppid=PPID_DCEP),
          now_ms,
        )
        match self.find_idx(sid) {
          Some(i) => self.channels[i] = { stream_id: sid, spec, state: Open, }
          None => self.channels.push({ stream_id: sid, spec, state: Open, })
        }
        return [ChannelOpened(sid, spec)]
      }
      Ack =>
        match self.find_idx(sid) {
          Some(i) => {
            if self.channels[i].state != Connecting {
              raise InvalidChannelState(
                sid, "DATA_CHANNEL_ACK received when channel is not Connecting",
              )
            }
            self.channels[i].state = Open
            return [ChannelAcked(sid)]
          }
          None => raise UnknownChannel(sid)
        }
    }
  }
  let ch_idx = match self.find_idx(sid) {
    None => raise UnknownChannel(sid)
    Some(i) => {
      if self.channels[i].state == Closed {
        raise InvalidChannelState(sid, "message received on Closed channel")
      }
      i
    }
  }
  let event = if msg.ppid == PPID_STRING {
    if msg.payload.length() == 0 {
      raise InvalidField(
        "PPID_STRING payload must be non-empty (RFC 8831 §6.6 requires PPID_EMPTY_STRING)",
      )
    }
    if !is_valid_utf8(msg.payload) {
      raise InvalidUtf8("incoming WebRTC string payload is not valid UTF-8")
    }
    TextMessage(sid, msg.payload)
  } else if msg.ppid == PPID_EMPTY_STRING {
    if msg.payload.length() != 1 || msg.payload[0] != b'\x00' {
      raise InvalidField(
        "PPID_EMPTY_STRING payload must be a single 0x00 byte per RFC 8831 §6.6",
      )
    }
    TextMessage(sid, b"")
  } else if msg.ppid == PPID_BINARY {
    if msg.payload.length() == 0 {
      raise InvalidField(
        "PPID_BINARY payload must be non-empty (RFC 8831 §6.6 requires PPID_EMPTY_BINARY)",
      )
    }
    BinaryMessage(sid, msg.payload)
  } else if msg.ppid == PPID_EMPTY_BINARY {
    if msg.payload.length() != 1 || msg.payload[0] != b'\x00' {
      raise InvalidField(
        "PPID_EMPTY_BINARY payload must be a single 0x00 byte per RFC 8831 §6.6",
      )
    }
    BinaryMessage(sid, b"")
  } else {
    raise UnexpectedPpid(msg.ppid)
  }
  // RFC 8832 §6: receiving any valid peer user message on a Connecting channel
  // implicitly completes channel opening (`Connecting -> Open`).
  if self.channels[ch_idx].state == Connecting {
    self.channels[ch_idx].state = Open
  }
  [event]
}

///|
/// Sends a UTF-8 text message on `stream_id` using the channel's negotiated
/// RFC 8832 reliability/ordering policy. Empty messages are automatically
/// encoded per RFC 8831 §6.6 as a 1-byte zero payload with `PPID_EMPTY_STRING (56)`.
pub fn DataChannelManager::send_string(
  self : DataChannelManager,
  assoc : @assoc.Association,
  stream_id : UInt32,
  utf8_data : Bytes,
  now_ms : UInt64,
) -> Unit raise DcepError {
  let ch = match self.find_idx(stream_id) {
    Some(i) => self.channels[i]
    None => raise UnknownChannel(stream_id)
  }
  if ch.state == Closed {
    raise InvalidChannelState(stream_id, "cannot send on Closed channel")
  }
  if !is_valid_utf8(utf8_data) {
    raise InvalidUtf8("outgoing WebRTC string payload is not valid UTF-8")
  }
  // RFC 8832 §6: while a channel is Connecting (before DATA_CHANNEL_ACK or any
  // peer user message), outgoing user messages MUST be sent ordered (U=0) so
  // they cannot overtake DATA_CHANNEL_OPEN on the wire.
  let ppid = if utf8_data.length() == 0 {
    PPID_EMPTY_STRING
  } else {
    PPID_STRING
  }
  let raw_opts = to_send_options(stream_id, ppid, ch.spec)
  let opts = if ch.state == Connecting {
    { ..raw_opts, unordered: false, }
  } else {
    raw_opts
  }
  let wire_payload = if utf8_data.length() == 0 { b"\x00" } else { utf8_data }
  send_via_assoc(assoc, wire_payload, opts, now_ms)
}

///|
/// Sends a binary message on `stream_id` using the channel's negotiated
/// RFC 8832 reliability/ordering policy. Empty messages are automatically
/// encoded per RFC 8831 §6.6 as a 1-byte zero payload with `PPID_EMPTY_BINARY (57)`.
pub fn DataChannelManager::send_binary(
  self : DataChannelManager,
  assoc : @assoc.Association,
  stream_id : UInt32,
  data : Bytes,
  now_ms : UInt64,
) -> Unit raise DcepError {
  let ch = match self.find_idx(stream_id) {
    Some(i) => self.channels[i]
    None => raise UnknownChannel(stream_id)
  }
  if ch.state == Closed {
    raise InvalidChannelState(stream_id, "cannot send on Closed channel")
  }
  // RFC 8832 §6: while Connecting, force ordered delivery (U=0).
  let ppid = if data.length() == 0 { PPID_EMPTY_BINARY } else { PPID_BINARY }
  let raw_opts = to_send_options(stream_id, ppid, ch.spec)
  let opts = if ch.state == Connecting {
    { ..raw_opts, unordered: false, }
  } else {
    raw_opts
  }
  let wire_payload = if data.length() == 0 { b"\x00" } else { data }
  send_via_assoc(assoc, wire_payload, opts, now_ms)
}

///|
/// Marks a tracked channel as locally closed (rejecting further sends).
pub fn DataChannelManager::close_channel(
  self : DataChannelManager,
  stream_id : UInt32,
) -> Unit raise DcepError {
  match self.find_idx(stream_id) {
    Some(i) => self.channels[i].state = Closed
    None => raise UnknownChannel(stream_id)
  }
}
