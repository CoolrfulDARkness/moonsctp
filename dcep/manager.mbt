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
fn DataChannelManager::allocate_stream(
  self : DataChannelManager,
) -> UInt32 raise DcepError {
  let mut candidate = self.next_local_stream
  while candidate < self.max_streams {
    if !self.is_stream_active(candidate) {
      self.next_local_stream = candidate + 2U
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
    let decoded = decode_dcep(msg.payload[:])
    match decoded {
      Open(spec) => {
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
  match self.find_idx(sid) {
    None => raise UnknownChannel(sid)
    Some(i) =>
      if self.channels[i].state == Closed {
        raise InvalidChannelState(sid, "message received on Closed channel")
      }
  }
  if msg.ppid == PPID_STRING {
    if !is_valid_utf8(msg.payload) {
      raise InvalidUtf8("incoming WebRTC string payload is not valid UTF-8")
    }
    [TextMessage(sid, msg.payload)]
  } else if msg.ppid == PPID_EMPTY_STRING {
    [TextMessage(sid, b"")]
  } else if msg.ppid == PPID_BINARY {
    [BinaryMessage(sid, msg.payload)]
  } else if msg.ppid == PPID_EMPTY_BINARY {
    [BinaryMessage(sid, b"")]
  } else {
    raise UnexpectedPpid(msg.ppid)
  }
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
  if utf8_data.length() == 0 {
    let opts = to_send_options(stream_id, PPID_EMPTY_STRING, ch.spec)
    send_via_assoc(assoc, b"\x00", opts, now_ms)
  } else {
    let opts = to_send_options(stream_id, PPID_STRING, ch.spec)
    send_via_assoc(assoc, utf8_data, opts, now_ms)
  }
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
  if data.length() == 0 {
    let opts = to_send_options(stream_id, PPID_EMPTY_BINARY, ch.spec)
    send_via_assoc(assoc, b"\x00", opts, now_ms)
  } else {
    let opts = to_send_options(stream_id, PPID_BINARY, ch.spec)
    send_via_assoc(assoc, data, opts, now_ms)
  }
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
