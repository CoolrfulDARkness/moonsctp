///|
/// IETF RFC 8831 §8 WebRTC DataChannel SCTP Payload Protocol Identifiers (PPIDs).

///|
/// WebRTC DataChannel Establishment Protocol (DCEP) control messages (RFC 8832).
pub const PPID_DCEP : UInt32 = 50U

///|
/// Non-empty UTF-8 string user message (RFC 8831 §8).
pub const PPID_STRING : UInt32 = 51U

///|
/// Non-empty binary user message (RFC 8831 §8).
pub const PPID_BINARY : UInt32 = 53U

///|
/// Empty UTF-8 string user message (RFC 8831 §6.6 / §8; carried as 1 zero byte on SCTP wire).
pub const PPID_EMPTY_STRING : UInt32 = 56U

///|
/// Empty binary user message (RFC 8831 §6.6 / §8; carried as 1 zero byte on SCTP wire).
pub const PPID_EMPTY_BINARY : UInt32 = 57U

///|
/// RFC 8832 §5.2 `DATA_CHANNEL_ACK` message type (`0x02`).
pub const MSG_DATA_CHANNEL_ACK : Byte = b'\x02'

///|
/// RFC 8832 §5.1 `DATA_CHANNEL_OPEN` message type (`0x03`).
pub const MSG_DATA_CHANNEL_OPEN : Byte = b'\x03'

///|
/// RFC 8832 §5.1 channel type wire values.
pub const CH_RELIABLE : Byte = b'\x00'

///|
pub const CH_RELIABLE_UNORDERED : Byte = b'\x80'

///|
pub const CH_PARTIAL_RELIABLE_REXMIT : Byte = b'\x01'

///|
pub const CH_PARTIAL_RELIABLE_REXMIT_UNORDERED : Byte = b'\x81'

///|
pub const CH_PARTIAL_RELIABLE_TIMED : Byte = b'\x02'

///|
pub const CH_PARTIAL_RELIABLE_TIMED_UNORDERED : Byte = b'\x82'

///|
/// All 6 RFC 8832 §5.1 WebRTC DataChannel reliability / ordering modes.
#derive(Debug, Eq)
pub(all) enum ChannelType {
  Reliable
  ReliableUnordered
  PartialReliableRexmit
  PartialReliableRexmitUnordered
  PartialReliableTimed
  PartialReliableTimedUnordered
}

///|
/// RFC 8832 §6 DTLS role determining odd/even SCTP stream ID ownership:
/// - `Client`: owns even stream IDs (`0, 2, 4, ...`)
/// - `Server`: owns odd stream IDs (`1, 3, 5, ...`)
#derive(Debug, Eq)
pub(all) enum DtlsRole {
  Client
  Server
}

///|
/// Lifecycle state of an in-band WebRTC DataChannel.
#derive(Debug, Eq)
pub(all) enum ChannelState {
  Connecting
  Open
  Closed
}

///|
/// RFC 8832 §5.1 `DATA_CHANNEL_OPEN` channel descriptor.
/// `label` and `protocol` are UTF-8 encoded byte sequences.
#derive(Debug, Eq)
pub(all) struct ChannelSpec {
  channel_type : ChannelType
  priority : UInt32
  reliability_param : UInt32
  label : Bytes
  protocol : Bytes
}

///|
/// Constructs a reliable (ordered or unordered) `ChannelSpec`.
pub fn ChannelSpec::reliable(
  label : Bytes,
  protocol~ : Bytes = b"",
  priority~ : UInt32 = 256U,
  unordered~ : Bool = false,
) -> ChannelSpec {
  {
    channel_type: if unordered {
      ReliableUnordered
    } else {
      Reliable
    },
    priority,
    reliability_param: 0U,
    label,
    protocol,
  }
}

///|
/// Constructs a partial-reliability max-retransmits `ChannelSpec`.
pub fn ChannelSpec::partial_retransmit(
  label : Bytes,
  max_retransmits : UInt32,
  protocol~ : Bytes = b"",
  priority~ : UInt32 = 256U,
  unordered~ : Bool = false,
) -> ChannelSpec {
  {
    channel_type: if unordered {
      PartialReliableRexmitUnordered
    } else {
      PartialReliableRexmit
    },
    priority,
    reliability_param: max_retransmits,
    label,
    protocol,
  }
}

///|
/// Constructs a partial-reliability timed (millisecond TTL) `ChannelSpec`.
pub fn ChannelSpec::partial_timed(
  label : Bytes,
  lifetime_ms : UInt32,
  protocol~ : Bytes = b"",
  priority~ : UInt32 = 256U,
  unordered~ : Bool = false,
) -> ChannelSpec {
  {
    channel_type: if unordered {
      PartialReliableTimedUnordered
    } else {
      PartialReliableTimed
    },
    priority,
    reliability_param: lifetime_ms,
    label,
    protocol,
  }
}

///|
/// Decoded RFC 8832 DCEP control message.
#derive(Debug, Eq)
pub(all) enum DcepMessage {
  Open(ChannelSpec)
  Ack
}

///|
/// Observable metadata snapshot for a managed WebRTC DataChannel.
#derive(Debug, Eq)
pub(all) struct ChannelInfo {
  stream_id : UInt32
  spec : ChannelSpec
  state : ChannelState
}

///|
/// High-level events emitted by `DataChannelManager::handle_message`.
#derive(Debug, Eq)
pub(all) enum DataChannelEvent {
  /// Peer opened a new channel on `stream_id`; `DATA_CHANNEL_ACK` was queued automatically.
  ChannelOpened(UInt32, ChannelSpec)
  /// Peer acknowledged our locally opened channel on `stream_id` (`Connecting -> Open`).
  ChannelAcked(UInt32)
  /// UTF-8 text message received on `stream_id` (PPID 51, or empty `b""` for PPID 56).
  TextMessage(UInt32, Bytes)
  /// Binary message received on `stream_id` (PPID 53, or empty `b""` for PPID 57).
  BinaryMessage(UInt32, Bytes)
}

///|
/// Errors raised by RFC 8832 DCEP wire codecs or `DataChannelManager`.
#derive(Debug, Eq)
pub suberror DcepError {
  TooShort(Int32)
  TrailingBytes(Int32)
  UnknownMessageType(Byte)
  UnknownChannelType(Byte)
  InvalidUtf8(String)
  InvalidField(String)
  StreamExhausted
  StreamCollision(UInt32)
  UnknownChannel(UInt32)
  InvalidChannelState(UInt32, String)
  UnexpectedPpid(UInt32)
  AssocFailed(String)
}
