///|
/// RFC 8832 §5.1 / §5.2 wire codecs, strict RFC 3629 UTF-8 validation, and
/// RFC 8832 -> `@association.SendOptions` reliability policy mapping.

///|
/// Validates that `data` is well-formed UTF-8 per RFC 3629 (rejects overlong
/// sequences, UTF-16 surrogates U+D800..U+DFFF, codepoints > U+10FFFF, and
/// truncated multi-byte sequences).
pub fn is_valid_utf8(data : Bytes) -> Bool {
  let n = data.length()
  let mut i = 0
  while i < n {
    let b0 = data[i].to_int()
    if b0 < 0x80 {
      i = i + 1
    } else if b0 >= 0xC2 && b0 <= 0xDF {
      if i + 1 >= n {
        return false
      }
      let b1 = data[i + 1].to_int()
      if (b1 & 0xC0) != 0x80 {
        return false
      }
      i = i + 2
    } else if b0 >= 0xE0 && b0 <= 0xEF {
      if i + 2 >= n {
        return false
      }
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
        return false
      }
      // Reject overlong 3-byte sequences (E0 80..9F) and UTF-16 surrogates (ED A0..BF)
      if (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0) {
        return false
      }
      i = i + 3
    } else if b0 >= 0xF0 && b0 <= 0xF4 {
      if i + 3 >= n {
        return false
      }
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      let b3 = data[i + 3].to_int()
      if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
        return false
      }
      // Reject overlong 4-byte sequences (F0 80..8F) and > U+10FFFF (F4 90..BF)
      if (b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 >= 0x90) {
        return false
      }
      i = i + 4
    } else {
      return false
    }
  }
  true
}

///|
/// Maps a `ChannelType` to its RFC 8832 §5.1 wire byte value.
pub fn channel_type_to_byte(ct : ChannelType) -> Byte {
  match ct {
    Reliable => CH_RELIABLE
    ReliableUnordered => CH_RELIABLE_UNORDERED
    PartialReliableRexmit => CH_PARTIAL_RELIABLE_REXMIT
    PartialReliableRexmitUnordered => CH_PARTIAL_RELIABLE_REXMIT_UNORDERED
    PartialReliableTimed => CH_PARTIAL_RELIABLE_TIMED
    PartialReliableTimedUnordered => CH_PARTIAL_RELIABLE_TIMED_UNORDERED
  }
}

///|
/// Parses an RFC 8832 §5.1 channel type wire byte, rejecting unknown values.
pub fn channel_type_from_byte(b : Byte) -> ChannelType raise DcepError {
  if b == CH_RELIABLE {
    Reliable
  } else if b == CH_RELIABLE_UNORDERED {
    ReliableUnordered
  } else if b == CH_PARTIAL_RELIABLE_REXMIT {
    PartialReliableRexmit
  } else if b == CH_PARTIAL_RELIABLE_REXMIT_UNORDERED {
    PartialReliableRexmitUnordered
  } else if b == CH_PARTIAL_RELIABLE_TIMED {
    PartialReliableTimed
  } else if b == CH_PARTIAL_RELIABLE_TIMED_UNORDERED {
    PartialReliableTimedUnordered
  } else {
    raise UnknownChannelType(b)
  }
}

///|
/// Encodes an RFC 8832 §5.1 `DATA_CHANNEL_OPEN` message.
/// Per RFC 8832 §5.1, `Reliability Parameter` is forced to `0` on the wire for
/// reliable channel types.
pub fn encode_open(spec : ChannelSpec) -> Bytes raise DcepError {
  if spec.priority > 65535U {
    raise InvalidField("priority must fit in 16 bits (0..=65535)")
  }
  let label_len = spec.label.length()
  let proto_len = spec.protocol.length()
  if label_len > 65535 {
    raise InvalidField("label length exceeds 65535 bytes")
  }
  if proto_len > 65535 {
    raise InvalidField("protocol length exceeds 65535 bytes")
  }
  if !is_valid_utf8(spec.label) {
    raise InvalidUtf8("label is not valid UTF-8")
  }
  if !is_valid_utf8(spec.protocol) {
    raise InvalidUtf8("protocol is not valid UTF-8")
  }
  let rel_param = match spec.channel_type {
    Reliable | ReliableUnordered => 0U
    _ => spec.reliability_param
  }
  let total = 12 + label_len + proto_len
  let out = FixedArray::make(total, b'\x00')
  out[0] = MSG_DATA_CHANNEL_OPEN
  out[1] = channel_type_to_byte(spec.channel_type)
  out[2] = ((spec.priority >> 8) & 0xFFU).to_byte()
  out[3] = (spec.priority & 0xFFU).to_byte()
  out[4] = ((rel_param >> 24) & 0xFFU).to_byte()
  out[5] = ((rel_param >> 16) & 0xFFU).to_byte()
  out[6] = ((rel_param >> 8) & 0xFFU).to_byte()
  out[7] = (rel_param & 0xFFU).to_byte()
  out[8] = ((label_len >> 8) & 0xFF).to_byte()
  out[9] = (label_len & 0xFF).to_byte()
  out[10] = ((proto_len >> 8) & 0xFF).to_byte()
  out[11] = (proto_len & 0xFF).to_byte()
  for i = 0; i < label_len; i = i + 1 {
    out[12 + i] = spec.label[i]
  }
  for i = 0; i < proto_len; i = i + 1 {
    out[12 + label_len + i] = spec.protocol[i]
  }
  Bytes::from_array(out)
}

///|
/// Encodes an RFC 8832 §5.2 `DATA_CHANNEL_ACK` message (`[0x02]`, 1 byte).
pub fn encode_ack() -> Bytes {
  Bytes::from_array([MSG_DATA_CHANNEL_ACK])
}

///|
/// Encodes any RFC 8832 DCEP control message (`Open` or `Ack`).
pub fn encode_dcep(msg : DcepMessage) -> Bytes raise DcepError {
  match msg {
    Open(spec) => encode_open(spec)
    Ack => encode_ack()
  }
}

///|
fn read_be16(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 8) | b[off + 1].to_uint()
}

///|
fn read_be32(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn slice_copy(b : BytesView, off : Int32, len : Int32) -> Bytes {
  let out = FixedArray::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = b[off + i]
  }
  Bytes::from_array(out)
}

///|
/// Decodes an RFC 8832 DCEP wire frame (`DATA_CHANNEL_OPEN` or
/// `DATA_CHANNEL_ACK`), strictly rejecting truncated frames, trailing bytes,
/// unknown message/channel types, and invalid UTF-8 labels/protocols.
pub fn decode_dcep(raw : BytesView) -> DcepMessage raise DcepError {
  let n = raw.length()
  if n == 0 {
    raise TooShort(0)
  }
  let msg_type = raw[0]
  if msg_type == MSG_DATA_CHANNEL_ACK {
    if n != 1 {
      raise TrailingBytes(n - 1)
    }
    return Ack
  }
  if msg_type != MSG_DATA_CHANNEL_OPEN {
    raise UnknownMessageType(msg_type)
  }
  if n < 12 {
    raise TooShort(n)
  }
  let channel_type = channel_type_from_byte(raw[1])
  let priority = read_be16(raw, 2)
  let reliability_param = read_be32(raw, 4)
  let label_len = read_be16(raw, 8).reinterpret_as_int()
  let proto_len = read_be16(raw, 10).reinterpret_as_int()
  let expected = 12 + label_len + proto_len
  if n < expected {
    raise TooShort(n)
  }
  if n > expected {
    raise TrailingBytes(n - expected)
  }
  let label = slice_copy(raw, 12, label_len)
  let protocol = slice_copy(raw, 12 + label_len, proto_len)
  if !is_valid_utf8(label) {
    raise InvalidUtf8("decoded label is not valid UTF-8")
  }
  if !is_valid_utf8(protocol) {
    raise InvalidUtf8("decoded protocol is not valid UTF-8")
  }
  Open({ channel_type, priority, reliability_param, label, protocol, })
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
/// Maps an RFC 8832 `ChannelSpec` onto `@association.SendOptions` for sending
/// user messages on `stream_id` with the given WebRTC `ppid`.
pub fn to_send_options(
  stream_id : UInt32,
  ppid : UInt32,
  spec : ChannelSpec,
) -> @assoc.SendOptions {
  match spec.channel_type {
    Reliable =>
      { stream_id, ppid, unordered: false, reliability: @assoc.Reliable, }
    ReliableUnordered =>
      { stream_id, ppid, unordered: true, reliability: @assoc.Reliable, }
    PartialReliableRexmit =>
      {
        stream_id,
        ppid,
        unordered: false,
        reliability: @assoc.MaxRetransmits(
          u32_to_i32_sat(spec.reliability_param),
        ),
      }
    PartialReliableRexmitUnordered =>
      {
        stream_id,
        ppid,
        unordered: true,
        reliability: @assoc.MaxRetransmits(
          u32_to_i32_sat(spec.reliability_param),
        ),
      }
    PartialReliableTimed =>
      {
        stream_id,
        ppid,
        unordered: false,
        reliability: @assoc.TimedMs(spec.reliability_param.to_uint64()),
      }
    PartialReliableTimedUnordered =>
      {
        stream_id,
        ppid,
        unordered: true,
        reliability: @assoc.TimedMs(spec.reliability_param.to_uint64()),
      }
  }
}
