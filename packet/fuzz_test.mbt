///|
/// Deterministic xorshift32 PRNG for reproducible malformed-packet fuzzing.
fn fuzz_next_u32(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
/// Recomputes the little-endian CRC-32C at bytes 8..12 so mutated packets
/// reach the chunk/TLV decoders instead of failing the checksum gate.
fn fuzz_with_crc(raw : Bytes) -> Bytes {
  if raw.length() < 12 {
    return raw
  }
  let arr = raw.to_fixedarray()
  for i = 8; i < 12; i = i + 1 {
    arr[i] = b'\x00'
  }
  let pre = Bytes::from_array(arr)
  let crc = @crc32c.sctp_packet_checksum(pre[:])
  arr[8] = (crc & 0xFFU).to_byte()
  arr[9] = ((crc >> 8) & 0xFFU).to_byte()
  arr[10] = ((crc >> 16) & 0xFFU).to_byte()
  arr[11] = ((crc >> 24) & 0xFFU).to_byte()
  Bytes::from_array(arr)
}

///|
fn fuzz_mutate(raw : Bytes, seed : UInt32, mutations : Int32) -> Bytes {
  let arr = raw.to_fixedarray()
  let mut s = seed
  for _m = 0; _m < mutations; _m = _m + 1 {
    s = fuzz_next_u32(s)
    if arr.length() == 0 {
      break
    }
    let idx = (s % arr.length().reinterpret_as_uint()).reinterpret_as_int()
    s = fuzz_next_u32(s)
    arr[idx] = (s & 0xFFU).to_byte()
  }
  Bytes::from_array(arr)
}

///|
fn fuzz_decode_ok(raw : Bytes) -> Bool {
  let pkt : @packet.Packet? = Some(@packet.decode_packet(raw[:])) catch {
    _ => None
  }
  match pkt {
    Some(_) => true
    None => false
  }
}

///|
/// Wraps raw chunk bytes (starting at the chunk type) in a 12-byte common
/// header and recomputes the CRC-32C.
fn fuzz_wrap_chunk(chunk_bytes : Bytes) -> Bytes {
  let total = 12 + chunk_bytes.length()
  let arr = FixedArray::make(total, b'\x00')
  arr[0] = b'\x13'
  arr[1] = b'\x88'
  arr[2] = b'\x13'
  arr[3] = b'\x89'
  for i = 0; i < chunk_bytes.length(); i = i + 1 {
    arr[12 + i] = chunk_bytes[i]
  }
  fuzz_with_crc(Bytes::from_array(arr))
}

///|
test "packet fuzz: malformed TLV lengths and nested padding never panic" {
  // Build a valid INIT packet with an IPv4 address and a Cookie-Preservative
  // parameter, then corrupt the parameter area.
  let params : Bytes = b"\x00\x05\x00\x08\x0a\x00\x00\x01\x00\x09\x00\x08\x00\x00\x00\x01"
  let chunk_len = 4 + 16 + params.length()
  let chunk_arr = FixedArray::make(chunk_len, b'\x00')
  chunk_arr[0] = b'\x01'
  chunk_arr[1] = b'\x00'
  chunk_arr[2] = ((chunk_len >> 8) & 0xFF).to_byte()
  chunk_arr[3] = (chunk_len & 0xFF).to_byte()
  // initiate_tag = 0x11223344, a_rwnd = 65536, out=4, in=4, initial_tsn=1000
  chunk_arr[4] = b'\x11'
  chunk_arr[5] = b'\x22'
  chunk_arr[6] = b'\x33'
  chunk_arr[7] = b'\x44'
  chunk_arr[8] = b'\x00'
  chunk_arr[9] = b'\x01'
  chunk_arr[10] = b'\x00'
  chunk_arr[11] = b'\x00'
  chunk_arr[12] = b'\x00'
  chunk_arr[13] = b'\x04'
  chunk_arr[14] = b'\x00'
  chunk_arr[15] = b'\x04'
  chunk_arr[16] = b'\x00'
  chunk_arr[17] = b'\x00'
  chunk_arr[18] = b'\x03'
  chunk_arr[19] = b'\xe8'
  for i = 0; i < params.length(); i = i + 1 {
    chunk_arr[20 + i] = params[i]
  }
  let base = fuzz_wrap_chunk(Bytes::from_array(chunk_arr))
  assert_true(fuzz_decode_ok(base))
  let mut seed = 0xA1B2C3D4U
  for round = 0; round < 4000; round = round + 1 {
    seed = fuzz_next_u32(seed)
    let mutations = (seed % 6U).reinterpret_as_int() + 1
    seed = fuzz_next_u32(seed)
    let mutated = fuzz_mutate(base, seed, mutations)
    let with_crc = fuzz_with_crc(mutated)
    ignore(fuzz_decode_ok(with_crc))
  }
}

///|
/// Decodes `raw` and returns the error variant name, or `"ok"` on success.
fn fuzz_decode_outcome(raw : Bytes) -> String {
  let res : @packet.Packet? = Some(@packet.decode_packet(raw[:])) catch {
    @packet.TooShort(_) => return "TooShort"
    @packet.BadChecksum(_, _) => return "BadChecksum"
    @packet.InvalidChunkLength(_) => return "InvalidChunkLength"
    @packet.TruncatedChunk => return "TruncatedChunk"
    @packet.InvalidParameter(_) => return "InvalidParameter"
    @packet.UnknownCriticalChunk(_) => return "UnknownCriticalChunk"
    @packet.InvalidFlags(_) => return "InvalidFlags"
    @packet.ProtocolViolation(_) => return "ProtocolViolation"
  }
  match res {
    Some(_) => "ok"
    None => "none"
  }
}

///|
test "packet fuzz: hand-crafted malformed chunks and extreme SACK windows" {
  // DATA chunk with chunk_len 15 (< 16), reserved flag bits, and 0-length payload.
  let bad_data_len : Bytes = b"\x00\x00\x00\x0f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  assert_eq(
    fuzz_decode_outcome(fuzz_wrap_chunk(bad_data_len)),
    "InvalidChunkLength",
  )
  let bad_data_flags : Bytes = b"\x00\xf0\x00\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
  assert_eq(
    fuzz_decode_outcome(fuzz_wrap_chunk(bad_data_flags)),
    "InvalidFlags",
  )
  let zero_payload_data : Bytes = b"\x00\x03\x00\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
  assert_eq(fuzz_decode_outcome(fuzz_wrap_chunk(zero_payload_data)), "ok")
  // SACK with gap count/dup count larger than the body.
  let sack_huge_counts : Bytes = b"\x03\x00\x00\x10\x00\x00\x00\x01\xff\xff\xff\xff\xff\xff\xff\xff"
  assert_eq(
    fuzz_decode_outcome(fuzz_wrap_chunk(sack_huge_counts)),
    "InvalidChunkLength",
  )
  // SACK with extreme gap blocks: start=0, end<start, end=65535. The chunk
  // length matches the actual 28-byte chunk so the decoder reaches the blocks.
  let sack_extreme : Bytes = b"\x03\x00\x00\x1c\x00\x00\x00\x01\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x01\x00\x05\x00\x03\x00\x01\xff\xff"
  let sack_wire = fuzz_wrap_chunk(sack_extreme)
  assert_eq(fuzz_decode_outcome(sack_wire), "ok")
  let sack_pkt = @packet.decode_packet(sack_wire[:])
  match sack_pkt.chunks[0] {
    @packet.Chunk::Sack(s) => {
      assert_eq(s.gap_blocks.length(), 3)
      assert_eq(s.gap_blocks[0].start, 0U)
      assert_true(s.gap_blocks[1].end < s.gap_blocks[1].start)
      assert_eq(s.gap_blocks[2].end, 65535U)
    }
    _ => abort("expected SACK chunk")
  }
  // FORWARD_TSN whose chunk_len is not a multiple of 4 (10 bytes) is rejected.
  let ft_bad : Bytes = b"\xc0\x00\x00\x0a\x00\x00\x00\x01\x00\x00"
  assert_eq(fuzz_decode_outcome(fuzz_wrap_chunk(ft_bad)), "InvalidChunkLength")
  // Valid FORWARD_TSN with two stream entries decodes both.
  let ft_ok : Bytes = b"\xc0\x00\x00\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x02"
  let ft_wire = fuzz_wrap_chunk(ft_ok)
  assert_eq(fuzz_decode_outcome(ft_wire), "ok")
  let ft_pkt = @packet.decode_packet(ft_wire[:])
  match ft_pkt.chunks[0] {
    @packet.Chunk::ForwardTsn(ft) => assert_eq(ft.streams.length(), 2)
    _ => abort("expected FORWARD_TSN chunk")
  }
  // HEARTBEAT with malformed info TLV (length 0, length beyond body).
  let hb_bad : Bytes = b"\x04\x00\x00\x08\x00\x04\x00\x00"
  assert_eq(fuzz_decode_outcome(fuzz_wrap_chunk(hb_bad)), "InvalidParameter")
  let hb_bad2 : Bytes = b"\x04\x00\x00\x0c\x00\x01\x00\xff\x00\x00\x00\x00"
  assert_eq(fuzz_decode_outcome(fuzz_wrap_chunk(hb_bad2)), "InvalidParameter")
  // Unknown chunk types with all four top-bit actions (0x0d/0x41 critical,
  // 0x81/0xc1 skippable; 0xc0 is FORWARD_TSN and is not used here).
  let unknown_types : Array[Byte] = [b'\x0d', b'\x41', b'\x81', b'\xc1']
  for t = 0; t < unknown_types.length(); t = t + 1 {
    let chunk : Bytes = Bytes::from_array([
      unknown_types[t],
      b'\x00',
      b'\x00',
      b'\x08',
      b'\xaa',
      b'\xbb',
      b'\xcc',
      b'\xdd',
    ])
    let outcome = fuzz_decode_outcome(fuzz_wrap_chunk(chunk))
    if t < 2 {
      assert_eq(outcome, "UnknownCriticalChunk")
    } else {
      assert_eq(outcome, "ok")
    }
  }
  // Truncated chunk header and truncated padding after a skippable chunk.
  assert_eq(
    fuzz_decode_outcome(fuzz_wrap_chunk(b"\x00\x00\x00")),
    "TruncatedChunk",
  )
  assert_eq(
    fuzz_decode_outcome(fuzz_wrap_chunk(b"\x80\x00\x00\x05\x01\x00")),
    "TruncatedChunk",
  )
}

///|
test "packet fuzz: nested padding and multi-TLV INIT parameter boundaries" {
  // INIT with: IPv4 address TLV (8B), unknown action-3 TLV with 1-byte value
  // padded to 8B, then Forward-TSN-Supported TLV (4B).
  let params : Bytes = b"\x00\x05\x00\x08\x0a\x00\x00\x01\xc0\x01\x00\x05\xaa\x00\x00\x00\xc0\x00\x00\x04"
  let chunk_len = 4 + 16 + params.length()
  let arr = FixedArray::make(chunk_len, b'\x00')
  arr[0] = b'\x01'
  arr[1] = b'\x00'
  arr[2] = ((chunk_len >> 8) & 0xFF).to_byte()
  arr[3] = (chunk_len & 0xFF).to_byte()
  arr[4] = b'\x11'
  arr[5] = b'\x22'
  arr[6] = b'\x33'
  arr[7] = b'\x44'
  arr[8] = b'\x00'
  arr[9] = b'\x01'
  arr[10] = b'\x00'
  arr[11] = b'\x00'
  arr[12] = b'\x00'
  arr[13] = b'\x04'
  arr[14] = b'\x00'
  arr[15] = b'\x04'
  arr[16] = b'\x00'
  arr[17] = b'\x00'
  arr[18] = b'\x03'
  arr[19] = b'\xe8'
  for i = 0; i < params.length(); i = i + 1 {
    arr[20 + i] = params[i]
  }
  let wire = fuzz_wrap_chunk(Bytes::from_array(arr))
  assert_eq(fuzz_decode_outcome(wire), "ok")
  let pkt = @packet.decode_packet(wire[:])
  match pkt.chunks[0] {
    @packet.Chunk::Init(init) => {
      assert_true(init.forward_tsn_supported)
      assert_eq(init.unrecognized_params.length(), 1)
    }
    _ => abort("expected INIT chunk")
  }
}

///|
test "packet fuzz: parse_address_params and decode_supported_address_types tolerate garbage" {
  let mut seed = 0xDEADBEEFU
  for round = 0; round < 5000; round = round + 1 {
    seed = fuzz_next_u32(seed)
    let len = (seed % 64U).reinterpret_as_int()
    seed = fuzz_next_u32(seed)
    let raw = Bytes::makei(len, i => {
      let s = fuzz_next_u32(seed + i.reinterpret_as_uint())
      (s & 0xFFU).to_byte()
    })
    ignore(@packet.parse_address_params(raw))
    let _ = @packet.decode_supported_address_types(raw) catch { _ => [] }
  }
  // Structured malformed TLVs: length < 4, length past end, odd value length.
  let malformed : Array[Bytes] = [
    b"", b"\x00\x05", b"\x00\x05\x00\x00", b"\x00\x05\x00\x03\x00\x00\x00", b"\x00\x05\x00\x08\x0a\x00\x00\x01",
    b"\x00\x06\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    b"\x00\x0c\x00\x05\x00\x05", b"\x00\x0c\x00\x06\x00\x05", b"\x00\x0c\x00\x08\x00\x05\x00\x06",
    b"\x00\x09\x00\x04\x00\x00\x00\x01",
  ]
  for i = 0; i < malformed.length(); i = i + 1 {
    ignore(@packet.parse_address_params(malformed[i]))
    let _ = @packet.decode_supported_address_types(malformed[i]) catch {
      _ => []
    }
  }
}
