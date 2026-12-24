///|
/// Deterministic xorshift32 PRNG for reproducible DCEP decoder fuzzing.
fn dcep_fuzz_next(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
fn dcep_fuzz_mutate(raw : Bytes, seed : UInt32, mutations : Int32) -> Bytes {
  let arr = raw.to_fixedarray()
  let mut s = seed
  for _m = 0; _m < mutations; _m = _m + 1 {
    s = dcep_fuzz_next(s)
    if arr.length() == 0 {
      break
    }
    let idx = (s % arr.length().reinterpret_as_uint()).reinterpret_as_int()
    s = dcep_fuzz_next(s)
    arr[idx] = (s & 0xFFU).to_byte()
  }
  Bytes::from_array(arr)
}

///|
fn dcep_fuzz_decode(raw : Bytes) -> Bool {
  let res : @dcep.DcepMessage? = Some(@dcep.decode_dcep(raw[:])) catch {
    _ => None
  }
  match res {
    Some(_) => true
    None => false
  }
}

///|
test "dcep fuzz: deterministic mutation of OPEN/ACK frames never panics" {
  let open_spec : @dcep.ChannelSpec = {
    channel_type: @dcep.ChannelType::PartialReliableTimed,
    priority: 7U,
    reliability_param: 250U,
    label: b"fuzz-channel",
    protocol: b"fuzz-proto",
  }
  let open_wire = @dcep.encode_open(open_spec)
  let ack_wire = @dcep.encode_ack()
  assert_true(dcep_fuzz_decode(open_wire))
  assert_true(dcep_fuzz_decode(ack_wire))

  let mut seed = 0x51A7C0DEU
  for round = 0; round < 8000; round = round + 1 {
    seed = dcep_fuzz_next(seed)
    let base = if (seed & 1U) == 0U { open_wire } else { ack_wire }
    seed = dcep_fuzz_next(seed)
    let mutations = (seed % 8U).reinterpret_as_int() + 1
    seed = dcep_fuzz_next(seed)
    let mutated = dcep_fuzz_mutate(base, seed, mutations)
    ignore(dcep_fuzz_decode(mutated))
  }
  // Random byte strings of varying lengths.
  for round = 0; round < 4000; round = round + 1 {
    seed = dcep_fuzz_next(seed)
    let len = (seed % 96U).reinterpret_as_int()
    seed = dcep_fuzz_next(seed)
    let raw = Bytes::makei(len, i => {
      let s = dcep_fuzz_next(seed + i.reinterpret_as_uint())
      (s & 0xFFU).to_byte()
    })
    ignore(dcep_fuzz_decode(raw))
  }
}

///|
test "dcep fuzz: malformed lengths, unknown types and invalid UTF-8 are rejected" {
  // Empty frame.
  assert_false(dcep_fuzz_decode(b""))
  // ACK with trailing bytes.
  assert_false(dcep_fuzz_decode(b"\x02\x00"))
  // Unknown message type.
  assert_false(dcep_fuzz_decode(b"\x09"))
  // OPEN shorter than the 12-byte fixed header.
  assert_false(dcep_fuzz_decode(b"\x03\x00\x00\x00"))
  // OPEN with unknown channel type.
  let bad_type : Bytes = b"\x03\x7f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  assert_false(dcep_fuzz_decode(bad_type))
  // OPEN whose label length exceeds the frame.
  let bad_label_len : Bytes = b"\x03\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00"
  assert_false(dcep_fuzz_decode(bad_label_len))
  // OPEN with trailing bytes after label/protocol.
  let trailing : Bytes = b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00a\x00"
  assert_false(dcep_fuzz_decode(trailing))
  // OPEN with invalid UTF-8 label (0xFF).
  let bad_utf8 : Bytes = b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\xff"
  assert_false(dcep_fuzz_decode(bad_utf8))
  // Valid minimal OPEN (empty label/protocol) decodes.
  let minimal : Bytes = b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  assert_true(dcep_fuzz_decode(minimal))
}
