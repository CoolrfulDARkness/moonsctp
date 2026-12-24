///|
/// Deterministic xorshift32 PRNG for reproducible equivalence vectors.
fn wb_next_u32(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
fn wb_make_bytes(len : Int32, seed : UInt32) -> Bytes {
  let arr : FixedArray[Byte] = FixedArray::make(len, b'\x00')
  let mut s = seed
  for i = 0; i < len; i = i + 1 {
    s = wb_next_u32(s)
    arr[i] = (s & 0xFFU).to_byte()
  }
  Bytes::from_array(arr)
}

///|
fn wb_scalar4(data : BytesView) -> UInt32 {
  update_scalar4(0xFFFFFFFFU, data) ^ 0xFFFFFFFFU
}

///|
test "CRC-32C slicing-by-16 is bit-exact with 4-slice scalar for all lengths 0..1024" {
  for len = 0; len <= 1024; len = len + 1 {
    let data = wb_make_bytes(len, len.reinterpret_as_uint() * 0x9E3779B1U)
    let expected = wb_scalar4(data[:])
    assert_eq(update_slice16(0xFFFFFFFFU, data[:]) ^ 0xFFFFFFFFU, expected)
    assert_eq(crc32c(data), expected)
    assert_eq(crc32c_view(data[:]), expected)
    assert_eq(crc32c_slice8(data), expected)
  }
}

///|
test "CRC-32C slicing-by-16 matches scalar on random large buffers" {
  let mut seed = 0x12345678U
  for round = 0; round < 64; round = round + 1 {
    seed = wb_next_u32(seed)
    let len = (seed % 65536U).reinterpret_as_int()
    let data = wb_make_bytes(len, seed ^ 0xA5A5A5A5U)
    assert_eq(crc32c(data), wb_scalar4(data[:]))
  }
}

///|
test "CRC-32C streaming with arbitrary split points matches scalar" {
  let data = wb_make_bytes(8192, 0xDEADBEEFU)
  let expected = wb_scalar4(data[:])
  let mut seed = 0xCAFEBABEU
  for round = 0; round < 32; round = round + 1 {
    let h = Crc32c::new()
    let mut pos = 0
    while pos < data.length() {
      seed = wb_next_u32(seed)
      let step = (seed % 37U).reinterpret_as_int() + 1
      let end = if pos + step > data.length() {
        data.length()
      } else {
        pos + step
      }
      h.update_view(data[pos:end])
      pos = end
    }
    assert_eq(h.finalize(), expected)
  }
}

///|
test "CRC-32C sctp_packet_checksum matches scalar reference" {
  let pkt = wb_make_bytes(1500, 0x0BADF00DU)
  let arr = pkt.to_fixedarray()
  for i = 8; i < 12; i = i + 1 {
    arr[i] = b'\x00'
  }
  let zeroed = Bytes::from_array(arr)
  assert_eq(sctp_packet_checksum(pkt[:]), wb_scalar4(zeroed[:]))
}
