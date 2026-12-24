///|
/// RFC 9260 §6.8 / Appendix A Castagnoli CRC-32C (`0x1EDC6F41`, reflected `0x82F63B78`).
/// Uses 16-slice lookup tables (4096 entries) for high-throughput Wasm/JS/Native
/// execution, with the original 4-slice scalar implementation retained as the
/// bit-exact reference path.

///|
const POLY_REFLECTED : UInt32 = 0x82F63B78U

///|
/// Number of slicing tables built at module initialization. Tables 0..3 are the
/// original 4-slice reference tables; tables 0..15 drive the 16-byte fast path.
const SLICE_TABLES : Int32 = 16

///|
fn build_tables() -> FixedArray[FixedArray[UInt32]] {
  let tables : FixedArray[FixedArray[UInt32]] = FixedArray::make(
    SLICE_TABLES,
    FixedArray::make(256, 0U),
  )
  let t0 = FixedArray::make(256, 0U)
  for i = 0; i < 256; i = i + 1 {
    let mut c = i.reinterpret_as_uint()
    for _b = 0; _b < 8; _b = _b + 1 {
      if (c & 1U) != 0U {
        c = (c >> 1) ^ POLY_REFLECTED
      } else {
        c = c >> 1
      }
    }
    t0[i] = c
  }
  tables[0] = t0
  for k = 1; k < SLICE_TABLES; k = k + 1 {
    let prev = tables[k - 1]
    let cur = FixedArray::make(256, 0U)
    for i = 0; i < 256; i = i + 1 {
      let c = prev[i]
      cur[i] = (c >> 8) ^ t0[(c & 0xFFU).reinterpret_as_int()]
    }
    tables[k] = cur
  }
  tables
}

///|
let tables : FixedArray[FixedArray[UInt32]] = build_tables()

///|
/// Streaming CRC-32C checksum builder.
struct Crc32c {
  mut state : UInt32
}

///|
pub fn Crc32c::new() -> Crc32c {
  { state: 0xFFFFFFFFU, }
}

///|
/// Original 4-slice scalar reference update (1024-entry table footprint).
/// Kept bit-for-bit identical to the v0.6.1 implementation so the accelerated
/// path can be regression-tested against it.
fn update_scalar4(state : UInt32, data : BytesView) -> UInt32 {
  let t0 = tables[0]
  let t1 = tables[1]
  let t2 = tables[2]
  let t3 = tables[3]
  let mut crc = state
  let len = data.length()
  let mut i = 0
  while i + 4 <= len {
    let w = data[i].to_uint() |
      (data[i + 1].to_uint() << 8) |
      (data[i + 2].to_uint() << 16) |
      (data[i + 3].to_uint() << 24)
    let x = crc ^ w
    crc = t3[(x & 0xFFU).reinterpret_as_int()] ^
      t2[((x >> 8) & 0xFFU).reinterpret_as_int()] ^
      t1[((x >> 16) & 0xFFU).reinterpret_as_int()] ^
      t0[((x >> 24) & 0xFFU).reinterpret_as_int()]
    i = i + 4
  }
  while i < len {
    let idx = ((crc ^ data[i].to_uint()) & 0xFFU).reinterpret_as_int()
    crc = (crc >> 8) ^ t0[idx]
    i = i + 1
  }
  crc
}

///|
/// 16-way slicing-by-16 update: consumes 16 bytes per iteration with 16
/// independent table lookups, then falls back to 8/4/1-byte tails using the
/// same tables. All table indices are derived from bytes already bounds-checked
/// by the loop guards, so no unsafe access is required.
fn update_slice16(state : UInt32, data : BytesView) -> UInt32 {
  let t0 = tables[0]
  let t1 = tables[1]
  let t2 = tables[2]
  let t3 = tables[3]
  let t4 = tables[4]
  let t5 = tables[5]
  let t6 = tables[6]
  let t7 = tables[7]
  let t8 = tables[8]
  let t9 = tables[9]
  let t10 = tables[10]
  let t11 = tables[11]
  let t12 = tables[12]
  let t13 = tables[13]
  let t14 = tables[14]
  let t15 = tables[15]
  let mut crc = state
  let len = data.length()
  let mut i = 0
  while i + 16 <= len {
    let c0 = ((crc & 0xFFU) ^ data[i].to_uint()).reinterpret_as_int()
    let c1 = (((crc >> 8) & 0xFFU) ^ data[i + 1].to_uint()).reinterpret_as_int()
    let c2 = (((crc >> 16) & 0xFFU) ^ data[i + 2].to_uint()).reinterpret_as_int()
    let c3 = (((crc >> 24) & 0xFFU) ^ data[i + 3].to_uint()).reinterpret_as_int()
    crc = t15[c0] ^
      t14[c1] ^
      t13[c2] ^
      t12[c3] ^
      t11[data[i + 4].to_uint().reinterpret_as_int()] ^
      t10[data[i + 5].to_uint().reinterpret_as_int()] ^
      t9[data[i + 6].to_uint().reinterpret_as_int()] ^
      t8[data[i + 7].to_uint().reinterpret_as_int()] ^
      t7[data[i + 8].to_uint().reinterpret_as_int()] ^
      t6[data[i + 9].to_uint().reinterpret_as_int()] ^
      t5[data[i + 10].to_uint().reinterpret_as_int()] ^
      t4[data[i + 11].to_uint().reinterpret_as_int()] ^
      t3[data[i + 12].to_uint().reinterpret_as_int()] ^
      t2[data[i + 13].to_uint().reinterpret_as_int()] ^
      t1[data[i + 14].to_uint().reinterpret_as_int()] ^
      t0[data[i + 15].to_uint().reinterpret_as_int()]
    i = i + 16
  }
  if i + 8 <= len {
    let c0 = ((crc & 0xFFU) ^ data[i].to_uint()).reinterpret_as_int()
    let c1 = (((crc >> 8) & 0xFFU) ^ data[i + 1].to_uint()).reinterpret_as_int()
    let c2 = (((crc >> 16) & 0xFFU) ^ data[i + 2].to_uint()).reinterpret_as_int()
    let c3 = (((crc >> 24) & 0xFFU) ^ data[i + 3].to_uint()).reinterpret_as_int()
    crc = t7[c0] ^
      t6[c1] ^
      t5[c2] ^
      t4[c3] ^
      t3[data[i + 4].to_uint().reinterpret_as_int()] ^
      t2[data[i + 5].to_uint().reinterpret_as_int()] ^
      t1[data[i + 6].to_uint().reinterpret_as_int()] ^
      t0[data[i + 7].to_uint().reinterpret_as_int()]
    i = i + 8
  }
  if i + 4 <= len {
    let c0 = ((crc & 0xFFU) ^ data[i].to_uint()).reinterpret_as_int()
    let c1 = (((crc >> 8) & 0xFFU) ^ data[i + 1].to_uint()).reinterpret_as_int()
    let c2 = (((crc >> 16) & 0xFFU) ^ data[i + 2].to_uint()).reinterpret_as_int()
    let c3 = (((crc >> 24) & 0xFFU) ^ data[i + 3].to_uint()).reinterpret_as_int()
    crc = t3[c0] ^ t2[c1] ^ t1[c2] ^ t0[c3]
    i = i + 4
  }
  while i < len {
    let idx = ((crc ^ data[i].to_uint()) & 0xFFU).reinterpret_as_int()
    crc = (crc >> 8) ^ t0[idx]
    i = i + 1
  }
  crc
}

///|
/// 8-way slicing-by-8 update (kept as an alternative fast path for
/// benchmarking against the 16-way variant).
fn update_slice8(state : UInt32, data : BytesView) -> UInt32 {
  let t0 = tables[0]
  let t1 = tables[1]
  let t2 = tables[2]
  let t3 = tables[3]
  let t4 = tables[4]
  let t5 = tables[5]
  let t6 = tables[6]
  let t7 = tables[7]
  let mut crc = state
  let len = data.length()
  let mut i = 0
  while i + 8 <= len {
    let c0 = ((crc & 0xFFU) ^ data[i].to_uint()).reinterpret_as_int()
    let c1 = (((crc >> 8) & 0xFFU) ^ data[i + 1].to_uint()).reinterpret_as_int()
    let c2 = (((crc >> 16) & 0xFFU) ^ data[i + 2].to_uint()).reinterpret_as_int()
    let c3 = (((crc >> 24) & 0xFFU) ^ data[i + 3].to_uint()).reinterpret_as_int()
    crc = t7[c0] ^
      t6[c1] ^
      t5[c2] ^
      t4[c3] ^
      t3[data[i + 4].to_uint().reinterpret_as_int()] ^
      t2[data[i + 5].to_uint().reinterpret_as_int()] ^
      t1[data[i + 6].to_uint().reinterpret_as_int()] ^
      t0[data[i + 7].to_uint().reinterpret_as_int()]
    i = i + 8
  }
  if i + 4 <= len {
    let c0 = ((crc & 0xFFU) ^ data[i].to_uint()).reinterpret_as_int()
    let c1 = (((crc >> 8) & 0xFFU) ^ data[i + 1].to_uint()).reinterpret_as_int()
    let c2 = (((crc >> 16) & 0xFFU) ^ data[i + 2].to_uint()).reinterpret_as_int()
    let c3 = (((crc >> 24) & 0xFFU) ^ data[i + 3].to_uint()).reinterpret_as_int()
    crc = t3[c0] ^ t2[c1] ^ t1[c2] ^ t0[c3]
    i = i + 4
  }
  while i < len {
    let idx = ((crc ^ data[i].to_uint()) & 0xFFU).reinterpret_as_int()
    crc = (crc >> 8) ^ t0[idx]
    i = i + 1
  }
  crc
}

///|
/// 8-way slicing CRC-32C over `Bytes` (benchmark/alternative path).
pub fn crc32c_slice8(data : Bytes) -> UInt32 {
  update_slice8(0xFFFFFFFFU, data[:]) ^ 0xFFFFFFFFU
}

///|
/// Reference 4-slice scalar CRC-32C over `Bytes` (kept for bit-exact
/// regression testing and before/after benchmarking).
pub fn crc32c_scalar(data : Bytes) -> UInt32 {
  update_scalar4(0xFFFFFFFFU, data[:]) ^ 0xFFFFFFFFU
}

///|
/// Reference 4-slice scalar CRC-32C over `BytesView`.
pub fn crc32c_scalar_view(data : BytesView) -> UInt32 {
  update_scalar4(0xFFFFFFFFU, data) ^ 0xFFFFFFFFU
}

///|
pub fn Crc32c::update_view(self : Crc32c, data : BytesView) -> Unit {
  self.state = update_slice16(self.state, data)
}

///|
pub fn Crc32c::update(self : Crc32c, data : Bytes) -> Unit {
  self.update_view(data[:])
}

///|
pub fn Crc32c::finalize(self : Crc32c) -> UInt32 {
  self.state ^ 0xFFFFFFFFU
}

///|
/// Computes Castagnoli CRC-32C over `Bytes`.
pub fn crc32c(data : Bytes) -> UInt32 {
  let h = Crc32c::new()
  h.update(data)
  h.finalize()
}

///|
/// Computes Castagnoli CRC-32C over `BytesView`.
pub fn crc32c_view(data : BytesView) -> UInt32 {
  let h = Crc32c::new()
  h.update_view(data)
  h.finalize()
}

///|
/// Computes RFC 9260 §6.8 SCTP packet checksum (bytes 8..12 treated as zero).
pub fn sctp_packet_checksum(packet : BytesView) -> UInt32 {
  let h = Crc32c::new()
  if packet.length() < 12 {
    h.update_view(packet)
    return h.finalize()
  }
  h.update_view(packet[0:8])
  h.update(b"\x00\x00\x00\x00")
  h.update_view(packet[12:])
  h.finalize()
}
