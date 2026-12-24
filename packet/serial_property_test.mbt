///|
/// Deterministic xorshift32 PRNG for reproducible RFC 1982 property tests.
fn serial_next_u32(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
test "RFC 1982 TSN boundary model around 0, 2^31 and wraparound" {
  let points : Array[UInt32] = [
    0U, 1U, 2U, 0x7FFFFFFEU, 0x7FFFFFFFU, 0x80000000U, 0x80000001U, 0xFFFFFFFEU,
    0xFFFFFFFFU,
  ]
  for i = 0; i < points.length(); i = i + 1 {
    let a = points[i]
    assert_false(@packet.tsn_lt(a, a))
    assert_true(@packet.tsn_le(a, a))
    assert_false(@packet.tsn_gt(a, a))
    assert_true(@packet.tsn_ge(a, a))
    assert_eq(@packet.tsn_diff(a, a), 0)
    // a < a+1 always holds, including 0xFFFFFFFF -> 0.
    let next = a + 1U
    assert_true(@packet.tsn_lt(a, next))
    assert_true(@packet.tsn_le(a, next))
    assert_true(@packet.tsn_gt(next, a))
    assert_true(@packet.tsn_ge(next, a))
    assert_eq(@packet.tsn_diff(next, a), 1)
    assert_eq(@packet.tsn_diff(a, next), -1)
  }
  // Exactly 2^31 apart is undefined: both directions are false.
  assert_false(@packet.tsn_lt(0U, 0x80000000U))
  assert_false(@packet.tsn_lt(0x80000000U, 0U))
  assert_false(@packet.tsn_lt(0xFFFFFFFFU, 0x7FFFFFFFU))
  assert_false(@packet.tsn_lt(0x7FFFFFFFU, 0xFFFFFFFFU))
  // 2^31 - 1 apart is defined and ordered.
  assert_true(@packet.tsn_lt(0U, 0x7FFFFFFFU))
  assert_false(@packet.tsn_lt(0x7FFFFFFFU, 0U))
  assert_true(@packet.tsn_lt(0xFFFFFFFFU, 0x7FFFFFFEU))
  assert_false(@packet.tsn_lt(0x7FFFFFFEU, 0xFFFFFFFFU))
}

///|
/// Independent RFC 1982 reference model using 64-bit modular differences.
fn ref_tsn_lt(a : UInt32, b : UInt32) -> Bool {
  if a == b {
    return false
  }
  let d = (b.to_int64() - a.to_int64()) & 0xFFFFFFFFL
  d > 0L && d < 0x80000000L
}

///|
fn ref_tsn_diff(a : UInt32, b : UInt32) -> Int32 {
  let d = (a.to_int64() - b.to_int64()) & 0xFFFFFFFFL
  if d >= 0x80000000L {
    (d - 0x100000000L).to_int()
  } else {
    d.to_int()
  }
}

///|
fn ref_ssn_lt(a : UInt32, b : UInt32) -> Bool {
  let a16 = a.to_int64() & 0xFFFFL
  let b16 = b.to_int64() & 0xFFFFL
  if a16 == b16 {
    return false
  }
  let d = (b16 - a16) & 0xFFFFL
  d > 0L && d < 0x8000L
}

///|
test "RFC 1982 TSN properties over deterministic random pairs" {
  let mut seed = 0x13579BDFU
  for round = 0; round < 20000; round = round + 1 {
    seed = serial_next_u32(seed)
    let a = seed
    seed = serial_next_u32(seed)
    let b = seed
    // Independent 64-bit reference model for the primitive operators.
    assert_eq(@packet.tsn_lt(a, b), ref_tsn_lt(a, b))
    assert_eq(@packet.tsn_diff(a, b), ref_tsn_diff(a, b))
    // Derived boolean operators are consistent with strict tsn_lt.
    assert_eq(@packet.tsn_le(a, b), a == b || @packet.tsn_lt(a, b))
    assert_eq(@packet.tsn_gt(a, b), @packet.tsn_lt(b, a))
    assert_eq(@packet.tsn_ge(a, b), a == b || @packet.tsn_lt(b, a))
    // Antisymmetry holds except for the undefined 2^31 separation.
    let delta = b - a
    if a != b && delta != 0x80000000U {
      assert_true(@packet.tsn_lt(a, b) != @packet.tsn_lt(b, a))
    }
    // Sign of the modular difference agrees with the ordering.
    if @packet.tsn_lt(a, b) {
      assert_true(@packet.tsn_diff(b, a) > 0)
      assert_true(@packet.tsn_diff(a, b) < 0)
    }
    if @packet.tsn_gt(a, b) {
      assert_true(@packet.tsn_diff(a, b) > 0)
      assert_true(@packet.tsn_diff(b, a) < 0)
    }
    // Successor ordering holds for every random a.
    assert_true(@packet.tsn_lt(a, a + 1U))
    assert_true(@packet.tsn_gt(a + 1U, a))
  }
}

///|
test "RFC 1982 TSN transitivity inside a half-space window" {
  let mut seed = 0x2468ACE1U
  for round = 0; round < 10000; round = round + 1 {
    seed = serial_next_u32(seed)
    let base = seed
    seed = serial_next_u32(seed)
    let d1 = (seed & 0x3FFFFFFFU) + 1U
    seed = serial_next_u32(seed)
    let d2 = (seed & 0x3FFFFFFFU) + 1U
    let a = base
    let b = base + d1
    let c = base + d1 + d2
    assert_true(@packet.tsn_lt(a, b))
    assert_true(@packet.tsn_lt(b, c))
    assert_true(@packet.tsn_lt(a, c))
    assert_eq(@packet.tsn_diff(c, a), (d1 + d2).reinterpret_as_int())
  }
}

///|
test "RFC 1982 16-bit SSN wraparound and high-bit masking" {
  let points : Array[UInt32] = [
    0U, 1U, 0x7FFEU, 0x7FFFU, 0x8000U, 0x8001U, 0xFFFEU, 0xFFFFU, 0x10000U, 0x1FFFFU,
  ]
  for i = 0; i < points.length(); i = i + 1 {
    let a = points[i]
    assert_false(@packet.ssn_lt(a, a))
    assert_true(@packet.ssn_le(a, a))
    let next = @packet.ssn_inc(a)
    assert_eq(next, (a + 1U) & 0xFFFFU)
    assert_true(@packet.ssn_lt(a, next))
    assert_true(@packet.ssn_le(a, next))
  }
  // High bits are ignored: 0x10000 is SSN 0, 0x1FFFF is SSN 0xFFFF.
  assert_true(@packet.ssn_lt(0x10000U, 0x10001U))
  assert_true(@packet.ssn_lt(0x1FFFFU, 0x10000U))
  assert_false(@packet.ssn_lt(0x10000U, 0x1FFFFU))
  assert_eq(@packet.ssn_inc(0xFFFFU), 0U)
  assert_eq(@packet.ssn_inc(0x1FFFFU), 0U)
  // Exactly 2^15 apart is undefined in both directions.
  assert_false(@packet.ssn_lt(0U, 0x8000U))
  assert_false(@packet.ssn_lt(0x8000U, 0U))
  // 2^15 - 1 apart is defined.
  assert_true(@packet.ssn_lt(0U, 0x7FFFU))
  assert_false(@packet.ssn_lt(0x7FFFU, 0U))
  // Deterministic random SSN pairs.
  let mut seed = 0x0BADCAFEU
  for round = 0; round < 10000; round = round + 1 {
    seed = serial_next_u32(seed)
    let a = seed
    seed = serial_next_u32(seed)
    let b = seed
    let a16 = a & 0xFFFFU
    let b16 = b & 0xFFFFU
    assert_eq(@packet.ssn_lt(a, b), ref_ssn_lt(a, b))
    assert_eq(@packet.ssn_le(a, b), a16 == b16 || @packet.ssn_lt(a, b))
    let delta = (b16 - a16) & 0xFFFFU
    if a16 != b16 && delta != 0x8000U {
      assert_true(@packet.ssn_lt(a, b) != @packet.ssn_lt(b, a))
    }
    assert_true(@packet.ssn_lt(a, @packet.ssn_inc(a)))
  }
}
