///|
fn bench_payload(len : Int32) -> Bytes {
  Bytes::makei(len, i => ((i * 131 + 17) & 0xFF).to_byte())
}

///|
test "CRC-32C 16KB scalar 4-slice reference" (b : @bench.T) {
  let data = bench_payload(16384)
  b.bench(fn() { b.keep(crc32c_scalar(data)) })
}

///|
test "CRC-32C 16KB slicing-by-16" (b : @bench.T) {
  let data = bench_payload(16384)
  b.bench(fn() { b.keep(crc32c(data)) })
}

///|
test "CRC-32C 16KB slicing-by-8" (b : @bench.T) {
  let data = bench_payload(16384)
  b.bench(fn() { b.keep(crc32c_slice8(data)) })
}

///|
test "CRC-32C 1KB scalar 4-slice reference" (b : @bench.T) {
  let data = bench_payload(1024)
  b.bench(fn() { b.keep(crc32c_scalar(data)) })
}

///|
test "CRC-32C 1KB slicing-by-16" (b : @bench.T) {
  let data = bench_payload(1024)
  b.bench(fn() { b.keep(crc32c(data)) })
}

///|
test "CRC-32C 64KB scalar 4-slice reference" (b : @bench.T) {
  let data = bench_payload(65536)
  b.bench(fn() { b.keep(crc32c_scalar(data)) })
}

///|
test "CRC-32C 64KB slicing-by-16" (b : @bench.T) {
  let data = bench_payload(65536)
  b.bench(fn() { b.keep(crc32c(data)) })
}
