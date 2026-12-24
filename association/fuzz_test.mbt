///|
/// Deterministic xorshift32 PRNG for reproducible association fuzzing.
fn assoc_fuzz_next(state : UInt32) -> UInt32 {
  let mut x = state
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
fn assoc_fuzz_mutate(raw : Bytes, seed : UInt32, mutations : Int32) -> Bytes {
  let arr = raw.to_fixedarray()
  let mut s = seed
  for _m = 0; _m < mutations; _m = _m + 1 {
    s = assoc_fuzz_next(s)
    if arr.length() == 0 {
      break
    }
    let idx = (s % arr.length().reinterpret_as_uint()).reinterpret_as_int()
    s = assoc_fuzz_next(s)
    arr[idx] = (s & 0xFFU).to_byte()
  }
  Bytes::from_array(arr)
}

///|
/// Recomputes the little-endian CRC-32C at bytes 8..12 so mutated packets
/// reach the association state machine instead of failing the checksum gate.
fn assoc_fuzz_fix_crc(raw : Bytes) -> Bytes {
  if raw.length() < 12 {
    return raw
  }
  let arr = raw.to_fixedarray()
  let crc = @crc32c.sctp_packet_checksum(raw[:])
  arr[8] = (crc & 0xFFU).to_byte()
  arr[9] = ((crc >> 8) & 0xFFU).to_byte()
  arr[10] = ((crc >> 16) & 0xFFU).to_byte()
  arr[11] = ((crc >> 24) & 0xFFU).to_byte()
  Bytes::from_array(arr)
}

///|
fn assoc_fuzz_configs() -> (@association.Config, @association.Config) {
  let secret = b"assoc-fuzz-cookie-secret-32-by!"
  let c_cfg = @association.Config::default_client(
    5000U,
    5001U,
    0x11223344U,
    1000U,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  ).with_rto(rto_initial_ms=100UL, rto_min_ms=100UL, rto_max_ms=2000UL)
  let s_cfg = @association.Config::default_server(
    5001U,
    5000U,
    0x55667788U,
    2000U,
    secret,
    num_outbound_streams=4U,
    num_inbound_streams=4U,
  ).with_rto(rto_initial_ms=100UL, rto_min_ms=100UL, rto_max_ms=2000UL)
  (c_cfg, s_cfg)
}

///|
fn assoc_fuzz_pair() -> (@association.Association, @association.Association) raise @association.AssocError {
  let (c_cfg, s_cfg) = assoc_fuzz_configs()
  let cli = @association.Association::new_client(c_cfg)
  let srv = @association.Association::new_server(s_cfg)
  let init = cli.connect(1000UL)
  let init_ack = @association.Association::process_stateless_init(
    s_cfg,
    init[0][:],
    1005UL,
  )
  ignore(cli.handle_packet(init_ack[:], 1010UL))
  let ce = cli.poll_outbound()
  ignore(srv.handle_packet(ce[0][:], 1015UL))
  let ca = srv.poll_outbound()
  ignore(cli.handle_packet(ca[0][:], 1020UL))
  (cli, srv)
}

///|
test "association fuzz: deterministic mutation of handshake and data packets never panics" {
  let (c_cfg, s_cfg) = assoc_fuzz_configs()
  // Build a corpus of valid wire packets from a live handshake + data exchange.
  let fresh_cli = @association.Association::new_client(c_cfg)
  let init_wire = fresh_cli.connect(1000UL)[0]
  let init_ack_wire = @association.Association::process_stateless_init(
    s_cfg,
    init_wire[:],
    1005UL,
  )
  ignore(fresh_cli.handle_packet(init_ack_wire[:], 1010UL))
  let ce_wire = fresh_cli.poll_outbound()[0]
  let fresh_srv = @association.Association::new_server(s_cfg)
  ignore(fresh_srv.handle_packet(ce_wire[:], 1015UL))
  let ca_wire = fresh_srv.poll_outbound()[0]
  let (cli, srv) = assoc_fuzz_pair()
  cli.send(b"fuzz-data-payload", @association.SendOptions::reliable(0U), 2000UL)
  let data_wire = cli.poll_outbound()[0]
  ignore(srv.handle_packet(data_wire[:], 2005UL))
  let sack_wire = srv.poll_outbound()[0]
  cli.send_heartbeat(b"fuzz-hb", 2100UL)
  let hb_wire = cli.poll_outbound()[0]
  let corpus : Array[Bytes] = [
    init_wire, init_ack_wire, ce_wire, ca_wire, data_wire, sack_wire, hb_wire,
  ]
  let mut seed = 0xA55C10F7U
  // 1. Mutated packets against a fresh Closed server (INIT/COOKIE_ECHO paths).
  for round = 0; round < 2500; round = round + 1 {
    seed = assoc_fuzz_next(seed)
    let base = corpus[(seed % corpus.length().reinterpret_as_uint()).reinterpret_as_int()]
    seed = assoc_fuzz_next(seed)
    let mutations = (seed % 8U).reinterpret_as_int() + 1
    seed = assoc_fuzz_next(seed)
    let mutated = assoc_fuzz_fix_crc(assoc_fuzz_mutate(base, seed, mutations))
    let candidate = @association.Association::new_server(s_cfg)
    let _ = candidate.handle_packet(mutated[:], 3000UL) catch { _ => [] }
    ignore(candidate.tick(3100UL))
  }
  // 2. Mutated packets against an established server; recreate the pair if
  //    the mutation legitimately aborts/closes the association.
  let mut live_srv = srv
  for round = 0; round < 2500; round = round + 1 {
    if live_srv.state() == @association.AssocState::Closed {
      let (_c, s) = assoc_fuzz_pair() catch { _ => (cli, srv) }
      live_srv = s
    }
    seed = assoc_fuzz_next(seed)
    let base = corpus[(seed % corpus.length().reinterpret_as_uint()).reinterpret_as_int()]
    seed = assoc_fuzz_next(seed)
    let mutations = (seed % 8U).reinterpret_as_int() + 1
    seed = assoc_fuzz_next(seed)
    let mutated = assoc_fuzz_fix_crc(assoc_fuzz_mutate(base, seed, mutations))
    let _ = live_srv.handle_packet(mutated[:], 4000UL + round.to_uint64()) catch {
      _ => []
    }
    ignore(live_srv.tick(4100UL + round.to_uint64()))
  }
  // 3. Random bytes with a valid CRC header (12-byte header + random chunks).
  for round = 0; round < 2000; round = round + 1 {
    seed = assoc_fuzz_next(seed)
    let len = (seed % 128U).reinterpret_as_int() + 12
    seed = assoc_fuzz_next(seed)
    let raw = Bytes::makei(len, i => {
      let s = assoc_fuzz_next(seed + i.reinterpret_as_uint())
      (s & 0xFFU).to_byte()
    })
    let wire = assoc_fuzz_fix_crc(raw)
    let candidate = @association.Association::new_server(s_cfg)
    let _ = candidate.handle_packet(wire[:], 5000UL) catch { _ => [] }
  }
}
