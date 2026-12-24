///|
/// Stateful Sans-I/O wire bridge exposing `moonsctp` (`@association` + `@dcep`)
/// as a JSON-over-JS-ESM peer for live bidirectional interop against Go
/// `github.com/pion/sctp`.

///|
priv struct PeerSlot {
  assoc : @assoc.Association
  mgr : @dcep.DataChannelManager
}

///|
let peers : Array[PeerSlot] = []

///|
fn write_json_str(buf : StringBuilder, s : String) -> Unit {
  buf.write_char('"')
  for i = 0; i < s.length(); i = i + 1 {
    let c = s[i].to_int()
    if c == 0x22 {
      buf.write_string("\\\"")
    } else if c == 0x5C {
      buf.write_string("\\\\")
    } else if c == 0x0A {
      buf.write_string("\\n")
    } else if c == 0x0D {
      buf.write_string("\\r")
    } else if c == 0x09 {
      buf.write_string("\\t")
    } else if c < 0x20 {
      buf.write_string("\\u00")
      let hex = "0123456789abcdef"
      buf.write_char(hex[(c >> 4) & 0xF].to_int().unsafe_to_char())
      buf.write_char(hex[c & 0xF].to_int().unsafe_to_char())
    } else {
      buf.write_char(c.unsafe_to_char())
    }
  }
  buf.write_char('"')
}

///|
fn bytes_to_hex(b : Bytes) -> String {
  let hex = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    let v = b[i].to_int()
    buf.write_char(hex[(v >> 4) & 0xF].to_int().unsafe_to_char())
    buf.write_char(hex[v & 0xF].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn hex_nibble(c : Int32) -> Int32 {
  if c >= 48 && c <= 57 {
    c - 48
  } else if c >= 97 && c <= 102 {
    c - 87
  } else if c >= 65 && c <= 70 {
    c - 55
  } else {
    -1
  }
}

///|
fn hex_to_bytes(s : String) -> Bytes? {
  let n = s.length()
  if n % 2 != 0 {
    return None
  }
  let out = FixedArray::make(n / 2, b'\x00')
  for i = 0; i < n / 2; i = i + 1 {
    let hi = hex_nibble(s[i * 2].to_int())
    let lo = hex_nibble(s[i * 2 + 1].to_int())
    if hi < 0 || lo < 0 {
      return None
    }
    out[i] = ((hi << 4) | lo).to_byte()
  }
  Some(Bytes::from_array(out))
}

///|
fn state_name(s : @assoc.AssocState) -> String {
  match s {
    @assoc.Closed => "Closed"
    @assoc.CookieWait => "CookieWait"
    @assoc.CookieEchoed => "CookieEchoed"
    @assoc.Established => "Established"
    @assoc.ShutdownPending => "ShutdownPending"
    @assoc.ShutdownSent => "ShutdownSent"
    @assoc.ShutdownReceived => "ShutdownReceived"
    @assoc.ShutdownAckSent => "ShutdownAckSent"
  }
}

///|
fn assoc_err_msg(err : @assoc.AssocError) -> String {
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
fn dcep_err_msg(err : @dcep.DcepError) -> String {
  match err {
    @dcep.TooShort(n) => "TooShort: " + n.to_string()
    @dcep.TrailingBytes(n) => "TrailingBytes: " + n.to_string()
    @dcep.UnknownMessageType(t) =>
      "UnknownMessageType: " + t.to_int().to_string()
    @dcep.UnknownChannelType(t) =>
      "UnknownChannelType: " + t.to_int().to_string()
    @dcep.InvalidUtf8(m) => "InvalidUtf8: " + m
    @dcep.InvalidField(m) => "InvalidField: " + m
    @dcep.StreamExhausted => "StreamExhausted"
    @dcep.StreamCollision(s) => "StreamCollision: " + s.to_string()
    @dcep.UnknownChannel(s) => "UnknownChannel: " + s.to_string()
    @dcep.InvalidChannelState(s, m) =>
      "InvalidChannelState(" + s.to_string() + "): " + m
    @dcep.UnexpectedPpid(p) => "UnexpectedPpid: " + p.to_string()
    @dcep.AssocFailed(m) => "AssocFailed: " + m
  }
}

///|
fn json_err(msg : String) -> String {
  let buf = StringBuilder()
  buf.write_string("{\"ok\":false,\"error\":")
  write_json_str(buf, msg)
  buf.write_char('}')
  buf.to_string()
}

///|
fn write_pkts_json(buf : StringBuilder, pkts : Array[Bytes]) -> Unit {
  buf.write_char('[')
  for i = 0; i < pkts.length(); i = i + 1 {
    if i > 0 {
      buf.write_char(',')
    }
    write_json_str(buf, bytes_to_hex(pkts[i]))
  }
  buf.write_char(']')
}

///|
fn format_events_json(buf : StringBuilder, ev_jsons : Array[String]) -> Unit {
  buf.write_char('[')
  for i = 0; i < ev_jsons.length(); i = i + 1 {
    if i > 0 {
      buf.write_char(',')
    }
    buf.write_string(ev_jsons[i])
  }
  buf.write_char(']')
}

///|
fn format_step_ok(
  state : @assoc.AssocState,
  pkts : Array[Bytes],
  ev_jsons : Array[String],
  extra_kv : String,
) -> String {
  let buf = StringBuilder()
  buf.write_string("{\"ok\":true,\"state\":")
  write_json_str(buf, state_name(state))
  if extra_kv.length() > 0 {
    buf.write_char(',')
    buf.write_string(extra_kv)
  }
  buf.write_string(",\"pkts\":")
  write_pkts_json(buf, pkts)
  buf.write_string(",\"events\":")
  format_events_json(buf, ev_jsons)
  buf.write_char('}')
  buf.to_string()
}

///|
fn to_u64_ms(now_ms : Int32) -> UInt64 {
  if now_ms <= 0 {
    0UL
  } else {
    now_ms.to_uint64()
  }
}

///|
/// Creates a new peer (`"client"` or `"server"`) on WebRTC SCTP ports 5000<->5000
/// (matching `github.com/pion/sctp`'s `defaultSCTPSrcDstPort = 5000`).
/// A `"client"` immediately initiates `connect(0)` and returns the `INIT` packet.
#export_name("peer_create")
pub fn peer_create(role : String) -> String {
  if role == "client" {
    let cfg = @assoc.Config::default_client(
      5000U,
      5000U,
      0x11223344U,
      1000U,
      num_outbound_streams=16U,
      num_inbound_streams=16U,
    )
    let assoc = @assoc.Association::new_client(cfg) catch {
      err => return json_err(assoc_err_msg(err))
    }
    let pkts = assoc.connect(0UL) catch {
      err => return json_err(assoc_err_msg(err))
    }
    let mgr = @dcep.DataChannelManager::new(@dcep.Client, max_streams=16U)
    let id = peers.length()
    peers.push({ assoc, mgr, })
    format_step_ok(assoc.state(), pkts, [], "\"peer_id\":" + id.to_string())
  } else if role == "server" {
    let cfg = @assoc.Config::default_server(
      5000U,
      5000U,
      0x55667788U,
      2000U,
      b"moonsctp-pion-interop-secret-32b!",
      num_outbound_streams=16U,
      num_inbound_streams=16U,
    )
    let assoc = @assoc.Association::new_server(cfg) catch {
      err => return json_err(assoc_err_msg(err))
    }
    let mgr = @dcep.DataChannelManager::new(@dcep.Server, max_streams=16U)
    let id = peers.length()
    peers.push({ assoc, mgr, })
    format_step_ok(assoc.state(), [], [], "\"peer_id\":" + id.to_string())
  } else {
    json_err("role must be 'client' or 'server'")
  }
}

///|
fn encode_dcep_event_json(ev : @dcep.DataChannelEvent) -> String {
  let buf = StringBuilder()
  match ev {
    @dcep.ChannelOpened(sid, spec) => {
      buf.write_string("{\"kind\":\"channel_opened\",\"stream_id\":")
      buf.write_string(sid.to_string())
      buf.write_string(",\"channel_type\":")
      buf.write_string(
        @dcep.channel_type_to_byte(spec.channel_type).to_int().to_string(),
      )
      buf.write_string(",\"priority\":")
      buf.write_string(spec.priority.to_string())
      buf.write_string(",\"reliability_param\":")
      buf.write_string(spec.reliability_param.to_string())
      buf.write_string(",\"label_hex\":")
      write_json_str(buf, bytes_to_hex(spec.label))
      buf.write_string(",\"protocol_hex\":")
      write_json_str(buf, bytes_to_hex(spec.protocol))
      buf.write_char('}')
    }
    @dcep.ChannelAcked(sid) => {
      buf.write_string("{\"kind\":\"channel_acked\",\"stream_id\":")
      buf.write_string(sid.to_string())
      buf.write_char('}')
    }
    @dcep.TextMessage(sid, payload) => {
      buf.write_string("{\"kind\":\"text\",\"stream_id\":")
      buf.write_string(sid.to_string())
      buf.write_string(",\"payload_hex\":")
      write_json_str(buf, bytes_to_hex(payload))
      buf.write_char('}')
    }
    @dcep.BinaryMessage(sid, payload) => {
      buf.write_string("{\"kind\":\"binary\",\"stream_id\":")
      buf.write_string(sid.to_string())
      buf.write_string(",\"payload_hex\":")
      write_json_str(buf, bytes_to_hex(payload))
      buf.write_char('}')
    }
  }
  buf.to_string()
}

///|
/// Feeds one incoming wire SCTP packet (hex-encoded) into `peer_id`, routes any
/// delivered messages through `@dcep.DataChannelManager`, and returns outbound
/// wire packets and structured events as JSON.
#export_name("peer_on_packet")
pub fn peer_on_packet(
  peer_id : Int32,
  hex_pkt : String,
  now_ms : Int32,
) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  let raw = match hex_to_bytes(hex_pkt) {
    Some(b) => b
    None => return json_err("invalid hex packet")
  }
  let slot = peers[peer_id]
  let t = to_u64_ms(now_ms)
  let assoc_evs = slot.assoc.handle_packet(raw[:], t) catch {
    err => return json_err(assoc_err_msg(err))
  }
  let ev_jsons : Array[String] = []
  for i = 0; i < assoc_evs.length(); i = i + 1 {
    match assoc_evs[i] {
      @assoc.Event::Connected => ev_jsons.push("{\"kind\":\"connected\"}")
      @assoc.Event::Closed => ev_jsons.push("{\"kind\":\"closed\"}")
      @assoc.Event::PeerShutdown =>
        ev_jsons.push("{\"kind\":\"peer_shutdown\"}")
      @assoc.Event::Aborted(r) => {
        let b = StringBuilder()
        b.write_string("{\"kind\":\"aborted\",\"reason\":")
        write_json_str(b, r)
        b.write_char('}')
        ev_jsons.push(b.to_string())
      }
      @assoc.Event::Message(m) => {
        let devs = slot.mgr.handle_message(slot.assoc, m, t) catch {
          err => return json_err(dcep_err_msg(err))
        }
        for k = 0; k < devs.length(); k = k + 1 {
          ev_jsons.push(encode_dcep_event_json(devs[k]))
        }
      }
      _ => ()
    }
  }
  let pkts = slot.assoc.poll_outbound()
  format_step_ok(slot.assoc.state(), pkts, ev_jsons, "")
}

///|
/// Opens an RFC 8832 WebRTC DataChannel from `peer_id` and returns the assigned
/// stream ID plus queued outbound wire packets (`DATA_CHANNEL_OPEN`).
#export_name("peer_open_channel")
pub fn peer_open_channel(
  peer_id : Int32,
  channel_type_byte : Int32,
  priority : Int32,
  rel_param : Int32,
  label_hex : String,
  protocol_hex : String,
  now_ms : Int32,
) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  let label = match hex_to_bytes(label_hex) {
    Some(b) => b
    None => return json_err("invalid label_hex")
  }
  let protocol = match hex_to_bytes(protocol_hex) {
    Some(b) => b
    None => return json_err("invalid protocol_hex")
  }
  let ct = @dcep.channel_type_from_byte(channel_type_byte.to_byte()) catch {
    err => return json_err(dcep_err_msg(err))
  }
  let spec : @dcep.ChannelSpec = {
    channel_type: ct,
    priority: priority.reinterpret_as_uint(),
    reliability_param: rel_param.reinterpret_as_uint(),
    label,
    protocol,
  }
  let slot = peers[peer_id]
  let sid = slot.mgr.open_channel(slot.assoc, spec, to_u64_ms(now_ms)) catch {
    err => return json_err(dcep_err_msg(err))
  }
  let pkts = slot.assoc.poll_outbound()
  format_step_ok(
    slot.assoc.state(),
    pkts,
    [],
    "\"stream_id\":" + sid.to_string(),
  )
}

///|
/// Sends a UTF-8 string message (provided as UTF-8 hex bytes) on `stream_id`.
#export_name("peer_send_string")
pub fn peer_send_string(
  peer_id : Int32,
  stream_id : Int32,
  payload_hex : String,
  now_ms : Int32,
) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  let payload = match hex_to_bytes(payload_hex) {
    Some(b) => b
    None => return json_err("invalid payload_hex")
  }
  let slot = peers[peer_id]
  slot.mgr.send_string(
    slot.assoc,
    stream_id.reinterpret_as_uint(),
    payload,
    to_u64_ms(now_ms),
  ) catch {
    err => return json_err(dcep_err_msg(err))
  }
  let pkts = slot.assoc.poll_outbound()
  format_step_ok(slot.assoc.state(), pkts, [], "")
}

///|
/// Sends a binary message (provided as hex bytes) on `stream_id`.
#export_name("peer_send_binary")
pub fn peer_send_binary(
  peer_id : Int32,
  stream_id : Int32,
  payload_hex : String,
  now_ms : Int32,
) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  let payload = match hex_to_bytes(payload_hex) {
    Some(b) => b
    None => return json_err("invalid payload_hex")
  }
  let slot = peers[peer_id]
  slot.mgr.send_binary(
    slot.assoc,
    stream_id.reinterpret_as_uint(),
    payload,
    to_u64_ms(now_ms),
  ) catch {
    err => return json_err(dcep_err_msg(err))
  }
  let pkts = slot.assoc.poll_outbound()
  format_step_ok(slot.assoc.state(), pkts, [], "")
}

///|
/// Advances protocol timers for `peer_id` at `now_ms`.
#export_name("peer_tick")
pub fn peer_tick(peer_id : Int32, now_ms : Int32) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  let slot = peers[peer_id]
  let _ = slot.assoc.tick(to_u64_ms(now_ms))
  let pkts = slot.assoc.poll_outbound()
  format_step_ok(slot.assoc.state(), pkts, [], "")
}

///|
/// Returns the current association state name for `peer_id`.
#export_name("peer_state")
pub fn peer_state(peer_id : Int32) -> String {
  if peer_id < 0 || peer_id >= peers.length() {
    return json_err("invalid peer_id")
  }
  state_name(peers[peer_id].assoc.state())
}
