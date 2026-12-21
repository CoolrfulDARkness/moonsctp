///|
fn extract_json_int(json : String, key : String) -> Int32 {
  let needle = "\"" + key + "\":"
  let n = json.length()
  let m = needle.length()
  for i = 0; i + m <= n; i = i + 1 {
    let mut matched = true
    for j = 0; j < m; j = j + 1 {
      if json[i + j] != needle[j] {
        matched = false
        break
      }
    }
    if matched {
      let mut val = 0
      let mut k = i + m
      while k < n {
        let ch = json[k].to_int()
        if ch >= 48 && ch <= 57 {
          val = val * 10 + (ch - 48)
          k = k + 1
        } else {
          break
        }
      }
      return val
    }
  }
  -1
}

///|
fn extract_json_hex_packets(json : String) -> Array[String] {
  let out : Array[String] = []
  let needle = "\"pkts\":["
  let n = json.length()
  let m = needle.length()
  let mut start = -1
  for i = 0; i + m <= n; i = i + 1 {
    let mut matched = true
    for j = 0; j < m; j = j + 1 {
      if json[i + j] != needle[j] {
        matched = false
        break
      }
    }
    if matched {
      start = i + m
      break
    }
  }
  if start < 0 {
    return out
  }
  let mut k = start
  while k < n && json[k] != ']' {
    if json[k] == '"' {
      k = k + 1
      let buf = StringBuilder()
      while k < n && json[k] != '"' {
        buf.write_char(json[k].to_int().unsafe_to_char())
        k = k + 1
      }
      out.push(buf.to_string())
      k = k + 1
    } else {
      k = k + 1
    }
  }
  out
}

///|
test "pion_bridge: client/server 4-way handshake and DCEP OPEN/ACK/DATA roundtrip" {
  assert_true(@pion_bridge.peer_create("invalid").contains("\"ok\":false"))
  assert_true(@pion_bridge.peer_on_packet(-1, "", 0).contains("\"ok\":false"))

  let c_init = @pion_bridge.peer_create("client")
  let s_init = @pion_bridge.peer_create("server")
  assert_true(c_init.contains("\"ok\":true"))
  assert_true(c_init.contains("\"state\":\"CookieWait\""))
  assert_true(s_init.contains("\"ok\":true"))
  assert_true(s_init.contains("\"state\":\"Closed\""))
  let ch = extract_json_int(c_init, "peer_id")
  let sh = extract_json_int(s_init, "peer_id")

  // Pump full 4-way SCTP handshake (INIT -> INIT_ACK -> COOKIE_ECHO -> COOKIE_ACK)
  let mut c2s = extract_json_hex_packets(c_init)
  let mut s2c : Array[String] = []
  let mut t = 10
  for _round = 0; _round < 4; _round = _round + 1 {
    for i = 0; i < c2s.length(); i = i + 1 {
      let r = @pion_bridge.peer_on_packet(sh, c2s[i], t)
      assert_true(r.contains("\"ok\":true"))
      let out = extract_json_hex_packets(r)
      for j = 0; j < out.length(); j = j + 1 {
        s2c.push(out[j])
      }
      t = t + 1
    }
    c2s = []
    for i = 0; i < s2c.length(); i = i + 1 {
      let r = @pion_bridge.peer_on_packet(ch, s2c[i], t)
      assert_true(r.contains("\"ok\":true"))
      let out = extract_json_hex_packets(r)
      for j = 0; j < out.length(); j = j + 1 {
        c2s.push(out[j])
      }
      t = t + 1
    }
    s2c = []
  }

  // Open DCEP channel on client ("63686174" = "chat", "7631" = "v1")
  let open_res = @pion_bridge.peer_open_channel(
    ch, 0, 256, 0, "63686174", "7631", t,
  )
  assert_true(open_res.contains("\"ok\":true"))
  assert_true(open_res.contains("\"stream_id\":0"))
  let open_pkts = extract_json_hex_packets(open_res)
  assert_true(open_pkts.length() >= 1)
  let srv_open = @pion_bridge.peer_on_packet(sh, open_pkts[0], t + 1)
  assert_true(srv_open.contains("\"ok\":true"))
  assert_true(srv_open.contains("channel_opened"))
  let ack_pkts = extract_json_hex_packets(srv_open)
  let mut saw_ack = false
  for i = 0; i < ack_pkts.length(); i = i + 1 {
    let r = @pion_bridge.peer_on_packet(ch, ack_pkts[i], t + 2 + i)
    assert_true(r.contains("\"ok\":true"))
    if r.contains("channel_acked") {
      saw_ack = true
    }
  }
  assert_true(saw_ack)

  // Bidirectional DCEP string ("68656c6c6f" = "hello") & binary ("deadbeef") DATA exchange
  let c_send = @pion_bridge.peer_send_string(ch, 0, "68656c6c6f", t + 10)
  assert_true(c_send.contains("\"ok\":true"))
  let c_data_pkts = extract_json_hex_packets(c_send)
  let s_got = @pion_bridge.peer_on_packet(sh, c_data_pkts[0], t + 11)
  assert_true(s_got.contains("\"ok\":true"))
  assert_true(s_got.contains("68656c6c6f"))
  let s_bin = @pion_bridge.peer_send_binary(sh, 0, "deadbeef", t + 12)
  assert_true(s_bin.contains("\"ok\":true"))
  let s_bin_pkts = extract_json_hex_packets(s_bin)
  let c_got = @pion_bridge.peer_on_packet(ch, s_bin_pkts[0], t + 13)
  assert_true(c_got.contains("\"ok\":true"))
  assert_true(c_got.contains("deadbeef"))
}
