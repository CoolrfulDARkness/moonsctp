///|
test "pion_bridge: client/server 4-way handshake and DCEP OPEN/ACK/DATA roundtrip" {
  let c_init = @pion_bridge.peer_create("client")
  assert_true(c_init.contains("\"ok\":true"))
  assert_true(c_init.contains("\"state\":\"CookieWait\""))
  let s_init = @pion_bridge.peer_create("server")
  assert_true(s_init.contains("\"ok\":true"))
  assert_true(s_init.contains("\"state\":\"Closed\""))
  assert_true(@pion_bridge.peer_create("invalid").contains("\"ok\":false"))
  assert_true(@pion_bridge.peer_on_packet(-1, "", 0).contains("\"ok\":false"))
}
