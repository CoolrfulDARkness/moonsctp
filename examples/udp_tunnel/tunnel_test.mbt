///|
async test "udp tunnel 1: full RFC 6951 lifecycle over real 127.0.0.1 UDP" {
  let report = @moonsctp_udp_tunnel_example.run_full_rfc6951_udp_tunnel()
  assert_true(report.server_addr is [.. "127.0.0.1:", ..])
  assert_true(report.client_addr is [.. "127.0.0.1:", ..])
  assert_eq(report.stateless_init_acks, 1)
  assert_true(report.udp_datagrams_c2s >= 10)
  assert_true(report.udp_datagrams_s2c >= 10)
  assert_eq(report.simulated_drops, 2)
  assert_eq(report.stream1_delivered_before_s0_rtx, 2)
  assert_eq(report.stream2_unordered_delivered_before_s0_rtx, 2)
  assert_true(report.fast_retransmissions >= 1)
  assert_true(report.forward_tsn_sent >= 1)
  assert_true(report.prsctp_skipped_absent)
  assert_true(report.prsctp_followup_unblocked)
  assert_eq(report.server_delivered.length(), 6)
  assert_eq(report.client_delivered.length(), 1)
  assert_eq(report.client_delivered[0].stream_id, 1U)
  assert_eq(report.client_delivered[0].payload, b"server-udp-reply-stream1")
  assert_true(report.heartbeat_acked)
  assert_eq(report.heartbeat_payload, b"rfc6951-udp-keepalive-probe")
  assert_true(report.client_closed_gracefully)
  assert_true(report.server_closed_gracefully)
}

///|
async test "udp tunnel 2: stateless anti-SYN-flood and tampered cookie rejected over UDP" {
  let report = @moonsctp_udp_tunnel_example.run_stateless_cookie_security_udp_drill()
  assert_eq(report.stateless_init_acks, 1)
  assert_true(report.tampered_cookie_rejected)
  assert_eq(report.assoc_allocated_before_valid_cookie, false)
  assert_true(report.valid_handshake_established)
}

///|
async test "udp tunnel 3: PR-SCTP TimedMs TTL abandonment emits FORWARD_TSN over UDP" {
  let report = @moonsctp_udp_tunnel_example.run_timed_prsctp_udp_drill()
  assert_true(report.forward_tsn_sent >= 1)
  assert_true(report.expired_msg_absent)
  assert_true(report.followup_delivered)
  assert_true(report.udp_datagrams_c2s >= 4)
  assert_true(report.udp_datagrams_s2c >= 4)
}

///|
async test "udp tunnel 4: multi-fragment 4KB bidirectional exchange over real UDP" {
  let report = @moonsctp_udp_tunnel_example.run_fragmented_bidirectional_udp_drill()
  assert_eq(report.server_received_len, 4096)
  assert_eq(report.client_received_len, 3840)
  assert_true(report.server_payload_match)
  assert_true(report.client_payload_match)
  assert_true(report.udp_datagrams_c2s >= 7)
  assert_true(report.udp_datagrams_s2c >= 7)
}

///|
test "udp tunnel CLI 1: server/client option parsing" {
  let s = @moonsctp_udp_tunnel_example.parse_server_options([
    "--listen", "0.0.0.0:9999", "--loss", "12", "--jitter=7", "--seed", "42", "--duration",
    "3", "--streams", "16", "--verbose",
  ])
  assert_eq(s.listen_addr, "0.0.0.0:9999")
  assert_eq(s.loss_pct, 12)
  assert_eq(s.jitter_ms, 7)
  assert_eq(s.seed, 42U)
  assert_eq(s.duration_ms, 3000)
  assert_eq(s.streams, 16U)
  assert_true(s.verbose)

  let c = @moonsctp_udp_tunnel_example.parse_client_options([
    "--connect", "127.0.0.1:9999", "--messages", "5", "--size", "2048", "--streams",
    "8", "--loss", "3", "--jitter", "2", "--seed", "9", "--timeout", "4",
  ])
  assert_eq(c.connect_addr, "127.0.0.1:9999")
  assert_eq(c.messages, 5)
  assert_eq(c.message_size, 2048)
  assert_eq(c.streams, 8U)
  assert_eq(c.loss_pct, 3)
  assert_eq(c.jitter_ms, 2)
  assert_eq(c.seed, 9U)
  assert_eq(c.timeout_ms, 4000)
}

///|
async test "udp tunnel CLI 2: dual-process server/client over real UDP with jitter" {
  let server_udp = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let server_addr = server_udp.addr
  let server_opts : @moonsctp_udp_tunnel_example.ServerOptions = {
    listen_addr: server_addr.to_string(),
    loss_pct: 0,
    jitter_ms: 5,
    seed: 7U,
    duration_ms: 5000,
    streams: 4U,
    verbose: false,
  }
  let client_opts : @moonsctp_udp_tunnel_example.ClientOptions = {
    connect_addr: server_addr.to_string(),
    messages: 6,
    message_size: 512,
    streams: 2U,
    loss_pct: 0,
    jitter_ms: 5,
    seed: 11U,
    timeout_ms: 5000,
    verbose: false,
  }
  let (client_report, server_report) = @async.with_timeout(12000, () => {
    @async.with_task_group(group => {
      let server_task = group.spawn(() => {
        @moonsctp_udp_tunnel_example.run_server_with_socket(
          server_udp, server_opts,
        )
      })
      let client_report = @moonsctp_udp_tunnel_example.run_client(client_opts)
      let server_report = server_task.wait()
      (client_report, server_report)
    })
  })
  server_udp.close()
  assert_eq(client_report.messages_sent, 6)
  assert_eq(client_report.messages_echoed, 6)
  assert_true(client_report.bytes_received >= 6 * 512)
  assert_true(client_report.datagrams_sent >= 6)
  assert_true(client_report.datagrams_recv >= 6)
  assert_true(client_report.graceful_shutdown)
  assert_eq(server_report.messages_received, 6)
  assert_eq(server_report.messages_echoed, 6)
  assert_true(server_report.stateless_init_acks >= 1)
  assert_true(server_report.graceful_shutdown)
  assert_true(server_report.datagrams_recv >= 6)
  assert_true(server_report.datagrams_sent >= 6)
  assert_true(client_report.delayed + server_report.delayed > 0)
}

///|
async test "udp tunnel CLI 3: loss injection recovers via SCTP retransmission" {
  let server_udp = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let server_addr = server_udp.addr
  let server_opts : @moonsctp_udp_tunnel_example.ServerOptions = {
    listen_addr: server_addr.to_string(),
    loss_pct: 15,
    jitter_ms: 0,
    seed: 21U,
    duration_ms: 8000,
    streams: 4U,
    verbose: false,
  }
  let client_opts : @moonsctp_udp_tunnel_example.ClientOptions = {
    connect_addr: server_addr.to_string(),
    messages: 4,
    message_size: 256,
    streams: 2U,
    loss_pct: 15,
    jitter_ms: 0,
    seed: 33U,
    timeout_ms: 8000,
    verbose: false,
  }
  let (client_report, server_report) = @async.with_timeout(15000, () => {
    @async.with_task_group(group => {
      let server_task = group.spawn(() => {
        @moonsctp_udp_tunnel_example.run_server_with_socket(
          server_udp, server_opts,
        )
      })
      let client_report = @moonsctp_udp_tunnel_example.run_client(client_opts)
      let server_report = server_task.wait()
      (client_report, server_report)
    })
  })
  server_udp.close()
  assert_eq(client_report.messages_sent, 4)
  assert_eq(client_report.messages_echoed, 4)
  assert_eq(server_report.messages_received, 4)
  assert_eq(server_report.messages_echoed, 4)
  assert_true(client_report.dropped + server_report.dropped > 0)
}
