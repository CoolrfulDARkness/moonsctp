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
  let s = try! @moonsctp_udp_tunnel_example.parse_server_options([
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

  let c = try! @moonsctp_udp_tunnel_example.parse_client_options([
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

///|
async fn cli_run_dual_pair(
  server_opts : @moonsctp_udp_tunnel_example.ServerOptions,
  client_opts : @moonsctp_udp_tunnel_example.ClientOptions,
  timeout_ms : Int,
) -> (
  @moonsctp_udp_tunnel_example.ClientReport,
  @moonsctp_udp_tunnel_example.ServerReport,
) {
  let server_udp = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let server_addr = server_udp.addr
  let s_opts = {
    ..server_opts,
    listen_addr: server_addr.to_string(),
  }
  let c_opts = {
    ..client_opts,
    connect_addr: server_addr.to_string(),
  }
  let (client_report, server_report) = @async.with_timeout(timeout_ms, () => {
    @async.with_task_group(group => {
      let server_task = group.spawn(() => {
        @moonsctp_udp_tunnel_example.run_server_with_socket(server_udp, s_opts)
      })
      let client_report = @moonsctp_udp_tunnel_example.run_client(c_opts)
      let server_report = server_task.wait()
      (client_report, server_report)
    })
  })
  server_udp.close()
  (client_report, server_report)
}

///|
async test "udp tunnel CLI 4: >4 streams (8 and 16) negotiate and echo every message" {
  for streams in [8U, 16U] {
    let messages = streams.reinterpret_as_int()
    let server_opts : @moonsctp_udp_tunnel_example.ServerOptions = {
      listen_addr: "127.0.0.1:0",
      loss_pct: 0,
      jitter_ms: 0,
      seed: 5U,
      duration_ms: 8000,
      streams,
      verbose: false,
    }
    let client_opts : @moonsctp_udp_tunnel_example.ClientOptions = {
      connect_addr: "127.0.0.1:0",
      messages,
      message_size: 256,
      streams,
      loss_pct: 0,
      jitter_ms: 0,
      seed: 9U,
      timeout_ms: 6000,
      verbose: false,
    }
    let (client_report, server_report) = cli_run_dual_pair(
      server_opts, client_opts, 12000,
    )
    assert_eq(client_report.messages_attempted, messages)
    assert_eq(client_report.messages_sent, messages)
    assert_eq(client_report.send_failed, 0)
    assert_eq(client_report.messages_echoed, messages)
    assert_eq(server_report.messages_received, messages)
    assert_eq(server_report.messages_echoed, messages)
    assert_eq(server_report.echo_failed, 0)
    assert_true(client_report.graceful_shutdown)
    assert_true(server_report.graceful_shutdown)
  }
}

///|
async test "udp tunnel CLI 5: client without server waits until --timeout" {
  let probe = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let closed_addr = probe.addr
  probe.close()
  let opts : @moonsctp_udp_tunnel_example.ClientOptions = {
    connect_addr: closed_addr.to_string(),
    messages: 1,
    message_size: 64,
    streams: 1U,
    loss_pct: 0,
    jitter_ms: 0,
    seed: 1U,
    timeout_ms: 1200,
    verbose: false,
  }
  let t0 = @async.now()
  let report = @async.with_timeout(5000, () => {
    @moonsctp_udp_tunnel_example.run_client(opts)
  })
  let elapsed = @async.now() - t0
  assert_true(elapsed >= 1000L)
  assert_eq(report.messages_sent, 0)
  assert_eq(report.messages_echoed, 0)
  assert_false(report.graceful_shutdown)
  assert_true(report.recv_errors >= 0)
}

///|
async test "udp tunnel CLI 6: stray UDP datagram before handshake does not lock the server" {
  let server_udp = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let server_addr = server_udp.addr
  let server_opts : @moonsctp_udp_tunnel_example.ServerOptions = {
    listen_addr: server_addr.to_string(),
    loss_pct: 0,
    jitter_ms: 0,
    seed: 3U,
    duration_ms: 8000,
    streams: 4U,
    verbose: false,
  }
  let client_opts : @moonsctp_udp_tunnel_example.ClientOptions = {
    connect_addr: server_addr.to_string(),
    messages: 4,
    message_size: 256,
    streams: 4U,
    loss_pct: 0,
    jitter_ms: 0,
    seed: 7U,
    timeout_ms: 6000,
    verbose: false,
  }
  let (client_report, server_report) = @async.with_timeout(12000, () => {
    @async.with_task_group(group => {
      let server_task = group.spawn(() => {
        @moonsctp_udp_tunnel_example.run_server_with_socket(server_udp, server_opts)
      })
      @async.sleep(100)
      let garbage = @socket.UdpClient(server_addr)
      garbage.send(b"stray-garbage-16")
      garbage.close()
      @async.sleep(100)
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
  assert_true(client_report.graceful_shutdown)
  assert_true(server_report.graceful_shutdown)
}

///|
async test "udp tunnel CLI 7: jitter 500ms still drains SHUTDOWN_COMPLETE gracefully" {
  let server_opts : @moonsctp_udp_tunnel_example.ServerOptions = {
    listen_addr: "127.0.0.1:0",
    loss_pct: 0,
    jitter_ms: 500,
    seed: 13U,
    duration_ms: 10000,
    streams: 4U,
    verbose: false,
  }
  let client_opts : @moonsctp_udp_tunnel_example.ClientOptions = {
    connect_addr: "127.0.0.1:0",
    messages: 4,
    message_size: 256,
    streams: 4U,
    loss_pct: 0,
    jitter_ms: 500,
    seed: 17U,
    timeout_ms: 8000,
    verbose: false,
  }
  let (client_report, server_report) = cli_run_dual_pair(
    server_opts, client_opts, 15000,
  )
  assert_eq(client_report.messages_sent, 4)
  assert_eq(client_report.messages_echoed, 4)
  assert_true(client_report.graceful_shutdown)
  assert_true(server_report.graceful_shutdown)
}

///|
async test "udp tunnel CLI 8: argument validation, overflow clamping and exit codes" {
  // Overflow-safe duration/timeout clamping (Int64 multiply, Int32 clamp).
  let s = try! @moonsctp_udp_tunnel_example.parse_server_options([
    "--duration", "3000000",
  ])
  assert_eq(s.duration_ms, 2147483647)
  let c = try! @moonsctp_udp_tunnel_example.parse_client_options([
    "--timeout", "3000000",
  ])
  assert_eq(c.timeout_ms, 2147483647)

  // Out-of-range and malformed values raise CliError.
  let bad_server_args : Array[Array[String]] = [
    ["--loss", "101"],
    ["--loss", "-1"],
    ["--jitter", "-3"],
    ["--jitter", "2147483647"],
    ["--streams", "0"],
    ["--streams", "70000"],
    ["--duration", "-1"],
    ["--unknown"],
    ["--loss"],
    ["--loss", "--jitter", "5"],
  ]
  for i = 0; i < bad_server_args.length(); i = i + 1 {
    let mut rejected = false
    try {
      let _ = @moonsctp_udp_tunnel_example.parse_server_options(
        bad_server_args[i],
      )
    } catch {
      @moonsctp_udp_tunnel_example.InvalidArgument(_) => rejected = true
    }
    assert_true(rejected)
  }
  let bad_client_args : Array[Array[String]] = [
    ["--messages", "2147483647"],
    ["--messages", "0"],
    ["--size", "7"],
    ["--size", "65001"],
    ["--timeout", "0"],
    ["--timeout", "-5"],
    ["--streams", "0"],
    ["--bogus"],
    ["--connect"],
  ]
  for i = 0; i < bad_client_args.length(); i = i + 1 {
    let mut rejected = false
    try {
      let _ = @moonsctp_udp_tunnel_example.parse_client_options(
        bad_client_args[i],
      )
    } catch {
      @moonsctp_udp_tunnel_example.InvalidArgument(_) => rejected = true
    }
    assert_true(rejected)
  }

  // Exit codes: unknown subcommand / invalid address -> 2; bind conflict -> 1.
  assert_eq(@moonsctp_udp_tunnel_example.run_cli(["bogus"]), 2)
  assert_eq(
    @moonsctp_udp_tunnel_example.run_cli([
      "server", "--listen", "not-an-addr",
    ]),
    2,
  )
  assert_eq(
    @moonsctp_udp_tunnel_example.run_cli([
      "client", "--connect", "not-an-addr",
    ]),
    2,
  )
  let occupied = @socket.UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let occupied_addr = occupied.addr.to_string()
  let bind_code = @moonsctp_udp_tunnel_example.run_cli([
    "server", "--listen", occupied_addr,
  ])
  occupied.close()
  assert_eq(bind_code, 1)
}
