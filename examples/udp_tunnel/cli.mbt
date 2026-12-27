///|
/// Dual-process RFC 6951 SCTP-over-UDP CLI (`server` / `client` subcommands)
/// with configurable listen/connect addresses and deterministic loss/jitter
/// impairment injection. Built on the same Sans-I/O association engine as the
/// loopback drills in `tunnel.mbt`.

///|
#derive(Debug, Eq)
pub(all) struct ServerOptions {
  listen_addr : String
  loss_pct : Int32
  jitter_ms : Int32
  seed : UInt32
  duration_ms : Int32
  streams : UInt32
  verbose : Bool
}

///|
#derive(Debug, Eq)
pub(all) struct ClientOptions {
  connect_addr : String
  messages : Int32
  message_size : Int32
  streams : UInt32
  loss_pct : Int32
  jitter_ms : Int32
  seed : UInt32
  timeout_ms : Int32
  verbose : Bool
}

///|
#derive(Debug, Eq)
pub(all) struct ServerReport {
  listen_addr : String
  peer_addr : String
  datagrams_recv : Int32
  datagrams_sent : Int32
  /// UDP datagram bytes received (including SCTP headers/CRC).
  bytes_recv : Int32
  /// UDP datagram bytes sent (including SCTP headers/CRC).
  bytes_sent : Int32
  dropped : Int32
  delayed : Int32
  /// Delayed datagrams still queued when the drain window expired.
  delayed_dropped : Int32
  stateless_init_acks : Int32
  messages_received : Int32
  messages_echoed : Int32
  /// Echo sends that failed inside the association.
  echo_failed : Int32
  bytes_echoed : Int32
  graceful_shutdown : Bool
  elapsed_ms : UInt64
}

///|
#derive(Debug, Eq)
pub(all) struct ClientReport {
  local_addr : String
  server_addr : String
  /// Messages the client attempted to hand to the association.
  messages_attempted : Int32
  /// Messages successfully accepted by `client.send`.
  messages_sent : Int32
  /// Messages rejected by `client.send` (e.g. invalid stream/state).
  send_failed : Int32
  /// Unique payloads echoed back by the server.
  messages_echoed : Int32
  /// Duplicate echo payloads received beyond the first.
  echo_duplicates : Int32
  /// UDP datagram bytes sent (including SCTP headers/CRC).
  bytes_sent : Int32
  /// SCTP user payload bytes received in echoes.
  bytes_received : Int32
  datagrams_sent : Int32
  datagrams_recv : Int32
  dropped : Int32
  delayed : Int32
  /// Delayed datagrams still queued when the drain window expired.
  delayed_dropped : Int32
  /// Recoverable UDP receive errors (e.g. Windows WSAECONNRESET).
  recv_errors : Int32
  min_rtt_ms : UInt64
  avg_rtt_ms : UInt64
  max_rtt_ms : UInt64
  graceful_shutdown : Bool
  elapsed_ms : UInt64
}

///|
fn cli_default_server_options() -> ServerOptions {
  {
    listen_addr: "127.0.0.1:9899",
    loss_pct: 0,
    jitter_ms: 0,
    seed: 1U,
    duration_ms: 0,
    streams: 4U,
    verbose: false,
  }
}

///|
fn cli_default_client_options() -> ClientOptions {
  {
    connect_addr: "127.0.0.1:9899",
    messages: 8,
    message_size: 1024,
    streams: 4U,
    loss_pct: 0,
    jitter_ms: 0,
    seed: 1U,
    timeout_ms: 10000,
    verbose: false,
  }
}

///|
/// CLI argument validation error.
pub suberror CliError {
  InvalidArgument(String)
}

///|
const CLI_MAX_MESSAGES : Int32 = 100000

///|
const CLI_MAX_STREAMS : UInt32 = 65535U

///|
const CLI_MAX_JITTER_MS : Int32 = 60000

///|
const CLI_MAX_SIZE : Int32 = 65000

///|
const CLI_MIN_SIZE : Int32 = 8

///|
fn cli_parse_int_strict(s : String, flag : String) -> Int32 raise CliError {
  @string.parse_int(s[:]) catch {
    _ => raise InvalidArgument("invalid integer for " + flag + ": " + s)
  }
}

///|
fn cli_parse_uint_strict(s : String, flag : String) -> UInt32 raise CliError {
  @string.parse_uint(s[:]) catch {
    _ =>
      raise InvalidArgument("invalid unsigned integer for " + flag + ": " + s)
  }
}

///|
fn cli_parse_seconds_ms(
  s : String,
  flag : String,
  allow_zero : Bool,
) -> Int32 raise CliError {
  let sec = cli_parse_int_strict(s, flag)
  if sec < 0 || (!allow_zero && sec == 0) {
    raise InvalidArgument(
      flag + " must be " + (if allow_zero { ">= 0" } else { ">= 1" }) + ": " + s,
    )
  }
  let ms = sec.to_int64() * 1000L
  let max_ms = 2147483647L
  if ms > max_ms {
    max_ms.to_int()
  } else {
    ms.to_int()
  }
}

///|
fn cli_parse_loss(s : String) -> Int32 raise CliError {
  let n = cli_parse_int_strict(s, "--loss")
  if n < 0 || n > 100 {
    raise InvalidArgument("--loss must be in 0..100: " + s)
  }
  n
}

///|
fn cli_parse_jitter(s : String) -> Int32 raise CliError {
  let n = cli_parse_int_strict(s, "--jitter")
  if n < 0 || n > CLI_MAX_JITTER_MS {
    raise InvalidArgument(
      "--jitter must be in 0.." + CLI_MAX_JITTER_MS.to_string() + ": " + s,
    )
  }
  n
}

///|
fn cli_parse_streams(s : String) -> UInt32 raise CliError {
  let n = cli_parse_uint_strict(s, "--streams")
  if n < 1U || n > CLI_MAX_STREAMS {
    raise InvalidArgument(
      "--streams must be in 1.." + CLI_MAX_STREAMS.to_string() + ": " + s,
    )
  }
  n
}

///|
fn cli_parse_messages(s : String) -> Int32 raise CliError {
  let n = cli_parse_int_strict(s, "--messages")
  if n < 1 || n > CLI_MAX_MESSAGES {
    raise InvalidArgument(
      "--messages must be in 1.." + CLI_MAX_MESSAGES.to_string() + ": " + s,
    )
  }
  n
}

///|
fn cli_parse_size(s : String) -> Int32 raise CliError {
  let n = cli_parse_int_strict(s, "--size")
  if n < CLI_MIN_SIZE || n > CLI_MAX_SIZE {
    raise InvalidArgument(
      "--size must be in " +
      CLI_MIN_SIZE.to_string() +
      ".." +
      CLI_MAX_SIZE.to_string() +
      ": " +
      s,
    )
  }
  n
}

///|
fn cli_split_flag(arg : String) -> (String, String?) {
  match arg.find("=") {
    Some(i) => (arg[:i].to_owned(), Some(arg[i + 1:].to_owned()))
    None => (arg, None)
  }
}

///|
/// Parses `server` subcommand arguments (without the subcommand itself).
pub fn parse_server_options(
  args : Array[String],
) -> ServerOptions raise CliError {
  let mut opts = cli_default_server_options()
  let mut i = 0
  while i < args.length() {
    let (flag, inline_val) = cli_split_flag(args[i])
    let next_val = fn() -> String raise CliError {
      match inline_val {
        Some(v) => v
        None =>
          if i + 1 < args.length() {
            i = i + 1
            args[i]
          } else {
            raise InvalidArgument("missing value for " + flag)
          }
      }
    }
    match flag {
      "--listen" | "-l" => opts = { ..opts, listen_addr: next_val(), }
      "--loss" => opts = { ..opts, loss_pct: cli_parse_loss(next_val()), }
      "--jitter" => opts = { ..opts, jitter_ms: cli_parse_jitter(next_val()), }
      "--seed" =>
        opts = { ..opts, seed: cli_parse_uint_strict(next_val(), "--seed"), }
      "--duration" =>
        opts = {
          ..opts,
          duration_ms: cli_parse_seconds_ms(next_val(), "--duration", true),
        }
      "--streams" => opts = { ..opts, streams: cli_parse_streams(next_val()), }
      "--verbose" | "-v" => opts = { ..opts, verbose: true, }
      _ => raise InvalidArgument("unknown option: " + flag)
    }
    i = i + 1
  }
  opts
}

///|
/// Parses `client` subcommand arguments (without the subcommand itself).
pub fn parse_client_options(
  args : Array[String],
) -> ClientOptions raise CliError {
  let mut opts = cli_default_client_options()
  let mut i = 0
  while i < args.length() {
    let (flag, inline_val) = cli_split_flag(args[i])
    let next_val = fn() -> String raise CliError {
      match inline_val {
        Some(v) => v
        None =>
          if i + 1 < args.length() {
            i = i + 1
            args[i]
          } else {
            raise InvalidArgument("missing value for " + flag)
          }
      }
    }
    match flag {
      "--connect" | "-c" => opts = { ..opts, connect_addr: next_val(), }
      "--messages" | "-n" =>
        opts = { ..opts, messages: cli_parse_messages(next_val()), }
      "--size" | "-s" =>
        opts = { ..opts, message_size: cli_parse_size(next_val()), }
      "--streams" => opts = { ..opts, streams: cli_parse_streams(next_val()), }
      "--loss" => opts = { ..opts, loss_pct: cli_parse_loss(next_val()), }
      "--jitter" => opts = { ..opts, jitter_ms: cli_parse_jitter(next_val()), }
      "--seed" =>
        opts = { ..opts, seed: cli_parse_uint_strict(next_val(), "--seed"), }
      "--timeout" =>
        opts = {
          ..opts,
          timeout_ms: cli_parse_seconds_ms(next_val(), "--timeout", false),
        }
      "--verbose" | "-v" => opts = { ..opts, verbose: true, }
      _ => raise InvalidArgument("unknown option: " + flag)
    }
    i = i + 1
  }
  opts
}

///|
/// Deterministic xorshift32 impairment injector.
priv struct Impairment {
  loss_pct : Int32
  jitter_ms : Int32
  mut rng : UInt32
  mut dropped : Int32
  mut delayed : Int32
}

///|
fn Impairment::new(
  loss_pct : Int32,
  jitter_ms : Int32,
  seed : UInt32,
) -> Impairment {
  let loss = if loss_pct < 0 {
    0
  } else if loss_pct > 100 {
    100
  } else {
    loss_pct
  }
  let jitter = if jitter_ms < 0 { 0 } else { jitter_ms }
  {
    loss_pct: loss,
    jitter_ms: jitter,
    rng: if seed == 0U {
      0x9E3779B9U
    } else {
      seed
    },
    dropped: 0,
    delayed: 0,
  }
}

///|
fn Impairment::next_u32(self : Impairment) -> UInt32 {
  let mut x = self.rng
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  self.rng = x
  x
}

///|
fn Impairment::should_drop(self : Impairment) -> Bool {
  if self.loss_pct <= 0 {
    return false
  }
  let r = (self.next_u32() % 100U).reinterpret_as_int()
  r < self.loss_pct
}

///|
fn Impairment::delay_ms(self : Impairment) -> Int32 {
  if self.jitter_ms <= 0 {
    return 0
  }
  (self.next_u32() % (self.jitter_ms + 1).reinterpret_as_uint()).reinterpret_as_int()
}

///|
priv struct PendingSend {
  deliver_at_ms : UInt64
  raw : Bytes
  peer : @socket.Addr?
}

///|
priv struct NetStats {
  mut datagrams_sent : Int32
  mut datagrams_recv : Int32
  mut bytes_sent : Int32
  mut bytes_recv : Int32
}

///|
fn NetStats::new() -> NetStats {
  { datagrams_sent: 0, datagrams_recv: 0, bytes_sent: 0, bytes_recv: 0, }
}

///|
fn cli_state_name(s : @assoc.AssocState) -> String {
  match s {
    @assoc.AssocState::Closed => "Closed"
    @assoc.AssocState::CookieWait => "CookieWait"
    @assoc.AssocState::CookieEchoed => "CookieEchoed"
    @assoc.AssocState::Established => "Established"
    @assoc.AssocState::ShutdownPending => "ShutdownPending"
    @assoc.AssocState::ShutdownSent => "ShutdownSent"
    @assoc.AssocState::ShutdownReceived => "ShutdownReceived"
    @assoc.AssocState::ShutdownAckSent => "ShutdownAckSent"
  }
}

///|
async fn cli_flush_due_server(
  udp : @socket.UdpServer,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Unit {
  let mut i = 0
  while i < queue.length() {
    if queue[i].deliver_at_ms <= now_ms {
      let item = queue[i]
      match item.peer {
        Some(peer) => {
          udp.sendto(item.raw, peer)
          stats.datagrams_sent = stats.datagrams_sent + 1
          stats.bytes_sent = stats.bytes_sent + item.raw.length()
        }
        None => ()
      }
      let _ = queue.remove(i)
    } else {
      i = i + 1
    }
  }
}

///|
async fn cli_flush_due_client(
  udp : @socket.UdpClient,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Unit {
  let mut i = 0
  while i < queue.length() {
    if queue[i].deliver_at_ms <= now_ms {
      let item = queue[i]
      udp.send(item.raw)
      stats.datagrams_sent = stats.datagrams_sent + 1
      stats.bytes_sent = stats.bytes_sent + item.raw.length()
      let _ = queue.remove(i)
    } else {
      i = i + 1
    }
  }
}

///|
async fn cli_send_server(
  udp : @socket.UdpServer,
  peer : @socket.Addr,
  raw : Bytes,
  imp : Impairment,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Bool {
  if imp.should_drop() {
    imp.dropped = imp.dropped + 1
    return false
  }
  let delay = imp.delay_ms()
  if delay <= 0 {
    udp.sendto(raw, peer)
    stats.datagrams_sent = stats.datagrams_sent + 1
    stats.bytes_sent = stats.bytes_sent + raw.length()
  } else {
    imp.delayed = imp.delayed + 1
    queue.push({
      deliver_at_ms: now_ms + delay.to_uint64(),
      raw,
      peer: Some(peer),
    })
  }
  true
}

///|
async fn cli_send_client(
  udp : @socket.UdpClient,
  raw : Bytes,
  imp : Impairment,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Unit {
  if imp.should_drop() {
    imp.dropped = imp.dropped + 1
    return
  }
  let delay = imp.delay_ms()
  if delay <= 0 {
    udp.send(raw)
    stats.datagrams_sent = stats.datagrams_sent + 1
    stats.bytes_sent = stats.bytes_sent + raw.length()
  } else {
    imp.delayed = imp.delayed + 1
    queue.push({ deliver_at_ms: now_ms + delay.to_uint64(), raw, peer: None, })
  }
}

///|
async fn cli_flush_assoc_server(
  srv : @assoc.Association,
  udp : @socket.UdpServer,
  peer : @socket.Addr,
  imp : Impairment,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Unit {
  let pkts = srv.poll_outbound()
  for i = 0; i < pkts.length(); i = i + 1 {
    let _ = cli_send_server(udp, peer, pkts[i], imp, queue, now_ms, stats)
  }
}

///|
async fn cli_flush_assoc_client(
  client : @assoc.Association,
  udp : @socket.UdpClient,
  imp : Impairment,
  queue : Array[PendingSend],
  now_ms : UInt64,
  stats : NetStats,
) -> Unit {
  let pkts = client.poll_outbound()
  for i = 0; i < pkts.length(); i = i + 1 {
    cli_send_client(udp, pkts[i], imp, queue, now_ms, stats)
  }
}

///|
/// Runs the server loop on an already-bound UDP socket (useful for tests that
/// bind port 0 and inspect `udp.addr`).
pub async fn run_server_with_socket(
  udp : @socket.UdpServer,
  opts : ServerOptions,
) -> ServerReport {
  let start_ms = @async.now()
  let secret = b"moonsctp-udp-cli-server-secret-32!"
  let imp = Impairment::new(opts.loss_pct, opts.jitter_ms, opts.seed)
  let queue : Array[PendingSend] = []
  let stats = NetStats::new()
  let listen_port = udp.addr.port().reinterpret_as_uint()
  let mut assoc_opt : @assoc.Association? = None
  let mut peer_opt : @socket.Addr? = None
  let mut peer_addr_str = ""
  let mut stateless_acks = 0
  let mut messages_received = 0
  let mut messages_echoed = 0
  let mut echo_failed = 0
  let mut bytes_echoed = 0
  let mut graceful = false
  let mut done = false
  let deadline = if opts.duration_ms > 0 {
    @async.now() + opts.duration_ms.to_int64()
  } else {
    0L
  }
  let recv_q : @async.Queue[(Bytes, @socket.Addr)] = @async.Queue(
    kind=Unbounded,
  )
  let recv_buf = FixedArray::make(65536, b'\x00')
  @async.with_task_group(group => {
    let reader = group.spawn(no_wait=true, () => {
      while true {
        let r = udp.recvfrom(recv_buf) catch {
          @os_error.OSError(code, ..) => {
            if opts.verbose {
              println(
                "[server] recoverable UDP recv error code=" +
                code.to_string() +
                " (continuing)",
              )
            }
            continue
          }
          _ => break
        }
        let raw = copy_datagram(recv_buf, r.0)
        recv_q.put((raw, r.1)) catch {
          _ => break
        }
      }
    })
    while !done {
      let now = elapsed_ms(start_ms)
      cli_flush_due_server(udp, queue, now, stats)
      if deadline > 0L && @async.now() >= deadline {
        break
      }
      let recv_opt : (Bytes, @socket.Addr)? = @async.with_timeout_opt(50, () => {
        recv_q.get()
      }) catch {
        _ => None
      }
      let now = elapsed_ms(start_ms)
      match recv_opt {
        Some((raw, peer)) => {
          let n = raw.length()
          if opts.verbose {
            println("[server] recv datagram " + n.to_string() + "B")
          }
          stats.datagrams_recv = stats.datagrams_recv + 1
          stats.bytes_recv = stats.bytes_recv + n
          let peer_port = peer.port().reinterpret_as_uint()
          match assoc_opt {
            None =>
              if is_init_packet(raw) {
                let s_cfg = make_server_cfg(
                  listen_port,
                  peer_port,
                  0xAABBCCDDU,
                  2000U,
                  secret,
                  streams=opts.streams,
                  rto_initial_ms=100UL,
                )
                let ack_opt : Bytes? = Some(
                  @sctp.process_stateless_init(s_cfg, raw[:], now),
                ) catch {
                  _ => None
                }
                match ack_opt {
                  Some(ack) => {
                    let sent_ok = cli_send_server(
                      udp, peer, ack, imp, queue, now, stats,
                    )
                    if sent_ok {
                      stateless_acks = stateless_acks + 1
                      if opts.verbose {
                        println(
                          "[server] stateless INIT_ACK -> " +
                          peer.to_string() +
                          " (" +
                          ack.length().to_string() +
                          "B)",
                        )
                      }
                    }
                  }
                  None => ()
                }
              } else if is_cookie_echo_packet(raw) {
                // Only a COOKIE_ECHO may allocate the server association.
                let s_cfg = make_server_cfg(
                  listen_port,
                  peer_port,
                  0xAABBCCDDU,
                  2000U,
                  secret,
                  streams=opts.streams,
                  rto_initial_ms=100UL,
                )
                let srv = @sctp.new_server(s_cfg)
                let evs_opt : Array[@assoc.Event]? = Some(
                  srv.handle_packet(raw[:], now),
                ) catch {
                  _ => {
                    if opts.verbose {
                      println("[server] COOKIE_ECHO handle_packet raised")
                    }
                    None
                  }
                }
                match evs_opt {
                  Some(evs) => {
                    let mut connected = false
                    for i = 0; i < evs.length(); i = i + 1 {
                      match evs[i] {
                        @assoc.Event::Connected => connected = true
                        _ => ()
                      }
                    }
                    if connected {
                      if opts.verbose {
                        println(
                          "[server] association established with " +
                          peer.to_string(),
                        )
                      }
                      assoc_opt = Some(srv)
                      peer_opt = Some(peer)
                      peer_addr_str = peer.to_string()
                      cli_flush_assoc_server(
                        srv, udp, peer, imp, queue, now, stats,
                      )
                    }
                  }
                  None => ()
                }
              } else if opts.verbose {
                println("[server] stray datagram dropped (no association)")
              }
            Some(srv) =>
              if peer.to_string() != peer_addr_str {
                if opts.verbose {
                  println(
                    "[server] datagram from unexpected peer " +
                    peer.to_string() +
                    " ignored",
                  )
                }
              } else {
                let evs = srv.handle_packet(raw[:], now) catch {
                  e => {
                    if opts.verbose {
                      match e {
                        @assoc.SecurityViolation(msg) =>
                          println(
                            "[server] handle_packet raised: SecurityViolation " +
                            msg,
                          )
                        @assoc.PacketError(msg) =>
                          println(
                            "[server] handle_packet raised: PacketError " + msg,
                          )
                        _ => println("[server] handle_packet raised (ignored)")
                      }
                    }
                    []
                  }
                }
                for i = 0; i < evs.length(); i = i + 1 {
                  match evs[i] {
                    @assoc.Event::Message(m) => {
                      messages_received = messages_received + 1
                      if opts.verbose {
                        println(
                          "[server] recv stream=" +
                          m.stream_id.to_string() +
                          " bytes=" +
                          m.payload.length().to_string(),
                        )
                      }
                      let sent_ok = try {
                        srv.send(
                          m.payload,
                          @sctp.reliable_opts(m.stream_id, ppid=m.ppid),
                          now,
                        )
                        true
                      } catch {
                        _ => false
                      }
                      if sent_ok {
                        messages_echoed = messages_echoed + 1
                        bytes_echoed = bytes_echoed + m.payload.length()
                      } else {
                        echo_failed = echo_failed + 1
                      }
                    }
                    @assoc.Event::PeerShutdown =>
                      if opts.verbose {
                        println("[server] PeerShutdown event")
                      }
                    @assoc.Event::Closed => {
                      if opts.verbose {
                        println("[server] Closed event")
                      }
                      graceful = true
                      done = true
                    }
                    @assoc.Event::Aborted(reason) => {
                      if opts.verbose {
                        println("[server] Aborted event: " + reason)
                      }
                      done = true
                    }
                    _ => ()
                  }
                }
                if opts.verbose {
                  println("[server] state=" + cli_state_name(srv.state()))
                }
                if srv.state() == @assoc.AssocState::Closed && !done {
                  done = true
                }
                cli_flush_assoc_server(srv, udp, peer, imp, queue, now, stats)
              }
          }
        }
        None =>
          match (assoc_opt, peer_opt) {
            (Some(srv), Some(peer)) => {
              let evs = srv.tick(now)
              for i = 0; i < evs.length(); i = i + 1 {
                match evs[i] {
                  @assoc.Event::Closed => {
                    if opts.verbose {
                      println("[server] tick Closed event")
                    }
                    graceful = true
                    done = true
                  }
                  @assoc.Event::Aborted(reason) => {
                    if opts.verbose {
                      println("[server] tick Aborted event: " + reason)
                    }
                    done = true
                  }
                  @assoc.Event::PeerShutdown =>
                    if opts.verbose {
                      println("[server] tick PeerShutdown event")
                    }
                  _ => ()
                }
              }
              if srv.state() == @assoc.AssocState::Closed && !done {
                done = true
              }
              cli_flush_assoc_server(srv, udp, peer, imp, queue, now, stats)
            }
            _ => ()
          }
      }
    }
    reader.cancel()
  })
  let drain_window_ms = if opts.jitter_ms > 0 {
    opts.jitter_ms.to_int64() + 1000L
  } else {
    200L
  }
  let drain_deadline = @async.now() + drain_window_ms
  while queue.length() > 0 && @async.now() < drain_deadline {
    cli_flush_due_server(udp, queue, elapsed_ms(start_ms), stats)
    @async.sleep(2)
  }
  let delayed_dropped = queue.length()
  {
    listen_addr: udp.addr.to_string(),
    peer_addr: peer_addr_str,
    datagrams_recv: stats.datagrams_recv,
    datagrams_sent: stats.datagrams_sent,
    bytes_recv: stats.bytes_recv,
    bytes_sent: stats.bytes_sent,
    dropped: imp.dropped,
    delayed: imp.delayed,
    delayed_dropped,
    stateless_init_acks: stateless_acks,
    messages_received,
    messages_echoed,
    echo_failed,
    bytes_echoed,
    graceful_shutdown: graceful,
    elapsed_ms: elapsed_ms(start_ms),
  }
}

///|
fn cli_make_payload(index : Int32, size : Int32) -> Bytes {
  let arr = FixedArray::make(size, b'\x00')
  arr[0] = ((index >> 24) & 0xFF).to_byte()
  arr[1] = ((index >> 16) & 0xFF).to_byte()
  arr[2] = ((index >> 8) & 0xFF).to_byte()
  arr[3] = (index & 0xFF).to_byte()
  for i = 4; i < size; i = i + 1 {
    arr[i] = ((index * 31 + i * 17 + 5) & 0xFF).to_byte()
  }
  Bytes::from_array(arr)
}

///|
fn cli_payload_index(payload : Bytes) -> Int32 {
  if payload.length() < 4 {
    return -1
  }
  (payload[0].to_int() << 24) |
  (payload[1].to_int() << 16) |
  (payload[2].to_int() << 8) |
  payload[3].to_int()
}

///|
/// Runs a client association against `opts.connect_addr`, sends `messages`
/// payloads across `streams` streams, waits for echoes, and shuts down.
pub async fn run_client(opts : ClientOptions) -> ClientReport {
  let start_ms = @async.now()
  let server_addr = @socket.Addr::parse(opts.connect_addr[:])
  let udp = @socket.UdpClient(server_addr)
  let local_addr = udp.addr
  let local_port = local_addr.port().reinterpret_as_uint()
  let server_port = server_addr.port().reinterpret_as_uint()
  let c_cfg = make_client_cfg(
    local_port,
    server_port,
    0x11223344U,
    1000U,
    streams=opts.streams,
    rto_initial_ms=100UL,
  )
  let client = @sctp.new_client(c_cfg)
  let imp = Impairment::new(opts.loss_pct, opts.jitter_ms, opts.seed)
  let queue : Array[PendingSend] = []
  let stats = NetStats::new()
  let buf = FixedArray::make(65536, b'\x00')
  let messages = opts.messages
  let sent_at = FixedArray::make(messages, 0UL)
  let echoed_flags = FixedArray::make(messages, false)
  let mut messages_attempted = 0
  let mut messages_sent = 0
  let mut send_failed = 0
  let mut messages_echoed = 0
  let mut echo_duplicates = 0
  let mut bytes_received = 0
  let mut recv_errors = 0
  let mut rtt_min = 0UL
  let mut rtt_max = 0UL
  let mut rtt_sum = 0UL
  let mut closed = false
  let mut graceful = false
  let deadline = @async.now() + opts.timeout_ms.to_int64()

  let init_pkts = client.connect(elapsed_ms(start_ms)) catch { _ => [] }
  for i = 0; i < init_pkts.length(); i = i + 1 {
    cli_send_client(udp, init_pkts[i], imp, queue, elapsed_ms(start_ms), stats)
  }

  let mut phase = 0
  while !closed && @async.now() < deadline {
    let now = elapsed_ms(start_ms)
    cli_flush_due_client(udp, queue, now, stats)
    let mut recv_error_this_iter = false
    let recv_opt : Int32? = @async.with_timeout_opt(10, () => udp.recv(buf)) catch {
      @os_error.OSError(code, ..) => {
        recv_errors = recv_errors + 1
        recv_error_this_iter = true
        if opts.verbose {
          println(
            "[client] recoverable UDP recv error code=" +
            code.to_string() +
            " (continuing)",
          )
        }
        None
      }
      _ => {
        recv_errors = recv_errors + 1
        recv_error_this_iter = true
        if opts.verbose {
          println("[client] UDP recv error (continuing)")
        }
        None
      }
    }
    let now = elapsed_ms(start_ms)
    match recv_opt {
      Some(n) => {
        let raw = copy_datagram(buf, n)
        stats.datagrams_recv = stats.datagrams_recv + 1
        stats.bytes_recv = stats.bytes_recv + n
        let evs = client.handle_packet(raw[:], now) catch {
          _ => {
            if opts.verbose {
              println("[client] handle_packet raised (ignored)")
            }
            []
          }
        }
        for i = 0; i < evs.length(); i = i + 1 {
          match evs[i] {
            @assoc.Event::Connected =>
              if opts.verbose {
                println("[client] established with " + server_addr.to_string())
              }
            @assoc.Event::Message(m) => {
              bytes_received = bytes_received + m.payload.length()
              let idx = cli_payload_index(m.payload)
              if idx >= 0 && idx < messages && !echoed_flags[idx] {
                echoed_flags[idx] = true
                messages_echoed = messages_echoed + 1
                let sent = sent_at[idx]
                let rtt = if now >= sent { now - sent } else { 0UL }
                if messages_echoed == 1 || rtt < rtt_min {
                  rtt_min = rtt
                }
                if rtt > rtt_max {
                  rtt_max = rtt
                }
                rtt_sum = rtt_sum + rtt
                if opts.verbose {
                  println(
                    "[client] echo #" +
                    idx.to_string() +
                    " stream=" +
                    m.stream_id.to_string() +
                    " rtt=" +
                    rtt.to_string() +
                    "ms",
                  )
                }
              } else {
                echo_duplicates = echo_duplicates + 1
                if opts.verbose {
                  println("[client] duplicate echo payload ignored")
                }
              }
            }
            @assoc.Event::Closed => {
              if opts.verbose {
                println("[client] Closed event")
              }
              closed = true
              graceful = true
            }
            @assoc.Event::Aborted(reason) => {
              if opts.verbose {
                println("[client] Aborted event: " + reason)
              }
              closed = true
            }
            _ => ()
          }
        }
        cli_flush_assoc_client(client, udp, imp, queue, now, stats)
      }
      None => {
        let evs = client.tick(now)
        for i = 0; i < evs.length(); i = i + 1 {
          match evs[i] {
            @assoc.Event::Closed => {
              if opts.verbose {
                println("[client] tick Closed event")
              }
              closed = true
              graceful = true
            }
            @assoc.Event::Aborted(reason) => {
              if opts.verbose {
                println("[client] tick Aborted event: " + reason)
              }
              closed = true
            }
            _ => ()
          }
        }
        if client.state() == @assoc.AssocState::Closed {
          closed = true
        }
        cli_flush_assoc_client(client, udp, imp, queue, now, stats)
      }
    }
    if recv_error_this_iter {
      @async.sleep(5)
    }
    if phase == 0 && client.state() == @assoc.AssocState::Established {
      if opts.verbose {
        println("[client] phase 0 -> 1 (send messages)")
      }
      phase = 1
      for i = 0; i < messages; i = i + 1 {
        messages_attempted = messages_attempted + 1
        let stream = (i % opts.streams.reinterpret_as_int()).reinterpret_as_uint()
        let payload = cli_make_payload(i, opts.message_size)
        let t = elapsed_ms(start_ms)
        let sent_ok = try {
          client.send(payload, @sctp.reliable_opts(stream, ppid=53U), t)
          true
        } catch {
          _ => false
        }
        if sent_ok {
          sent_at[i] = t
          messages_sent = messages_sent + 1
        } else {
          send_failed = send_failed + 1
          if opts.verbose {
            println(
              "[client] send failed for message #" +
              i.to_string() +
              " stream=" +
              stream.to_string(),
            )
          }
        }
      }
      cli_flush_assoc_client(
        client,
        udp,
        imp,
        queue,
        elapsed_ms(start_ms),
        stats,
      )
    } else if phase == 1 && messages_echoed >= messages_sent {
      if opts.verbose {
        println("[client] phase 1 -> 2 (shutdown)")
      }
      phase = 2
      client.shutdown(elapsed_ms(start_ms)) catch {
        _ => ()
      }
      cli_flush_assoc_client(
        client,
        udp,
        imp,
        queue,
        elapsed_ms(start_ms),
        stats,
      )
    }
  }
  if phase == 1 && messages_echoed >= messages_sent && !closed {
    client.shutdown(elapsed_ms(start_ms)) catch {
      _ => ()
    }
    cli_flush_assoc_client(client, udp, imp, queue, elapsed_ms(start_ms), stats)
  }
  let drain_window_ms = if opts.jitter_ms > 0 {
    opts.jitter_ms.to_int64() + 1000L
  } else {
    200L
  }
  let drain_deadline = @async.now() + drain_window_ms
  while queue.length() > 0 && @async.now() < drain_deadline {
    cli_flush_due_client(udp, queue, elapsed_ms(start_ms), stats)
    @async.sleep(2)
  }
  let delayed_dropped = queue.length()
  @async.sleep(20)
  let avg_rtt = if messages_echoed > 0 {
    rtt_sum / messages_echoed.to_uint64()
  } else {
    0UL
  }
  {
    local_addr: local_addr.to_string(),
    server_addr: server_addr.to_string(),
    messages_attempted,
    messages_sent,
    send_failed,
    messages_echoed,
    echo_duplicates,
    bytes_sent: stats.bytes_sent,
    bytes_received,
    datagrams_sent: stats.datagrams_sent,
    datagrams_recv: stats.datagrams_recv,
    dropped: imp.dropped,
    delayed: imp.delayed,
    delayed_dropped,
    recv_errors,
    min_rtt_ms: rtt_min,
    avg_rtt_ms: avg_rtt,
    max_rtt_ms: rtt_max,
    graceful_shutdown: graceful,
    elapsed_ms: elapsed_ms(start_ms),
  }
}

///|
/// Runs the original single-process 4-phase RFC 6951 loopback demo and prints
/// its detailed telemetry report.
pub async fn run_demo() -> Unit {
  let t0 = @async.now()
  println("===================================================================")
  println("  MoonSCTP RFC 6951 SCTP-over-UDP Real OS Loopback Tunnel Demo")
  println("===================================================================")
  let r = run_full_rfc6951_udp_tunnel()
  let elapsed = @async.now() - t0
  println("\n[1/4] Stateless Anti-SYN-Flood 4-Way Cookie Handshake (Real UDP)")
  println(
    "  PASS: " +
    r.client_addr +
    " <-> " +
    r.server_addr +
    " (stateless_init_acks=" +
    r.stateless_init_acks.to_string() +
    ")",
  )
  println("\n[2/4] Multi-Stream (0/1/2) Ordered/Unordered + Fast Retransmit")
  println(
    "  PASS: Stream 0 #1 dropped -> Stream 1 delivered " +
    r.stream1_delivered_before_s0_rtx.to_string() +
    "/2 + Stream 2 (U=1) delivered " +
    r.stream2_unordered_delivered_before_s0_rtx.to_string() +
    "/2 with 0 HOL stall",
  )
  println(
    "  PASS: 3-SACK fast retransmit recovered Stream 0 (retransmissions=" +
    r.fast_retransmissions.to_string() +
    ", bidir replies=" +
    r.client_delivered.length().to_string() +
    ")",
  )
  println("\n[3/4] RFC 3758 PR-SCTP FORWARD_TSN Frame Skip (Real UDP)")
  println(
    "  PASS: MaxRetransmits(0) emitted FORWARD_TSN=" +
    r.forward_tsn_sent.to_string() +
    " (skipped_absent=" +
    r.prsctp_skipped_absent.to_string() +
    ", followup_unblocked=" +
    r.prsctp_followup_unblocked.to_string() +
    ")",
  )
  println("\n[4/4] HEARTBEAT + Graceful 3-Way SHUTDOWN (Real UDP)")
  println(
    "  PASS: HEARTBEAT_ACK=" +
    r.heartbeat_acked.to_string() +
    ", client_closed=" +
    r.client_closed_gracefully.to_string() +
    ", server_closed=" +
    r.server_closed_gracefully.to_string(),
  )
  println(
    "\nSummary: real UDP datagrams c2s=" +
    r.udp_datagrams_c2s.to_string() +
    " (" +
    r.udp_bytes_c2s.to_string() +
    "B), s2c=" +
    r.udp_datagrams_s2c.to_string() +
    " (" +
    r.udp_bytes_s2c.to_string() +
    "B), simulated_drops=" +
    r.simulated_drops.to_string() +
    ", elapsed=" +
    elapsed.to_string() +
    "ms",
  )
}

///|
fn cli_print_usage() -> Unit {
  println("MoonSCTP RFC 6951 SCTP-over-UDP dual-process CLI")
  println("")
  println("Usage:")
  println("  moon run cmd --target native -- demo")
  println("  moon run cmd --target native -- server [options]")
  println("  moon run cmd --target native -- client [options]")
  println("")
  println("Server options:")
  println("  --listen <addr>     Listen address (default 127.0.0.1:9899)")
  println("  --loss <pct>        Outbound datagram loss percentage 0..100")
  println("  --jitter <ms>       Outbound random delay 0..60000 ms")
  println("  --seed <u32>        Deterministic impairment PRNG seed")
  println("  --duration <sec>    Stop after N seconds (0 = until shutdown)")
  println("  --streams <n>       Negotiated streams 1..65535 (default 4)")
  println("  --verbose, -v       Print per-packet events")
  println("")
  println("Client options:")
  println("  --connect <addr>    Server address (default 127.0.0.1:9899)")
  println("  --messages <n>      Messages to send 1..100000 (default 8)")
  println(
    "  --size <bytes>      Payload size per message 8..65000 (default 1024)",
  )
  println("  --streams <n>       Streams to round-robin 1..65535 (default 4)")
  println("  --loss <pct>        Outbound datagram loss percentage 0..100")
  println("  --jitter <ms>       Outbound random delay 0..60000 ms")
  println("  --seed <u32>        Deterministic impairment PRNG seed")
  println("  --timeout <sec>     Overall timeout (default 10)")
  println("  --verbose, -v       Print per-packet events")
}

///|
/// CLI entry point. `args` excludes the executable name. Returns the process
/// exit code: 0 on success, 1 on runtime/bind failure, 2 on usage errors.
pub async fn run_cli(args : Array[String]) -> Int32 {
  if args.length() == 0 {
    run_demo()
    return 0
  }
  let cmd = args[0]
  let rest = if args.length() > 1 { args[1:].to_owned() } else { [] }
  match cmd {
    "demo" => {
      run_demo()
      0
    }
    "server" => {
      let opts_opt : ServerOptions? = Some(parse_server_options(rest)) catch {
        InvalidArgument(msg) => {
          println("error: " + msg)
          None
        }
      }
      match opts_opt {
        None => 2
        Some(opts) => {
          let addr_opt : @socket.Addr? = Some(
            @socket.Addr::parse(opts.listen_addr[:]),
          ) catch {
            _ => None
          }
          match addr_opt {
            None => {
              println("error: invalid listen address: " + opts.listen_addr)
              2
            }
            Some(addr) => {
              let udp_opt : @socket.UdpServer? = Some(@socket.UdpServer(addr)) catch {
                @os_error.OSError(code, ..) => {
                  println(
                    "error: failed to bind " +
                    opts.listen_addr +
                    " (os error " +
                    code.to_string() +
                    ")",
                  )
                  None
                }
                _ => {
                  println("error: failed to bind " + opts.listen_addr)
                  None
                }
              }
              match udp_opt {
                None => 1
                Some(udp) => {
                  println(
                    "[server] listening on " +
                    udp.addr.to_string() +
                    " loss=" +
                    opts.loss_pct.to_string() +
                    "% jitter=" +
                    opts.jitter_ms.to_string() +
                    "ms seed=" +
                    opts.seed.to_string() +
                    " streams=" +
                    opts.streams.to_string(),
                  )
                  let report = run_server_with_socket(udp, opts)
                  udp.close()
                  println(
                    "[server] done: recv=" +
                    report.datagrams_recv.to_string() +
                    " sent=" +
                    report.datagrams_sent.to_string() +
                    " dropped=" +
                    report.dropped.to_string() +
                    " delayed=" +
                    report.delayed.to_string() +
                    " delayed_dropped=" +
                    report.delayed_dropped.to_string() +
                    " msgs=" +
                    report.messages_received.to_string() +
                    " echoed=" +
                    report.messages_echoed.to_string() +
                    " echo_failed=" +
                    report.echo_failed.to_string() +
                    " graceful=" +
                    report.graceful_shutdown.to_string() +
                    " elapsed=" +
                    report.elapsed_ms.to_string() +
                    "ms",
                  )
                  0
                }
              }
            }
          }
        }
      }
    }
    "client" => {
      let opts_opt : ClientOptions? = Some(parse_client_options(rest)) catch {
        InvalidArgument(msg) => {
          println("error: " + msg)
          None
        }
      }
      match opts_opt {
        None => 2
        Some(opts) => {
          let addr_opt : @socket.Addr? = Some(
            @socket.Addr::parse(opts.connect_addr[:]),
          ) catch {
            _ => None
          }
          match addr_opt {
            None => {
              println("error: invalid connect address: " + opts.connect_addr)
              2
            }
            Some(_) => {
              println(
                "[client] connecting to " +
                opts.connect_addr +
                " messages=" +
                opts.messages.to_string() +
                " size=" +
                opts.message_size.to_string() +
                "B streams=" +
                opts.streams.to_string() +
                " loss=" +
                opts.loss_pct.to_string() +
                "% jitter=" +
                opts.jitter_ms.to_string() +
                "ms",
              )
              let report = run_client(opts)
              println(
                "[client] done: attempted=" +
                report.messages_attempted.to_string() +
                " sent=" +
                report.messages_sent.to_string() +
                " send_failed=" +
                report.send_failed.to_string() +
                " echoed=" +
                report.messages_echoed.to_string() +
                " echo_duplicates=" +
                report.echo_duplicates.to_string() +
                " rtt min/avg/max=" +
                report.min_rtt_ms.to_string() +
                "/" +
                report.avg_rtt_ms.to_string() +
                "/" +
                report.max_rtt_ms.to_string() +
                "ms dropped=" +
                report.dropped.to_string() +
                " delayed=" +
                report.delayed.to_string() +
                " delayed_dropped=" +
                report.delayed_dropped.to_string() +
                " recv_errors=" +
                report.recv_errors.to_string() +
                " graceful=" +
                report.graceful_shutdown.to_string() +
                " elapsed=" +
                report.elapsed_ms.to_string() +
                "ms",
              )
              0
            }
          }
        }
      }
    }
    "--help" | "-h" | "help" => {
      cli_print_usage()
      0
    }
    _ => {
      println("error: unknown subcommand: " + cmd)
      cli_print_usage()
      2
    }
  }
}
