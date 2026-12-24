///|
/// Default advertised receiver window (64 KiB).
pub const DEFAULT_A_RWND : UInt32 = 65536U

///|
/// Default maximum DATA chunk payload size (1200 bytes for safe UDP/IP MTU).
pub const DEFAULT_MAX_PAYLOAD_SIZE : Int32 = 1200

///|
/// Default state cookie lifetime in milliseconds (60 seconds).
pub const DEFAULT_COOKIE_LIFETIME_MS : UInt64 = 60000UL

///|
/// Default initial retransmission timeout in milliseconds (RFC 9260: 1s).
pub const DEFAULT_RTO_INITIAL_MS : UInt64 = 1000UL

///|
/// Default minimum retransmission timeout (RFC 9260 §16: RTO.Min 1 second).
pub const DEFAULT_RTO_MIN_MS : UInt64 = 1000UL

///|
/// Default Max.Init.Retransmits (RFC 9260 §16: 8 attempts).
pub const DEFAULT_MAX_INIT_RETRANSMITS : Int32 = 8

///|
/// Default Association.Max.Retrans (RFC 9260 §16: 10 attempts).
pub const DEFAULT_ASSOC_MAX_RETRANSMITS : Int32 = 10

///|
/// Default Max.Burst (RFC 9260 §16: 4).
pub const DEFAULT_MAX_BURST : Int32 = 4

///|
/// Default maximum retransmission timeout in milliseconds (RFC 9260: 60s).
pub const DEFAULT_RTO_MAX_MS : UInt64 = 60000UL

///|
/// Default maximum single user message size (64 KiB, anti-OOM bound).
pub const DEFAULT_MAX_MESSAGE_SIZE : Int32 = 65536

///|
/// Default HB.interval (RFC 9260 §8.3 / §16: 30000 ms) used by the
/// per-path heartbeat engine.
pub const DEFAULT_HB_INTERVAL_MS : UInt64 = 30000UL

///|
/// Association Maximum DATA Chunk Size (RFC 9260 §1.3/§7.3) applied when no
/// peer path table exists (single-path degenerate mode): PMTU 1500 - 12
/// (SCTP common header) - 16 (DATA chunk header per §3.3.1) = 1472. SendQueue
/// fragmentation uses `min(max_payload_size, AMDCS)`, so in single-path
/// mode the v0.4.0 chunking is never changed by PMTU bookkeeping.
pub const DEFAULT_AM_DCS : Int32 = 1472

///|
/// Lower bound applied when an ICMP Packet Too Big hint reduces a path's
/// PMTU (RFC 9260 §7.3 PMTU Discovery): the classical SCTP minimum PMTU of
/// 512 bytes (the floor Linux SCTP and usrsctp use as SCTP_MIN_PMTU).
pub const MIN_PMTU : Int32 = 512

///|
/// Default Path.Max.Retrans (RFC 9260 §8.2 / §16: 5 attempts) — the per-path
/// error threshold that marks a destination transport address INACTIVE.
pub const DEFAULT_PATH_MAX_RETRANSMITS : Int32 = 5

///|
/// Maximum number of peer destination paths an association tracks
/// (anti-OOM bound on learned transport addresses).
const MAX_PATHS : Int32 = 16

///|
/// RFC 9260 Section 4 SCTP association states.
#derive(Debug, Eq)
pub(all) enum AssocState {
  Closed
  CookieWait
  CookieEchoed
  Established
  ShutdownPending
  ShutdownSent
  ShutdownReceived
  ShutdownAckSent
}

///|
/// RFC 3758 PR-SCTP per-message reliability policy.
#derive(Debug, Eq)
pub(all) enum ReliabilityPolicy {
  Reliable
  MaxRetransmits(Int32)
  TimedMs(UInt64)
}

///|
/// Per-message send options.
#derive(Debug, Eq)
pub(all) struct SendOptions {
  stream_id : UInt32
  ppid : UInt32
  unordered : Bool
  reliability : ReliabilityPolicy
}

///|
/// Creates default reliable ordered send options on the given stream.
pub fn SendOptions::reliable(
  stream_id : UInt32,
  ppid~ : UInt32 = 0U,
) -> SendOptions {
  { stream_id, ppid, unordered: false, reliability: Reliable, }
}

///|
/// Creates unordered send options on the given stream.
pub fn SendOptions::unordered(
  stream_id : UInt32,
  ppid~ : UInt32 = 0U,
  reliability~ : ReliabilityPolicy = Reliable,
) -> SendOptions {
  { stream_id, ppid, unordered: true, reliability, }
}

///|
/// A fully reassembled user message delivered by the association.
#derive(Debug, Eq)
pub(all) struct DeliveredMessage {
  stream_id : UInt32
  ppid : UInt32
  unordered : Bool
  payload : Bytes
}

///|
/// High-level events produced by the Sans-I/O SCTP association.
///
/// Breaking-change note (v0.4.0, RFC 9260 conformance phase A): the enum
/// gained `Restart` (RFC 9260 §5.2.4 Table 12 Action A association restart)
/// plus the reserved `PathActive(String)` / `PathInactive(String)` variants
/// reserved for the phase-B multi-homing work (they are never emitted in
/// phase A). Exhaustive matches must handle them.
///
/// Phase-B step 2 activates the path events: the `String` payload is the
/// lowercase hex label of the affected peer transport address (the path
/// token). They are only emitted in multi-homing mode (`Config::
/// local_addresses` non-empty); the single-path degenerate mode never
/// produces them, keeping v0.4.0 behavior intact.
#derive(Debug, Eq)
pub(all) enum Event {
  Connected
  Message(DeliveredMessage)
  HeartbeatAcked(Bytes)
  PeerShutdown
  Closed
  Aborted(String)
  Restart
  PathActive(String)
  PathInactive(String)
}

///|
/// One outbound SCTP packet with its destination path token (RFC 9260 §6.4
/// multi-homing routing metadata, read via `Association::
/// poll_outbound_routed`). The empty token denotes the implicit single-path
/// destination that v0.4.0 packets carried.
#derive(Debug, Eq)
pub(all) struct RoutedPacket {
  to : Bytes
  raw : Bytes
}

///|
/// Errors raised by association configuration, framing, or security checks.
#derive(Debug, Eq)
pub suberror AssocError {
  InvalidState(String)
  InvalidStream(UInt32)
  MessageTooLarge(Int32)
  PacketError(String)
  SecurityViolation(String)
  InvalidConfig(String)
}

///|
/// Endpoint configuration for a Sans-I/O SCTP association.
///
/// Breaking-change note (v0.4.0, RFC 9260 conformance phase A): three new
/// fields with RFC 9260 §16 defaults — `max_init_retransmits`
/// (Max.Init.Retransmits), `assoc_max_retransmits` (Association.Max.Retrans)
/// and `rto_min_ms` (RTO.Min, default raised from 200 ms to the §16
/// recommended 1000 ms). Exhaustive struct construction must provide them;
/// struct-update syntax (`..cfg`) is unaffected.
///
/// Phase-B step 2 multi-homing additions (RFC 9260 §5.1.2/§5.4/§6.4/§8.1-8.3),
/// all with defaults so v0.4.0 construction sites compile unchanged:
/// - `local_addresses`: raw local transport-address octets (4 = IPv4,
///   16 = IPv6) advertised in INIT / INIT ACK address TLVs. An empty array
///   selects the single-path degenerate mode in which every association
///   behavior is identical to v0.4.0.
/// - `hb_interval_ms`: HB.interval (§8.3) for the per-path heartbeat engine.
/// - `path_max_retrans`: Path.Max.Retrans (§8.2) per-path error threshold.
/// Fields are private so the HMAC `cookie_secret` cannot be read or mutated
/// by downstream packages. Use the constructors and `with_*` builders below
/// to derive a modified configuration.
#derive(Eq)
struct Config {
  local_port : UInt32
  remote_port : UInt32
  local_vtag : UInt32
  initial_tsn : UInt32
  num_outbound_streams : UInt32
  num_inbound_streams : UInt32
  a_rwnd : UInt32
  max_payload_size : Int32
  cookie_secret : Bytes
  cookie_lifetime_ms : UInt64
  rto_initial_ms : UInt64
  rto_min_ms : UInt64
  rto_max_ms : UInt64
  max_init_retransmits : Int32
  assoc_max_retransmits : Int32
  max_message_size : Int32
  local_addresses : Array[Bytes]
  hb_interval_ms : UInt64
  path_max_retrans : Int32
} ///|
/// Redacting `Debug` implementation: the HMAC cookie secret is never printed.

///|
pub impl Debug for Config with fn to_repr(self) {
  @debug.Repr::record({
    "local_port": @debug.Repr::integer(self.local_port.to_string()),
    "remote_port": @debug.Repr::integer(self.remote_port.to_string()),
    "local_vtag": @debug.Repr::integer(self.local_vtag.to_string()),
    "initial_tsn": @debug.Repr::integer(self.initial_tsn.to_string()),
    "num_outbound_streams": @debug.Repr::integer(
      self.num_outbound_streams.to_string(),
    ),
    "num_inbound_streams": @debug.Repr::integer(
      self.num_inbound_streams.to_string(),
    ),
    "a_rwnd": @debug.Repr::integer(self.a_rwnd.to_string()),
    "max_payload_size": @debug.Repr::integer(self.max_payload_size.to_string()),
    "cookie_secret": @debug.Repr::string(
      "<redacted:" + self.cookie_secret.length().to_string() + " bytes>",
    ),
    "cookie_lifetime_ms": @debug.Repr::integer(
      self.cookie_lifetime_ms.to_string(),
    ),
    "rto_initial_ms": @debug.Repr::integer(self.rto_initial_ms.to_string()),
    "rto_min_ms": @debug.Repr::integer(self.rto_min_ms.to_string()),
    "rto_max_ms": @debug.Repr::integer(self.rto_max_ms.to_string()),
    "max_init_retransmits": @debug.Repr::integer(
      self.max_init_retransmits.to_string(),
    ),
    "assoc_max_retransmits": @debug.Repr::integer(
      self.assoc_max_retransmits.to_string(),
    ),
    "max_message_size": @debug.Repr::integer(self.max_message_size.to_string()),
    "local_addresses": @debug.Repr::array(
      self.local_addresses.map(a => {
        @debug.Repr::string("<" + a.length().to_string() + " bytes>")
      }),
    ),
    "hb_interval_ms": @debug.Repr::integer(self.hb_interval_ms.to_string()),
    "path_max_retrans": @debug.Repr::integer(self.path_max_retrans.to_string()),
  })
}

///|
/// Read-only accessors for non-secret configuration fields.
pub fn Config::local_port(self : Config) -> UInt32 {
  self.local_port
}

///|
pub fn Config::remote_port(self : Config) -> UInt32 {
  self.remote_port
}

///|
pub fn Config::local_vtag(self : Config) -> UInt32 {
  self.local_vtag
}

///|
pub fn Config::initial_tsn(self : Config) -> UInt32 {
  self.initial_tsn
}

///|
pub fn Config::num_outbound_streams(self : Config) -> UInt32 {
  self.num_outbound_streams
}

///|
pub fn Config::num_inbound_streams(self : Config) -> UInt32 {
  self.num_inbound_streams
}

///|
pub fn Config::a_rwnd(self : Config) -> UInt32 {
  self.a_rwnd
}

///|
pub fn Config::max_payload_size(self : Config) -> Int32 {
  self.max_payload_size
}

///|
pub fn Config::max_message_size(self : Config) -> Int32 {
  self.max_message_size
}

///|
pub fn Config::cookie_lifetime_ms(self : Config) -> UInt64 {
  self.cookie_lifetime_ms
}

///|
pub fn Config::rto_initial_ms(self : Config) -> UInt64 {
  self.rto_initial_ms
}

///|
pub fn Config::rto_min_ms(self : Config) -> UInt64 {
  self.rto_min_ms
}

///|
pub fn Config::rto_max_ms(self : Config) -> UInt64 {
  self.rto_max_ms
}

///|
pub fn Config::max_init_retransmits(self : Config) -> Int32 {
  self.max_init_retransmits
}

///|
pub fn Config::assoc_max_retransmits(self : Config) -> Int32 {
  self.assoc_max_retransmits
}

///|
pub fn Config::local_addresses(self : Config) -> Array[Bytes] {
  self.local_addresses.copy()
}

///|
pub fn Config::hb_interval_ms(self : Config) -> UInt64 {
  self.hb_interval_ms
}

///|
pub fn Config::path_max_retrans(self : Config) -> Int32 {
  self.path_max_retrans
}

///|
/// Returns a copy with the RTO bounds updated (unspecified bounds unchanged).
pub fn Config::with_rto(
  self : Config,
  rto_initial_ms? : UInt64,
  rto_min_ms? : UInt64,
  rto_max_ms? : UInt64,
) -> Config {
  {
    ..self,
    rto_initial_ms: match rto_initial_ms {
      Some(v) => v
      None => self.rto_initial_ms
    },
    rto_min_ms: match rto_min_ms {
      Some(v) => v
      None => self.rto_min_ms
    },
    rto_max_ms: match rto_max_ms {
      Some(v) => v
      None => self.rto_max_ms
    },
  }
}

///|
/// Returns a copy with the port / Verification Tag / initial TSN identity
/// fields updated (unspecified fields unchanged).
pub fn Config::with_identity(
  self : Config,
  local_port? : UInt32,
  remote_port? : UInt32,
  local_vtag? : UInt32,
  initial_tsn? : UInt32,
) -> Config {
  {
    ..self,
    local_port: match local_port {
      Some(v) => v
      None => self.local_port
    },
    remote_port: match remote_port {
      Some(v) => v
      None => self.remote_port
    },
    local_vtag: match local_vtag {
      Some(v) => v
      None => self.local_vtag
    },
    initial_tsn: match initial_tsn {
      Some(v) => v
      None => self.initial_tsn
    },
  }
}

///|
/// Returns a copy with the negotiated stream counts updated.
pub fn Config::with_streams(
  self : Config,
  num_outbound_streams? : UInt32,
  num_inbound_streams? : UInt32,
) -> Config {
  {
    ..self,
    num_outbound_streams: match num_outbound_streams {
      Some(v) => v
      None => self.num_outbound_streams
    },
    num_inbound_streams: match num_inbound_streams {
      Some(v) => v
      None => self.num_inbound_streams
    },
  }
}

///|
/// Returns a copy with the local transport addresses replaced.
pub fn Config::with_local_addresses(
  self : Config,
  local_addresses : Array[Bytes],
) -> Config {
  { ..self, local_addresses: local_addresses.copy(), }
}

///|
/// Returns a copy with the heartbeat interval updated.
pub fn Config::with_hb_interval_ms(
  self : Config,
  hb_interval_ms : UInt64,
) -> Config {
  { ..self, hb_interval_ms, }
}

///|
/// Returns a copy with the maximum DATA chunk payload size updated.
pub fn Config::with_max_payload_size(
  self : Config,
  max_payload_size : Int32,
) -> Config {
  { ..self, max_payload_size, }
}

///|
/// Returns a copy with the maximum user-message size updated.
pub fn Config::with_max_message_size(
  self : Config,
  max_message_size : Int32,
) -> Config {
  { ..self, max_message_size, }
}

///|
/// Returns a copy with the advertised receive window updated.
pub fn Config::with_a_rwnd(self : Config, a_rwnd : UInt32) -> Config {
  { ..self, a_rwnd, }
}

///|
/// Returns a copy with the server state-cookie lifetime updated.
pub fn Config::with_cookie_lifetime_ms(
  self : Config,
  cookie_lifetime_ms : UInt64,
) -> Config {
  { ..self, cookie_lifetime_ms, }
}

///|
/// Returns a copy with the HMAC cookie secret replaced.
pub fn Config::with_cookie_secret(
  self : Config,
  cookie_secret : Bytes,
) -> Config {
  { ..self, cookie_secret, }
}

///|
/// Returns a copy with the retransmission limits updated.
pub fn Config::with_retransmit_limits(
  self : Config,
  max_init_retransmits? : Int32,
  assoc_max_retransmits? : Int32,
  path_max_retrans? : Int32,
) -> Config {
  {
    ..self,
    max_init_retransmits: match max_init_retransmits {
      Some(v) => v
      None => self.max_init_retransmits
    },
    assoc_max_retransmits: match assoc_max_retransmits {
      Some(v) => v
      None => self.assoc_max_retransmits
    },
    path_max_retrans: match path_max_retrans {
      Some(v) => v
      None => self.path_max_retrans
    },
  }
}

///|
/// Constructs a client configuration with sensible RFC 9260 defaults.
pub fn Config::default_client(
  local_port : UInt32,
  remote_port : UInt32,
  local_vtag : UInt32,
  initial_tsn : UInt32,
  num_outbound_streams~ : UInt32 = 16U,
  num_inbound_streams~ : UInt32 = 16U,
) -> Config {
  {
    local_port,
    remote_port,
    local_vtag,
    initial_tsn,
    num_outbound_streams,
    num_inbound_streams,
    a_rwnd: DEFAULT_A_RWND,
    max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
    cookie_secret: b"",
    cookie_lifetime_ms: DEFAULT_COOKIE_LIFETIME_MS,
    rto_initial_ms: DEFAULT_RTO_INITIAL_MS,
    rto_min_ms: DEFAULT_RTO_MIN_MS,
    rto_max_ms: DEFAULT_RTO_MAX_MS,
    max_init_retransmits: DEFAULT_MAX_INIT_RETRANSMITS,
    assoc_max_retransmits: DEFAULT_ASSOC_MAX_RETRANSMITS,
    max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
    local_addresses: [],
    hb_interval_ms: DEFAULT_HB_INTERVAL_MS,
    path_max_retrans: DEFAULT_PATH_MAX_RETRANSMITS,
  }
}

///|
/// Constructs a server configuration with sensible RFC 9260 defaults.
pub fn Config::default_server(
  local_port : UInt32,
  remote_port : UInt32,
  local_vtag : UInt32,
  initial_tsn : UInt32,
  cookie_secret : Bytes,
  num_outbound_streams~ : UInt32 = 16U,
  num_inbound_streams~ : UInt32 = 16U,
) -> Config {
  {
    local_port,
    remote_port,
    local_vtag,
    initial_tsn,
    num_outbound_streams,
    num_inbound_streams,
    a_rwnd: DEFAULT_A_RWND,
    max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
    cookie_secret,
    cookie_lifetime_ms: DEFAULT_COOKIE_LIFETIME_MS,
    rto_initial_ms: DEFAULT_RTO_INITIAL_MS,
    rto_min_ms: DEFAULT_RTO_MIN_MS,
    rto_max_ms: DEFAULT_RTO_MAX_MS,
    max_init_retransmits: DEFAULT_MAX_INIT_RETRANSMITS,
    assoc_max_retransmits: DEFAULT_ASSOC_MAX_RETRANSMITS,
    max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
    local_addresses: [],
    hb_interval_ms: DEFAULT_HB_INTERVAL_MS,
    path_max_retrans: DEFAULT_PATH_MAX_RETRANSMITS,
  }
}

///|
/// Runtime observability statistics for an SCTP association.
#derive(Debug, Eq)
pub(all) struct AssocStats {
  cwnd : Int32
  rto_ms : UInt64
  packets_sent : Int32
  packets_recv : Int32
  retransmissions : Int32
  forward_tsn_sent : Int32
  messages_delivered : Int32
}

///|
/// Validates configuration bounds and security invariants.
fn validate_config(cfg : Config, is_server : Bool) -> Unit raise AssocError {
  if cfg.local_port == 0U || cfg.local_port > 65535U {
    raise InvalidConfig("local_port must be in 1..=65535")
  }
  if cfg.remote_port == 0U || cfg.remote_port > 65535U {
    raise InvalidConfig("remote_port must be in 1..=65535")
  }
  if cfg.local_vtag == 0U {
    raise InvalidConfig("local_vtag must not be zero")
  }
  if cfg.num_outbound_streams == 0U || cfg.num_outbound_streams > 65535U {
    raise InvalidConfig("num_outbound_streams must be in 1..=65535")
  }
  if cfg.num_inbound_streams == 0U || cfg.num_inbound_streams > 65535U {
    raise InvalidConfig("num_inbound_streams must be in 1..=65535")
  }
  if cfg.a_rwnd < 1500U {
    raise InvalidConfig("a_rwnd must be >= 1500")
  }
  if cfg.max_payload_size < 16 || cfg.max_payload_size > 65000 {
    raise InvalidConfig("max_payload_size must be in 16..=65000")
  }
  if cfg.max_message_size < cfg.max_payload_size {
    raise InvalidConfig("max_message_size must be >= max_payload_size")
  }
  if cfg.rto_initial_ms == 0UL || cfg.rto_max_ms < cfg.rto_initial_ms {
    raise InvalidConfig("invalid RTO bounds")
  }
  if cfg.rto_min_ms == 0UL {
    raise InvalidConfig("rto_min_ms must be > 0")
  }
  if cfg.max_init_retransmits < 1 {
    raise InvalidConfig("max_init_retransmits must be >= 1")
  }
  if cfg.assoc_max_retransmits < 1 {
    raise InvalidConfig("assoc_max_retransmits must be >= 1")
  }
  if cfg.hb_interval_ms == 0UL {
    raise InvalidConfig("hb_interval_ms must be > 0")
  }
  if cfg.path_max_retrans < 1 {
    raise InvalidConfig("path_max_retrans must be >= 1")
  }
  for i = 0; i < cfg.local_addresses.length(); i = i + 1 {
    let n = cfg.local_addresses[i].length()
    if n != 4 && n != 16 {
      raise InvalidConfig(
        "local_addresses entries must be 4 (IPv4) or 16 (IPv6) bytes",
      )
    }
  }
  if is_server {
    if cfg.cookie_secret.length() == 0 {
      raise InvalidConfig("server cookie_secret must not be empty")
    }
    if cfg.cookie_lifetime_ms == 0UL {
      raise InvalidConfig("server cookie_lifetime_ms must be > 0")
    }
  }
}

///|
fn min_u32(a : UInt32, b : UInt32) -> UInt32 {
  if a < b {
    a
  } else {
    b
  }
}

///|
fn max_int(a : Int32, b : Int32) -> Int32 {
  if a > b {
    a
  } else {
    b
  }
}

///|
fn min_int(a : Int32, b : Int32) -> Int32 {
  if a < b {
    a
  } else {
    b
  }
}

///|
fn packet_error_message(err : @packet.PacketError) -> String {
  match err {
    TooShort(n) => "packet too short: " + n.to_string()
    BadChecksum(_, _) => "CRC-32C checksum mismatch"
    InvalidChunkLength(n) => "invalid chunk length: " + n.to_string()
    TruncatedChunk => "truncated chunk"
    InvalidParameter(msg) => "invalid parameter: " + msg
    UnknownCriticalChunk(t) =>
      "unknown critical chunk: " + t.to_int().to_string()
    InvalidFlags(f) => "invalid flags: " + f.to_int().to_string()
    ProtocolViolation(msg) => "protocol violation: " + msg
  }
}

///|
fn cookie_error_message(err : @cookie.CookieError) -> String {
  match err {
    InvalidLength(n) => "invalid cookie length: " + n.to_string()
    InvalidMac => "invalid cookie HMAC"
    Expired(age) => "expired cookie, age_ms=" + age.to_string()
  }
}

///|
fn bytes_to_ascii_lossy(b : Bytes) -> String {
  let buf = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    let v = b[i].to_int()
    if v >= 32 && v <= 126 {
      buf.write_char(Int32::unsafe_to_char(v))
    } else {
      buf.write_char('?')
    }
  }
  buf.to_string()
}
