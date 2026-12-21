///|
/// RFC 9260 §8.4 — Handle "Out of the Blue" (OOTB) packets as a stateless,
/// pure library API. An OOTB packet is correctly formed (valid CRC-32C) but
/// cannot be matched to any association by the host's demux. This function
/// implements the §8.4 response matrix without allocating any association
/// state and returns the wire bytes of the response packet, or `None` when
/// the packet must be silently discarded.
///
/// §8.4 matrix implemented here (in RFC step order):
/// 1. unicast enforcement is delegated to the host (no IP notion in a
///    Sans-I/O core; the port binding is checked instead),
/// 2. any ABORT chunk → silently discard,
/// 3. INIT with Verification Tag 0 → stateless §5.1 processing; if the INIT
///    cannot be processed, respond ABORT with Verification Tag = Initiate Tag
///    of the received INIT and T=0 (§8.4 step 3 / §8.5.1(B)),
/// 4. COOKIE ECHO as first chunk → this stateless API cannot create a TCB
///    (§5.1.5 requires one), so the packet falls through to step 8
///    (ABORT, T=1, reflected Verification Tag),
/// 5. SHUTDOWN ACK → SHUTDOWN COMPLETE with T=1 and the received
///    Verification Tag reflected (§8.4 step 5),
/// 6. SHUTDOWN COMPLETE → silently discard (§8.4 step 6),
/// 7. ERROR (incl. "Stale Cookie") or COOKIE ACK → silently discard
///    (§8.4 step 7),
/// 8. everything else (DATA, SACK, HEARTBEAT, HEARTBEAT ACK, FORWARD_TSN,
///    SHUTDOWN, ...) → ABORT with T=1 and the received Verification Tag
///    reflected (§8.4 step 8).
///
/// Invalid config raises `InvalidConfig`; undecodable garbage (CRC failure,
/// truncation) is silently discarded with `None`.
pub fn handle_ootb(
  cfg : Config,
  raw : BytesView,
  now_ms : UInt64,
) -> Bytes? raise AssocError {
  validate_config(cfg, true)
  let pkt = @packet.decode_packet(raw) catch { _ => return None }
  if pkt.dst_port != cfg.local_port || pkt.src_port == 0U {
    return None
  }
  if pkt.chunks.length() == 0 {
    return None
  }
  // Step 2 (§8.4): any ABORT chunk — silently discard, no further action.
  for i = 0; i < pkt.chunks.length(); i = i + 1 {
    if pkt.chunks[i] is @packet.Chunk::Abort(_, _) {
      return None
    }
  }
  let first = pkt.chunks[0]
  match first {
    @packet.Chunk::Init(init) => {
      // Step 3 (§8.4): INIT with Verification Tag 0 → stateless §5.1
      // processing. On failure: ABORT with Verification Tag = Initiate Tag
      // of the received INIT and T=0 (§8.5.1(B) / §8.4 step 3).
      if pkt.verification_tag != 0U || pkt.chunks.length() != 1 {
        // §8.5.1(A): a tag-0 packet must contain only the INIT chunk.
        return None
      }
      let response = Association::process_stateless_init(cfg, raw, now_ms) catch {
        _ =>
          encode_packet_checked({
            src_port: cfg.local_port,
            dst_port: pkt.src_port,
            verification_tag: init.initiate_tag,
            chunks: [@packet.Chunk::Abort(false, [])],
          }) catch {
            _ => return None
          }
      }
      Some(response)
    }
    @packet.Chunk::CookieEcho(_) =>
      // Step 4: a stateless API cannot create the association (§5.1.5);
      // respond ABORT (T=1, reflected Verification Tag) per step 8.
      Some(
        encode_packet_checked({
          src_port: cfg.local_port,
          dst_port: pkt.src_port,
          verification_tag: pkt.verification_tag,
          chunks: [@packet.Chunk::Abort(true, [])],
        }) catch {
          _ => return None
        },
      )
    _ => {
      // Step 5: SHUTDOWN ACK → SHUTDOWN COMPLETE (T=1, reflected tag).
      for i = 0; i < pkt.chunks.length(); i = i + 1 {
        if pkt.chunks[i] is @packet.Chunk::ShutdownAck {
          return Some(
            encode_packet_checked({
              src_port: cfg.local_port,
              dst_port: pkt.src_port,
              verification_tag: pkt.verification_tag,
              chunks: [@packet.Chunk::ShutdownComplete(true)],
            }) catch {
              _ => return None
            },
          )
        }
      }
      // Step 6: SHUTDOWN COMPLETE → silently discard.
      for i = 0; i < pkt.chunks.length(); i = i + 1 {
        if pkt.chunks[i] is @packet.Chunk::ShutdownComplete(_) {
          return None
        }
      }
      // Step 7: ERROR (incl. Stale Cookie) or COOKIE ACK → silently discard.
      for i = 0; i < pkt.chunks.length(); i = i + 1 {
        if pkt.chunks[i] is @packet.Chunk::Error(_) {
          return None
        }
        if pkt.chunks[i] is @packet.Chunk::CookieAck {
          return None
        }
      }
      // Step 8: everything else → ABORT (T=1, reflected Verification Tag).
      Some(
        encode_packet_checked({
          src_port: cfg.local_port,
          dst_port: pkt.src_port,
          verification_tag: pkt.verification_tag,
          chunks: [@packet.Chunk::Abort(true, [])],
        }) catch {
          _ => return None
        },
      )
    }
  }
}
