import { createInterface } from "node:readline";
import {
  peer_create,
  peer_on_packet,
  peer_open_channel,
  peer_send_string,
  peer_send_binary,
  peer_tick,
} from "../../_build/js/release/build/harness/pion_bridge/pion_bridge.js";

let peerId = -1;

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (err) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: "bad json: " + String(err) }) + "\n"
    );
    return;
  }

  let resJson;
  switch (req.cmd) {
    case "init": {
      resJson = peer_create(String(req.role || ""));
      const parsed = JSON.parse(resJson);
      if (parsed.ok) peerId = parsed.peer_id;
      break;
    }
    case "rx":
      resJson = peer_on_packet(peerId, String(req.hex || ""), Number(req.now_ms || 0));
      break;
    case "open":
      resJson = peer_open_channel(
        peerId,
        Number(req.channel_type ?? 0),
        Number(req.priority ?? 256),
        Number(req.rel_param ?? 0),
        String(req.label_hex || ""),
        String(req.protocol_hex || ""),
        Number(req.now_ms || 0)
      );
      break;
    case "send_text":
      resJson = peer_send_string(
        peerId,
        Number(req.stream_id ?? 0),
        String(req.payload_hex || ""),
        Number(req.now_ms || 0)
      );
      break;
    case "send_bin":
      resJson = peer_send_binary(
        peerId,
        Number(req.stream_id ?? 0),
        String(req.payload_hex || ""),
        Number(req.now_ms || 0)
      );
      break;
    case "tick":
      resJson = peer_tick(peerId, Number(req.now_ms || 0));
      break;
    default:
      resJson = JSON.stringify({ ok: false, error: "unknown cmd: " + String(req.cmd) });
  }
  process.stdout.write(resJson + "\n");
});
