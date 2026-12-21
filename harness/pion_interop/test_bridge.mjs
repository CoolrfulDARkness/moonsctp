import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const peerScript = join(dir, "moonsctp_peer.mjs");

class SubprocessPeer {
  constructor() {
    this.proc = spawn(process.execPath, [peerScript], {
      stdio: ["pipe", "pipe", "inherit"],
    });
    this.rl = createInterface({ input: this.proc.stdout });
    this.pending = [];
    this.rl.on("line", (line) => {
      const resolve = this.pending.shift();
      if (resolve) resolve(JSON.parse(line));
    });
  }
  call(obj) {
    return new Promise((resolve) => {
      this.pending.push(resolve);
      this.proc.stdin.write(JSON.stringify(obj) + "\n");
    });
  }
  close() {
    this.proc.stdin.end();
    this.proc.kill();
  }
}

async function main() {
  const client = new SubprocessPeer();
  const server = new SubprocessPeer();
  try {
    const sInit = await server.call({ cmd: "init", role: "server" });
    assert.equal(sInit.ok, true);
    const cInit = await client.call({ cmd: "init", role: "client" });
    assert.equal(cInit.ok, true);
    assert.equal(cInit.pkts.length, 1);

    let t = 10;
    let toServer = cInit.pkts;
    let toClient = [];
    const srvEvents = [];
    const cliEvents = [];

    const pump = async () => {
      for (let round = 0; round < 16 && (toServer.length || toClient.length); round++) {
        while (toServer.length) {
          const hex = toServer.shift();
          const r = await server.call({ cmd: "rx", hex, now_ms: t });
          assert.equal(r.ok, true, `server rx failed: ${r.error}`);
          srvEvents.push(...r.events);
          toClient.push(...r.pkts);
          t += 5;
        }
        while (toClient.length) {
          const hex = toClient.shift();
          const r = await client.call({ cmd: "rx", hex, now_ms: t });
          assert.equal(r.ok, true, `client rx failed: ${r.error}`);
          cliEvents.push(...r.events);
          toServer.push(...r.pkts);
          t += 5;
        }
      }
    };

    await pump();
    assert.ok(cliEvents.some((e) => e.kind === "connected"));
    assert.ok(srvEvents.some((e) => e.kind === "connected"));

    // Open RFC 8832 DataChannel from client
    const op = await client.call({
      cmd: "open",
      channel_type: 0,
      priority: 256,
      rel_param: 0,
      label_hex: Buffer.from("chat").toString("hex"),
      protocol_hex: Buffer.from("json").toString("hex"),
      now_ms: t,
    });
    assert.equal(op.ok, true);
    assert.equal(op.stream_id, 0);
    toServer.push(...op.pkts);
    await pump();

    assert.ok(srvEvents.some((e) => e.kind === "channel_opened" && e.stream_id === 0));
    assert.ok(cliEvents.some((e) => e.kind === "channel_acked" && e.stream_id === 0));

    // Exchange UTF-8 text + binary + empty string (PPID 56)
    const s1 = await client.call({
      cmd: "send_text",
      stream_id: 0,
      payload_hex: Buffer.from("hello bridge!").toString("hex"),
      now_ms: t,
    });
    toServer.push(...s1.pkts);
    const s2 = await client.call({
      cmd: "send_bin",
      stream_id: 0,
      payload_hex: "deadbeef",
      now_ms: t + 1,
    });
    toServer.push(...s2.pkts);
    const s3 = await client.call({
      cmd: "send_text",
      stream_id: 0,
      payload_hex: "",
      now_ms: t + 2,
    });
    toServer.push(...s3.pkts);
    await pump();

    assert.ok(
      srvEvents.some(
        (e) =>
          e.kind === "text" &&
          e.stream_id === 0 &&
          Buffer.from(e.payload_hex, "hex").toString("utf8") === "hello bridge!"
      )
    );
    assert.ok(
      srvEvents.some(
        (e) => e.kind === "binary" && e.stream_id === 0 && e.payload_hex === "deadbeef"
      )
    );
    assert.ok(
      srvEvents.some(
        (e) => e.kind === "text" && e.stream_id === 0 && e.payload_hex === ""
      )
    );
    console.log("[PASS] moonsctp_peer.mjs JSON-line pipe bridge self-test (handshake + DCEP OPEN/ACK + text/binary/empty)");
  } finally {
    client.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
