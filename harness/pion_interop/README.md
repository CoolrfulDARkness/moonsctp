# MoonSCTP <-> Go `github.com/pion/sctp` Live Wire Interop (`harness/pion_interop`)

This isolated Go harness executes live bidirectional RFC 9260 SCTP + RFC 8832 WebRTC DCEP wire exchanges between the industry-standard Go WebRTC SCTP stack (**`github.com/pion/sctp`**) and pure MoonBit **`CoolrfulDARkness/moonsctp`** (compiled to JS ESM via `harness/pion_bridge` and driven over a JSON-line pipe `net.Conn`).

## Scenarios Verified

1. **`pion/sctp` Client <-> `moonsctp` Server**:
   - Full 4-way stateless HMAC-SHA256 Cookie handshake (`INIT` -> `INIT_ACK` -> `COOKIE_ECHO` -> `COOKIE_ACK`)
   - RFC 8832 `DATA_CHANNEL_OPEN` (`0x03`, PPID 50) -> automatic `DATA_CHANNEL_ACK` (`0x02`, PPID 50) on Streams 0 (Reliable Ordered) & 2 (Reliable Unordered)
   - Bidirectional multi-stream UTF-8 String (PPID 51), Binary (PPID 53), and RFC 8831 §6.6 Empty String (PPID 56) delivery
2. **`moonsctp` Client <-> `pion/sctp` Server**:
   - Full 4-way Cookie handshake initiated by `moonsctp`
   - Byte-exact RFC 8832 `DATA_CHANNEL_OPEN` verification on Streams 0 (Reliable) & 2 (PartialReliableTimedUnordered, 200 ms) -> `DATA_CHANNEL_ACK`
   - Multi-stream String (PPID 51) & Binary (PPID 53) delivery verified by `pion/sctp`

## Running Locally

```bash
# 1. Build the MoonBit JS ESM wire bridge
moon build harness/pion_bridge --target js --release

# 2. Verify the Node.js JSON-line pipe bridge (no Go required)
node harness/pion_interop/test_bridge.mjs

# 3. Run live Go pion/sctp <-> moonsctp bidirectional interop (requires Go 1.22+ and Node.js 22+)
cd harness/pion_interop
go mod tidy
go run .
```
