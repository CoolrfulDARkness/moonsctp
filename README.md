# moonsctp

**纯 MoonBit 实现、Sans-I/O 架构的 IETF RFC 9260（SCTP）、RFC 3758（PR-SCTP）与 RFC 8831/8832（WebRTC DataChannel / DCEP）多流可靠传输协议栈**

> **「零 C/FFI」的准确表述**：项目源码零 C/FFI 绑定（不含 FFI 声明、不链接任何第三方 C 库）；native 产物仅链接 MoonBit 工具链自带的标准 runtime（含 socket/iocp 等运行时源）。

> MoonBit 生态首个完整覆盖 **Castagnoli CRC-32C（4 路切片查表）+ 无状态抗 SYN Flood HMAC-SHA256 4-Way Cookie 握手 + 全部 14 类 RFC 9260/3758 Chunk 编解码 + 多流独立交付（彻底消除队头阻塞）+ RFC 1982 32-bit TSN 回绕算术 + SACK / 拥塞控制 / RTO + RFC 3758 PR-SCTP `FORWARD_TSN` 部分可靠跳帧 + RFC 9260 多宿主多路径管理与故障切换** 的纯 MoonBit 传输层协议栈。填补 MoonBit **WebRTC DataChannel** 缺失的核心传输层拼图，一套核心代码原生运行于 **Wasm / JS / Native** 三端。

> **当前发布版本：`v0.6.1`（红队安全与 RFC 9260/8832 符合性全面加固，基于 `v0.6.0` WebRTC DataChannel DCEP + Go `pion/sctp` 实时双向互操作）**——修复 OOTB 0-chunk 越界防线、`COOKIE_ECHO` / `SHUTDOWN_COMPLETE(T=1)` 捆绑与 `vtag=0` 认证闭环、RFC 8832 §6 `Connecting` 态强制有序与 DTLS 流奇偶校验、PR-SCTP `flightsize` 守恒、RFC 9260 §3.3.1 `28B` PMDCS 报头开销（`DEFAULT_AM_DCS=1472`）及 0-byte DATA `ABORT(Cause 9)`，全仓测试 **145 项**。

- **在线零安装交互实验室（GitHub Pages）**：<https://coolrfuldarkness.github.io/moonsctp/>
  - 实时在浏览器本地运行编译自纯 MoonBit 的 `web_api` 状态机：调节丢包率与乱序开关对比 **4-Stream SCTP vs 单流 HOL 阻塞**、实测 **RFC 3758 PR-SCTP `FORWARD_TSN` 跳帧解锁**、一键演练 **5 类红队安全攻防 + 基线对照（6 模式全量）与线级报文 Hex 检视**。
- **安装使用（mooncakes.io）**：
  ```bash
  moon add CoolrfulDARkness/moonsctp        # 最新版（当前 v0.6.1）
  moon add CoolrfulDARkness/moonsctp@0.6.1  # 显式固定版本
  ```

---

## 核心特性

- **源码零外部依赖、零 FFI 绑定、零 `unsafe`、纯 Sans-I/O**：状态机仅消费/产出 `Bytes` 报文与显式 `now_ms : UInt64` 时钟，不耦合任何 OS Socket 或线程模型，无缝适配 `moonbitlang/async`、Wasm 浏览器、边缘网关与确定性仿真测试。（native 产物仅链接 MoonBit 工具链自带标准 runtime，见上方措辞说明。）
- **高速 4 路切片查表 Castagnoli CRC-32C（`crc32c`）**：严格遵循 RFC 9260 §6.8 / Appendix A 小端校验和，Native 端吞吐高达 **875 MB/s**，Wasm 端 **652 MB/s**。
- **无状态抗 SYN Flood 4-Way Cookie 握手（`cookie`）**：`process_stateless_init` 在收到合法 `COOKIE_ECHO` 前**零会话内存分配**，76 字节 format-v2 状态 Cookie（含 RFC 9260 §5.2.2 Tie-Tags，64B v1 向后兼容）由纯 MoonBit HMAC-SHA256 保护、恒定时间验 MAC 并强制过期与防重放校验。
- **全部 14 类 Chunk 精确线级编解码（`packet`）**：覆盖 `DATA`, `INIT`（含 `0xC000` Forward-TSN TLV）, `INIT_ACK`（含 `0x0007` Cookie TLV）, `SACK`, `HEARTBEAT`, `HEARTBEAT_ACK`, `ABORT`, `SHUTDOWN`, `SHUTDOWN_ACK`, `ERROR`, `COOKIE_ECHO`, `COOKIE_ACK`, `SHUTDOWN_COMPLETE` 与 `FORWARD_TSN`（`0xC0`），完整实现 RFC 9260 §3.2 未知 Chunk 高 2 位处理与 RFC 1982 32-bit TSN / 16-bit SSN 回绕算术。
- **多流无队头阻塞 + RFC 3758 PR-SCTP（`association`）**：
  - 每条 `stream_id` 独立维护 `next_ssn` 与 `B`/`E` 分片重组队列，同时支持 `U=1` 无序交付，单流丢包绝不阻塞其他并发流；
  - 三要素完备的 `SACK` 上报（Cumulative TSN + Gap Ack Blocks + Duplicate TSNs，含 64 项工程上限截断保护）、3-dup 快速重传、Jacobson/Karels RTO 指数退避、Slow Start / Congestion Avoidance 拥塞控制；
  - 支持 `Reliable`、`MaxRetransmits(n)`、`TimedMs(ms)` 三种可靠性策略，超限自动放弃分片并发送 `FORWARD_TSN` 即时解锁接收端。
- **RFC 9260 核心符合性（0.4.0 阶段 A，单路径）**：§5.2.4 Table 12 全判定（Action A 重启重建 TCB + `Event::Restart` / B 同时建连 / C 迟到 Cookie / D 合法重发，未列组合静默丢弃）、§5.2.1 Item B、§5.2.2 Tie-Tags（76B v2 Cookie）、§5.2.3、§5.2.6 Stale Cookie ERROR、§8.4 无状态 `handle_ootb` 矩阵、§9.2 关闭补全 + T5-shutdown-guard、§16 失败上限（`Max.Init.Retransmits=8` / `Association.Max.Retrans=10` / `RTO.Min=1s`）、§6.1 零窗口探测 + Max.Burst=4、§7.2.4 Fast Recovery、I 位（§3.3.1 定义）、§3.3.10.1 无效流 ERROR(cause 1)、§3.2.1/§3.2.2 Unrecognized Parameter(8)。
- **RFC 9260 多宿主与路径管理（0.5.0 阶段 B）**：
  - **双地址协商与路径表**（§3.3.2.1.1/.2/.5、§5.1.2）：INIT/INIT ACK 携带 IPv4/IPv6 地址 TLV，对端地址集合并去重（源地址领先、`MAX_PATHS` 截断），`Config::local_addresses` 非空即进入多宿主模式（空数组保持 v0.4.0 单路径字节级兼容）；
  - **路径验证与心跳引擎**（§5.4、§8.3）：64-bit HMAC-SHA256 nonce 恒定时间校验、逐路径 HB.interval 周期探测 + 确定性抖动 + 指数退避、`Event::PathActive`/`PathInactive` 路径状态事件；
  - **路由发送与故障切换**（§6.4、§6.4.1）：新数据走主路径、主路径失效自动切换 ACTIVE 备选、快速重传保持原路径、T3 重传在备选间轮转换址且 flightsize 电荷随块迁移；宿主侧 `handle_packet_from(raw, now, from)` + `poll_outbound_routed()` 逐包路由；
  - **per-path 拥塞控制与 PMTU**（§7.2、§7.3）：逐路径独立 cwnd/ssthresh/RTO/flightsize（SACK 按块归属路径更新、T3 故障折叠逐路径隔离）、AMDCS = min(PMDCS) 驱动分片、ICMP Packet Too Big 降级（`MIN_PMTU=512` 下限、不重分片已入队分片）与 §10 `handle_icmp_hint`（伪造嵌入包拒绝、unreachable T=1-ABORT）；
  - **ULP 路径控制 API**（§11.1.6/11.1.9/11.1.10/§14.3）：`set_primary` / `change_heartbeat` / `request_heartbeat` / `paths()` 快照 / `path_at` / `path_count` / `primary_path_index` / `matches_tcb`；§5.2.4 Restart 与 §8.4 OOTB 均具备多宿主维度（重启后路径表按握手地址重建；同时建连 Action B 收敛双地址对）。
- **RFC 8831 / RFC 8832 WebRTC DataChannel 建连协议（`dcep/`，v0.6.0）**：
  - 零外部依赖、三端全兼容，内置标准 WebRTC PPID（`50` DCEP / `51` String / `53` Binary / `56` Empty String / `57` Empty Binary）及全部 6 类通道模式（`0x00`/`0x80`/`0x01`/`0x81`/`0x02`/`0x82`）的精确 `DATA_CHANNEL_OPEN`/`ACK` 线级编解码与严格 RFC 3629 UTF-8 校验；
  - `DataChannelManager` 按 RFC 8832 §6 DTLS 角色执行奇偶流分配（Client 偶数 / Server 奇数）、流碰撞拦截、自动回送 `DATA_CHANNEL_ACK`、RFC 8831 §6.6 空消息零字节哨兵处理，并将通道可靠性参数自动映射至 `@association.SendOptions`；
  - 经 **`harness/pion_interop/`** 在 Linux CI 中与业界标准 Go WebRTC SCTP 实现 **`github.com/pion/sctp`** 实时完成双向 4-Way Cookie 握手、多流 DATA + SACK 及 RFC 8832 DCEP 实线互操作验证。

---

## 快速体验（一键运行）

### 1. 直接添加为依赖或在线体验浏览器实验室
```bash
moon add CoolrfulDARkness/moonsctp
```
- 零安装在线实验室：<https://coolrfuldarkness.github.io/moonsctp/>
- 本地构建并验证浏览器 JS ESM 实验室包：
```bash
moon build web_api --target js --release
node examples/web-demo/smoke.mjs
```

### 2. 运行 5 阶段端到端 CLI 实景演示
```bash
moon run cmd/main
```
演示依次执行：
1. RFC 9260 §6.8 / Appendix A Castagnoli CRC-32C、RFC 4231 HMAC-SHA256 Cookie 与 RFC 1982 TSN 回绕自检；
2. 无状态抗 SYN Flood 4-Way Cookie 握手与 `HEARTBEAT` 保活；
3. **跨流无队头阻塞实景对比**：故意丢弃 Stream 0 首包，Stream 1 三条消息零阻塞立即交付，快速重传补齐后 Stream 0 完整交付；
4. **15% 丢包 + 乱序 + 重复包混沌仿真**（20/20 多分片无损收敛）与 **RFC 3758 PR-SCTP `FORWARD_TSN` 跳帧解锁**；
5. 实时安全对抗演练：单比特 CRC-32C 篡改拦截、单比特 HMAC Cookie 篡改拦截、错 VTag 伪造 `ABORT` 静默免疫。

### 3. 运行全量三端测试（145 项，0 警告）
```bash
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
```

### 4. 运行跨语言线级对拍（Python 独立解包器 + Go `pion/sctp` 实时双向互操作）
```bash
# 4a. 零依赖 Python 独立 RFC 9260 解包器与按位 CRC-32C 双向对拍（10/10 PASSED）
python harness/interop_wire.py

# 4b. Go github.com/pion/sctp 工业参考实现实时双向互操作（Linux CI 自动执行，需 Go 1.22+ & Node 22+）
moon build harness/pion_bridge --target js --release
node harness/pion_interop/test_bridge.mjs
(cd harness/pion_interop && go mod tidy && go run .)
```

### 5. 运行独立 RFC 6951 SCTP-over-UDP 真实 OS 套接字环回隧道（Native）
独立子模块 [`examples/udp_tunnel/`](examples/udp_tunnel/README.md) 隔离引入 `moonbitlang/async`（核心库 `moon.mod` 始终保持**零外部依赖**），基于真实 `127.0.0.1` OS UDP 套接字（`UdpServer` / `UdpClient`）跑通无状态 4-Way Cookie 握手、Stream 0/1/2 并发有序/无序交付 + 丢包 3-SACK 快速重传、PR-SCTP `FORWARD_TSN` 跳帧、`HEARTBEAT` 保活与优雅 3-Way `SHUTDOWN`：
```bash
cd examples/udp_tunnel
moon update
moon test --target native -d    # 4 项真实 UDP 自动化端到端测试
moon run cmd --target native    # 4 阶段实时 UDP 环回隧道演示
```

### 6. 代码调用示例（Sans-I/O 无状态握手与多流通信）
```moonbit nocheck
let c_cfg = @moonsctp.client_config(5000U, 5001U, 0x11223344U, 1000U)
let s_cfg = @moonsctp.server_config(
  5001U,
  5000U,
  0x55667788U,
  2000U,
  b"server-hmac-cookie-secret-key-01",
)
let client = @moonsctp.new_client(c_cfg)
let server = @moonsctp.new_server(s_cfg)
let (_c_pkts, _s_pkts) = @moonsctp.run_handshake_loop(client, server, 1000UL)

client.send(b"hello stream 0", @moonsctp.reliable_opts(0U), 1010UL)
client.send(b"hello stream 1", @moonsctp.partial_retransmit_opts(1U, 2), 1010UL)
for pkt in client.poll_outbound() {
  let _events = server.handle_packet(pkt[:], 1020UL)
}
```

---

## 威胁模型与非目标边界（Threat Model & Non-Goals）

### 已防护的协议与资源安全威胁（由 47 项独立对抗测试覆盖）
- **线级报文篡改与畸形帧 DoS**：强制小端 Castagnoli CRC-32C 校验、4 字节边界对齐（发送侧零填充、接收侧按 RFC 9260 §3.2 忽略填充字节）、RFC 9260 §3.2 未知关键 Chunk 阻断、0-chunk OOTB 静默免疫、0 字节 DATA 依 RFC 9260 §3.3.1 回 `ABORT(Cause 9)` 拆除关联、截断包与非法 Chunk 长度拒绝。
- **SYN Flood 与 Cookie 伪造/重放/劫持（RFC 9260 §5.2.4 Table 12 结构化分类）**：`process_stateless_init` 零会话分配签发 76B format-v2 HMAC-SHA256 Cookie（含 §5.2.2 Tie-Tags，64B v1 向后兼容）；`open_cookie` 采用无短路恒定时间 MAC 比对与严格过期校验；已建连状态（非 `Closed`）收到 `COOKIE_ECHO` 时先做与建连路径一致的恒定时间 HMAC/格式校验，再按 **Table 12 结构化分类处置：`M/M` 合法重发（Action D）重答 `COOKIE_ACK` 并完整保持关联（超期但双 Tag 匹配仍视为有效，Case E）；`M/X`/`M/0` 同时建连（Action B）从 Cookie 更新对端 VTag；`X/X`+Tie-Tag 匹配的重启（Action A）按 §5.2.4.1 重建 TCB 并上报 `Event::Restart`；`X/M`+无 Tie-Tag 迟到自有 Cookie（Action C）静默丢弃；未列入 Table 12 的组合（他关联 Cookie、伪造/错配 Tie-Tag 等）一律静默丢弃**——防劫持由「结构化白名单 + 默认静默丢弃」保证，伪造报文既不破坏会话也不产生任何回包；带 FIFO 容量上限（256）的已消费 Cookie 摘要表在 `Closed` 状态防重放建连与防内存泄漏（关联拆除后重放同 Cookie 仍拒绝）；已建连/关闭中收到重复 `COOKIE_ACK` 按 §5.2.5 静默丢弃（`Closed`/`CookieWait` 注入仍拒绝）。
- **跨会话注入与状态机破坏**：全报文强制校验源/目的端口与 Verification Tag；错 VTag 伪造 `ABORT` 按 RFC 9260 §8.5.1 静默忽略；拒绝指向未来的恶意 SACK（`cum_tsn_ack >= next_tsn`）与过时/倒退 `FORWARD_TSN`；OOTB 包经 §8.4 矩阵处置（ABORT 丢弃 / ERROR 与 COOKIE ACK 丢弃 / 其余回 ABORT(T=1)），伪造者无法从响应区分关联存在性。
- **接收端 OOM 与窗口溢出攻击**：四层防 OOM DoS 硬上限约束（① 单条重组消息 `max_message_size`；② 全局接收缓冲 `max_recv_buf` 与每流 `MAX_PENDING_ORDERED_PER_STREAM = 128`；③ TSN 前跳 `MAX_TSN_LOOKAHEAD = 4096` 与乱序条目 `MAX_OOO_TSNS = 1024`；④ SACK 上报截断 `MAX_SACK_GAPS/DUPS = 64`），并对 `a_rwnd >= 0x80000000U` 实施饱和钳位避免有符号整型溢出锁死拥塞窗口。

### 明确非目标（Non-Goals）
- **传输加密与身份认证（DTLS / RFC 4895 SCTP-AUTH）**：遵循 WebRTC DataChannel 分层模型，机密性与端点身份认证应由外层 DTLS/TLS 通道承载，本库不实现对称加密或证书体系；`cookie_secret` 应由宿主应用使用密码学安全随机源生成并定期轮换。
- **动态流重置（RFC 6525）与系统 Socket FFI**：流数在握手阶段协商固定；核心库坚持纯 Sans-I/O、零 OS 套接字/线程 FFI，网络 I/O 与时钟由宿主驱动。

---

## 三端实测性能基准（`moon bench`）

以下为本机（Windows AMD64，MoonBit `moon 0.1.20261119` / `moonc v0.10.22`，MSVC `14.44`）12 项基准实测结果（可通过 `moon bench bench` 复现）：

> **工具链版本记录**：CI 执行 `moon version --all` 记录实际版本；与本文档记录的 `0.1.20261119` 不一致时输出 `::warning::`（不阻断）。原因：MoonBit 官方分发只提供 `latest` 通道，无法固定安装指定版本。 截至 2026-11-30（历史 `v0.3.x` 阶段），CI 实际安装到的是 `moon 0.1.20261126`（`moonc v1.0.0-rc1`），当时 `moon fmt --check`、`.mbti` 契约校验、`moon check -d`、三端各 55 项测试与 Python 线级对拍全部通过。截至 2026-12-17，CI 实际安装到的是 `moon 0.1.20261207`（`moonc v1.0.0-rc2`）：`web_api/moon.pkg` 已按新版规范显式声明 `pkgtype(kind: "foreign_library")`，仓库 `NOTICE` 的 verbatim 块已同步刷新为该版本捆绑 moonbitlang/core 的 NOTICE（新增 `async/websocket/utf8_dfa.mbt` 的 UTF-8 DFA Zlib 署名），当前 `v0.6.1` 在新版工具链下 `moon fmt --check`、`moon check -d`、三端各 145/145 测试、Python 线级对拍与 Linux Go `pion/sctp` 实时互操作全部通过。

| # | 基准项 | Wasm (`mean ± σ`) | JS (`mean ± σ`) | Native MSVC (`mean ± σ`) |
| :---: | :--- | ---: | ---: | ---: |
| 1 | Castagnoli CRC-32C (1KB) | 1.57 µs (~652 MB/s) | 1.73 µs (~592 MB/s) | **1.17 µs (~875 MB/s)** |
| 2 | Castagnoli CRC-32C (16KB) | 23.61 µs (~694 MB/s) | 27.59 µs (~594 MB/s) | **21.03 µs (~779 MB/s)** |
| 3 | HMAC-SHA256 Cookie `seal` | 3.73 µs ± 252 ns | 7.95 µs ± 498 ns | **2.82 µs ± 159 ns** |
| 4 | HMAC-SHA256 Cookie `open` | 4.12 µs ± 293 ns | 10.83 µs ± 1.44 µs | **3.03 µs ± 191 ns** |
| 5 | `Packet::encode_packet` (1KB DATA) | **9.97 µs ± 467 ns** | 42.65 µs ± 4.42 µs | 10.00 µs ± 598 ns |
| 6 | `Packet::decode_packet` (1KB + CRC-32C) | 3.37 µs ± 172 ns | 10.61 µs ± 1.33 µs | **2.48 µs ± 171 ns** |
| 7 | 多 Chunk 捆绑编解码 (DATA+SACK+HB) | 8.24 µs ± 208 ns | 47.84 µs ± 8.42 µs | **7.00 µs ± 449 ns** |
| 8 | 无状态 `process_stateless_init` | 5.63 µs ± 151 ns | 15.54 µs ± 1.63 µs | **5.14 µs (~195K/s)** |
| 9 | 完整 4-Way Cookie 握手端到端 | 22.20 µs (~45K/s) | 45.37 µs (~22K/s) | **16.65 µs (~60K/s)** |
| 10 | 单条 1KB DATA `send+handle+SACK` | 17.41 µs ± 814 ns | 73.63 µs ± 6.61 µs | **10.28 µs ± 336 ns** |
| 11 | 多分片 8KB (7 分片) 端到端重组交付 | 177.89 µs ± 17.65 µs | 558.66 µs ± 25.33 µs | **76.38 µs (~107 MB/s)** |
| 12 | 4 并发流 16 消息多流交付 | 227.89 µs ± 15.30 µs | 427.93 µs ± 35.23 µs | **78.44 µs (~204K msgs/s)** |

---

## 仓库架构与文档导航

```text
moonsctp/
├── crc32c/              # 4 路切片查表 Castagnoli CRC-32C (RFC 9260 §6.8 / Appendix A)
├── cookie/              # 纯 MoonBit HMAC-SHA256 无状态抗 SYN Flood 状态 Cookie
├── packet/              # 12B 公共头 + 全部 14 类 RFC 9260/3758 Chunk + RFC 1982 序列算术
├── association/         # Sans-I/O SCTP/PR-SCTP 状态机 + 22 大混沌网络仿真（含 7 项多宿主全链 chaos）+ 47 项安全对抗测试 + 9 项 RFC 9260 符合性表驱动测试 + 32 项多宿主专项测试
├── dcep/                # RFC 8831/8832 WebRTC DataChannel Establishment Protocol (PPID 50/51/53/56/57 + 6 类通道编解码 + DataChannelManager)
├── web_api/             # 面向浏览器/JS ESM 的纯 MoonBit 实验室导出包 (HOL / PR-SCTP / 红队演练)
├── cmd/main/            # 5 阶段一键可运行实景演示 CLI
├── bench/               # 12 项三端性能基准套件 (moon bench)
├── harness/             # 零依赖 Python 独立 RFC 9260 解包器 (10/10) + Go pion/sctp 实时双向互操作桥接与套件 (pion_bridge/ + pion_interop/)
├── examples/
│   ├── udp_tunnel/      # 独立 RFC 6951 SCTP-over-UDP 真实 OS 套接字环回隧道（Native moonbitlang/async）
│   ├── web-demo/        # 零安装浏览器交互实验室 (GitHub Pages) + Node 22 ESM 冒烟脚本
│   └── consumer/        # 独立外部消费工程（直接依赖 mooncakes.io 已发布包验证）
└── docs/
    ├── ARCHITECTURE.md      # 分层架构、RFC 9260/3758/1982 逐条款覆盖矩阵与范围边界
    ├── SECURITY_AUDIT.md    # 红队安全对抗审计与 7 项缺陷修复闭环实录
    ├── VERIFICATION_LOG.md  # 五层验证闭环、混沌仿真与双向线级对拍实录
    └── ROADMAP.md           # 前瞻开发路线图 (v0.7.0 → v1.0.0+)
```

- 详细架构设计、RFC 逐条款覆盖矩阵与非目标边界说明：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- 红队安全审计实录：见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)。
- 五层验证闭环与工程防错实录：见 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)。
- 后续演进路线图：见 [`docs/ROADMAP.md`](docs/ROADMAP.md)。

---

## 开源协议

本项目采用 [Apache-2.0](LICENSE) 开源协议。

## 许可与第三方署名（License & Third-Party Notices）

- 本项目源代码以 **Apache-2.0** 许可证发布，许可证全文见 `LICENSE`；第三方署名汇总见根目录 `NOTICE`。
- 编译产物（GitHub Pages 部署的 `web_api.js`）为内嵌 MoonBit 标准库 **`moonbitlang/core`** 的 Object 形式衍生作品：`moonbitlang/core` 以 **Apache-2.0** 许可发布，版权归 **International Digital Economy Academy（IDEA）** 所有，源码见 <https://github.com/moonbitlang/core>。
- 依据 **Apache-2.0 §4(d)**，`moonbitlang/core` 的 NOTICE 署名以可读形式保留于以下位置：
  1. 仓库根目录 `NOTICE`（含 `moonbitlang/core` NOTICE 全文逐字副本）；
  2. Pages 产物随附的 `NOTICE.txt` 与 `LICENSE.txt`，由 `scripts/stamp-notices.mjs` 在 Pages 构建时自动复制并随包分发；
  3. 编译产物文件头部的署名横幅（由 `scripts/stamp-notices.mjs` 自动写入）；
  4. 演示页面页脚的 Apache-2.0 / `moonbitlang/core` / NOTICE 署名链接。
- 本项目为对公开技术标准（RFC 9260、RFC 3758、RFC 6951、RFC 1982、RFC 2104、RFC 4231 等公开标准文本）的自主实现，未移植或改编任何第三方项目的源码；引用来源即上述公开标准文本。

---

## AI 辅助使用说明

本项目在开发过程中使用了对话式大模型编程助手（Claude / GPT 类编码助手，配合命令行工具运行）。为便于评审与复核，如实说明参与范围与人工把关方式：

- **参与环节**：协议编解码与状态机的骨架初稿、测试与对抗用例的扩写、`harness/interop_wire.py` 独立 Python 解包器初稿、文档与 README 措辞整理、CI 工作流配置初稿。
- **不参与的环节**：许可证选择、安全结论（`docs/SECURITY_AUDIT.md` 中的缺陷定级与"是否闭环"的判定）、发布决策——均由维护者独立判断并承担责任。
- **人工核验方式（每次提交前可复跑，全部为可核对的事实）**：
  1. **RFC 官方向量对拍**：RFC 3720 Appendix B.4 Castagnoli CRC-32C 官方校验值（`0xE3069283`、`0x46DD794E` 等；CRC-32C 算法见 RFC 9260 §6.8 / Appendix A）与 RFC 4231 HMAC-SHA256 用例逐字节比对。
  2. **三端全量回归**：`moon test --target wasm -d` / `js -d` / `native -d` 各 **145/145** 通过，0 警告。
  3. **跨语言与工业参考实现互操作**：零依赖 `python harness/interop_wire.py`（双向 **10/10 PASSED**）+ Linux CI 实时 Go `github.com/pion/sctp` 双向实线互操作（`harness/pion_interop/`，**2/2 套件 PASSED**）。
  4. **工程门禁**：`moon fmt --check`、`moon info && git diff --exit-code -- '*.mbti'`、`moon check -d` 必须全绿；Linux 与 Windows MSVC 双平台 CI 复跑同一套门禁。
- **责任归属**：所有合入改动均经维护者审阅 diff 并通过上述门禁后才进入 `main`；AI 生成的内容不构成任何安全或正确性承诺，最终以测试与对拍结果为准。

---

## 作者 / 维护者

- **作者 / 维护者**：GitHub [@CoolrfulDARkness](https://github.com/CoolrfulDARkness)（账号 ID `224684553`）
- **仓库**：<https://github.com/CoolrfulDARkness/moonsctp>
- **许可证**：Apache-2.0（全文见 [`LICENSE`](LICENSE)，第三方署名见 [`NOTICE`](NOTICE)）
- **提交身份**：历史提交中出现的 `Alienation <user@example.com>` 是早期本地机器的占位身份，已通过根目录 [`.mailmap`](.mailmap) 归并到同一维护者，`git shortlog -sne` 只显示一个作者。

