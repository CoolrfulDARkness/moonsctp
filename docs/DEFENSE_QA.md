# MoonSCTP 评审与答辩核心问答速记（Defense Q&A）

## Q1：如何防止 TSN/SSN 32-bit 与 16-bit 回绕导致队列错乱？
- 严格采用 **RFC 1982 半空间序列算术**（`tsn_lt(a, b)` 通过无符号差值高比特判断严格先后），并专门构造了跨越 `0xFFFFFFFE -> 0x00000001` 的多包乱序、SACK Gap 与 `FORWARD_TSN` 回归测试。
- 在安全审计中额外补齐了**未来 TSN 上界守卫**（拒绝 `cum_tsn_ack >= next_tsn` 的恶意伪造 SACK）与 `MAX_TSN_LOOKAHEAD = 4096` 乱序窗口上限，杜绝跨半空间回绕投毒与 OOM。

## Q2：无状态 4-Way Cookie 握手如何真正抗 SYN Flood，并兼顾 RFC 9260 §5.2.4 合法重发与防劫持？
- `process_stateless_init` 在收到合法 `COOKIE_ECHO` 前**零会话内存分配**：直接将对端参数（端口、VTag、初始 TSN、流数、窗口、时间戳）与 RFC 9260 §5.2.2 Tie-Tags 打包为 **76 字节 format-v2 State Cookie**（44B 载荷 + 32B 纯 MoonBit HMAC-SHA256，64B v1 向后兼容）随 `INIT_ACK` 发回。
- 收到 `COOKIE_ECHO` 时统一执行无短路恒定时间 MAC 校验（`@cookie.ct_eq`）与 TTL 过期校验：`Closed` 状态通过 `MAX_CONSUMED_COOKIES = 256` FIFO 重放表校验后才分配发送/接收队列；已建连（非 `Closed`）状态严格按 **RFC 9260 §5.2.4 Table 12 结构化分类处置**——`M/M` 合法重发（Action D，含 Case E 超期例外）重答 `COOKIE_ACK` 并保持 TCB 完好、`M/X`/`M/0` 同时建连（Action B）更新对端 VTag、`X/X`+匹配 Tie-Tags（Action A）执行 §5.2.4.1 重启重建 TCB、`X/M` 无 Tie-Tag（Action C）静默丢弃，未列入 Table 12 的非法/劫持组合一律静默丢弃，既不阻断正常握手重传也不破坏现有会话。

## Q3：SCTP 多流无队头阻塞（HOL）与 PR-SCTP 跳帧是如何验证的？
- 每条 `stream_id` 独立维护 `next_ssn` 与 `B`/`E` 分片重组缓冲。在 CLI 阶段 3、浏览器交互实验室与混沌仿真中，显式丢弃 Stream 0 首包后，Stream 1..3 消息立即以 0ms 跨流阻塞交付；而 PR-SCTP `MaxRetransmits(n)` / `TimedMs(ms)` 在超限后立即放弃失效分片并发送 `FORWARD_TSN` 解锁接收端。

## Q4：如何证明线格式严格符合 RFC 9260 / RFC 8832，而不是“自写自测”？
- **第一层独立对拍**：`harness/interop_wire.py` 使用纯 Python 标准库独立实现了**无查表按位 Castagnoli CRC-32C** 与全部 **14 类 Chunk 字节级解包器/合成器**，在 Wasm 与 JS 双端完成 **10/10 双向字节级互验**（含非 4 字节对齐填充、76B v2 Cookie MAC、TSN 回绕与规范重编码逐字节一致）。
- **第二层工业参考实现实时实线互操作**：`harness/pion_interop/` 在 Linux CI 中直接连接业界标准 Go WebRTC SCTP 实现 **`github.com/pion/sctp`**，双向实跑 **`pion/sctp` Client ⇄ `moonsctp` Server** 与 **`moonsctp` Client ⇄ `pion/sctp` Server** 的真实 4-Way Cookie 握手、多流 DATA + SACK 交付、以及 RFC 8832 `DATA_CHANNEL_OPEN`/`ACK` 与 PPID 50/51/53/56 逐字节互验（2/2 套件全过）。

## Q5：Threat Model 与 Non-Goals 是什么？
- **已覆盖（`v0.7.3`）**：纯内存安全、零外部依赖、零 FFI 的 Sans-I/O **RFC 9260 完整 SCTP（含多宿主 IPv4/IPv6 地址协商、§5.4 64-bit HMAC-SHA256 路径验证、§6.4.1 故障切换、per-path 拥塞控制与 §7.3/§10 PMTU/ICMP 抗伪造提示）+ RFC 3758 PR-SCTP + RFC 8831/8832 WebRTC DataChannel DCEP（`dcep/`）** 协议栈；覆盖抗 SYN Flood、Table 12 防劫持与 `COOKIE_ECHO`/`SHUTDOWN_COMPLETE(T=1)` 捆绑隔离、§8.4 无状态 OOTB（含 0-chunk 免疫）、CRC-32C/VTag/Port 校验、0-byte DATA `ABORT(Cause 9)`、未来 SACK 防护、严格 RFC 3629 UTF-8 / DTLS 流奇偶与碰撞校验及 `RecvTracker` / `MAX_PATHS` OOM 防护（全仓 **177 项测试**三端全绿 + `examples/udp_tunnel` Native **12 项**）。
- **明确 Non-Goals**：不直接操作 OS Raw/UDP Socket FFI（纯 Sans-I/O 架构边界，UDP/DTLS 封装由宿主负责，独立示例 `examples/udp_tunnel` 演示 RFC 6951 Native 隧道）；不含独立扩展 RFC（RFC 4895 SCTP-AUTH 加密认证、RFC 6525 动态流重置、RFC 5061 ASCONF 动态改址、RFC 8260 I-DATA 交错调度、RFC 8899 主动 DPLPMTUD 探测）；不承诺 JIT 下的硬件级微架构恒定时间。
