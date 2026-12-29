# MoonSCTP 安全对抗审计实录（Security Audit Log）

本文档记录对 `CoolrfulDARkness/moonsctp`（RFC 9260 SCTP + RFC 3758 PR-SCTP + RFC 8831/8832 WebRTC DCEP）执行的红队对抗审计基线（早期单路径加固提交 `c492275`）以及 **`v0.4.0`（RFC 9260 阶段 A 符合性）、`v0.5.0`/`v0.5.1`（多宿主阶段 B 与验收加固）、`v0.6.0`/`v0.6.1`（WebRTC DCEP 与红队深度对抗加固）与 `v0.7.0`（16 路 CRC-32C、可观测性、UDP 隧道 CLI 与红队修复）** 的演进控制面与全量回归结果。

---

## 审计范围

- 校验和层：`crc32c/crc32c.mbt`（Castagnoli CRC-32C 16 路切片查表，8/4/1 尾部与 4 路标量参考）
- 无状态 Cookie 层：`cookie/hmac_sha256.mbt`（纯 MoonBit HMAC-SHA256 抗 SYN Flood 76B format-v2 状态 Cookie，64B v1 向后兼容，无短路恒定时间 `ct_eq`）
- 线格式编解码层：`packet/`（12B 公共头 + 全部 14 类 Chunk + IPv4/IPv6 地址 TLV + RFC 1982 序列算术）
- Sans-I/O 关联与多宿主状态机：`association/assoc.mbt`、`association/ootb.mbt`、`association/send_queue.mbt`、`association/recv_queue.mbt`、`association/path.mbt`、`association/multihoming.mbt`、`association/multihoming_send.mbt`
- WebRTC DataChannel 信令层（`v0.6.0`）：`dcep/types.mbt`、`dcep/codec.mbt`、`dcep/manager.mbt`（RFC 8831/8832 DCEP + 严格 RFC 3629 UTF-8 校验）

---

## 基线审计闭环的 7 项缺陷（提交 `c492275`，含 v0.4.0/v0.5.x 演进注记）

| 编号 | 级别 | 问题描述 | 修复方案与 v0.4.0/v0.5.x 演进状态 | 回归测试 |
| :---: | :---: | :--- | :--- | :--- |
| **P0-1** | **P0** | `process_stateless_init` 与 `handle_packet` 缺少端口校验；已建连服务端收到 `COOKIE_ECHO` 时未做规范判定导致会话可被劫持；`consumed_cookies` 无容量上限 | 强制校验 `dst_port`/`src_port` 与 `MAX_CONSUMED_COOKIES = 256` FIFO 重放表。*基线 `c492275` 曾采取「仅 `Closed` 态接受 `COOKIE_ECHO`」的过严限制；已于 `v0.3.3` / `v0.4.0` 升级为 **RFC 9260 §5.2.4 Table 12 结构化分类处置***（`handle_cookie_echo_tcb`）：先做恒定时间 HMAC/格式校验，再按 `M/M` Action D（合法重发重答 `COOKIE_ACK`，含 Case E 超期例外）、`M/X`·`M/0` Action B（同时建连）、`X/X`+Tie-Tags Action A（§5.2.4.1 重启重建 TCB）、`X/M` Action C（迟到 Cookie 静默丢弃）分类，未列入 Table 12 的组合一律静默丢弃——既完整修复首枚 `COOKIE_ACK` 丢失后的握手收敛，又通过结构化白名单保持防劫持语义 | `adv 26`, `adv 27`, `t12 01`–`03`, `chaos 06`–`09` |
| **P0-2** | **P0** | `on_sack` / `ack_up_to` 未拒绝指向未来的 `cum_tsn_ack >= next_tsn` 与越界 Gap Ack Block，恶意对端可静默破坏未发送队列 | 增加 `!tsn_lt(cum_tsn, self.next_tsn)` 与 Gap 边界校验，非法未来确认直接丢弃 | `adv 28` |
| **P0-3** | **P0** | `RecvTracker` 存在无界 OOM DoS 面（`out_of_order_tsns`、全局 `buffered_bytes`、单流 `pending_ordered`、`build_sack` 数组均无上限） | 增设 5 项硬上限：`MAX_TSN_LOOKAHEAD = 4096`、`MAX_OOO_TSNS = 1024`、`MAX_PENDING_ORDERED_PER_STREAM = 128`、`MAX_SACK_GAPS = 64`、`MAX_SACK_DUPS = 64` 与 `max_recv_buf` | `adv 30` |
| **P1-1** | **P1** | 过时/倒退 `FORWARD_TSN` 的 `ft.streams` 更新位于 `tsn_gt(ft.new_cum_tsn, self.cum_tsn)` 判断外部，可误推有序流 `next_ssn` | 将 `ft.streams` 循环移入 `tsn_gt(...) && tsn_diff(...) <= MAX_TSN_LOOKAHEAD` 守卫内部 | `adv 29` |
| **P1-2** | **P1** | `a_rwnd >= 0x80000000U` 经 `reinterpret_as_int()` 溢出为负有符号整数，导致拥塞窗口锁死 | 引入 `u32_to_i32_sat` 饱和钳位，应用于 `peer_rwnd` 与 `base_arwnd` | `adv 30` |
| **P1-3** | **P1** | `Crc32c.state` 缺少 `priv` 封装，外部可篡改校验寄存器 | 改为 `priv mut state : UInt32`，刷新 `crc32c/pkg.generated.mbti` | `.mbti` 契约 |
| **P1-4** | **P1** | 收包热路径重复计算两次 CRC-32C，且捆绑 `ABORT` 未清空 `send_q`/`recv_t` | 移除 `assoc.mbt` 收包路径冗余校验（收包验签始终仅由 `packet::decode_packet` 单次完成）；捆绑 `ABORT` 清空发送/接收队列及 `hb_outstanding`。*注：`v0.5.0` 多宿主阶段 B 引入 `multihoming.mbt::append_address_tlvs` 拼接发包侧地址 TLV 后的单次重算校验和，因此 `association/moon.pkg` 重新以运行时依赖引入 `crc32c`，收包单次验签不变* | 全量 177 项回归 |

---

## v0.4.0 / v0.5.x 新增协议与多宿主安全控制面

- **§5.2.2 76B format-v2 State Cookie 与 Tie-Tags**：`cookie/hmac_sha256.mbt` 签发 76B v2 Cookie（44B 载荷含 `format_version` 与 64-bit Tie-Tags + 32B HMAC-SHA256，64B v1 向后兼容）；`open_cookie` 先校长度、再无短路恒定时间 `@cookie.ct_eq` 验 MAC、再防下溢校验 `now_ms < created_ms || now_ms - created_ms > lifetime_ms`。
- **§8.4 无状态 OOTB 防探测矩阵（`association/ootb.mbt`）**：对 demux 失配报文按 RFC 9260 §8.4 八步处置（ABORT/ERROR/COOKIE ACK/SHUTDOWN COMPLETE 静默丢弃，SHUTDOWN ACK 回 SHUTDOWN COMPLETE(T=1)，其余回 ABORT(T=1)），由 `adv 33`–`40` 与 `chaos 19`（双地址维度）验证。
- **§5.4 路径验证防盲反射攻击（`association/multihoming.mbt`）**：未确认对端地址在收到合法 `HEARTBEAT_ACK` 前严格处于 `UNCONFIRMED` 态且不承载任何 DATA；探测载荷为 64-bit `HMAC-SHA256(cookie_key, token || be64(hb_counter))[0..8]`，`hb_outstanding` 设 64 条 FIFO 上限并以 `@cookie.ct_eq` 恒定时间比对；路径表设 `MAX_PATHS = 16` 防 OOM 上限。
- **§10 ICMP 提示抗伪造校验（`association/multihoming_send.mbt`）**：`handle_icmp_hint` 强制校验嵌入 SCTP 报文头部（至少 8 字节）的源/目的端口与对端 `peer_vtag`（非零且精确匹配），任何伪造或截断越界引用静默丢弃；Packet Too Big 仅下调归属路径 PMTU 并钳位至 `MIN_PMTU = 512`。
- **线级 TLV 对齐加固（`v0.5.1`）**：修复 `packet/chunks.mbt` 中 `INIT_ACK` 在 `forward_tsn_supported == false` 且含 `unrecognized_params` 时对非 4 字节对齐 State Cookie 漏填 4B 填充的边界缺陷并固化单测回归。
- **RFC 8831/8832 WebRTC DCEP 边界加固（`v0.6.0`）**：`dcep/codec.mbt` 强制精确帧长（拒绝截断与尾随垃圾字节）、未知消息/通道类型拒绝及严格 RFC 3629 UTF-8 校验（拒绝过长编码、UTF-16 代理项 `U+D800..U+DFFF` 及超范围码位）；`dcep/manager.mbt` 将 `DataChannelManager` 内部字段严格 `priv` 封装，按 RFC 8832 §6 DTLS 角色奇偶流分配并在活跃流遭遇冲突 `DATA_CHANNEL_OPEN` 时抛出 `StreamCollision`。
- **深度红队对抗与 RFC 9260/8832 符合性全面加固（`v0.6.1`，2 P0 + 6 P1 + 3 P2 全闭环）**：
  - **P0-1 OOTB 0-chunk 防崩溃（`association/ootb.mbt`）**：在访问 `pkt.chunks[0]` 前增加 `if pkt.chunks.length() == 0 { return None }` 守卫，彻底消除 12B 零块及仅含可跳过未知块报文引发的数组越界 panic；
  - **P0-2 `COOKIE_ECHO` / `SHUTDOWN_COMPLETE(T=1)` VTag 捆绑与 `Closed` `vtag=0` 认证闭环（`association/assoc.mbt`）**：`handle_cookie_echo_tcb` 返回 `Bool` 仅在合法进入活跃关联且 `pkt_vtag == self.local_vtag` 时允许后续捆绑块执行（非首位、陈旧 Cookie、Action C、未列 Table 12、`vtag=0` 或不匹配均立即终止且不触发 `learn_path`）；`Closed` 态 `COOKIE_ECHO` 在消耗 Cookie 与变更状态前强制执行 RFC 9260 §5.1.5 step 3（`pkt_vtag == 0 || pkt_vtag != payload.local_vtag` 直接丢弃）；`ShutdownComplete(t_bit)` 在首块分发后立即返回，阻断 `T=1`（对端 VTag）授权尾随捆绑块；捆绑 `ABORT` 增设纵深防御 VTag 校验；
  - **P1-1 / P1-2 / P1-3 / P2-1 WebRTC DCEP 状态与协议边界加固（`dcep/manager.mbt`）**：`Connecting` 态强制 `unordered=false`（RFC 8832 §6），收到对端有效用户消息即隐式转 `Open`；`allocate_stream` 回收已关闭流槽且仅在 `send_via_assoc` 成功后推进 `next_local_stream`（失败零泄漏）；严拒无序 `PPID_DCEP` 与违背 DTLS 角色奇偶性的 `DATA_CHANNEL_OPEN`；严格校验 `PPID_EMPTY_STRING/BINARY (56/57)` 必为单零字节哨兵 `b"\x00"` 且 `PPID_STRING/BINARY (51/53)` 载荷非空；
  - **P1-4 / P1-5 / P1-6 发送拥塞、PMDCS 报头开销与 0-byte DATA 规范闭环（`association/send_queue.mbt`, `types.mbt`, `path.mbt`, `multihoming_send.mbt`, `assoc.mbt`）**：`SendQueue::on_sack` 对 `sent && !abandoned` 块统一回收 `flightsize` 并在 `drain_abandoned_flight` 清零时撤防 T3 计时器；将 PMDCS 报头开销按 RFC 9260 §3.3.1 修正为 `28B = 12B 公共头 + 16B DATA 块头`（`DEFAULT_AM_DCS = 1472`，`MIN_PMTU=512` 下线包长度严格 `<= 512B`）；发送侧拒绝空 `DATA` 载荷，接收侧收到 0 字节 `DATA` 块按 RFC 9260 §3.3.1 回发 `ABORT(Cause 9 "No User Data", TSN)` 并拆除关联。
  - **固化回归**：新增 `association/redteam_regression_test.mbt`（4 项）、扩充 `dcep/dcep_test.mbt`（+1 项）及 `harness/pion_bridge/bridge_test.mbt` 全链路握手+DCEP+双向数据验证。
- **`v0.7.0` 红队修复与可观测性/CRC 加固（`7ee6112` / `d41545f`）**：
  - **P1-1 `--streams` 透传与 `messages_sent` 语义**：UDP 隧道 CLI 正确透传流数并区分发送/失败计数；
  - **P1-2 杂散 UDP 包不再锁死 server**：server 对无法解析/非本关联报文静默丢弃并继续服务；
  - **P1-3 Windows 无 server 时遵守 `--timeout`**：client 在无对端响应时按超时退出而非挂起；
  - **P2 修复**：重传事件去重与 PR-SCTP `Abandoned` 事件、`FORWARD_TSN` 增量、多宿主逐路径快照、jitter 排空窗口、`SHUTDOWN-ACK-SENT` 捆绑块处理、基准/文档可复现性；
  - **迁移 P2-2 `Config` 封装**：`association.Config` 由 `pub(all) struct` 收紧为抽象 `type Config`，`cookie_secret` 不再可读，新增 `with_*` builder 与非敏感 getter，`Debug` 输出脱敏；
  - **第二轮红队复审（2026-12-27）**：`examples/udp_tunnel` server reader 对可恢复 `OSError` 计数并继续；多宿主模式下跳过关联级重复 `CwndChanged` 事件；`ShutdownAckSent` T2 超时补记 `record_retransmit`；`examples/udp_tunnel` 通过 `moon fmt --check` 并纳入 CI；`docs/ARCHITECTURE.md`、`docs/SECURITY_AUDIT.md`、`docs/DEFENSE_QA.md` 同步 v0.7.0 口径；`examples/consumer` pin 更新为 `@0.7.0`。

---

## 当前验证门禁结果（`v0.7.3`）

- `moon fmt --check` & `moon check -d`：**0 warnings, 0 errors**（含 `moon info` 零 `.mbti` 漂移）
- `moon test --target wasm -d` / `--target js -d` / `--target native -d`（MSVC）：**177/177 PASS**（含 **47 项独立安全对抗测试** + **22 大混沌网络仿真** + **10 项 RFC 9260 符合性表驱动测试** + **32 项多宿主专项测试**（`path_test` 10 + `multihoming_test` 6 + `multihoming_b3_test` 10 + `multihoming_wbtest` 6；另有 7 项多宿主全链 chaos 计入 22 大混沌仿真）+ **8 项 RFC 8831/8832 DCEP 测试** + **28 项 Layer 1 向量/编解码单测** + **7 项可观测性测试** + **4 项跨语言/桥接向量** + 根门面/Web API/基准自检）；`examples/udp_tunnel` Native **12/12 PASS**；26 项基准（19 `bench` + 7 `crc32c`）
- `python harness/interop_wire.py`：**10/10 PASSED**（零依赖 Python 独立 RFC 9260 解包器与无表按位 CRC-32C 双向对拍）
- Go `github.com/pion/sctp` 实时双向线级互操作（Linux CI `pion-sctp-interop`）：**2/2 BIDIRECTIONAL SUITES PASSED**（4-Way Cookie 握手 + 多流 DATA/SACK + RFC 8832 DCEP `DATA_CHANNEL_OPEN`/`ACK`）
- GitHub Actions CI（Linux + Windows MSVC）：**100% PASS**

---

## `v0.7.2` 审计准备与部署控制（2026-12-29）

- 新增 [`SECURITY.md`](../SECURITY.md)（私密漏洞披露、支持版本、范围与协调披露）与 [`docs/DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)（Native/隔离、`cookie_secret` 轮换、CSPRNG、限流/观测与 DTLS 外层控制清单）。
- README / 文档树同步 `v0.7.2`；`moon.mod` 与 `examples/{consumer,udp_tunnel}` pin 更新为 `0.7.2`；库源码/ABI 与 `v0.7.1` 相同，`web_api/web_api.js` 501,629 B 保持不变。
- 三端测试仍为 **177/177 PASS**（含 32 项多宿主专项口径）；`examples/udp_tunnel` Native 12/12、`harness/interop_wire.py` 10/10 与 Go `pion/sctp` 互操作口径不变。

---

## `v0.7.3` 文档口径收敛与审计准备包（2026-12-29）

- 新增 [`AUDIT_READINESS.md`](AUDIT_READINESS.md)（范围、证据矩阵、复现命令、仍待外部完成事项），并在 README / `SECURITY.md` 链接；
- 修正 `docs/DEFENSE_QA.md` 遗留的 `v0.7.1` 当前口径为 `v0.7.3`；
- `moon.mod` 与 `examples/{consumer,udp_tunnel}` pin 更新为 `0.7.3`；库源码/ABI 与 `v0.7.1` 相同，`web_api/web_api.js` 501,629 B 保持不变。

---

## `v0.7.4` 文档口径收敛与支持版本表修正（2026-12-29）

- `v0.7.3`：新增 [`AUDIT_READINESS.md`](AUDIT_READINESS.md) 并在 README / `SECURITY.md` 链接；修正 `docs/DEFENSE_QA.md` 遗留的 `v0.7.1` 当前口径为 `v0.7.3`；`moon.mod` 与示例 pin 更新为 `0.7.3`。
- `v0.7.4`：修正 `SECURITY.md` 支持版本表仍将 `0.7.2` 标为 Current 的遗留口径，同步为 `0.7.4` 并补齐 `0.7.3` / `0.7.2` 历史行；`moon.mod` 与示例 pin 更新为 `0.7.4`。
- 两个版本库源码/ABI 均与 `v0.7.1` 相同，`web_api/web_api.js` 501,629 B 保持不变；三端测试仍为 **177/177 PASS**，互操作与混沌口径不变。
