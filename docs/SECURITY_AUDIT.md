# MoonSCTP 安全对抗审计实录（Security Audit Log）

本文档记录对 `CoolrfulDARkness/moonsctp`（RFC 9260 SCTP + RFC 3758 PR-SCTP）执行的红队对抗审计基线（早期单路径加固提交 `c492275`）以及 **`v0.4.0`（RFC 9260 阶段 A 符合性）与 `v0.5.0` / `v0.5.1`（RFC 9260 多宿主阶段 B 与验收加固）** 的演进控制面与全量回归结果。

---

## 审计范围

- 校验和层：`crc32c/crc32c.mbt`（Castagnoli CRC-32C 4 路切片查表）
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
| **P1-4** | **P1** | 收包热路径重复计算两次 CRC-32C，且捆绑 `ABORT` 未清空 `send_q`/`recv_t` | 移除 `assoc.mbt` 收包路径冗余校验（收包验签始终仅由 `packet::decode_packet` 单次完成）；捆绑 `ABORT` 清空发送/接收队列及 `hb_outstanding`。*注：`v0.5.0` 多宿主阶段 B 引入 `multihoming.mbt::append_address_tlvs` 拼接发包侧地址 TLV 后的单次重算校验和，因此 `association/moon.pkg` 重新以运行时依赖引入 `crc32c`，收包单次验签不变* | 全量 134 项回归 |

---

## v0.4.0 / v0.5.x 新增协议与多宿主安全控制面

- **§5.2.2 76B format-v2 State Cookie 与 Tie-Tags**：`cookie/hmac_sha256.mbt` 签发 76B v2 Cookie（44B 载荷含 `format_version` 与 64-bit Tie-Tags + 32B HMAC-SHA256，64B v1 向后兼容）；`open_cookie` 先校长度、再无短路恒定时间 `@cookie.ct_eq` 验 MAC、再防下溢校验 `now_ms < created_ms || now_ms - created_ms > lifetime_ms`。
- **§8.4 无状态 OOTB 防探测矩阵（`association/ootb.mbt`）**：对 demux 失配报文按 RFC 9260 §8.4 八步处置（ABORT/ERROR/COOKIE ACK/SHUTDOWN COMPLETE 静默丢弃，SHUTDOWN ACK 回 SHUTDOWN COMPLETE(T=1)，其余回 ABORT(T=1)），由 `adv 33`–`40` 与 `chaos 19`（双地址维度）验证。
- **§5.4 路径验证防盲反射攻击（`association/multihoming.mbt`）**：未确认对端地址在收到合法 `HEARTBEAT_ACK` 前严格处于 `UNCONFIRMED` 态且不承载任何 DATA；探测载荷为 64-bit `HMAC-SHA256(cookie_key, token || be64(hb_counter))[0..8]`，`hb_outstanding` 设 64 条 FIFO 上限并以 `@cookie.ct_eq` 恒定时间比对；路径表设 `MAX_PATHS = 16` 防 OOM 上限。
- **§10 ICMP 提示抗伪造校验（`association/multihoming_send.mbt`）**：`handle_icmp_hint` 强制校验嵌入 SCTP 报文头部（至少 8 字节）的源/目的端口与对端 `peer_vtag`（非零且精确匹配），任何伪造或截断越界引用静默丢弃；Packet Too Big 仅下调归属路径 PMTU 并钳位至 `MIN_PMTU = 512`。
- **线级 TLV 对齐加固（`v0.5.1`）**：修复 `packet/chunks.mbt` 中 `INIT_ACK` 在 `forward_tsn_supported == false` 且含 `unrecognized_params` 时对非 4 字节对齐 State Cookie 漏填 4B 填充的边界缺陷并固化单测回归。
- **RFC 8831/8832 WebRTC DCEP 边界加固（`v0.6.0`）**：`dcep/codec.mbt` 强制精确帧长（拒绝截断与尾随垃圾字节）、未知消息/通道类型拒绝及严格 RFC 3629 UTF-8 校验（拒绝过长编码、UTF-16 代理项 `U+D800..U+DFFF` 及超范围码位）；`dcep/manager.mbt` 将 `DataChannelManager` 内部字段严格 `priv` 封装，按 RFC 8832 §6 DTLS 角色奇偶流分配并在活跃流遭遇冲突 `DATA_CHANNEL_OPEN` 时抛出 `StreamCollision`。

---

## 当前验证门禁结果（`v0.6.0`）

- `moon fmt --check` & `moon check -d`：**0 warnings, 0 errors**（含 `moon info` 零 `.mbti` 漂移）
- `moon test --target wasm -d` / `--target js -d` / `--target native -d`（MSVC）：**140/140 PASS**（含 **43 项独立安全对抗测试** + **22 大混沌网络仿真** + **9 项 RFC 9260 符合性表驱动测试** + **32 项多宿主专项测试** + **5 项 RFC 8831/8832 DCEP 测试** + **16 项 Layer 1 向量/编解码单测** + **4 项跨语言/桥接向量** + **9 项根门面/Web API/基准自检**）
- `python harness/interop_wire.py`：**10/10 PASSED**（零依赖 Python 独立 RFC 9260 解包器与无表按位 CRC-32C 双向对拍）
- Go `github.com/pion/sctp` 实时双向线级互操作（Linux CI `pion-sctp-interop`）：**2/2 BIDIRECTIONAL SUITES PASSED**（4-Way Cookie 握手 + 多流 DATA/SACK + RFC 8832 DCEP `DATA_CHANNEL_OPEN`/`ACK`）
- GitHub Actions CI（Linux + Windows MSVC）：**100% PASS**
