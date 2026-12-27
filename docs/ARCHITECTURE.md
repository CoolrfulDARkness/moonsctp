# MoonSCTP 架构设计与安全规范说明

> 模块名：`CoolrfulDARkness/moonsctp`  
> 目标标准：IETF **RFC 9260**（SCTP）、**RFC 3758**（PR-SCTP 部分可靠传输扩展）、**RFC 8831 / RFC 8832**（WebRTC DataChannel & DCEP）、**RFC 1982**（Serial Number Arithmetic）、**RFC 4231**（HMAC-SHA256）  
> 核心定位：**纯 MoonBit、零外部依赖、零 FFI、Sans-I/O** 的多流、消息导向、可配置部分可靠传输层协议栈（覆盖 WebRTC DataChannel 底层传输语义），同一套代码零修改编译运行于 `wasm` / `js` / `native` 三端。

---

## 1. 分层架构与包依赖拓扑

`moonsctp` 采用严格单向无环（DAG）分层设计：底层校验和、无状态 Cookie 密码认证与报文编解码完全独立；核心关联状态机采用纯 Sans-I/O 字节包喂入（`handle_packet`）与时钟驱动（`tick(now_ms)`）模型，彻底解耦底层传输介质（UDP/DTLS/内存通道/混沌仿真器），天然兼容 Wasm、JS 与 Native 三端。

```mermaid
flowchart TD
    subgraph App["应用 / 演示 / 验证与基准层"]
        ROOT["moonsctp (root facade)"]
        DCEP["dcep (RFC 8831/8832 WebRTC DataChannel DCEP)"]
        CMD["cmd/main (5-Stage CLI Demo)"]
        BENCH["bench (19-Case moon bench + 7 crc32c = 26)"]
        HARNESS["harness (Python RFC 9260 + Go pion/sctp Live Interop)"]
        WEBAPI["web_api (浏览器实验室 ESM 导出)"]
    end

    subgraph Core["Sans-I/O SCTP / PR-SCTP 关联状态机"]
        ASSOC["association\nAssociation / SendQueue / RecvTracker\n4-Way Cookie / 拥塞控制 / PR-SCTP / Chaos 仿真"]
    end

    subgraph Wire["RFC 9260 / 3758 报文编解码与序列算术"]
        PKT["packet\n14 类 Chunk / 4B 填充 / 未知 Chunk 规则\nRFC 1982 32-bit TSN & 16-bit SSN 回绕"]
    end

    subgraph Prim["底层完整性与无状态认证原语 (Zero-FFI)"]
        CRC["crc32c\n16 路切片查表 Castagnoli CRC-32C（8/4/1 尾部 + 4 路标量参考）"]
        COOKIE["cookie\nSHA-256 / HMAC-SHA256 / 恒定时间 ct_eq\n76B v2 无状态 State Cookie（v1 兼容）"]
    end

    ROOT --> ASSOC
    ROOT --> COOKIE
    ROOT --> PKT
    ROOT --> CRC
    DCEP --> ASSOC
    CMD --> ROOT
    CMD --> ASSOC
    CMD --> PKT
    CMD --> COOKIE
    CMD --> CRC

    BENCH --> ASSOC
    BENCH --> PKT
    BENCH --> COOKIE
    BENCH --> CRC

    HARNESS --> PKT
    HARNESS --> COOKIE
    HARNESS --> CRC

    WEBAPI --> ROOT
    WEBAPI --> ASSOC
    WEBAPI --> PKT

    ASSOC --> PKT
    ASSOC --> COOKIE
    ASSOC --> CRC
    PKT --> CRC
```

> 依赖说明：`association/moon.pkg` 运行时依赖 `cookie`、`packet` 与 `crc32c`——其中 `crc32c` 在运行时仅用于 `association/multihoming.mbt`（`append_address_tlvs` 拼接多宿主 INIT/INIT ACK 地址 TLV 后的单次重算校验和），并在 `association/adversarial_test.mbt` 中辅助构造对抗报文；收包热路径验签仍严格由 `@packet.decode_packet` 单次完成（见 §3.1）。

### 1.1 包职责与 `.mbti` 公共接口边界

全仓子包均通过 `moon info` 生成 `pkg.generated.mbti` 固化对外 API 契约，CI 通过 `git diff --exit-code -- '*.mbti'` 严格防止公共接口意外漂移：

| 包路径 | 内部依赖 | 核心公开类型与函数（核对自各包 `pkg.generated.mbti`） | 封装边界 |
| :--- | :--- | :--- | :--- |
| `crc32c` | 无 | `Crc32c`（`new`/`update`/`update_view`/`finalize`）、`crc32c`、`crc32c_view`、`crc32c_scalar`、`crc32c_scalar_view`、`crc32c_slice8`、`sctp_packet_checksum` | 零依赖；`Crc32c` 内部寄存器 `state` 严格 `priv` 隐藏（`// private fields`），16×256 切片表为包私有常量；默认 16 路快路径，另提供 8 路与 4 路标量参考实现 |
| `cookie` | 无 | `COOKIE_WIRE_LEN_V1`（64B v1，向后兼容）、`COOKIE_WIRE_LEN`（76B format v2）、`COOKIE_FORMAT_V2`、`CookieError`（`InvalidLength`/`InvalidMac`/`Expired`）、`CookiePayload`（11 字段，含 `format_version` 与 Tie-Tags）、`sha256`、`hmac_sha256`、`ct_eq`、`seal_cookie`、`open_cookie` | 零依赖；`open_cookie` 先校验长度（v1/v2 双格式兼容）、再恒定时间验 HMAC、再校生命周期；v2 载荷携带 RFC 9260 §5.2.2 Tie-Tags |
| `packet` | `crc32c` | 14 项 `CHUNK_*` 常量、4 项 `FLAG_DATA_*` 常量、`COMMON_HEADER_LEN`（12B）、`PacketError`（8 变体）、`Packet`、`Chunk`（14 类变体）及各 Chunk 结构体、`encode_packet`、`decode_packet`、RFC 1982 `tsn_lt`/`tsn_le`/`tsn_gt`/`tsn_ge`/`tsn_diff`/`ssn_lt`/`ssn_le`/`ssn_inc` | 纯无状态线级编解码，严格校验小端 CRC-32C、4B 边界与未知 Chunk 策略 |
| `association` | `cookie`, `packet`, `crc32c` | `DEFAULT_*` 常量（含 §16 的 `DEFAULT_RTO_MIN_MS=1000`、`DEFAULT_MAX_INIT_RETRANSMITS=8`、`DEFAULT_ASSOC_MAX_RETRANSMITS=10`、`DEFAULT_MAX_BURST=4`、阶段 B 的 `DEFAULT_PATH_MAX_RETRANSMITS=5`、`DEFAULT_HB_INTERVAL_MS=30000`、`DEFAULT_AM_DCS=1472`、`MIN_PMTU=512`）、`AssocError`（6 变体）、`AssocState`（8 状态）、`ReliabilityPolicy`（`Reliable`/`MaxRetransmits`/`TimedMs`）、`SendOptions`、`DeliveredMessage`、`Event`（9 变体，含 `Restart`/`PathActive`/`PathInactive`）、`Config`（抽象 `type Config`：`default_client`/`default_server` + `with_*` builder 与非敏感 getter，`cookie_secret` 私有且 `Debug` 脱敏；含多宿主字段 `local_addresses`/`hb_interval_ms`/`path_max_retrans`）、`PathState`/`PathStateKind`、`RoutedPacket`、`AssocStats`、`ObservabilitySnapshot`/`StreamBacklog`/`ReassemblyStats`/`PathSnapshot`/`AbandonEvent`/`ObservabilityEvent`、`Association`（`new_client`/`new_server`/`process_stateless_init`/`connect`/`handle_packet`/`handle_packet_from`/`handle_ootb`/`send`/`send_heartbeat`/`tick`/`poll_outbound`/`poll_outbound_routed`/`set_primary`/`paths`/`path_at`/`path_count`/`primary_path_index`/`matches_tcb`/`handle_icmp_hint`/`change_heartbeat`/`request_heartbeat`/`enable_observability`/`observability_snapshot`/`drain_observability_events`/`shutdown`/`abort`/`state`/`stats`）、`path_new` | `Association` 全部内部状态字段（发送队列、接收队列、`cookie_secret`、重放缓存、拥塞窗口、RTO、路径表）严格 `priv` 隐藏（`// private fields`） |
| `dcep` | `association` | RFC 8831 PPID 常量（`PPID_DCEP=50`、`PPID_STRING=51`、`PPID_BINARY=53`、`PPID_EMPTY_STRING=56`、`PPID_EMPTY_BINARY=57`）、RFC 8832 全部 6 类 `ChannelType`（`0x00`/`0x80`/`0x01`/`0x81`/`0x02`/`0x82`）、`DtlsRole`、`ChannelState`、`ChannelSpec`、`DcepMessage`、`ChannelInfo`、`DataChannelEvent`、`DcepError`、`encode_open`/`encode_ack`/`encode_dcep`/`decode_dcep`/`is_valid_utf8`/`to_send_options`、`DataChannelManager`（`new`/`open_channel`/`handle_message`/`send_string`/`send_binary`/`close_channel`/`channel_info`/`channel_state`/`channel_count`） | 零外部依赖；`DataChannelManager` 全部内部字段严格 `priv` 隐藏（`// private fields`），强制 RFC 3629 UTF-8 校验、精确帧长校验与流 ID 碰撞拦截 |
| `moonsctp`（根门面） | `association`, `cookie`, `packet`, `crc32c` | 顶层便捷入口：`crc32c`、`seal_cookie`、`open_cookie`、`encode_packet`、`decode_packet`、`new_client`、`new_server`、`process_stateless_init`、`client_config`、`server_config`、`reliable_opts`、`unordered_opts`、`partial_retransmit_opts`、`partial_timed_opts`、`run_handshake_loop`、`enable_observability`、`observability_snapshot`、`drain_observability_events` | 面向 `mooncakes.io` 用户的低门槛统一导入面 |

---

## 2. IETF 标准逐条款覆盖矩阵

### 2.1 已实现规范条款明细

| 标准与条款 | 规范特性 | 本项目实现位置 | 关键规范约束 |
| :--- | :--- | :--- | :--- |
| **RFC 9260 §3.1 / §6.8 / Appendix A / §6.10** | 12B 公共头、Castagnoli CRC-32C 小端校验和与 4B 填充、多 Chunk 捆绑 | `crc32c/crc32c.mbt`, `packet/packet.mbt` | 校验和位于报文第 8..12 字节，计算时该 4B 置零并按 **little-endian** 写入；编码自动按 4 字节对齐补零，解码兼容末 Chunk 省略尾随填充并严格拒绝篡改 |
| **RFC 9260 §3.2 & §3.3** | §3.3 全部 13 类 Chunk 与未知 Chunk 高 2 位处理规则（第 14 类 `FORWARD_TSN` 定义于 RFC 3758 §3.2） | `packet/chunks.mbt` | 覆盖 `DATA`/`INIT`/`INIT_ACK`/`SACK`/`HEARTBEAT`/`HEARTBEAT_ACK`/`ABORT`/`SHUTDOWN`/`SHUTDOWN_ACK`/`ERROR`/`COOKIE_ECHO`/`COOKIE_ACK`/`SHUTDOWN_COMPLETE`/`FORWARD_TSN`；未知 Chunk 按高 2 位处理（`00`/`01` 抛 `UnknownCriticalChunk`，`10`/`11` 安全跳过） |
| **RFC 9260 §4** | 关联状态机 8 状态与全部转换（建连、碰撞、重启、数据、关闭序列的进入/退出） | `association/types.mbt`, `association/assoc.mbt`, `association/conformance_test.mbt`, `association/chaos_test.mbt` | `AssocState` 8 态齐全；非法状态收到各型块按 §5.2/§8.5.1 分类处置（静默丢弃 / ABORT / 重答），全部状态转换由 chaos/conformance 全链测试覆盖 |
| **RFC 9260 §5.1** | 无状态抗 SYN Flood 4-Way Cookie 握手 | `cookie/hmac_sha256.mbt`, `association/assoc.mbt` | `INIT` → `INIT_ACK`（携带 76B format-v2 HMAC-SHA256 Cookie TLV `0x0007`，v1 64B 向后兼容）→ `COOKIE_ECHO` → `COOKIE_ACK`；服务端通过 `process_stateless_init` 零会话内存分配签发 Cookie，收到 `COOKIE_ECHO` 后才建立关联 |
| **RFC 9260 §5.2.4 / §5.2.4.1 / §5.2.5 / §5.2.6** | TCB 已存在时的 `COOKIE_ECHO` 处理（Table 12 全判定）与重复 `COOKIE_ACK`、Stale Cookie ERROR 处置；Association Restart | `association/assoc.mbt`, `association/conformance_test.mbt`, `association/chaos_test.mbt` | 非 `Closed` 状态收到 `COOKIE_ECHO`：先按 §5.1.5 步骤 1-2 恒定时间 HMAC/格式校验，步骤 3 应用 lifespan 规则（超期但双 Tag 匹配仍有效，Case E；超期且 Tag 不匹配回 `ERROR(Stale Cookie, cause 3)` 并按 §5.2.6 计数丢弃），再按 **Table 12 全表判定**：`X/X`+Tie-Tag 匹配 → **Action A**（对端重启：§5.2.4.1 重建 TCB、采纳 Cookie 内新 Local/Peer VTag 与 Initial TSN、拥塞状态重置为 §7.2.1 初值、上报 `Event::Restart`；SHUTDOWN-ACK-SENT 例外回 SHUTDOWN ACK + `ERROR(cause 10)`）；`M/X`/`M/0` → **Action B**（同时建连冲突：从 Cookie 更新对端 VTag、停 T1、重答 `COOKIE_ACK`）；`X/M`+无 Tie-Tag → **Action C**（迟到自有 Cookie 静默丢弃）；`M/M` → **Action D**（合法重发：重答 `COOKIE_ACK`、TCB 逐字节不动）；未列入组合一律静默丢弃。已建连/关闭中重复 `COOKIE_ACK` 按 §5.2.5 静默丢弃，`Closed`/`CookieWait` 注入仍拒绝 |
| **RFC 9260 §6.5 / §6.6 / §6.9** | 多流有序/无序消息交付与 B/E 分片重组 | `association/recv_queue.mbt`, `association/send_queue.mbt` | 按 `max_payload_size`（默认 1200B）自动切分 `B`/`E` 分片并捆绑；接收端为每条 `stream_id` 独立维护 `next_ssn` 与分片重组队列，彻底消除跨流队头阻塞；`U=1` 无序消息不占 SSN 直接交付 |
| **RFC 9260 §6.1 / §6.2 / §6.3 / §6.7 & §7.2** | DATA 传输、SACK（Gap Ack Blocks + Duplicate TSNs）、快速重传与拥塞控制、零窗口探测、I 位 | `association/recv_queue.mbt`, `association/send_queue.mbt` | 精确上报 `cum_tsn_ack`、`gap_blocks` 与 `dup_tsns`；3 次缺失快速重传（HTNA 算法）+ **§7.2.4 Fast Recovery 状态机**（FR 内不再二次降窗、cwnd 冻结、退出点=cum 越过最高未决 TSN、FR 内 SACK 前推 cum 时对全部上报缺失 TSN 递增 miss、已快重传块 FR 期内不再快重传）、Slow Start / Congestion Avoidance、Jacobson/Karels RTT/RTO 估算与 T3-rtx 指数退避、**§6.1 零窗口探测**（rwnd=0 时按 RTO 指数退避逐个探测未发送块，探测不计错误计数，窗口重开立即恢复）、**I 位**（§3.3.1 DATA 标志定义；窗口受限 flush 的末个 DATA 置 I=1 请求立即 SACK，见 §6.2）、Max.Burst=4 发送钳制 |
| **RFC 9260 §5.2.1 / §5.2.2 / §5.2.3** | 初始化冲突（Item B）、意外 INIT（新 Initiate Tag + Tie-Tags）、意外 INIT ACK 丢弃 | `association/assoc.mbt`, `association/chaos_test.mbt`, `association/adversarial_test.mbt` | COOKIE-WAIT/COOKIE-ECHOED 收 INIT 按 §5.2.1 Item B 以**原始参数**（Initiate Tag 不变）应答 INIT ACK 并携带 State Cookie，状态与 T1-init 计时器 MUST NOT 改变（COOKIE-ECHOED 态将 Tie-Tags 写入 Cookie）；其余状态收 INIT 按 §5.2.2 应答**新随机 Initiate Tag** 并将当前 Tie-Tags 复制入 Cookie，TCB MUST NOT 改变；任何非 COOKIE-WAIT 状态收到 INIT ACK 按 §5.2.3 静默丢弃 |
| **RFC 9260 §8.4** | "Out of the Blue" 包完整处置矩阵（纯 Sans-I/O 无状态 API） | `association/ootb.mbt`, `association/adversarial_test.mbt`, `moonsctp.mbt` | 按八步顺序处置 demux 失配的合法报文：ABORT → 静默丢弃；INIT(VTag=0) → 无状态 §5.1 处理（失败回 ABORT，VTag=Initiate Tag）；SHUTDOWN ACK → SHUTDOWN COMPLETE（T=1，回显 VTag）；SHUTDOWN COMPLETE / ERROR（含 Stale Cookie）/ COOKIE ACK → 静默丢弃；其余（DATA/SACK/HEARTBEAT/FORWARD_TSN…）→ ABORT（T=1，回显 VTag）；解码失败静默丢弃 |
| **RFC 9260 §3.2.1 Table 3 / §3.2.2 / §3.3.10.8** | 未知 INIT 参数四类 action 位分类与 "Unrecognized Parameter" (8) 上报 | `packet/chunks.mbt`, `association/adversarial_test.mbt`, `association/conformance_test.mbt` | INIT/INIT-ACK 变长参数按 Type 高 2 位分类：`01`（停止+上报）与 `11`（跳过+继续+上报）以逐字节 verbatim TLV 放入 INIT ACK 的 "Unrecognized Parameter" (type 8) 参数（`01` 停止后续解析）；`00`（停止）与 `10`（跳过）不上报；INIT ACK 解码端将 type 8 TLV 剥壳还原为 verbatim 参数，完整保留往返 |
| **RFC 9260 §8.3 / §8.5 / §8.5.1** | HEARTBEAT 保活、Verification Tag 防注入与 ABORT 防伪造（含 §8.5.1 E：COOKIE-WAIT/COOKIE-ECHOED 态 SHUTDOWN ACK → SHUTDOWN COMPLETE） | `association/assoc.mbt` | 强制校验报文 `verification_tag`（`INIT` 必须为 0，已建连必须匹配 `local_vtag`）；错 VTag 伪造 `ABORT` 静默忽略；COOKIE-WAIT/COOKIE-ECHOED 收到 SHUTDOWN ACK 按 §8.5.1(E) 视为 OOTB 回 SHUTDOWN COMPLETE（T=1）；支持 `HEARTBEAT` / `HEARTBEAT_ACK` 往返与 3-Way `SHUTDOWN` 优雅关闭 |
| **RFC 9260 §9.1** | Association ABORT（对端 Verification Tag 发送、ABORT 块禁带 DATA、User-Initiated Abort cause 12、收到 ABORT 不得应答） | `association/assoc.mbt`, `packet/chunks.mbt` | `abort()` 以对端 VTag 发送并携带 User-Initiated Abort (0x000C) cause；错 VTag 伪造 ABORT 按 §8.5.1 静默忽略；ABORT 后 TCB 立即销毁且不再应答任何报文 |
| **RFC 9260 §9.2 / §16** | 优雅关闭补全（SHUTDOWN-SENT 应答 DATA）、T5-shutdown-guard、§16 失败上限与参数默认值 | `association/assoc.mbt`, `association/chaos_test.mbt`, `association/conformance_test.mbt` | SHUTDOWN-SENT 态对含 DATA 的每个收包回 SHUTDOWN（更新 Cum TSN）+ SACK；SHUTDOWN-ACK-SENT 态对 INIT 静默丢弃并重发 SHUTDOWN ACK；T5-shutdown-guard（5 × RTO.Max）超时回 ABORT；`Max.Init.Retransmits=8`（T1-init/T1-cookie 超限自动关闭）、`Association.Max.Retrans=10`（连续 T3 超限自动关闭，收到任意 SACK 清零）、`RTO.Min=1s`、`RTO.Initial=1s`、`RTO.Max=60s`、`Max.Burst=4`、Cookie 生命周期 60s |
| **RFC 9260 §3.3.2.1.1 / §3.3.2.1.2 / §3.3.2.1.5** | 多宿主地址参数线级编解码（IPv4 / IPv6 Address TLV 与 Supported Address Types） | `packet/chunks.mbt`, `association/multihoming.mbt` | INIT / INIT ACK 以 type 5（IPv4，len 8）与 type 6（IPv6，len 20）地址参数 TLV 携带本端传输地址列表（§5.1.2 rule A/C）；解析端 `parse_address_params` 提取 TLV 值并跳过未知参数；单路径模式 INIT 不携带地址 TLV，报文字节与 v0.4.0 逐字节一致 |
| **RFC 9260 §5.1.2** | Handle Address Parameters（对端地址集合并与去重） | `association/assoc.mbt`, `association/multihoming.mbt` | rule A/D：INIT/INIT ACK 携带的地址 TLV 与报文源地址合并为对端路径表（源地址领先且视为已确认握手地址），重复地址去重、非法长度（非 0/4/16 字节）跳过、上限 `MAX_PATHS` 截断；rule B：INIT ACK 携带全部本端地址；rule C 无 IPv4/IPv6 地址仅含 Host Name 时按 §3.3.2.1.4 ABORT（本期不支持主机名解析） |
| **RFC 9260 §5.4** | Path Verification（路径确认：UNCONFIRMED → CONFIRMED/ACTIVE） | `association/multihoming.mbt`, `association/path.mbt` | 握手地址直接 ACTIVE；其余地址 UNCONFIRMED 且在确认前不承载任何数据；确认 = 一次 nonce 校验通过的 HEARTBEAT 往返——nonce 为 64-bit `HMAC-SHA256(cookie_key, token || be64(counter))[0..8]`（§5.4 强度要求、恒定时间比对、无 RNG 确定性可仿真），HEARTBEAT ACK 命中未决 nonce 后路径转 ACTIVE、错误计数清零并采样 RTT |
| **RFC 9260 §5.3.1** | Initiate Tag 选择（关联生命期内 MUST NOT change；随机化为宿主职责） | `association/assoc.mbt` | 关联生命期内 `local_vtag` 保持不变；Initiate Tag 的随机性按 Sans-I/O 边界由宿主 CSPRNG 提供（RFC 4086 指引，文档已声明） |
| **RFC 9260 §6.4** | Multi-Homed SCTP Endpoints（from 路由、重传换址、flightsize 迁移） | `association/multihoming.mbt`, `association/multihoming_send.mbt` | 回复块（INIT ACK / COOKIE ACK / HEARTBEAT ACK）回到收包路径，SACK 跟随被确认 DATA 的源地址；未见过的对端地址按 §5.4 追加为 UNCONFIRMED 路径；每个 DATA 块携带其最近传输的目的地址 token（`last_dest`），T3 重传在 ACTIVE 备选间轮转换址且 flightsize 电荷随块迁移（重传块只计一次 outstanding，§1.3）；`poll_outbound_routed` 向宿主暴露逐包目的 token |
| **RFC 9260 §6.4.1** | Failover from an Inactive Destination Address | `association/multihoming_send.mbt` | 新数据发往主路径（primary），主路径 INACTIVE 时切换到第一个 ACTIVE 备选；全部路径 INACTIVE 时抑制发送（消息入队等待恢复）；快速重传保持在块的原路径（SHOULD）；SACK 拥塞窗口更新按块的归属路径而非 SACK 源地址（per-destination cwnd） |
| **RFC 9260 §8.1** | Endpoint Failure Detection（关联级错误台账） | `association/multihoming.mbt` | `Association.Max.Retrans`（默认 10）台账按 §8.3 每次 HEARTBEAT 超时累加，任意有效 HEARTBEAT ACK / SACK 清零；超限终止关联并上报 `Event::Aborted`——单路径 INACTIVE 不触发关联终止（§8.2 只降路径） |
| **RFC 9260 §8.2** | Path Failure Detection（路径级错误计数与 INACTIVE 标记） | `association/path.mbt`, `association/multihoming.mbt`, `association/multihoming_send.mbt` | 每路径独立 `error_count`：T3-rtx 超时（§6.3.3）与未应答 HEARTBEAT（§8.3）各计 1；超过 `Path.Max.Retrans`（默认 5）后路径转 INACTIVE 并上报 `Event::PathInactive(hex token)`，INACTIVE 后计数冻结；任意确认（SACK / HEARTBEAT ACK）清零；T3 超时同时按 §7.2.3 折叠该路径 cwnd/ssthresh（per-destination 隔离，chaos 21 实证） |
| **RFC 9260 §8.3** | Path Heartbeat（周期探测、确定性抖动与指数退避） | `association/multihoming.mbt`, `association/path.mbt` | 每路径独立 HEARTBEAT 引擎：空闲路径按 `HB.interval`（默认 30 s，可按 §11.1.9 逐路径修改）周期发送，下一次发送期限 = `now + max(RTO, RTO.Min) + HB.interval * 2^min(backoff, 6) ± 50% HB.interval`（抖动为 `(hash(now, token) mod 2*HB.interval) - HB.interval` 的纯确定性函数，无 RNG/墙钟）；超时（1 × RTO 未回 ACK）计错并立即以更高退避档重发；`hb_counter` 保证每次探测 nonce 唯一（§5.4）；§11.1.10 `request_heartbeat` 支持显式按路径探测 |
| **RFC 9260 §7.3** | PMTU Discovery（PMTU / PMDCS / AMDCS 与下限钳制） | `association/multihoming_send.mbt`, `association/path.mbt` | 每路径维护 `pmtu`（默认 1500）与 `pmdcs = pmtu - 12（公共头）- 16（DATA 块头，RFC 9260 §3.3.1）`；AMDCS = 全路径最小 PMDCS，每次 `send()` 重算并驱动分片（受 `max_payload_size` 二次钳制）；ICMP Packet Too Big 仅下调对应路径（提示低于 `MIN_PMTU=512` 钳至 512），更大提示不上调（保守规则）；不重分片已入队分片——受影响未确认分片原样标记重传，仅后续消息按新 AMDCS 分片 |
| **RFC 9260 §10** | ICMP Handling（Packet Too Big / Unreachable，Sans-I/O 提示 API） | `association/multihoming_send.mbt` | 宿主解码 ICMP 后调用 `handle_icmp_hint(embedded, dest_unreachable, pmtu_hint, now_ms)`：嵌入包校验仅 8 字节公共头起（端口 demux + §8.5 Verification Tag demux），伪造/截断引用静默丢弃；CRC 可解析引用按 DATA TSN 经发送队列映射到归属路径，截断引用（合法 8 字节 ICMP 最小引用）回退主路径；`dest_unreachable=true`（定位到本关联的 Protocol/Destination Unreachable）按 T=1-ABORT 语义销毁 TCB 并上报 `Event::Aborted`（不发线上 ABORT）；关闭态幂等 |
| **RFC 9260 §14.3** | Per Transport Address Data（路径状态机与可观测快照） | `association/path.mbt`, `association/multihoming_send.mbt` | 每路径维护 §14.3 全量字段：state（UNCONFIRMED/ACTIVE/INACTIVE）、Error Count/Threshold、cwnd/ssthresh/partial_bytes_acked、§6.3.1 SRTT/RTTVAR/RTO（C1-C7/G1 整数运算）、PMTU/PMDCS、flightsize（§6.4 迁移电荷）、T3/HB 计时器与退避档；`paths()` 输出 (token, 状态, 错误数, RTO, cwnd) 快照；§5.2.4 Action A 重启与 Action B 冲突按握手地址重建路径表（拥塞状态复位 §7.2.1 初值） |
| **RFC 3758 §3.1 / §3.2 / §3.3 / §3.5 / §3.6** | PR-SCTP 部分可靠传输与 `FORWARD_TSN` (`0xC0`) 跳帧 | `packet/chunks.mbt`, `association/send_queue.mbt`, `association/recv_queue.mbt` | `INIT`/`INIT_ACK` 协商 `Forward-TSN-Supported` TLV（`0xC000`）；支持 `MaxRetransmits(n)`（最大重传次数）与 `TimedMs(ms)`（生存时长）两类放弃策略，超限后整消息放弃并发送 `FORWARD_TSN` 推进接收端 `cum_tsn_ack` 与受影响流的 `next_ssn`；多宿主模式下放弃释放的 flightsize 电荷同步从归属路径扣除（§6.4） |
| **RFC 8831 §6.6 / §8 & RFC 8832 §5.1 / §5.2 / §6** | WebRTC DataChannel PPID 与 DCEP 通道建连协议（`DATA_CHANNEL_OPEN` / `ACK`） | `dcep/types.mbt`, `dcep/codec.mbt`, `dcep/manager.mbt`, `dcep/dcep_test.mbt` | 完整覆盖标准 PPID（`50`/`51`/`53`/`56`/`57`）与 6 类通道模式（`0x00`/`0x80`/`0x01`/`0x81`/`0x02`/`0x82`）；严格 RFC 3629 UTF-8 与精确帧长校验（拒截断/尾随垃圾/未知类型）；DTLS 角色奇偶流分配（Client 偶数 `0,2,4...` / Server 奇数 `1,3,5...`）与流碰撞拦截；自动映射至 `@association.SendOptions`（含 RFC 8831 §6.6 空消息单零字节哨兵），并经 Go `github.com/pion/sctp` 实时双向实线互操作验证 |
| **RFC 1982 §2 / §3.1 / §3.2** | 32-bit TSN 与 16-bit SSN 回绕安全序列算术 | `packet/serial.mbt` | 完整支持 `0xFFFFFFFF -> 0x00000000`（TSN）与 `0xFFFF -> 0x0000`（SSN）无缝回绕，并严格遵守 $2^{31}$ / $2^{15}$ 边界不可比语义 |

### 2.2 明确不在本期范围内的非目标边界（Scope Boundaries）

为保证核心传输协议栈保持零外部依赖、三端行为 100% 确定且聚焦 RFC 9260 核心符合性能力，以下特性**明确不在本期实现范围内**（注：以下条目均为**独立扩展 RFC 或宿主架构边界**，不属于 RFC 9260 标准符合性判定范围——RFC 9260 本体条款已全量落地，见 §2.1 矩阵；RFC 4895 / RFC 6525 属于 SCTP 的独立扩展规范，是否实现不影响 9260 符合性结论，Socket FFI 则是 Sans-I/O 架构的刻意设计边界）：

1. **RFC 4895（SCTP-AUTH 块级加密认证）**：数据加密与端点认证按 WebRTC 架构由下层 DTLS/TLCP 提供，本期不含 RFC 4895 `AUTH`/`RANDOM`/`CHUNKS` 扩展（独立扩展 RFC，非 RFC 9260 符合性范围）。
2. **RFC 6525（Stream Reconfiguration / 动态流重置）**：关联流数量在 `INIT`/`INIT_ACK` 握手阶段协商固定，不支持运行时动态增删或重置流 SSN（独立扩展 RFC，非 RFC 9260 符合性范围）。
3. **操作系统 UDP / Raw SCTP Socket FFI 绑定**：`moonsctp` 刻意设计为纯 Sans-I/O 协议核心，不含 POSIX/WinSock 套接字或系统定时器 FFI，由宿主应用提供收发通道与单调时钟 `now_ms`（架构边界，非标准符合性范围）。
4. **RFC 5061（动态地址重配置 ASCONF）**：运行时增删路径地址的 `ASCONF`/`ASCONF-ACK` 块属独立扩展 RFC，非 RFC 9260 符合性范围；多宿主路径集在本库由握手协商静态确定。
5. **RFC 8260（流调度器与用户消息交错 I-DATA）**：同关联内大消息交错分片与加权公平调度属独立扩展 RFC，非 RFC 9260 符合性范围。
6. **RFC 6951 / RFC 8261（UDP / DTLS 封装）**：核心库为纯 Sans-I/O，UDP/DTLS 封装由宿主承担；RFC 6951 仅以独立示例模块 `examples/udp_tunnel` 提供演示，本库未对封装规范声明协议符合性。
7. **RFC 8899（DPLPMTUD 完整探测状态机）**：RFC 9260 §7.3 要求的逐路径 PMTU 估计与 AMDCS 已实现（见 §2.1 矩阵），完整的 DPLPMTUD 探测状态机属独立扩展 RFC。

---

## 3. 核心架构与安全防御设计

### 3.1 16 路切片查表 Castagnoli CRC-32C 与单次验签热路径（`crc32c/crc32c.mbt`）

- 采用 Castagnoli 反射多项式 `0x82F63B78`（标准多项式 `0x1EDC6F41`），启动时一次性构建 16×256（4096 项）Slicing-by-16 查表 `tables[0..15]`，`Crc32c` 内部寄存器字段 `state` 严格标记 `priv`；另提供 `crc32c_slice8`（8 路）与 `crc32c_scalar`/`crc32c_scalar_view`（4 路标量参考实现）。
- 主循环每次吞吐 16 字节执行 16 次并行查表异或，尾部按 8/4/1 字节分级回退，在无 SIMD 依赖的纯 Wasm/JS/Native 环境下兼顾高吞吐与零分支简洁性。
- `sctp_packet_checksum` 对报文 `[0..8)` + 4 字节零值 + `[12..len)` 流式计算校验和，无需复制整包即可完成零拷贝验签；`association` 层 `decode_verified_packet` 直接复用单次 `@packet.decode_packet` 验签并捕获 `@packet.BadChecksum` 映射为 `SecurityViolation`，消除收包热路径双算开销。

### 3.2 无状态抗 SYN Flood HMAC-SHA256 Cookie 与防劫持边界（`cookie/` & `association/assoc.mbt`）

- 服务端调用静态入口 `Association::process_stateless_init(cfg, raw_init, now_ms)` 响应 `INIT`：严格校验 `dst_port == cfg.local_port && src_port != 0U`、零 VTag 及非零流数，在**不分配任何关联状态或接收/发送缓冲区**的前提下，将协商元数据（`local_vtag`、`peer_vtag`、`local_tsn`、`peer_tsn`、`out_streams`、`in_streams`、`peer_arwnd`、`created_ms` 共 32B）与 format-v2 扩展字段（`format_version`、`local_tie_tag`、`peer_tie_tag` 共 12B）封装为 44B 载荷，附加 32B `HMAC-SHA256(cookie_secret, payload)` 组成 **76B format-v2 State Cookie**（v1 64B 保持向后兼容）随 `INIT_ACK` 返回；普通建连（CLOSED 态、无既往 TCB）的 Tie-Tags 置 0（§5.2.2）。
- 收到 `COOKIE_ECHO` 时按 RFC 9260 §5.2.4 Table 12 结构化分类，而非笼统二分：`Closed` 状态走完整建连路径；非 `Closed` 状态（TCB 已存在）先以 `open_cookie` 做与建连路径一致的恒定时间 MAC/过期/格式校验（失败仍抛 `SecurityViolation`），再按 Table 12 判定——`M/M`（Action D，合法重发，含 Case E 超期例外）仅重发 `COOKIE_ACK` 且不触碰任何 TSN/队列/计时器/拥塞状态；`M/X`/`M/0`（Action B，同时建连冲突）从 Cookie 更新对端 VTag；`X/X`+Tie-Tag 匹配（Action A，对端重启）按 §5.2.4.1 原地重建 TCB 并上报 `Event::Restart`；`X/M`+无 Tie-Tag（Action C，迟到自有 Cookie）静默丢弃；**未列入 Table 12 的组合一律静默丢弃**（不再抛异常），从结构上同时覆盖合法重发、重启、冲突与劫持四类场景。`open_cookie` 先校验长度（v1 64B / v2 76B），再用无短路恒定时间 `@cookie.ct_eq` 验证 32B MAC，最后校验 `now_ms - created_ms <= cookie_lifetime_ms`（防过期 Cookie），并结合带 256 条 FIFO 容量上限的 `consumed_cookies` 重放表在 `Closed` 状态阻止重复建连与内存无限增长（关联拆除后重放同 Cookie 仍被拒绝）；已建连/关闭中收到重复 `COOKIE_ACK` 按 §5.2.5 静默丢弃（多次 T1-cookie 重发必然产生多条 `COOKIE_ACK`），`Closed`/`CookieWait` 注入仍拒绝。

### 3.3 每流独立 `RecvTracker` 消除跨流队头阻塞与多层防 OOM 上限（`association/recv_queue.mbt`）

- 与 TCP 单一字节流模型不同，`RecvTracker` 将传输层 TSN 确认（全局 `cum_tsn_ack` + `gap_blocks`）与消息层流序交付彻底解耦：
  - 每个 `stream_id` 独立维护自己的 `next_ssn` 与 `B`/`E` 分片重组缓冲；
  - 当 Stream 0 的某个 TSN 丢失导致 Stream 0 暂缓交付时，Stream 1..N 上已集齐的有序消息与所有 `U=1` 无序消息**立即零延迟交付给应用层**；
  - 实施四层防 OOM DoS 硬上限：① 单条重组消息不超过 `Config.max_message_size`（默认 65536B）；② 全局接收缓冲不超过 `max(base_arwnd, max_message_size * 2)` 且每流 `pending_ordered` 槽数不超过 128；③ 乱序 TSN 前跳距离不超过 4096 且 `out_of_order_tsns` 不超过 1024；④ `build_sack()` 将 `gap_blocks` 与 `dup_tsns` 分别截断至最多 64 项，保证生成的 SACK 永不超出单包 65535B 编码限制。

### 3.4 RFC 1982 序列号回绕安全、未来 SACK 防护与 PR-SCTP 跳帧解锁

- 全栈对所有 TSN 比较统一调用 `packet.tsn_lt`/`tsn_le`/`tsn_gt`/`tsn_ge`/`tsn_diff`（32-bit 无符号半空间有符号差值），对 SSN 比较统一调用 `ssn_lt`/`ssn_le`/`ssn_inc`（16-bit 回绕），杜绝 `0xFFFFFFFF -> 0x00000000` 处的普通整型 `<` 比较失效。
- **未来确认与窗口溢出防护**：`SendQueue::on_sack` 与 `ack_up_to` 严格要求 `tsn_lt(cum_tsn, self.next_tsn)`（并忽略超出 `self.next_tsn` 的非法 Gap Block），防止恶意对端伪造超前 `cum_tsn_ack` 导致后续未发送数据被静默丢弃；对 `a_rwnd` / `base_arwnd` 采用饱和钳位 `u32_to_i32_sat`（`> 0x7FFFFFFFU` 钳位至 `0x7FFFFFFF`），防止 `a_rwnd >= 0x80000000U` 引发有符号 `Int32` 负数溢出锁死拥塞窗口。
- 在 PR-SCTP 模式下，当某条消息因 `MaxRetransmits(n)` 或 `TimedMs(ms)` 被发送端放弃时，发送端清理未确认分片并发送 `FORWARD_TSN(new_cum_tsn, streams)`；接收端仅在 `new_cum_tsn` 严格超前当前 `cum_tsn` 且前跳不超过窗口上限（`<= 4096`）时才推进 `cum_tsn_ack` 与受影响流的 `next_ssn`，彻底隔离过期/倒退 `FORWARD_TSN` 对有序流的破坏。

### 3.5 `priv` 严格封装、端口绑定与抗伪造报文防御

- `Association` 与 `Crc32c` 内部敏感状态字段均标记 `priv`（通过各包 `pkg.generated.mbti` 明确验证为 `// private fields`），防止外部绕过状态机直接篡改 `cookie_secret`、窗口、队列、重放表或 CRC 内部寄存器。
- 严格执行**端口绑定 + Verification Tag** 双重校验：`handle_packet` 强制校验 `dst_port == local_port` 与 `src_port == remote_port`（非 `Closed` 或配置非零远端端口时）以及 `verification_tag`（`INIT` 必须为 0，已建连必须匹配 `local_vtag`）；错 VTag 伪造 `ABORT` 静默免疫，合法首位及捆绑 `ABORT` 均完整释放收发队列并关闭关联。

### 3.6 多宿主与路径管理（阶段 B，`association/path.mbt` + `multihoming*.mbt`）

- **双层地址模型（Sans-I/O 保真）**：库内唯一的路径标识是**对端传输地址的原始字节 token**（4 字节 IPv4 / 16 字节 IPv6 / 空 token 表示单路径退化模式），路径表即 `Array[PathState]`，`primary_path_idx` 指向 §14.2 primary path；「库内 token → 宿主网络地址」的映射（IP 列表、接口选择、实际 socket 收发）完全由宿主承担——`handle_packet_from(raw, now_ms, from)` 由宿主告知报文来源地址，`poll_outbound_routed()` 逐包返回目的 token（`RoutedPacket.to`），宿主据此选择出网地址。地址集合由 §5.1.2 规则在握手时合并去重（报文源地址领先并直接 ACTIVE，INIT/INIT ACK 地址 TLV 随后，`MAX_PATHS` 截断），握手之外新出现的对端地址按 §5.4 追加为 UNCONFIRMED。
- **路径选择算法（§6.4/§6.4.1）**：① 新数据总是发往 primary（§14.2），primary INACTIVE 时切换到第一个 ACTIVE 备选地址（failover），全部 INACTIVE 时抑制发送、消息留在发送队列等待 §8.3 恢复；② 快速重传（§7.2.4）保持在块的**原传输路径**（`OutChunk.last_dest`），不追加该路径 flightsize（重传块只计一次，§1.3）；③ T3-rtx 重传在 ACTIVE 备选间按 usrsctp 风格轮转换址（seed 随关联级超时计数旋转），flightsize 电荷随块迁移（`on_flightsize_change`），目的路径计时器以**该路径自身 RTO** 重臂（§6.3.3 E4/规则 F1：原路径退避 RTO 不被触碰）；④ SACK 拥塞窗口更新按**被确认块的归属路径**而非 SACK 源地址（per-destination cwnd/ssthresh/partial_bytes_acked，§7.2.3 故障折叠亦逐路径隔离——chaos 21 实证仅超时路径折叠、另一路径窗口逐字节不动）。
- **§5.4 路径验证 nonce**：HEARTBEAT 携带 `HMAC-SHA256(cookie_key, token || be64(hb_counter))[0..8]` 64-bit nonce，`hb_counter` 每发一次探测自增（nonce 永不重复），未决 nonce 存入 `hb_outstanding`（FIFO 上限 64）；HEARTBEAT ACK 经恒定时间 `ct_eq` 匹配未决 nonce 后路径转 ACTIVE（`PathActive` 事件）、错误计数与退避档清零、采样 RTT 进 §6.3.1 估计器。探测节奏 = `now + max(RTO, RTO.Min) + HB.interval * 2^min(backoff, 6) ± HB.interval`（确定性 FNV-1a 抖动，无 RNG/墙钟），连续未应答按档指数退避并在 1 × RTO 后计 §8.2 错误。
- **per-path cwnd / flightsize / PMTU（§7.2/§7.3/§14.3）**：每路径独立维护 §7.2.1 初值 `min(4*PMTU, max(2*PMTU, 4380))` 的拥塞窗口、slow start / congestion avoidance 与 §6.3.1 RTO 状态机、§6.4 flightsize 电荷与 PMTU/PMDCS；AMDCS = 全路径最小 PMDCS（`send()` 时重算）驱动分片，Packet Too Big 仅下调对应路径（`MIN_PMTU=512` 下限钳制，不重分片已入队分片）；§8.2 `Path.Max.Retrans`（默认 5）超限转 INACTIVE（`PathInactive` 事件）并由 §8.3 继续探测以支持复活；ULP 侧 `set_primary`（§11.1.6）、`change_heartbeat`（§11.1.9）、`request_heartbeat`（§11.1.10）、`paths()`（§14.3 快照）、`path_at`/`path_count`/`primary_path_index`/`matches_tcb` 提供完整观测与控制面。
