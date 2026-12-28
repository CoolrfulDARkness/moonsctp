# MoonSCTP 工程验证日志与真实核验实录

> 对应 2026 MoonBit 黑客松评分维度 **04（开发与验证能力）**：记录 `CoolrfulDARkness/moonsctp` 的五层闭环验证体系、可复现验证命令，以及研发与跨语言线级对拍过程中**真实发生的核验与防错实录**。

---

## 1. 五层验证闭环体系

本项目构建“RFC 官方向量 + 零依赖 Python 独立线级对拍与 Go `pion/sctp` 实时双向互操作 + 确定性网络混沌仿真与安全对抗测试 + 三端零警告 CI 门禁（177 项全量测试）+ 26 项跨后端基准（19 项 `bench` 包 + 7 项 `crc32c` 包）”五层验证闭环：

```mermaid
flowchart LR
    L1["Layer 1\nRFC 官方向量\nRFC 3720 App. B CRC-32C 校验值\nRFC 4231 / RFC 1982"]
    L2["Layer 2\nPython 独立线级对拍 (10/10)\n+ Go pion/sctp 实时双向互操作 (2/2)"]
    L3["Layer 3\n22 大混沌仿真 + 47 项安全对抗\n+ 10 项符合性 + 32 项多宿主\n+ 6 项可观测性 + 8 项 DCEP + 模糊"]
    L4["Layer 4\n三端 177 项零警告回归\nWasm / JS / Native MSVC\nmoon fmt & .mbti 门禁"]
    L5["Layer 5\n26 项三端性能基准\nbench/ + crc32c/\nmoon bench 实测"]

    L1 --> L2 --> L3 --> L4 --> L5
```

### 1.1 各层验证覆盖明细与全仓 177 项测试分布

| 验证层级 | 测试文件 / 工具路径 | 用例数 | 覆盖明细 |
| :--- | :--- | :---: | :--- |
| **Layer 1：IETF 官方向量、编解码单测、属性与模糊测试** | `crc32c/{crc32c_test,crc32c_wbtest}.mbt`、`cookie/cookie_test.mbt`、`packet/{packet_test,fuzz_test,serial_property_test}.mbt` | **28** (`6 + 2 + 20`) | RFC 3720 Appendix B.4 Castagnoli CRC-32C 官方校验值（`"123456789"` → `0xE3069283` 等；CRC-32C 算法定义见 RFC 9260 §6.8 / Appendix A）；RFC 4231 HMAC-SHA256 官方向量与 76B format-v2 State Cookie（含 Tie-Tags）封/解/过期/防篡改及 v1 向后兼容；RFC 1982 32-bit TSN & 16-bit SSN 回绕边界；全部 14 类 Chunk 编解码往返、非 4 倍数多 Chunk 捆绑、INIT_ACK 非对齐 State Cookie 后接 Unrecognized Parameter 4B 填充回归、畸形长度/保留标志位拒绝、多宿主 IPv4/IPv6 地址 TLV 编解码往返；`packet/fuzz_test.mbt` 4 项（畸形 TLV、嵌套填充、极端 SACK 窗口、未知 Chunk 四类 action 位、4000 轮随机变异 + 5000 轮地址参数垃圾输入，断言目标错误类型）；`packet/serial_property_test.mbt` 4 项（基于独立 `Int64` 参考模型的 TSN/SSN 回绕、反对称、差值符号、传递性与 2 万组随机对） |
| **Layer 2：跨语言线级对拍与工业级 Go `pion/sctp` 实时互操作** | `harness/interop_wire.py`、`harness/interop_cli/`、`harness/wire_vectors_generated_test.mbt`、`harness/pion_bridge/`、`harness/pion_interop/` | **4** (`3 + 1`，+10/10 Python + 2/2 Go `pion/sctp`) | **Python 10/10 PASS**（纯标准库无表按位 Castagnoli `0x82F63B78` CRC-32C + 76B v2 Cookie + 6 类报文双向对拍）；**Go `github.com/pion/sctp` 实时双向实线互操作 2/2 PASS**（Linux CI 执行 `pion/sctp` Client ⇄ `moonsctp` Server 与 `moonsctp` Client ⇄ `pion/sctp` Server 真实 4-Way Cookie 握手、多流 DATA+SACK、以及 RFC 8832 `DATA_CHANNEL_OPEN`/`ACK` & PPID 50/51/53/56 逐字节互验） |
| **Layer 3：确定性混沌仿真 + 安全对抗 + RFC 9260 符合性表驱动 + 多宿主 + 可观测性 + 模糊测试 + RFC 8832 DCEP** | `association/{chaos,multihoming_chaos,adversarial,redteam_regression,conformance,multihoming,multihoming_b3,multihoming_wbtest,path,observability,fuzz}_test.mbt`、`association/recv_queue_wbtest.mbt`、`dcep/{dcep_test,fuzz_test}.mbt` | **136** (`128 + 8`) | **22 大混沌仿真场景**（15 项单路径 + 7 项多宿主全链 chaos 16-22）：完整 4-Way 握手+双向收发+心跳+3-Way 关闭、跨流无队头阻塞、15% 丢包 + 乱序 + 重复包收敛、RFC 3758 `FORWARD_TSN` 跳帧、RFC 1982 回绕、丢 `COOKIE_ACK` 后 T1-cookie 重发收敛、Case E 超期重答、`ShutdownPending` 重发保持、对端崩溃重启（`Event::Restart`）、同时建连（Item B）、T1-init 8 次超限终止、连续 T3 超限关闭 + SACK 清零、T5-shutdown-guard、零窗口指数退避探测、Stale Cookie ERROR 静默丢弃；**多宿主 chaos 16-22**：主路径 100% 丢包 → `Path.Max.Retrans` 计错 `PathInactive` → 备选路径完整送达 + 重传块出现在备选出包 + flightsize 守恒、HB 失效与复活（nonce 逐次变化 → `PathInactive` → HB-ACK → `PathActive` + 计数清零 + 主路径恢复承载）、§5.2.4 Restart 多路径版（旧化身分片不进入新会话重组、无重复交付、路径表重建）、§8.4 OOTB 八类矩阵多宿主维度（VTag/T 位/块型 + 地址 TLV）、双地址同时建连（Item B + Action B 收敛、地址组合去重）、per-path 拥塞隔离（§7.2.3）、PMTU 降升（AMDCS=min、不重分片已入队分片、`MIN_PMTU=512`、伪造 ICMP 拒绝）；**47 项独立安全对抗测试**（含 `redteam_regression_test.mbt` 4 项）：CRC-32C 篡改、伪造/零 VTag、Cookie 篡改/过期/错密钥、100 伪造 INIT 抗 SYN Flood、未握手注入、错 VTag 伪造 ABORT 静默免疫、Table 12 未列组合静默丢弃、错误端口拦截、未来 SACK 防护、FORWARD_TSN 防误推、TSN 洪泛防 OOM、`a_rwnd` 饱和钳位、**§8.4 OOTB 矩阵（adv 33–40 + 0-chunk 越界防护）**、HostName 参数 ABORT(cause 5)（adv 41）、**Item B 客户端态（adv 42–43）**、无效流 ERROR(cause 1)、**`COOKIE_ECHO`/`SHUTDOWN_COMPLETE(T=1)` VTag 捆绑及 `Closed` `vtag=0` 拦截**、**延迟 SACK `flightsize` 守恒 & `MIN_PMTU=512` `28B` 开销线长断言**、**0-byte DATA 拒绝与 `ABORT(Cause 9)`**；**10 项 RFC 9260 符合性表驱动测试**：Table 12 七行组合逐行判定（t12 01）、Action A 重启重建 TCB + 拥塞初值复位（t12 02）、未列 X/M+Tie-Tag 静默丢弃（t12 03）、§9.2 SHUTDOWN-SENT 应答 DATA（sd 01）、SHUTDOWN-ACK-SENT 重发（sd 02）、SHUTDOWN-ACK-SENT 中捆绑 SACK/DATA 被忽略且 SHUTDOWN COMPLETE 仍关闭（sd 03）、Fast Recovery 全链路（fr 01）、§5.2.3 意外 INIT ACK 静默丢弃（a4）、I 位（§3.3.1 定义）（a14）、§3.2.1 Table 3 四类 action 位 + Unrecognized Parameter(8)（a15）；**32 项多宿主专项测试**：`path_test.mbt` 10 项 + `multihoming_test.mbt` 6 项 + `multihoming_b3_test.mbt` 10 项 + `multihoming_wbtest.mbt` 6 项（另有 7 项多宿主全链 chaos 计入 22 大混沌仿真）；**8 项 RFC 8831/8832 WebRTC DCEP 测试**（`dcep/dcep_test.mbt` 6 项 + `dcep/fuzz_test.mbt` 2 项）：6 类通道线级编解码往返、畸形帧/非法 UTF-8 对抗拒绝、DTLS 角色奇偶流分配与流碰撞 + 空消息 PPID 56/57、多通道异构可靠/PR-SCTP/无序端到端、15% 丢包+乱序混沌 WebRTC 多通道并发仿真、以及红队符合性回归（`Connecting` 态强制 `U=0` 与隐式转 `Open`、流槽复用与失败零泄漏、无序 DCEP/违背奇偶性 `OPEN`/非法空消息哨兵拦截）；`dcep/fuzz_test.mbt` 8000 轮变异 + 4000 轮随机 + 畸形边界；`association/observability_test.mbt` 7 项（T3 事件计数一致、PR-SCTP 不误报重传、FORWARD_TSN 增量、多宿主快照一致、重组平均延迟排除单分片、环形缓冲精确 dropped/顺序、Config Debug 脱敏）；`association/fuzz_test.mbt` 1 项（2500 轮 Closed server 变异 + 2500 轮 established 变异 + 2000 轮随机 CRC 合法包）；`association/recv_queue_wbtest.mbt` 9 项（含 obs_enabled 门控与 6000 轮模糊精确缓冲守恒） |
| **Layer 4：根门面与基准健壮性回归 + CI 门禁** | `moonsctp_test.mbt`、`moonsctp_wbtest.mbt`、`web_api/web_api_test.mbt`、`bench/bench_wbtest.mbt`、`.github/workflows/ci.yml` | **9** (`4 + 1 + 3 + 1`) | 根门面 API 与选项构造器黑盒/白盒回归（5 项）+ `web_api` 浏览器实验室导出包回归（3 项）+ 基准套件正确性自检（1 项）；Linux & Windows MSVC 双平台 CI 强制 `moon fmt --check`、`moon info && git diff --exit-code -- '*.mbti'`、`moon check -d`、`moon test --target wasm/js/native -d`（全仓 **177/177** 零警告通过）、`interop_wire.py` 跨语言对拍与 Linux Go `pion/sctp` 实时双向互操作 |
| **Layer 5：26 项跨后端性能基准** | `bench/bench_wbtest.mbt`、`crc32c/crc32c_bench_wbtest.mbt` | **26 benches** (`19 + 7`) | 使用白盒 `@bench.T` 覆盖 Castagnoli CRC-32C（1KB/16KB/64KB，16 路快路径 vs 8 路切片 vs 4 路标量参考）、HMAC Cookie `seal`/`open`、`Packet` 1KB 编解码、多 Chunk 捆绑、无状态 `process_stateless_init`、完整 4-Way 握手、1KB DATA+SACK、8KB/32KB/64KB 分片重组、4/16/64 并发流多流交付与 PR-SCTP `MaxRetransmits(0)` 丢包 + `FORWARD_TSN` 解锁 |

### 1.2 历史基线：`v0.6.1` 三端 12 项基准实测记录（MoonBit `v0.10.22` / `moon 0.1.20261119`）

> **历史数据说明**：下表为 `v0.6.1` 时期（MoonBit `v0.10.22` / `moon 0.1.20261119`，MSVC `14.44`）的 12 项基准单次记录，仅作历史对照；`v0.7.0` 当前 26 项基准的多轮实测见 §1.3。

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

### 1.3 `v0.7.0` 26 项基准 3 轮实测（MoonBit 1.0.0-rc3 / moon 0.1.20261218）

**环境与条件**：Windows 11 Pro x64，Intel Core i9-13900HX，32 GB RAM，MSVC Build Tools 2022；`moon 0.1.20261218 (6ec65ea 2026-12-18)` / `moonc v1.0.0-rc3+59b6157b9 (2026-12-22)`。每项基准独立运行 3 轮；`bench` 包使用 `moon bench --target <wasm|js|native> bench`（默认并行），`crc32c` 包使用 `moon bench --target <wasm|js|native> --no-parallelize crc32c`。表中每格为 `3 轮均值 (中位数) ± 轮间标准差`；原始日志保存在本机 `~/.capy/work/bench-logs/`（未提交），关键 CRC 逐轮均值见下方“原始日志摘要”。

**19 项 `bench` 包基准**：

| # | 基准项 | Wasm (`mean (median) ± σ`) | JS (`mean (median) ± σ`) | Native MSVC (`mean (median) ± σ`) |
| :---: | :--- | ---: | ---: | ---: |
| 1 | Castagnoli CRC-32C 1KB | 1.49 µs (1.48 µs) ± 11.5 ns | 1.74 µs (1.74 µs) ± 10.0 ns | 667.9 ns (668.1 ns) ± 4.8 ns |
| 2 | Castagnoli CRC-32C 16KB | 21.75 µs (21.77 µs) ± 43.6 ns | 27.27 µs (27.32 µs) ± 110.2 ns | 9.65 µs (9.55 µs) ± 217.9 ns |
| 3 | HMAC-SHA256 Cookie seal | 3.94 µs (3.93 µs) ± 11.5 ns | 9.20 µs (9.21 µs) ± 36.1 ns | 2.32 µs (2.31 µs) ± 11.5 ns |
| 4 | HMAC-SHA256 Cookie open | 4.09 µs (4.08 µs) ± 32.1 ns | 8.28 µs (8.29 µs) ± 80.2 ns | 2.40 µs (2.41 µs) ± 11.5 ns |
| 5 | Packet encode_packet (1KB DATA) | 10.01 µs (9.96 µs) ± 160.9 ns | 37.98 µs (37.53 µs) ± 1.85 µs | 7.80 µs (7.82 µs) ± 58.6 ns |
| 6 | Packet decode_packet (1KB DATA + CRC-32C) | 3.58 µs (3.58 µs) ± 25.2 ns | 8.22 µs (8.16 µs) ± 162.6 ns | 2.05 µs (2.05 µs) ± 10.0 ns |
| 7 | Multi-chunk bundle encode+decode (DATA+SACK+HEARTBEAT) | 9.91 µs (9.93 µs) ± 28.9 ns | 28.68 µs (28.40 µs) ± 543.5 ns | 7.27 µs (7.25 µs) ± 28.9 ns |
| 8 | Stateless process_stateless_init | 7.59 µs (7.59 µs) ± 35.1 ns | 16.46 µs (16.38 µs) ± 331.7 ns | 4.82 µs (4.81 µs) ± 23.1 ns |
| 9 | Full 4-Way Cookie handshake end-to-end | 31.93 µs (32.40 µs) ± 837.2 ns | 43.07 µs (43.88 µs) ± 1.56 µs | 23.66 µs (23.71 µs) ± 174.7 ns |
| 10 | Single 1KB DATA send + handle_packet + SACK | 23.73 µs (21.55 µs) ± 4.01 µs | 50.46 µs (50.35 µs) ± 499.7 ns | 14.92 µs (14.88 µs) ± 163.7 ns |
| 11 | Multi-fragment 8KB message (7 frags) reassembly + delivery | 182.88 µs (170.47 µs) ± 21.91 µs | 428.73 µs (430.68 µs) ± 8.28 µs | 114.06 µs (114.03 µs) ± 620.7 ns |
| 12 | 4 concurrent streams x 4 messages (16 msgs) multi-stream delivery | 210.93 µs (211.74 µs) ± 2.76 µs | 331.21 µs (336.80 µs) ± 11.97 µs | 139.78 µs (139.55 µs) ± 815.4 ns |
| 13 | Castagnoli CRC-32C 64KB (slicing-by-16) | 86.64 µs (86.26 µs) ± 833.9 ns | 109.36 µs (109.06 µs) ± 668.8 ns | 38.11 µs (38.00 µs) ± 238.6 ns |
| 14 | Castagnoli CRC-32C 64KB (4-slice scalar reference) | 143.22 µs (104.18 µs) ± 68.32 µs | 133.02 µs (132.67 µs) ± 1.48 µs | 61.29 µs (64.74 µs) ± 5.98 µs |
| 15 | 32KB message fragmentation (28 frags) reassembly + delivery | 682.21 µs (683.55 µs) ± 3.87 µs | 1.77 ms (1.76 ms) ± 36.06 µs | 441.15 µs (463.38 µs) ± 49.80 µs |
| 16 | 64KB message fragmentation (55 frags) reassembly + delivery | 1.36 ms (1.35 ms) ± 11.55 µs | 3.75 ms (3.63 ms) ± 369.10 µs | 891.48 µs (943.48 µs) ± 92.54 µs |
| 17 | 16 concurrent streams x 4 messages (64 msgs) multi-stream delivery | 810.86 µs (810.77 µs) ± 6.84 µs | 1.31 ms (1.32 ms) ± 11.55 µs | 535.57 µs (565.23 µs) ± 55.37 µs |
| 18 | 64 concurrent streams x 4 messages (256 msgs) multi-stream delivery | 3.41 ms (3.40 ms) ± 40.41 µs | 5.77 ms (5.81 ms) ± 120.97 µs | 2.54 ms (2.55 ms) ± 41.63 µs |
| 19 | PR-SCTP MaxRetransmits(0) drop + FORWARD_TSN unblock | 54.09 µs (53.46 µs) ± 2.49 µs | 98.97 µs (98.80 µs) ± 696.4 ns | 35.54 µs (35.38 µs) ± 413.9 ns |

**7 项 `crc32c` 包切片对照基准**：

Wasm：

| 数据量 | 4 路标量参考 | 8 路切片 | 16 路切片（默认） | 16 路相对标量 |
| :---: | ---: | ---: | ---: | ---: |
| 1KB | 1.66 µs (1.66 µs) ± 5.8 ns | — | 1.48 µs (1.48 µs) ± 0.0 ns | +11.9% |
| 16KB | 26.03 µs (26.03 µs) ± 95.0 ns | 22.43 µs (22.39 µs) ± 75.1 ns | 21.82 µs (21.80 µs) ± 43.6 ns | +19.3% |
| 64KB | 103.99 µs (103.72 µs) ± 611.5 ns | — | 86.41 µs (86.39 µs) ± 145.7 ns | +20.3% |

JS：

| 数据量 | 4 路标量参考 | 8 路切片 | 16 路切片（默认） | 16 路相对标量 |
| :---: | ---: | ---: | ---: | ---: |
| 1KB | 2.10 µs (2.10 µs) ± 5.8 ns | — | 1.73 µs (1.73 µs) ± 10.0 ns | +21.2% |
| 16KB | 33.17 µs (33.18 µs) ± 200.1 ns | 28.53 µs (28.53 µs) ± 120.0 ns | 27.35 µs (27.40 µs) ± 160.9 ns | +21.3% |
| 64KB | 132.50 µs (132.57 µs) ± 301.2 ns | — | 109.20 µs (109.06 µs) ± 893.7 ns | +21.3% |

Native MSVC：

| 数据量 | 4 路标量参考 | 8 路切片 | 16 路切片（默认） | 16 路相对标量 |
| :---: | ---: | ---: | ---: | ---: |
| 1KB | 1.03 µs (1.00 µs) ± 46.2 ns | — | 664.1 ns (663.5 ns) ± 1.3 ns | +54.6% |
| 16KB | 15.32 µs (15.32 µs) ± 45.1 ns | 9.96 µs (9.95 µs) ± 90.2 ns | 9.46 µs (9.46 µs) ± 65.1 ns | +61.9% |
| 64KB | 61.62 µs (61.54 µs) ± 156.2 ns | — | 38.06 µs (38.19 µs) ± 297.2 ns | +61.9% |

**原始日志摘要（CRC-32C 16 路逐轮均值）**：

| 后端 | 基准 | Run 1 | Run 2 | Run 3 |
| :---: | :--- | ---: | ---: | ---: |
| Wasm | CRC-32C 1KB slicing-by-16 | 1.48 µs | 1.48 µs | 1.48 µs |
| Wasm | CRC-32C 16KB slicing-by-16 | 21.80 µs | 21.79 µs | 21.87 µs |
| Wasm | CRC-32C 64KB slicing-by-16 | 86.39 µs | 86.27 µs | 86.56 µs |
| JS | CRC-32C 1KB slicing-by-16 | 1.74 µs | 1.72 µs | 1.73 µs |
| JS | CRC-32C 16KB slicing-by-16 | 27.48 µs | 27.17 µs | 27.40 µs |
| JS | CRC-32C 64KB slicing-by-16 | 108.39 µs | 109.06 µs | 110.16 µs |
| Native | CRC-32C 1KB slicing-by-16 | 665.6 ns | 663.5 ns | 663.3 ns |
| Native | CRC-32C 16KB slicing-by-16 | 9.53 µs | 9.40 µs | 9.46 µs |
| Native | CRC-32C 64KB slicing-by-16 | 38.27 µs | 37.72 µs | 38.19 µs |

> 说明：16 路在本次 3 轮实测中于所有长度/后端均快于 4 路标量；16KB 下 8 路与 16 路差距较小（本次 16 路略快，历史审计曾观察到 16KB Wasm 下 8 路更快），因此不声称 16 路在所有环境/长度均最优。`bench` 包第 14 项（Wasm 64KB 标量）3 轮间波动较大（均值 143.22 µs、中位数 104.18 µs、标准差 68.32 µs），表中同时给出中位数。`encode_packet` / `decode_packet` 零拷贝切片评估结论：当前 `Packet`/`Chunk` 公开 ABI 以 `Bytes` 拥有型载荷暴露（`DataChunk.payload : Bytes`、`Heartbeat(Bytes)` 等），`decode_packet` 已通过 `BytesView` 切片零拷贝读取并在构造 `Chunk` 时按需 `to_owned()`；若改为全零拷贝需把公开结构字段改为 `BytesView`，属于破坏性 ABI 变更，故 `v0.7.0` 保持 ABI 稳定，仅保留 `BytesView` 入参与 `sctp_packet_checksum` 的零拷贝校验路径。

---

## 2. 真实工程核验与防错实录

以下 10 条记录均为本项目开发、线级对拍、混沌仿真与深度安全审计过程中的真实核验与修复细节：

### 实录 1：RFC 9260 §6.8 小端 CRC-32C 字节序经独立按位 Python 参考实现双向锁死

- **背景与风险**：SCTP 公共头前 8 字节（端口、Verification Tag）及 Chunk 头部全部为网络大端序（Big-Endian），但 **RFC 9260 §6.8 / Appendix A 明确规定第 8..12 字节的 Castagnoli CRC-32C 校验和按小端序（Little-Endian）写入**；若误按大端序写入，自测编解码虽然可以内部自洽，却会与 Linux 内核 / Wireshark / pion-sctp 等真实实现完全不互通。
- **核验与固化**：在 `harness/interop_wire.py` 中从零编写不依赖查表的纯按位多项式 `0x82F63B78` CRC-32C 参考函数与独立字节级解包器，双向对拍 MoonSCTP Wasm 产出的 6 类报文及 Python 独立合成的随机 RFC 9260 报文，10/10 逐字节吻合，从根源排除字节序自洽陷阱。

### 实录 2：RFC 9260 §3.2 未知 Chunk 高 2 位策略与末 Chunk 尾随填充兼容

- **背景与风险**：RFC 9260 §3.2 要求多 Chunk 捆绑时非末尾 Chunk 必须 4 字节零填充对齐，但末尾 Chunk 允许发送端省略尾随填充字节；同时遇到未知 Chunk 类型时必须严格按 Type 字节高 2 位决定行为（`00`/`01` 停止处理并报错，`10`/`11` 跳过该 Chunk 继续解析后续 Chunk）。
- **核验与固化**：`packet/packet.mbt` 与 `packet/chunks.mbt` 在编码端统一按 4B 对齐补零，在解码端对非末 Chunk 强制按 4B 步进、对末 Chunk 兼容无尾随填充报文，并在 `packet/packet_test.mbt` 与 `harness/interop_wire.py` 中对 1B/2B/3B/5B/13B/17B 等非 4 倍数载荷（含 `DATA`、`HEARTBEAT`、`ABORT` ErrorCause）完成全量双向回归校验。

### 实录 3：确定性混沌仿真（15% 丢包 + 乱序 + 重复包）验证无 HOL 阻塞与 TSN 回绕

- **背景与风险**：仅凭理想无损链路单测无法暴露丢包重传、重复包、跨流队头阻塞、PR-SCTP `FORWARD_TSN` 跳帧及 32-bit TSN `0xFFFFFFFF -> 0x00000000` 回绕交织时的状态机死锁或丢消息缺陷。
- **核验与固化**：在 `association/chaos_test.mbt` 构造确定性可复现 `ChaosLink` 仿真器，实跑 5 大高压力场景——包括 **15% 丢包 + 乱序 + 重复包下 4 条并发流 30 条消息（含 >3KB 多分片）100% 无损收敛**、丢弃 Stream 0 首包后 Stream 1 即时交付、`MaxRetransmits(1)` + `TimedMs(150)` 触发 `FORWARD_TSN` 跳帧解锁，以及初始 TSN=`0xFFFFFFFC` 在丢包场景下安全跨越 `0xFFFFFFFF -> 0x00000000` 无缝回绕。

### 实录 4：`Association` 与 `Crc32c` 内部敏感状态全量 `priv` 封装固化

- **背景与风险**：在 MoonBit 中，`pub struct` 字段若未显式标注 `priv` 则默认对外可读（`mut` 字段甚至对外可写），对于持有机密 `cookie_secret`、内部队列、重放表及 CRC 寄存器的协议核心而言会破坏封装安全边界。
- **核验与固化**：`association/assoc.mbt` 将 `Association` 全部内部字段标记 `priv`，`crc32c/crc32c.mbt` 将 `Crc32c.state` 标记 `priv`（通过各包 `pkg.generated.mbti` 明确验证为 `// private fields`），由 CI 的 `moon info && git diff --exit-code -- '*.mbti'` 永久守护。

### 实录 5：全仓对抗式深度安全审计与 3 项 P0 网络协议漏洞加固

- **背景与风险**：在功能测试与混沌仿真全部通过后，项目对 `association/`、`packet/`、`cookie/`、`crc32c/` 实施了独立的对抗式安全与 RFC 9260/3758 协议边界审计，检出 **3 项高危 P0 漏洞与 4 项 P1 加固项**：
  1. **P0-1 已建连 `COOKIE_ECHO` 会话劫持与端口未绑定**：服务端 `COOKIE_ECHO` 分支原未校验 `assoc_state == Closed`，且 `process_stateless_init`/`handle_packet` 未校验源/目的端口，攻击者可向已 `Established` 服务端注入新签发 Cookie 覆盖 `peer_vtag` 与收发队列，且 `consumed_cookies` 无上限；
  2. **P0-2 未来 `SACK`/`SHUTDOWN` `cum_tsn_ack >= next_tsn` 致后续数据静默丢弃**：`SendQueue::on_sack` 与 `ack_up_to` 原仅拦截倒退 TSN，未拒绝超前于 `next_tsn` 的未来确认，恶意对端可将 `peer_cum_tsn_ack` 推过 `next_tsn` 导致后续 `send()` 数据被 `prune_acked()` 误删；
  3. **P0-3 `RecvTracker` 多处内存无界 OOM DoS**：乱序 TSN 无前跳窗口与集合上限、`buffered_bytes` 未强制全局接收缓冲上限、每流 `pending_ordered` 无槽数上限、且 `build_sack` 未截断 `gap_blocks`/`dup_tsns`；
  4. **P1 加固项**：过期/倒退 `FORWARD_TSN`（`new_cum_tsn <= cum_tsn`）原仍会执行流 SSN 推进循环；`a_rwnd >= 0x80000000U` 直接 `reinterpret_as_int()` 会触发有符号 `Int32` 负数溢出锁死拥塞窗口；`decode_verified_packet` 热路径重复计算两次 CRC-32C；捆绑 `ABORT` 漏清收发队列；`Crc32c.state` 缺 `priv`。
- **修复与回归固化**：全量落地上述 P0/P1 修复——强制端口绑定与 `COOKIE_ECHO` 仅限 `Closed`、为 `consumed_cookies` 增加 256 条 FIFO 上限、严拒 `cum_tsn_ack >= next_tsn` 与越界 Gap Block、为 `RecvTracker` 施加 4096 前跳 / 1024 乱序 TSN / 全局缓冲 / 每流 128 槽 / SACK 64 项硬上限、将 `FORWARD_TSN` 流推进移入严格前跳守卫、引入 `u32_to_i32_sat` 饱和钳位、消除热路径双算 CRC-32C 并补齐捆绑 `ABORT` 清理；同步在 `association/adversarial_test.mbt` 新增 **5 项高危对抗回归测试**（对抗集由 25 项扩至 **30 项**，全仓三端测试达 **55/55** 零警告通过）。

### 实录 6：RFC 9260 §5.2.4 握手缺陷修复——首枚 `COOKIE_ACK` 丢失后服务端拒绝合法 `COOKIE_ECHO` 重发致 4-Way 握手无法完成

- **背景与风险**：实录 5 的 P0-1 加固将服务端 `COOKIE_ECHO` 受理严格限制在 `Closed` 状态（非 `Closed` 一律抛 `SecurityViolation`），但该限制过宽，构成对 RFC 9260 §5.2.4「Handle a COOKIE ECHO Chunk When a TCB Exists」（RFC 原文 L3206-L3310）的违反：规范要求 TCB 已存在的服务端先按 §5.1.5 步骤 1-2 鉴别 State Cookie，再按 Table 12 比对 Verification Tag——其中 Case E / Action D（本地与对端 Tag 全匹配）正是 **T1-cookie 合法重发**场景（服务端首个 `COOKIE_ACK` 在途丢失后，客户端按重传逻辑必然重发字节相同的 `COOKIE_ECHO`），规范要求重答 `COOKIE_ACK` 并保持关联；且 §5.2.4 步骤 3 明确规定「若 State Cookie 内两个 Verification Tag 均与当前关联匹配，则即使超过 lifespan 也视为有效」。原实现把该正常重发当作会话劫持拒绝，导致首次 `COOKIE_ACK` 丢包后握手永远无法完成、用户消息无法发送（赛事审核以「阻断申报书承诺已实现的四次握手核心流程」驳回申报）。
- **核验与修复**：`association/assoc.mbt` 新增 `handle_cookie_echo_retransmit`：非 `Closed` 状态收到 `COOKIE_ECHO` 先做与建连路径一致的恒定时间 HMAC/过期/格式校验（失败仍抛 `SecurityViolation`，防伪造/防篡改不变），再比对 `local_vtag`/`peer_vtag`——全匹配仅重发 `COOKIE_ACK` 并保持状态/TSN/队列/计时器/拥塞控制完全不变（Case E 例外：超期但 Tag 匹配的 Cookie 以无限生命周期重开载荷参与比对）；Tag 不匹配（他关联 Cookie、新 VTag 重启尝试）维持 `SecurityViolation`（防劫持语义不变，§5.2.4 Association Restart 新 Tag 重建列入 `ARCHITECTURE.md` §2.2 范围外）；同步按 §5.2.5 将已建连/关闭中收到的重复 `COOKIE_ACK` 改为静默丢弃（多次 T1-cookie 重发必然产生多条 `COOKIE_ACK`，`Closed`/`CookieWait` 注入仍拒绝）。回归固化：新增混沌仿真 3 项（丢 `COOKIE_ACK` 后 T1-cookie 重发收敛 + 超期 Tag 匹配 Case E 重答 + `ShutdownPending` 期间重发保持状态与 §5.2.5 丢弃）与对抗测试 2 项（已建连伪造 MAC / 过期他关联 Cookie 仍拒绝、会话完好），并将原 adv 09「同关联重放拒绝」按 RFC 语义修正为「重发重答 + 关联拆除后重放仍拒绝（防重放等价替代）」；全仓测试由 55 项增至 **60 项**（对抗 30 → **32**），三端零警告通过。

### 实录 7：RFC 9260 核心符合性阶段 A（0.4.0）——Table 12 全判定/Fast Recovery/失败上限/零窗口探测四项收尾缺陷的根因定位与修复

- **背景与风险**：0.4.0 阶段 A 将 §5.2.1–5.2.6、§8.4、§9.2、§16 等条款补入实现后，全量 85 项测试中有 4 项失败。逐项定位根因（前三项均与前任实现的偏差假设无关，而是**测试与实现各执一半**的真实缺陷组合）：
  1. **t12 02（Action A 重启）抛 `SecurityViolation`**：用诊断探针逐步排除后证实 Action A 判定链路（tie-tag/HMAC/Tag 比对顺序）本身完全正确（`Event::Restart` 正常上报、cwnd 重置 4380）；真正根因是测试末段把服务器回包喂给一个**新建于 `Closed` 状态的对端化身**——§8.5.1(B) 下 Closed 端点不得受理 DATA，触发 `SecurityViolation`。修复：按协议语义补全重启对端自身的新建连握手（connect → 回放 §5.2.2 INIT ACK → 重发 COOKIE ECHO 命中 Table 12 M/M 行 → Action D 重答 COOKIE ACK → ESTABLISHED），再验证新化身干净接收回包。
  2. **fr 01（Fast Recovery 二次 gap 仍砍窗）**：双重根因——(a) 实现缺失 RFC 9260 §7.2.4 的「FR 期间 SACK 前推 Cumulative TSN Ack Point 时对**全部**上报缺失 TSN 递增 miss 指示」规则（原实现只按 HTNA 递增，导致 3003 永远到不了第 3 次上报）；(b) FR 期间 §7.2.1/§7.2.2 的 cwnd 增长未冻结，违反「FR 期间 ssthresh/cwnd SHOULD NOT change」。同时修正测试自身遗漏的未发送 TSN 3005（窗口 5580 下 3005/3006 都合法可发）。修复后 FR 内二次 gap 不降窗、cwnd 冻结、3003 在 FR 内无视 cwnd 重传、cum 越过退出点后恢复增长，全程仅一次降窗。
  3. **chaos 12（10 次连续 T3 超限不关闭）**：错误计数/阈值/SACK 清零路径均正确（场景 A 恰在第 10 次超时关闭），真正根因是测试时限算术假设「SACK 清零计数的同时 RTO 退避也复位到 RTO.Initial」——RFC 9260 §6.3.2 E2 规定 RTO 逐次翻倍且无任何复位规则。修复：按 640ms→10240ms 封顶的真实退避序列重排场景 B 的 deadline（1410/2690/5250/10370/20610 → 30850/41090/51330/61570 → 第 10 次于 71810 关闭），并加注释固化该语义。
  4. **chaos 14（零窗口探测 TSN 衔接）**：实现将探测目标固定为「首个未确认块」导致第 2..N 次探测反复重发 TSN 3003；按 §6.1 rule A 语义（探测是 rwnd=0 下对**新数据**的例外放行）改为探测沿未发送队列逐块步进（3003→3004→3005→3006），全部探测完毕后回退为 persist 式重探首个未确认块；探测仍不计入任何错误计数、T3 不被探测武装，窗口重开后 SACK cum 3006 一次确认全部探测块并立即恢复吞吐。
- **收尾加固**：补齐两项此前无测试覆盖的声明能力——**I 位（§3.3.1 定义）**（窗口受限 flush 的末个 DATA 置 I=1 请求立即 SACK，前后块与恢复块均为 0）与 **§3.2.1 Table 3 四类 action 位分类**（`01` 停止+上报、`11` 跳过+继续+上报、`00` 停止、`10` 跳过，逐字节 verbatim 进入 INIT ACK "Unrecognized Parameter"(8) TLV；并将 INIT ACK 解码端补上 type 8 TLV 剥壳还原，保证 encode/decode 往返无损）；新增 **§5.2.3 意外 INIT ACK 静默丢弃**专项测试。回归固化：新增符合性表驱动测试 4 项（t12 01/02/03、fr 01）+ 关闭态 2 项（sd 01/02）+ a4/a14/a15 三项，全仓测试由 60 项增至 **88 项**（对抗 32 → **43**、混沌 8 → **15**、符合性 **9**），`moon fmt --check` / `moon info && git diff --exit-code -- '*.mbti'` 全绿，`.mbti` 增量严格限于阶段 A 声明范围（`Event` +3 变体、`Config` +3 字段、`handle_ootb`、Cookie v2 Tie-Tags 字段、`DataChunk.immediate`、INIT/INIT-ACK `has_hostname`/`unrecognized_params`）。

### 实录 8：RFC 9260 多宿主阶段 B（0.5.0）——四步实现的全程实录与测试计数演进（88 → 104 → 116 → 126 → 133）

- **B-1（`association/path.mbt` + `packet/chunks.mbt` 扩展，测试 88 → 104）**：落地 §14.3 Per Transport Address Data 纯函数路径状态机（§6.3.1 Jacobson/Karels RTO C1-C7/G1 整数运算、§7.2.1/§7.2.2 拥塞窗口与 partial_bytes_acked、§6.3.2/6.3.3 T3-rtx R1/E1-E4 钩子、§8.2/§8.3 错误计数与指数退避）与 §3.3.2.1.1/3.3.2.1.2/3.3.2.1.5 IPv4/IPv6/Supported Address Types TLV 编解码；`path_test.mbt` 10 项 + 编解码扩展使全仓测试 88 → **104**。
- **B-2（`association/multihoming.mbt`，测试 104 → 116）**：地址集合并去重（§5.1.2 rules A-D）、§5.4 路径验证（64-bit HMAC nonce + 未决 FIFO + 确定性 FNV-1a 抖动 HB 引擎）、§6.4 回复路由（SACK 跟随 DATA 源地址）、§8.1/§8.2 双层错误台账（`Event::PathActive`/`PathInactive` 以小写 hex 地址为载荷）；`multihoming_test.mbt` mh1-6 6 项使 104 → **116**。
- **B-3（`association/multihoming_send.mbt`，测试 116 → 126）**：路由发送引擎（§6.4.1 路径选择 + per-path cwnd/flightsize 门控）、快速重传原路径、T3 轮转换址 + flightsize 电荷迁移（usrsctp 风格 round-robin）、SACK 按块归属路径更新窗口、§7.3 PMTU/PMDCS/AMDCS（`MIN_PMTU=512`、PTB 只降不升、不重分片已入队分片）、§10 `handle_icmp_hint`（8 字节最小引用回退主路径、伪造引用静默丢弃、unreachable T=1-ABORT）、§11.1.6/11.1.9/11.1.10 ULP API；`multihoming_b3_test.mbt` r1-r8 + ICMP 校验矩阵 + HB API 共 10 项使 116 → **126**。
- **B-4（`association/multihoming_chaos_test.mbt`，测试 126 → 133）**：7 项全链多宿主混沌测试（chaos 16-22）——① 主路径 100% 丢包：T3 换址经备选完整送达、HB 计错恰在第 6 次（超过 `Path.Max.Retrans=5`）触发 `PathInactive`、flightsize 电荷全程守恒（任意时刻总电荷 ∈ {0, 消息长度}）；② HB 失效复活：静默主路径出包恒为 HEARTBEAT 且 nonce 逐次变化、复活后 HB-ACK 命中 → `PathActive` + 计数/退避清零 + 主路径恢复承载新数据；③ §5.2.4 Restart 多路径版：Action A 后路径表按握手地址重建（2 路径 → 1 路径）、旧化身分片（旧 VTag 与旧 TSN 空间两种形态）均不进入新会话重组、双向恰一次交付、新 Initial TSN（5000）作废旧空间（1000）；④ §8.4 OOTB 八类矩阵多宿主维度：双地址 Config 下逐类断言出口字节（回显 VTag、T 位、块型）+ INIT ACK 携带双地址 TLV 维度 + 无来源状态（同报文两次响应字节级一致）；⑤ 双地址同时建连：Item B 原始参数应答 + M/0 Action B 收敛单关联 + 地址组合去重（from + 2 TLVs → 2 路径）+ 迟到 INIT ACK 按 §5.2.3 静默丢弃；⑥ per-path 拥塞隔离：仅路径 2 T3 超时 → 路径 1 的 cwnd(5852，注：`v0.5.x` 按 24B 开销原为 5856，`v0.6.1` 已依 RFC 9260 §3.3.1 修正为 28B)/ssthresh(∞)/RTO/error 逐字节不动、电荷迁移后确认无跨路径恢复泄漏；⑦ PMTU 降升：PTB(1200) 仅降引用归属路径、AMDCS=min 驱动后续分片（`v0.6.1` 修正 28B 报头开销后首分片实测恰 1172，确保 512B PMTU 下整包严格 ≤ 512B）、已入队 1200 字节分片原样重传不重分片、更大提示不上调、PTB(100) 钳至 `MIN_PMTU=512`、错 VTag 伪造引用拒绝。
- **门禁收尾**：全仓 133/133（Wasm）零失败；`moon fmt --check`、`moon info`（B-4 增量仅测试文件，`.mbti` 零漂移）。**CI 修复与 `v0.5.1` 验收加固实录**：B-3 引入的 `handle_icmp_hint` 将形参命名为 `unreachable`（MoonBit 保留字，触发 `reserved_keyword` 提示 ×2）且其 `raise AssocError` 标注从未实际抛出（`unused_error_type` 提示）——本地 moon 0.1.20261119 以普通警告放行，但 CI（moon 0.1.20261207）的 `moon check -d` 门禁将警告升级为错误，自 58b6309（B-3）起 MoonSCTP CI 连续两轮红灯。修复：形参更名 `dest_unreachable`（纯更名，全部调用点按位置传参不受影响）并移除未使用的 `raise` 标注（`.mbti` 相应行去掉 `raise AssocError`，无调用方破坏）；随后在 `v0.5.1` 验收审计中同步修复 `packet/chunks.mbt` `INIT_ACK` 非对齐 State Cookie 后接 `Unrecognized Parameter` 漏填 4B 填充的边界缺陷（新增 1 项回归测试使全仓测试增至 **134/134**）、统一全部 76B format-v2 Cookie 与 I 位条款引用、同步安全审计/答辩/架构/路线图文档并随 `v0.5.1` 发布对齐 mooncakes.io ABI，三端零警告复跑通过。

### 实录 9：`v0.6.0` RFC 8831/8832 WebRTC DataChannel（`dcep/`）与 Go `pion/sctp` 工业参考实现实时双向互操作（134 → 140）

- **纯 MoonBit 零外部依赖 `dcep/` 子包**：在保持根 `moon.mod` 零外部依赖与既有 `.mbti` 100% 向后兼容的前提下，新增 `dcep/` 子包实现 RFC 8831 PPID 常量（`50`/`51`/`53`/`56`/`57`）、RFC 8832 §5.1/§5.2 全部 6 类 `DATA_CHANNEL_OPEN`/`ACK` 线级编解码、严格 RFC 3629 UTF-8 校验、以及基于 DTLS 角色的 `DataChannelManager`（奇偶流分配、碰撞保护、自动 ACK、RFC 8831 §6.6 空消息零字节哨兵与 `@association.SendOptions` 映射）。在编写多通道异构可靠/PR-SCTP 联合测试时，还实证复现了 RFC 3758 §3.3 约束：`advanced_peer_ack_point` 不会跨越位于其前方、尚未被 SACK 的可靠通道 TSN，必须待前置可靠块恢复确认后才立即发送 `FORWARD_TSN` 解锁后续限时帧。
- **Go `github.com/pion/sctp` 实时双向线级互操作（Linux CI `pion-sctp-interop`）**：通过 `harness/pion_bridge`（纯 MoonBit JS ESM 桥接包）与 `harness/pion_interop/`（Go `pion/sctp v1.8.35` + Node.js JSON-line `net.Conn`），在 Linux CI 中实时运行 **`pion/sctp` Client ⇄ `moonsctp` Server** 与 **`moonsctp` Client ⇄ `pion/sctp` Server** 全链路互操作，端到端验证 4-Way 无状态 HMAC Cookie 握手、多流 DATA + SACK 双向交付，以及 RFC 8832 `DATA_CHANNEL_OPEN`/`ACK` 与 PPID 50/51/53/56 线级逐字节互通。全仓测试由 134 项增至 **140/140**（三端零警告通过）。

### 实录 10：`v0.6.1` 深度红队对抗安全与 RFC 9260/8832 符合性全面加固（140 → 145）

- **背景与检出**：对 `v0.6.0` 执行独立深度红队审计后定位 **2 项 P0、6 项 P1 与 3 项 P2** 协议边界及文档同步问题：
  1. **P0-1 OOTB 0-chunk 越界崩溃**：`association/ootb.mbt` 在 `decode_packet` 返回 `chunks.length() == 0`（12B 空包或仅含高 2 位可跳过未知块）时直接索引 `pkt.chunks[0]` 引发 panic；
  2. **P0-2 `COOKIE_ECHO` / `SHUTDOWN_COMPLETE(T=1)` VTag 捆绑与 `Closed` `vtag=0` 旁路**：非 `Closed` 态在首块为 `COOKIE_ECHO` 但未通过校验/非激活或错 VTag 时，循环仍可能继续处理尾随捆绑块并调用 `learn_path`；`Closed` 服务端 `COOKIE_ECHO` 未先校 `pkt.verification_tag == payload.local_vtag`；`ShutdownComplete(T=1)` 允许对端 VTag 通过首块校验后继续执行尾随块；
  3. **P1-1 ~ P1-3 + P2-1 WebRTC DCEP 规范边界**：`Connecting` 态允许按 `U=1` 发送业务消息且未在收到对端有效消息时隐式转 `Open`；`allocate_stream` 不会回收 `Closed` 流且 `send_via_assoc` 失败后泄漏流号；未拒绝无序 `PPID_DCEP` 与违背 DTLS 角色奇偶性的 `DATA_CHANNEL_OPEN`；未严格验证 `PPID_EMPTY_* (56/57)` 为单零字节 `b"\x00"` 与 `PPID_STRING/BINARY (51/53)` 非空；
  4. **P1-4 ~ P1-6 发送拥塞、PMDCS 报头开销与 0-byte DATA**：延迟 SACK 命中处于 `needs_retransmit=true && in_flight=false` 状态的已发块时漏扣 `flightsize`、放弃清零未撤防 T3；PMDCS 报头开销原按 `24B`（漏计 DATA 块 16B 中额外的 4B）导致 `MIN_PMTU=512` 线长超 512B；发送/接收侧均未按 RFC 9260 §3.3.1 阻断 0 字节 `DATA` 载荷（接收侧须回 `ABORT(Cause 9, TSN)` 并拆联）；
  5. **P2-2 / P2-3 文档与桥接自测补强**：同步 `README` 4B 填充说明、`ARCHITECTURE.md` PMDCS 公式、`SECURITY_AUDIT.md` 与 `VERIFICATION_LOG.md` 计数，并加强 `harness/pion_bridge/bridge_test.mbt` 为真实 4-Way 握手 + DCEP + 双向数据往返验证。
- **修复与回归固化**：全部 11 项发现一次闭环，`.mbti` 仅产生 1 行必要的常量修正（`association/pkg.generated.mbti`: `DEFAULT_AM_DCS = 1472`）；新增 `association/redteam_regression_test.mbt`（4 项）并扩充 `dcep/dcep_test.mbt`（+1 项），全仓三端测试由 140 项增至 **145/145**（Wasm / JS / Native MSVC 零警告通过），Python 线级对拍（10/10）与 Go `pion/sctp` 双向实线互操作（2/2）全绿。

### 实录 11：`v0.7.0` CRC-32C 切片加速、可观测性、双进程 UDP CLI 与属性/模糊测试（145 → 177）

- **CRC-32C 8/16 路切片加速**：`crc32c/crc32c.mbt` 由 4 路切片扩展为 16 张 256 项查表（4096 项，模块初始化一次构建），默认 `Crc32c::update_view` 走 16 路切片主循环 + 8/4/1 字节尾部；原 4 路标量实现保留为 `update_scalar4` 并导出 `crc32c_scalar` / `crc32c_scalar_view` 参考 API，另提供 `crc32c_slice8` 8 路切片对照。`crc32c/crc32c_wbtest.mbt` 对长度 0..1024 全枚举、64 组随机大缓冲（≤64KB）、32 组任意流式切分与 `sctp_packet_checksum` 做位级等价回归；`.mbti` 仅新增 3 个参考/对照函数，既有符号零变更。评估结论：MoonBit 安全 `BytesView` API 不暴露零拷贝 `v128` 加载（`@simd.v128_load` 仅接受 `FixedArray[Byte]`，`unsafe_extract_v128_aligned` 属 `#unsafe` 且不在公开 ABI），且 CRC-32C 在无 PCLMUL 时受查表吞吐限制，故采用 8/16 路切片；16 路为默认路径，但 16KB Wasm 下 8 路可能更快，文档不再声称 16 路在所有长度/后端均最优。
- **可观测性（协议行为零改变，非零开销）**：新增 `association/observability.mbt`，提供 `ObservabilitySnapshot`（状态、cwnd/ssthresh、RTO/SRTT/RTTVAR、flightsize、peer_rwnd、收发/重传/FORWARD_TSN/交付计数、RTO 采样数、cwnd 变更数、每流 `StreamBacklog`、`ReassemblyStats`（完成数、待重组分片/字节、最大/总/平均重组延迟与 `latency_samples`）、路径数、活跃路径数与逐路径 `paths: Array[PathSnapshot]`）与 7 类 `ObservabilityEvent`（`CwndChanged`、`RtoSampled`、`Retransmitted`、`Abandoned`、`ReassemblyCompleted`、`ForwardTsnSent`、`PathChanged`）。事件录制默认关闭（`obs_capacity = 0`），`enable_observability(capacity)` 开启有界环形缓冲（1..4096，头指针 O(1) 覆盖），`disable_observability` 关闭并同步 `RecvTracker.obs_enabled`；协议状态机不读取任何观测字段，Sans-I/O 纯度保持不变。关闭事件录制时跳过事件对象分配与 `pending_observations` 推送，但 `RecvTracker` 仍为每分片/每消息槽保留 8B 到达时间以支持快照重组延迟统计（文档明确标注该开销，不再称“零侵入”）。`RecvTracker` 仅对 `fragments > 1` 的消息计入平均重组延迟；`SendQueue::on_sack` 通过私有 `SackOutcome` 回传 RTT 样本与 cwnd 前后值；多宿主路径在 `on_hb_ack` / `on_hb_timeout` / `handle_path_t3_expiry` / `apply_sack_outcome` 记录 RTO 样本、cwnd 演进与路径状态迁移；多宿主快照顶层字段镜像主路径并单遍 O(streams + queue) 统计积压。根门面同步导出 `enable_observability` / `observability_snapshot` / `drain_observability_events`。新增 `association/observability_test.mbt`（7 项）验证快照、重组延迟（排除单分片）、RTO 采样、cwnd 演进、流积压深度、多宿主快照一致、T3 重传事件计数一致、PR-SCTP 不误报重传、FORWARD_TSN 增量与环形缓冲精确 dropped/顺序。
- **双进程 UDP CLI**：`examples/udp_tunnel/cli.mbt` 新增 `server` / `client` / `demo` 子命令与 `ServerOptions` / `ClientOptions` / `ServerReport` / `ClientReport`，支持 `--listen` / `--connect`、`--loss`、`--jitter`、`--seed`、`--duration`、`--messages`、`--size`、`--streams`、`--timeout`、`--verbose`；确定性 xorshift32 丢包直接丢弃出站数据报，抖动进入延迟队列并在到期后发送，退出前排空窗口为 `jitter_ms + 1000ms` 并把未发出的延迟包计入 `delayed_dropped`。严格参数解析（未知 flag/缺值/负值/越界报错，Int64 饱和 `duration_ms`/`timeout_ms`，`messages ≤ 100000`、`streams ≤ 65535`、`jitter ≤ 60000`、`size 8..65000`），`run_cli` 返回 0/1/2 退出码并捕获 bind 错误；`--streams` 透传到 `make_client_cfg`/`make_server_cfg` 并钳制 1..65535；server 仅 INIT 走无状态、仅 COOKIE_ECHO 创建关联、校验来源 peer、处理 `Closed`/`Aborted` tick 事件；client 发送失败不自增 `messages_sent`、唯一回显计数、`avg_rtt` 用唯一回显数、可恢复 UDP recv 错误继续到 deadline；server 使用独立 reader task 避免 Windows `with_timeout_opt` 取消 `recvfrom` 丢包。`cmd/main.mbt` 改为 `@env.args()` 分发。新增 `examples/udp_tunnel/moon.work` 使示例使用本地源码；`tunnel_test.mbt` 扩至 12 项（含 8/16 流真实双进程、无 server 等待 timeout、垃圾 UDP 包后正常握手、jitter 500ms 优雅关闭、参数校验/溢出钳制/退出码与 bind 冲突）。
- **基准扩充**：`bench/bench_wbtest.mbt` 新增 13–19（CRC 64KB 快/标量、32KB/64KB 分片重组、16/64 并发流、PR-SCTP `MaxRetransmits(0)` 丢包 + `FORWARD_TSN` 解锁），`pump_all` 最大轮次由 32 提升至 256 以覆盖 64KB/64 流场景；`crc32c/crc32c_bench_wbtest.mbt` 新增 1KB/16KB/64KB 标量 vs 8/16 路切片对照。当前共 26 项 benchmark（`bench` 包 19 项 + `crc32c` 包 7 项），只采集时间/吞吐，未采集内存分配计数。
- **属性测试与确定性模糊**：`packet/serial_property_test.mbt` 使用独立 `Int64` 参考模型（`ref_tsn_lt`/`ref_tsn_diff`/`ref_ssn_lt`）覆盖 RFC 1982 32-bit TSN 边界点（0、2^31、回绕）、2 万组随机对（反对称/差值符号/后继序）、1 万组半空间传递性与 16-bit SSN 回绕/高位屏蔽/1 万组随机对；`association/recv_queue_wbtest.mbt` 覆盖 Gap Ack Block 合并与 64 块截断、重复 TSN 64 项截断、极端 `a_rwnd`（0/65536）与缓冲记账、有序/无序边界分片与缺失中间片、`FORWARD_TSN` 剪枝、4096 前跳 / 1024 乱序 / 128 每流槽防 OOM 上限、超大载荷与非法流异常、`obs_enabled` 门控与单分片延迟排除，以及 6000 轮确定性种子模糊（每轮校验 SACK 块数/范围、重复 TSN 上限、乱序 TSN 有序性、`buffered_bytes`/`unordered_bytes`/槽字节精确守恒与异常类型）；`packet/fuzz_test.mbt` 覆盖畸形 TLV 长度、嵌套填充多 TLV、截断 Chunk、极端 SACK 窗口（修正 `sack_extreme` 28B 与 `ft_bad` 10B 长度并断言目标错误类型）、未知 Chunk 四类 action 位、4000 轮随机变异与 5000 轮地址参数/Supported Address Types 垃圾输入；新增 `dcep/fuzz_test.mbt`（8000 轮变异 + 4000 轮随机 + 畸形边界）与 `association/fuzz_test.mbt`（2500 轮 Closed server 变异 + 2500 轮 established 变异 + 2000 轮随机 CRC 合法包）。文档表述为“已覆盖路径零 panic”，不声称全路径。
- **门禁结果**：`moon fmt --check` 通过；`moon info` 后 `.mbti` 仅新增 `crc32c` 3 个参考函数、`association` 观测类型/方法（`PathSnapshot`、`AbandonEvent`、`ObservabilityEvent::Abandoned`、`ObservabilitySnapshot.paths`、`ReassemblyStats.latency_samples`）与根门面 3 个导出，既有符号零删除/零改签；`Config` 由 `pub(all) struct` 收紧为抽象 `type Config`（字段私有）并新增 builder/getter 与脱敏 `Debug`，属于有意的封装收紧/破坏性变更；`moon check -d` 零警告；Wasm / JS / Native MSVC 三端均 **177/177** 通过；`examples/udp_tunnel` Native **12/12** 通过（`moon test --target native -d .`）。


### 实录 12：`v0.7.0` 红队审计 P1/P2/P3 与迁移 P2-2 修复闭环（166 → 177）

- **背景**：2026-12-25 对 `feat/v0.7.0`（基线 `655e5f9`）执行只读红队审计，发现 P0 × 0、P1 × 3、P2 × 9、P3 × 9；迁移核查另发现 `association/types.mbt` 的 `Config` 公开 `cookie_secret` 且 `#derive(Debug)`（迁移 P2-2）。本轮在 `feat/v0.7.0` 上逐项修复并补测试，不 push、不打 tag、不发布。
- **P1 修复**：
  - **P1-1 `--streams` 硬编码 4 / `messages_sent` 误增**：`make_client_cfg`/`make_server_cfg` 增加 `streams~` 并钳制 1..65535，CLI 透传 `opts.streams`；`client.send` 失败计入 `send_failed` 且不自增 `messages_sent`；新增 CLI 4 真实 8/16 流双进程测试。
  - **P1-2 杂散 UDP 包锁死 server**：`assoc_opt == None` 时仅 INIT 走无状态 INIT_ACK、仅 COOKIE_ECHO 创建关联，且仅 `Connected` 后才写入 `assoc_opt`/`peer_opt`；后续数据报校验来源 peer；新增 CLI 6 垃圾包后正常握手测试。
  - **P1-3 Windows 无 server 提前退出**：client 将 `@os_error.OSError` 等可恢复接收错误计入 `recv_errors` 并继续循环到 deadline（5ms 退避）；新增 CLI 5 无 server 等待 timeout ≥1000ms 测试。
- **P2 修复**：
  - **P2-1 重传事件双计数/PR-SCTP 误报**：移除 T3 与 path T3 的预记录，改由 flush 实际 `batch.retransmitted` 统一记录；新增 `AbandonEvent` 与 `ObservabilityEvent::Abandoned` 独立上报 PR-SCTP 放弃；测试断言 `retransmissions == sum(Retransmitted.count)` 且放弃不产生 `Retransmitted`。
  - **P2-2 `ForwardTsnEvent.abandoned_chunks` 累计值**：`SendQueue` 维护 `last_ft_cum_tsn`/`reported_abandoned`，`build_forward_tsn` 返回本次增量；测试断言连续两次事件增量均为 1。
  - **P2-3 多宿主快照不一致**：新增 `PathSnapshot` 与 `ObservabilitySnapshot.paths`，顶层字段镜像主路径；测试断言多宿主快照与路径状态一致。
  - **P2-4 “零侵入”表述与开销**：`RecvTracker` 增加 `obs_enabled`，关闭时跳过 `pending_observations` 推送；文档改为“协议行为零改变，关闭事件录制时仍有每分片/每消息槽 8B 到达时间记账”，不再称零侵入。
  - **P2-5 jitter > 200ms 关闭失败**：双端排空窗口改为 `jitter_ms + 1000ms`，未发出延迟包计入 `delayed_dropped`；进一步定位到 `SHUTDOWN-ACK-SENT` 收到捆绑 SACK/DATA 时 `handle_packet` 抛 `SecurityViolation` 导致同包 `SHUTDOWN COMPLETE` 未被处理，以及 Windows `with_timeout_opt` 取消 `recvfrom` 丢包；修复为 `SHUTDOWN-ACK-SENT` 忽略 SACK/DATA（`ShutdownReceived` 允许 DATA），server 使用独立 reader task；新增 CLI 7 jitter 500ms 测试与 conformance `sd 03`，CLI 7 连续 10 次稳定通过。
  - **P2-6 基准文档不可复现/计数错误/内存分配缺失**：重跑三端 3 轮基准并记录环境、均值/中位数/标准差与原始日志摘要；基准计数修正为 26（19 `bench` + 7 `crc32c`）；`ROADMAP` 删除“内存分配对比数据”完成项；§1.2 标注为历史 v0.6.1 数据。
  - **P2-7 fuzz 覆盖与 overclaim**：修正 `sack_extreme`/`ft_bad` 长度并断言目标错误类型，补嵌套填充多 TLV；新增 `dcep/fuzz_test.mbt` 与 `association/fuzz_test.mbt`；文档改为“已覆盖路径零 panic”。
  - **P2-8 示例固定 0.6.1**：新增 `examples/udp_tunnel/moon.work`（members `[".", "../.."]`），示例 `moon.mod` 声明 `@0.7.0` 并通过 workspace 编译本地源码；`examples/consumer` 保持 `@0.6.1` 用于验证已发布包并在 README 说明；CI `udp-tunnel` 改为 `moon check/test --target native -d .`。
  - **P2-9 CLI 忽略 tick 事件**：server/client 均处理 `tick` 返回的 `Closed`/`Aborted` 并设置 `done`/`closed`。
- **P3 修复**：
  - **P3-1 参数/退出码/端口错误**：严格解析（未知 flag/缺值/负值/越界报错）、Int64 饱和 `duration_ms`/`timeout_ms`、`messages ≤ 100000`、`streams ≤ 65535`、`jitter ≤ 60000`、`size 8..65000`；`run_cli` 返回 0/1/2 并捕获 bind 错误；新增 CLI 8 测试。
  - **P3-2 报告字段语义**：新增 `messages_attempted`/`send_failed`/`echo_duplicates`/`delayed_dropped`/`recv_errors`/`echo_failed`；`messages_echoed` 仅唯一 payload，`avg_rtt` 用唯一回显数，`stateless_acks` 仅发送成功自增。
  - **P3-3 重组平均延迟稀释**：仅 `fragments > 1` 计入延迟统计，新增 `ReassemblyStats.latency_samples`；测试覆盖单分片+多分片混合。
  - **P3-4 环形缓冲/快照扩展性**：环形缓冲改为 `obs_head` O(1) 覆盖；快照单遍 O(streams + queue) 统计积压并文档标注复杂度。
  - **P3-5 属性测试自证**：`packet/serial_property_test.mbt` 改用独立 `Int64` 参考模型 `ref_tsn_lt`/`ref_tsn_diff`/`ref_ssn_lt`。
  - **P3-6 弱断言/吞错**：`observability_test` 断言精确 `dropped == 1` 与事件顺序；`recv_queue_wbtest` 6000 轮 fuzz 记录异常类型并断言 `buffered_bytes`/`unordered_bytes`/槽字节精确守恒；CLI 增加 8/16 流真实运行。
  - **P3-7 NOTICE 头部**：改为“reproduced from the moonbitlang/core NOTICE bundled with MoonBit toolchain 0.1.20261218 / moonc v1.0.0-rc3+59b6157b9”；verbatim 段（现为 `NOTICE:31-265`）与 RC3 core NOTICE 逐字一致。
  - **P3-8 元数据同步**：`moon.mod` bump 到 `0.7.0`；README/README.mbt.md/示例 README 同步版本、测试数、26 基准、16 路、RC3 与 CI warning 描述。
  - **P3-9 16 路“最优”表述**：改为“16 路为默认路径；多数大缓冲场景优于 4 路标量，但 16KB Wasm 下 8 路可能更快”，并给出多轮统计。
  - **迁移 P2-2 `Config.cookie_secret` 公开 + Debug 泄露**：`Config` 改为抽象 struct（字段私有），移除 `#derive(Debug)`，新增脱敏 `Debug`（`cookie_secret` 显示 `<redacted:N bytes>`），保留 `#derive(Eq)`；新增 `with_*` builder 与非敏感 getter；所有 blackbox 测试改用 builder/getter，测试内使用已知 secret 字面量。
- **测试与门禁**：根包测试 166 → **177**（新增 `sd 03`、observability 5 项、recv_queue 1 项、packet fuzz/property 增强、dcep fuzz 2 项、association fuzz 1 项等）；`examples/udp_tunnel` 7 → **12**；三端 177/177 与示例 Native 12/12 通过；`moon fmt --check`、`moon check -d`、`moon info` 后 `.mbti` 仅预期增量（`Config` 收紧为抽象 `type Config` + builder/getter/Debug、`PathSnapshot`/`AbandonEvent`/`Abandoned`、`ObservabilitySnapshot.paths`、`ReassemblyStats.latency_samples`），既有 pub 方法/函数无删除或改签；`Config` 字段不再公开（有意的封装收紧）。

---

## 3. 可复现验证命令清单

### Linux / macOS

```bash
# 1. 格式与 .mbti 接口契约检查
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'

# 2. 全库零警告类型检查与三端测试
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d

# 3. 零依赖 Python 独立 CRC-32C & RFC 9260 线级双向对拍
python3 harness/interop_wire.py

# 4. 5 阶段一键 CLI 实景演示
moon run cmd/main

# 5. 26 项跨后端性能基准测试（bench 包 19 项 + crc32c 包 7 项）
moon bench --target wasm bench
moon bench --target js bench
moon bench --target native bench
moon bench --target wasm --no-parallelize crc32c
moon bench --target js --no-parallelize crc32c
moon bench --target native --no-parallelize crc32c

# 6. RFC 6951 双进程 UDP 示例（workspace 使用本地源码）
cd examples/udp_tunnel
moon check --target native -d .
moon test --target native -d .
```

### Windows (PowerShell + MSVC Build Tools)

```powershell
$env:PATH = "$env:USERPROFILE\.moon\bin;$env:PATH"

# 1. 格式与接口检查
moon fmt --check
moon info; git diff --exit-code -- '*.mbti'

# 2. Wasm / JS 零警告全量回归
moon check -d
moon test --target wasm -d
moon test --target js -d

# 3. Native (MSVC) 零警告全量回归
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d'

# 4. 零依赖 Python 线级双向对拍 & CLI 演示
python harness/interop_wire.py
moon run cmd/main

# 5. RFC 6951 双进程 UDP 示例（workspace 使用本地源码）
cd examples/udp_tunnel
moon check --target native -d .
moon test --target native -d .
```
