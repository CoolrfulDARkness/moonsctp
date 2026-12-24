# MoonSCTP 前瞻开发路线图（Roadmap: `v0.7.0 → v1.0.0+`）

本路线图严格仅记录尚未进入主干的后续演进方向与验收门禁（已交付的 `v0.4.0` 阶段 A 核心符合性、`v0.5.0`/`v0.5.1` 阶段 B 多宿主里程碑与 `v0.6.0`/`v0.6.1` RFC 8831/8832 WebRTC DataChannel DCEP + Go `pion/sctp` 实时双向互操作及红队安全加固详见 [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) 与 [`docs/VERIFICATION_LOG.md`](VERIFICATION_LOG.md)），便于后续开发者或 AI 工程会话按阶段接续推进，同时始终守住核心协议栈（`crc32c`、`cookie`、`packet`、`association`、`dcep`）**零外部依赖、零 FFI、三端全兼容**的架构底线。

---

## `v0.7.0`：CRC-32C 向量化加速、可观测性快照与双进程 UDP 实网工具

- [x] 评估在 Wasm / Native 后端引入 `v128` SIMD / 8 路切片查表加速 `crc32c`（保持现有标量 4 路切片查表参考实现与全量位级等价回归测试，`.mbti` 公共接口零破坏）；
  - 落地 8 路 / 16 路切片查表（`crc32c_slice8` 与默认 16 路快路径），保留 `crc32c_scalar` / `crc32c_scalar_view` 4 路标量参考实现；`crc32c/crc32c_wbtest.mbt` 对 0..1024 全长度、随机大缓冲与任意流式切分做位级等价回归。评估结论：MoonBit 安全 `BytesView` API 不暴露零拷贝 `v128` 加载，且 CRC-32C 在无 PCLMUL 指令时受查表吞吐限制，故采用 8/16 路切片作为跨三端最优路径。
- [x] 为 Sans-I/O 关联状态机补充零侵入可观测性事件/计数器快照（如拥塞窗口演进、RTO 采样、各流积压深度与分片重组延迟），方便宿主接入 Prometheus / OpenTelemetry 与前端实时仪表盘；
  - 新增 `association/observability.mbt`：`ObservabilitySnapshot`、`StreamBacklog`、`ReassemblyStats` 与 6 类 `ObservabilityEvent`（`CwndChanged` / `RtoSampled` / `Retransmitted` / `ReassemblyCompleted` / `ForwardTsnSent` / `PathChanged`），默认关闭事件录制、协议行为零改变；根门面同步导出 `enable_observability` / `observability_snapshot` / `drain_observability_events`。
- [x] 扩展 `examples/udp_tunnel/` 支持双进程 CLI 模式（独立 `server` / `client` 子命令、可配置监听地址与丢包/抖动注入参数），便于跨机房或容器网络实测 RFC 6951 SCTP-over-UDP；
  - 新增 `examples/udp_tunnel/cli.mbt` 与 `cmd/main.mbt` 参数分发：`server` / `client` / `demo` 子命令，支持 `--listen` / `--connect`、`--loss`、`--jitter`、`--seed`、`--duration`、`--messages`、`--size`、`--streams`、`--timeout`、`--verbose`，并带真实 UDP 双进程 Native 回归测试。
- [x] 扩充 `bench/` 基准套件，新增大报文分片（32KB–64KB）、高并发流（16 / 64 流）及高频 PR-SCTP 丢包跳帧场景的吞吐与内存分配对比数据，并评估 `encode_packet` / `decode_packet` 的零拷贝切片与缓冲区复用优化。
  - 新增基准 13–19：CRC-32C 64KB（16 路 vs 4 路标量）、32KB/64KB 分片重组、16/64 并发流、PR-SCTP `MaxRetransmits(0)` 丢包 + `FORWARD_TSN` 解锁；`encode_packet` / `decode_packet` 零拷贝切片评估结论见 `docs/VERIFICATION_LOG.md` 实录 11。

---

## `v0.8.0`：序列算术形式化边界验证、模糊测试与扩展跨实现互操作

- [x] 对 `packet/serial.mbt`（RFC 1982 32-bit TSN / 16-bit SSN 回绕算术）与 `association/recv_queue.mbt`（Gap Ack Block 合并与边界截断）补充基于属性测试 / 穷举边界模型的形式化性质检验；
  - 已随 `v0.7.0` 提前交付：`packet/serial_property_test.mbt`（边界模型 + 2 万组确定性随机对 + 传递性）与 `association/recv_queue_wbtest.mbt`（Gap 合并/截断、极端窗口、边界分片、FORWARD_TSN、防 OOM 上限 + 6000 轮确定性模糊）。
- [ ] 为 `packet/decode_packet`、`dcep/decode_dcep` 与 `association/handle_packet` 增加确定性种子驱动的变异模糊测试（Fuzz Corpus），覆盖畸形 TLV、嵌套填充、极端窗口与边界分片重组，确保全路径零 panic、零 OOM；
  - 已随 `v0.7.0` 提前交付 `packet/fuzz_test.mbt`（畸形 TLV、嵌套填充、极端 SACK 窗口、随机变异 4000 轮 + 地址参数 5000 轮）；`dcep/decode_dcep` 与 `association/handle_packet` 变异模糊留待后续。
- [ ] 在现有 Go `pion/sctp` 实时双向互操作基础上，扩充对 `usrsctp` / Linux 内核 SCTP 真实抓包向量的只读回放互验。

---

## `v1.0.0`：ABI 冻结与生产级稳定发布

- [ ] 审查并冻结根门面 `moonsctp` 及核心子包（`crc32c`、`cookie`、`packet`、`association`、`dcep`）全部 `pkg.generated.mbti` 公开 ABI，发布语义化版本兼容承诺；
- [ ] 补齐英文与中文双语 API 文档示例、错误码排障手册与 Sans-I/O 宿主集成指南（涵盖 `moonbitlang/async` Native UDP 隧道与浏览器 Web Worker / WebRTC DataChannel 集成范式）；
- [ ] 完成发布前全量安全复审与三端长稳压测，正式发布 `v1.0.0`。

---

## `v1.0.0+`：远期可选扩展（按社区需求评估）

- [ ] **RFC 6525（Stream Reconfiguration）**：评估在独立扩展层支持运行时动态流重置（`RE-CONFIG` Chunk）与流扩容；
- [ ] **RFC 8260（Stream Schedulers & User Message Interleaving / I-DATA）**：评估支持大消息交错分片与加权公平流调度，消除同关联内大消息对小消息的发送端排队延迟；
- [ ] **RFC 4895（SCTP-AUTH）与 RFC 8899 DPLPMTUD 主动式路径 MTU 探测**：在保持 Sans-I/O 纯度与零外部依赖前提下按需评估（ICMP 驱动的 §7.3 PMTU 降级已于 `v0.5.0` 落地，此处指主动探测）。
