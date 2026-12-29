# Deployment Hardening Guide（运行时与部署侧控制）

> **边界前提**：`moonsctp` 是纯 MoonBit、零外部依赖、零 FFI 的 Sans-I/O SCTP 协议栈；源码层已实现恒定时间 CRC/HMAC 校验、严格线级长度/对齐检查、OOTB 防探测、状态机与资源上限。但宿主运行时（JS JIT、Wasm VM、GC、OS 调度/CPU 微架构）、Socket I/O、时钟、CSPRNG 与 `cookie_secret` 管理由部署方负责。本文件列出无法“消除”时仍可**缩小与控制**风险的具体措施。

---

## 1. 部署架构与运行时选择

| 场景 | 建议 | 原因 |
| :--- | :--- | :--- |
| 服务端 SCTP 端点/长期 `cookie_secret` | **Native（MSVC / Clang）** + 独立进程/最小权限 | 避免 JS JIT/Wasm VM 重排；便于隔离与系统加固 |
| 浏览器/WebRTC DataChannel | Wasm / JS，配合外层 DTLS | 浏览器运行时无法提供硬件级恒定时间保证；DTLS 由宿主承载 |
| 高敏网关 | 独立进程 + 专用 CPU 核心 + 限流/审计 | 降低共置缓存/调度侧信道与资源耗尽风险 |

- 核心库不直接调用 OS Socket/线程；生产 I/O、定时器与事件循环由宿主驱动。`examples/udp_tunnel` 仅演示 RFC 6951 Native 隧道。
- 关闭 core dump（`ulimit -c 0`）、限制 `ptrace`/调试端口；不要把 `cookie_secret` 或会话密钥写入日志/监控/崩溃报告。
- 高敏部署评估关闭 SMT/超线程、绑定专用核心、避免与不可信租户共享物理核。

---

## 2. `cookie_secret`、CSPRNG 与握手控制

- **CSPRNG**：`cookie_secret` 必须由宿主密码学安全随机源生成（OS `getrandom`/`BCryptGenRandom`、浏览器 `crypto.getRandomValues`、Node `node:crypto.randomBytes`），长度充足并定期轮换；禁止固定/可预测/复用默认值。`Config.cookie_secret` 已私有化并提供显式构造/访问接口。
- **Cookie 生命周期**：定期轮换 `cookie_secret`，同时保留旧密钥的短暂验证窗口以平滑过渡；结合 `consumed_cookies` 的容量上限与过期策略防重放。
- **SYN Flood / 状态耗尽**：`process_stateless_init` 在合法 `COOKIE_ECHO` 前零会话内存分配；仍建议在网关层限制包速率、并发关联数、`max_message_size`、`max_recv_buf` 与流数。
- **OOTB 与错误出口**：保持 RFC 9260 §8.4 矩阵的静默/统一响应，不向对端暴露关联存在性；不要绕过库内校验自行构造回包。
- **多宿主路径验证**：保持 §5.4 64-bit HMAC-SHA256 路径验证与逐路径拥塞/PMTU 逻辑；不要把未验证地址加入发送路径。

---

## 3. 传输与协议侧控制

- **DTLS / 身份认证**：WebRTC DataChannel 依赖外层 DTLS；SCTP 本身不提供机密性/端点认证。不要在无 DTLS 的裸 SCTP 上传输敏感数据。
- **消息边界**：使用库内 `max_message_size`、`max_recv_buf`、每流有序队列与 TSN 前跳/乱序上限；网关层再做请求大小与超时限制。
- **观测与告警**：利用 `observability` 快照/事件监控丢包、重传、路径切换、OOTB/畸形包与资源上限触发；异常激增时告警/限流。
- **版本与门禁**：使用最新 `0.7.x`，保持 `moon fmt --check`、`moon check -d`、三端 `moon test -d` 与 `harness/interop_wire.py`、Go `pion/sctp` 互操作门禁。

---

## 4. 上线检查清单

- [ ] 已在部署硬件/工具链上运行 `moon fmt --check`、`moon check -d`、三端 `moon test -d`（当前 177/177）、`examples/udp_tunnel` Native 12/12、Python 线级对拍 10/10 与 Go `pion/sctp` 互操作（CI）。
- [ ] `cookie_secret` 来自宿主 CSPRNG、定期轮换、不进日志/崩溃转储；core dump 已关闭。
- [ ] 网关已限制包速率、并发关联、消息/接收缓冲/流数与超时；已配置 observability 告警。
- [ ] 外层已启用 DTLS/身份认证（WebRTC 场景）；裸 SCTP 不承载敏感数据。
- [ ] 已完成独立代码评审/商业审计或明确接受残余风险（见 `docs/SECURITY_AUDIT.md` 与 `SECURITY.md`）。
- [ ] 已配置密钥轮换、监控告警、依赖/CI 供应链复核。

---

## 5. 诚实残余边界

- 源码级算法恒定时间不免疫 JS JIT、Wasm VM、GC 搬移与 Flush+Reload/Spectre 等运行时/微架构侧信道。
- 本库不实现 DTLS/TLS、RFC 4895 SCTP-AUTH、RFC 6525 动态流重置或 OS Socket FFI；这些由宿主/外层协议负责。
- 尚未经过独立第三方商业密码审计；`SECURITY.md` 提供私密披露流程，`docs/SECURITY_AUDIT.md` / `docs/VERIFICATION_LOG.md` / `docs/DEFENSE_QA.md` 提供内部审计与验证记录。
