# MoonSCTP RFC 6951 SCTP-over-UDP Loopback Tunnel (`examples/udp_tunnel`)

本目录是完全独立的 Native MoonBit 子模块（拥有独立 `moon.mod`），与核心 Sans-I/O 协议栈（根目录 `moon.mod` 零外部依赖）完全隔离，演示如何将 `CoolrfulDARkness/moonsctp` 接入 `moonbitlang/async/socket`（`UdpServer` / `UdpClient`）构建真实操作系统 `127.0.0.1` UDP 套接字环回隧道。

## 覆盖的 RFC 6951 / RFC 9260 / RFC 3758 场景

1. **无状态抗 SYN Flood 4-Way Cookie 握手**：服务端在收到合法 `COOKIE_ECHO` 前仅通过 `@sctp.process_stateless_init` 签发 76B format-v2 HMAC-SHA256 Cookie（含 RFC 9260 §5.2.2 Tie-Tags，兼容 64B v1；零 `Association` 内存分配），并在真实 UDP 报文中拒绝单比特篡改 Cookie。
2. **多流（Stream 0/1/2）并发有序/无序 DATA + SACK 与 3-Dup 快速重传**：故意丢弃 Stream 0 首包 UDP 数据报，验证 Stream 1（有序）与 Stream 2（`U=1` 无序）零队头阻塞立即交付，随后由真实 UDP SACK 触发 3-missing-report 快速重传恢复 Stream 0 并完成双向通信。
3. **RFC 3758 PR-SCTP `FORWARD_TSN` 跳帧解锁**：覆盖 `MaxRetransmits(0)` 与 `TimedMs(60ms)` 两种部分可靠策略，在真实墙钟时间推进后经 UDP 发送 `FORWARD_TSN` 立即解锁后续可靠消息。
4. **`HEARTBEAT` 保活、4KB 多分片双向重组与优雅 3-Way `SHUTDOWN`**：验证端到端保活、MTU 分片 B/E 标志重组以及 `SHUTDOWN -> SHUTDOWN_ACK -> SHUTDOWN_COMPLETE` 双向平滑关闭。

## 运行与测试（Native 后端）

> 注：本目录使用 MoonBit `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` 与 `moonbitlang/async@0.22.10`。`moon.work` 将本目录与仓库根目录加入同一 workspace，因此 `moon test` 直接编译本地 `CoolrfulDARkness/moonsctp` 源码（`moon.mod` 声明 `@0.7.0`），不会回退到已发布的旧版本；`moon test` 同时运行根包与示例测试（当前共 189 项，其中示例 12 项）。

```bash
cd examples/udp_tunnel
moon check --target native -d
moon test --target native -d
moon run cmd --target native
```

Windows MSVC 环境请先加载 `vcvars64.bat`：

```powershell
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d && moon run cmd --target native'
```

## 双进程 CLI 模式（v0.7.0）

`cmd` 现支持独立 `server` / `client` 子命令，可在两个终端、两台机器或两个容器之间实测 RFC 6951 SCTP-over-UDP，并注入确定性丢包与抖动：

```bash
# 终端 A：服务端（监听 0.0.0.0:9899，出包 5% 丢包 + 0..3ms 抖动）
cd examples/udp_tunnel
moon run cmd --target native -- server \
  --listen 0.0.0.0:9899 --loss 5 --jitter 3 --seed 7 --streams 4 --verbose

# 终端 B：客户端（发送 8 条 1024B 消息，4 流轮询，等待回显后优雅关闭）
moon run cmd --target native -- client \
  --connect 127.0.0.1:9899 --messages 8 --size 1024 --streams 4 \
  --loss 5 --jitter 3 --seed 11 --timeout 10 --verbose

# 保留原有单进程 4 阶段环回演示
moon run cmd --target native -- demo
```

服务端选项：`--listen <addr>`（默认 `127.0.0.1:9899`）、`--loss <0..100>`、`--jitter <0..60000>`、`--seed <u32>`、`--duration <sec>`（0 表示直到对端优雅关闭或关联超时）、`--streams <1..65535>`、`--verbose`。

客户端选项：`--connect <addr>`、`--messages <1..100000>`、`--size <8..65000>`、`--streams <1..65535>`、`--loss <0..100>`、`--jitter <0..60000>`、`--seed <u32>`、`--timeout <sec>`、`--verbose`。

参数解析严格校验：未知 flag、缺值、负值、越界值均返回明确错误并以退出码 2 结束；`--duration`/`--timeout` 使用 Int64 饱和乘法并钳制到 `Int32` 毫秒上限；端口占用等运行时错误以退出码 1 结束；正常完成返回 0。

丢包/抖动由确定性 xorshift32 驱动：丢包直接丢弃出站 UDP 数据报，抖动将数据报放入延迟队列并在到期后发送；退出前排空窗口为 `jitter_ms + 1000ms`，仍未发出的延迟包计入 `delayed_dropped`。SCTP 自身通过 T3-rtx / 快速重传 / `FORWARD_TSN` 恢复。

服务端只对 INIT 做无状态 INIT_ACK、只对 COOKIE_ECHO 创建关联，并校验后续数据报来源地址；杂散 UDP 包不会创建或锁死关联。客户端在 Windows 上遇到可恢复 UDP 接收错误（如 `WSAECONNRESET`）会记录 `recv_errors` 并继续等待直到 `--timeout`。双端均处理 `tick` 返回的 `Closed`/`Aborted` 事件。

报告字段：服务端输出 `recv/sent/dropped/delayed/delayed_dropped/msgs/echoed/echo_failed/graceful/elapsed`；客户端输出 `attempted/sent/send_failed/echoed/echo_duplicates/rtt min/avg/max/dropped/delayed/delayed_dropped/recv_errors/graceful/elapsed`。`messages_echoed` 只统计唯一 payload 回显，`avg_rtt` 使用唯一回显样本数。
