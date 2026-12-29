# Audit Readiness Pack（独立第三方审计准备材料）

> **状态声明**：本仓库**尚未经过独立第三方商业密码审计**。本文件把已有的可执行证据、威胁模型与复现命令集中成审计师可直接使用的入口，缩小“外部审计前缺少自证材料”的边界；它不替代独立审计结论，也不构成“已通过审计”的声明。

---

## 1. 审计范围与资产清单

- **代码范围**：根 `moon.mod` **0 外部依赖**，项目源码 **0 C/FFI 绑定**；核心包 `crc32c`、`cookie`、`packet`、`association`、`dcep`（独立 `examples/udp_tunnel` 通过 `moon.work` 引入 `moonbitlang/async`）。
- **规范**：RFC 9260（SCTP）、RFC 3758（PR-SCTP）、RFC 6951（UDP 封装示例）、RFC 1982（TSN 回绕）、RFC 4231（HMAC-SHA256）、RFC 8831/8832（WebRTC DataChannel/DCEP）。
- **重点资产**：`cookie_secret`、State Cookie HMAC 与 Tie-Tags、TSN/SSN/拥塞窗口状态、接收重组缓冲、多宿主路径验证状态、OOTB 响应分类、`Config` 私有字段与脱敏 `Debug`。
- **威胁模型**：见 [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md)、[`DEFENSE_QA.md`](DEFENSE_QA.md) 与 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。

---

## 2. 证据矩阵（可直接复核）

| 证据类别 | 当前结果 | 复现入口 |
| :--- | :--- | :--- |
| RFC 向量与线级编解码 | RFC 3720 Appendix B.4 Castagnoli CRC-32C 校验值、RFC 4231 HMAC-SHA256 用例、14 类 Chunk 字节级编解码与填充/对齐 | `moon test --target wasm -d` 等三端测试 |
| 三端回归 | **177/177 PASS**（Wasm / JS / Native MSVC，0 warning） | `moon test --target wasm/js/native -d` |
| 协议与对抗测试 | 47 项独立安全对抗、22 大混沌网络仿真、10 项 RFC 9260 符合性表驱动、32 项多宿主专项（`path_test` 10 + `multihoming_test` 6 + `multihoming_b3_test` 10 + `multihoming_wbtest` 6）、8 项 DCEP、7 项可观测性等 | 各包 `*_test.mbt` / `*_wbtest.mbt` |
| 模糊与属性测试 | `packet/fuzz_test.mbt`（畸形 TLV、嵌套填充、极端 SACK 窗口、随机变异 4000 轮 + 地址参数 5000 轮）、`dcep/fuzz_test.mbt`、`packet/serial_property_test.mbt` | `moon test -p packet -d`、`moon test -p dcep -d` |
| 跨语言互操作 | 零依赖 Python 线级对拍 **10/10**；Go `github.com/pion/sctp` v1.8.35 实时双向 **2/2 套件**（Linux CI） | `python harness/interop_wire.py`、CI `pion-sctp-interop` |
| 构建与接口卫生 | `moon fmt --check`、`moon info` 无 `.mbti` 漂移、`moon check -d` 0 warning | CI `ci.yml` |
| 发布产物 | `web_api` Release ESM `.js` **501,629 B**；`examples/udp_tunnel` Native **12/12**（含根包 189/189） | `moon build web_api --target js --release`、`moon test --target native -d` |
| 供应链/归属 | 根 `moon.mod` 0 deps；`THIRD_PARTY_NOTICES.md` 记录 RFC 与互操作来源；`NOTICE` 逐字复现 `moonbitlang/core` NOTICE | `NOTICE`、`THIRD_PARTY_NOTICES.md`、CI |
| 漏洞披露流程 | `SECURITY.md`（私密报告、支持版本、范围与协调披露） | [`SECURITY.md`](../SECURITY.md) |

---

## 3. 一键复现命令

```bash
moon version --all
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d
python harness/interop_wire.py
cd examples/udp_tunnel && moon test --target native -d
```

---

## 4. 仍待外部完成的事项（诚实清单）

1. **独立人工代码审计**：需要外部密码学/协议审计机构对状态机、Cookie/HMAC、多宿主路径验证与资源上限做独立评审；本仓库无法自证完成。
2. **形式化验证**：状态机安全不变量与关键长度边界尚未形式化验证。
3. **平台覆盖**：JIT/Wasm/GC/ARM/macOS/共享物理核下的侧信道评估尚未完成。
4. **宿主/传输侧**：DTLS/TLS 机密性与端点认证、OS Socket/线程/时钟/CSPRNG、`cookie_secret` 存储与轮换由宿主负责；核心库零 FFI 不提供这些能力。
5. **第三方渗透测试/供应链审计**：CI 依赖与 GitHub Actions 权限需由使用方按自身策略复核。

---

## 5. 已知残余边界

- 源码级算法恒定时间不免疫 JS JIT、Wasm VM、GC 搬移与 Flush+Reload/Spectre 等运行时/微架构侧信道；见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。
- 本库不含 DTLS/TLS、RFC 4895 SCTP-AUTH、RFC 6525 动态流重置、RFC 5061 ASCONF、RFC 8260 I-DATA、RFC 8899 DPLPMTUD 或 OS Socket FFI。
- 独立第三方商业审计尚未完成。
