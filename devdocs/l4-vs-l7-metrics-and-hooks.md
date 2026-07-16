# L4 only vs L7 only：采集指标 / 钩子能力与时间窗差异

> 状态：结合 L4 cookie-trace + OS 传输最小集（E2）的能力对照  
> 原则：**Trace 归 Trace，Metric 归 Metric**（不做「广义 OS / syscall / CPU/mem 挂进同一 Trace」）  
> 配套：[`l4-tcp-option-cookie-trace.md`](l4-tcp-option-cookie-trace.md)、[`l4-cookie-trace-module-design.md`](l4-cookie-trace-module-design.md)、[`obi-ebpf-kernel-dependencies.md`](obi-ebpf-kernel-dependencies.md)、[`metrics.md`](metrics.md)  
> 版本标注： **[仓库]** = 本仓库门控/实现； **[推断]** = BPF/内核特性常见引入版本。

---

## 1. 文档范围与模式定义

本文回答：在 L4 cookie-trace 与可选 OS 传输钩子设计下，

1. **L4 only** 与 **L7 only** 在「能采什么 Trace / 什么 Metric」上差在哪里；  
2. 差异如何对应 **从网卡到协议栈再到应用** 的时间窗；  
3. **可挂钩子范围**差在哪里；  
4. 各钩子依赖的 **内核版本与 eBPF 关键特性**；  
5. **Trace 管道 vs Metric 管道** 的边界（含 StatsO11y / NetO11y）。

### 1.1 Trace vs Metric（硬边界）

| 管道 | 产出 | 本改造范围内 | **不在**本改造 Trace 范围 |
|------|------|--------------|---------------------------|
| **Trace** | Span / 分布式 `trace_id` | L4 连接 span；可选 L7 per-stream；可选 E2 传输子 span（retransmit/RTT，parent→连接） | syscall / 进程 CPU / 内存等「广义 OS」子 span |
| **Metric** | 计数、直方图、仪表 | AppO11y 由 span 聚合的请求指标；**StatsO11y** 节点 TCP 统计；**NetO11y** 流字节 | 与 Trace 树强绑定的主机资源观测 |

若需「和某条连接有关」的统计，优先：**Metric 标签**（如 `service.name`、可选 `socket.cookie`）做关联查询，而不是把主机事件做成 Trace 子 span。

### 1.2 模式定义（配置语义）

| 模式 | 典型配置意图 | Trace / 指标语义 |
|------|--------------|------------------|
| **L4 only** | `l4_connection_spans=true`，`enable_l7_parsing=false`，`traces.instrumentations` 含 `tcp`；可选 `enable_os_spans=true` | 连接级 CLIENT/SERVER +（可选）传输 OS 子 span；**无** HTTP/SQL 业务 span |
| **L7 only** | `l4_connection_spans=false`，`enable_l7_parsing=true`，instrumentations 含 `http`/…，**不含** `tcp` | per-request/stream span + App 指标；**无**连接级 TCP span；OS 子 span无 cookie 真源时不发射 |
| **L4+L7（决策推荐）** | L4 + L7 均开 + 可选 OS-min | 同一 `trace_id`：连接 span + L7 span +（可选）传输 OS 子 span |

> `enable_l7_parsing=false` 主要关 **userspace** 二次分类。谈「纯 L4 / 纯 L7」以 **导出面**为准。

### 1.3 与 NetO11y / StatsO11y / OS-min 的边界

| 组件 | 管道 | 是否查 `trace_context_map` | 说明 |
|------|------|------------------------------|------|
| AppO11y L4/L7 | Trace（及由 span 聚合的 App Metric） | L4/CP 路径会写/读 | 主体 |
| **OS 最小集（E2）** | **Trace 子 span** | **是**（sk→cookie） | `enable_os_spans`；仅 retransmit/RTT 等传输事件 |
| **StatsO11y** | **Metric** | **否** | 节点级 RTT/重传/失败连接；钩子可相似，语义不同 |
| **NetO11y** | **Metric** | **否** | TC/socket 流聚合；时间窗更靠网卡侧 |

**StatsO11y ≠ OS-min**：前者是整机 Metric，后者是挂在连接 Trace 上的传输子 span。

---

## 2. 数据路径与时间窗（网卡 → 协议栈 → 应用）

### 2.1 路径分层（简化）

```text
  [用户态应用]  read/write / TLS / 框架  ── uprobe / USDT
        ↑↓
  [Socket API]  sendmsg/recvmsg/accept/connect
        ↑↓
  [TCP 传输层]  tcp_sendmsg / tcp_recvmsg / tcp_retransmit_skb /
                tcp_rtt_estimator / tcp_close / sockops / sk_msg
        ↑↓
  [IP / 路由]
        ↑↓
  [TC clsact / TCX]     ── NetO11y（Metric）
        ↑↓
  [XDP]                 ── rdns
        ↑↓
  [网卡驱动 / NIC]
```

AppO11y **主采集面**在 **Socket API ↔ TCP 传输层**；不在 NIC 驱动内做业务 Trace。

### 2.2 各层「看得见」的时间窗

| 链路位置 | 典型钩子 / 程序 | 时间窗含义 | L4 only | L7 only | 管道备注 |
|----------|-----------------|------------|---------|---------|----------|
| NIC / 驱动 | （本设计不用） | 线缆/中断级 | ✗ | ✗ | — |
| XDP | `rdns` XDP | 入站极早；DNS | 间接 | 同左 | 旁路 |
| TC | netolly TC | 流字节/包聚合 | 间接 | 同左 | **Metric** |
| TCP 状态机 | `tcp_retransmit_skb`、`tcp_rtt_estimator` | 连接存活期内任意时刻 | ✓（+OS-min Trace） | 无 cookie 则不挂 Trace | Trace 子 span 或 Stats **Metric** |
| sockops / Option | tpinjector | 握手/段侧；TraceID 在 L4 固化 | ✓ | 可选 CP | Trace CP |
| sk_msg | tpinjector | Traceparent 兜底 | 可选 | HTTP CP | Trace CP |
| send/recv | `tcp_sendmsg` / `tcp_recvmsg` | 载荷进出套接字 | 连接边界 | 请求边界 | Trace |
| Socket filter | `socket/http_filter` | 早期 L7 peek | 弱 | ✓ | Trace |
| 用户态库 | OpenSSL / Go uprobe | 解密后 / 库语义 | 辅助 | ✓ | Trace |
| 连接关闭 | `tcp_close` | L4 span 结束；清 cookie | ✓ | 副作用 | Trace |

### 2.3 核心时间窗对比（产品语义）

```text
时间轴（同一条 TCP 长连接，其上多个 HTTP 请求）:

NIC/TC 包  ·························································  (NetO11y Metric)
TCP 连接   |←———————— L4 连接窗（ESTABLISHED → CLOSE）————————→|
OS-min           ↑retrans     ↑rtt采样        ↑retrans         (可选 Trace 子 span)
L7 请求-1      |← HTTP-1 →|
L7 请求-2                    |← HTTP-2 →|
L7 请求-3                                    |← HTTP-3 →|
```

| 维度 | L4 only | L7 only |
|------|---------|---------|
| **主时间窗** | 连接级 ESTABLISHED→CLOSE | 单次 request/response（或 stream） |
| **时长量级** | 秒～小时（连接池） | 毫秒～秒（单次 RPC） |
| **延迟含义** | 连接存活/连接级事件；非单次业务延迟 | `http.*` 等业务延迟 |
| **OS-min 归属** | 可挂 **连接 Trace**（两次 L7 之间也可出现） | 无 cookie 真源则不挂；StatsO11y 仍可出节点 Metric |
| **未知协议** | 仍有连接 Trace | App Trace 不可见 |

### 2.4 「从网卡到应用」谁能量哪一段

| 段 | L4 only Trace | L7 only Trace | Metric 旁路 |
|----|---------------|---------------|-------------|
| NIC → TCP 入队 | ✗ | ✗ | NetO11y / XDP |
| TCP 重传 / RTT | ✓（OS-min，可选） | ✗（无父连接 span） | StatsO11y |
| 套接字 ↔ 应用 I/O | 连接级聚合 | 请求起止 | — |
| 应用内 / 框架 | ✗ | ✓（uprobe） | — |
| 跨节点传播 | Option / header | 头 / Option | — |

---

## 3. 采集能力对照

### 3.1 Trace 导出面

| 能力 | L4 only | L7 only | 依赖 |
|------|---------|---------|------|
| `TCP connection` span | ✓ | ✗ | `l4_connection_spans` + instrumentation `tcp` |
| `obi.cp_missing` / `socket.cookie` | ✓ | 少见 | cookie map |
| `tcp.retransmit` / `tcp.rtt` 子 span | ✓（`enable_os_spans`） | ✗（无 cookie） | sk→cookie |
| HTTP/gRPC/DB/MQ span | ✗ | ✓ | L7 解析 / gotracer |
| 未知 TCP 可见 | ✓ | ✗ | L4 设计目标 |

### 3.2 Metric 导出面

| 指标族（示意） | L4 only | L7 only | 管道 |
|----------------|---------|---------|------|
| 由 TCP/HTTP span 聚合的 App 指标 | 连接类（若导出） | 请求类 | AppO11y Metric |
| StatsO11y RTT/重传/失败连接 | 可并行 | 可并行 | **Metric**（不绑 Trace） |
| NetO11y 流字节/包 | 可并行 | 可并行 | **Metric** |

---

## 4. 可支持钩子范围差异

| 钩子类别 | L4 only 是否核心 | L7 only 是否核心 | 管道 |
|----------|------------------|------------------|------|
| TCP 生命周期 kprobe | **是** | **是**（喂解析器） | Trace |
| sockops + TCP Option | **是**（CP） | 可选 | Trace CP |
| sk_msg | 兜底 | HTTP CP | Trace CP |
| Socket filter / 协议 parser / `bpf_loop` | 弱 / 否 | **是** | Trace |
| 语言 uprobe | 辅助 | **是** | Trace |
| OS-min：`tcp_retransmit_skb` / `tcp_rtt_estimator` | 可选 | 无效关联 | Trace 子 span |
| StatsO11y 同类 TCP 钩子 | 旁路 | 旁路 | **Metric** |
| TC / XDP | 旁路 | 旁路 | **Metric** / rdns |
| syscall / CPU / mem 钩子 | **非本 Trace 设计范围** | 同左 | 若做则走 **Metric**（另案） |

L7 only 钩子集合并不更少；差在 **导出时间窗** 与 **是否写入/依赖 cookie 真源**。

---

## 5. 钩子 × 内核版本 × eBPF 关键特性

全局门槛：**≥ 5.8 + BTF**，或 **RHEL 精确 4.18 + 回移植 + BTF**（见 [`obi-ebpf-kernel-dependencies.md`](obi-ebpf-kernel-dependencies.md)）。

| 能力 | Attach / 特性 | 有效内核 | 管道 |
|------|---------------|----------|------|
| 连接生命周期 | kprobe + ringbuf + CO-RE | **5.8+** **[仓库]** | Trace |
| Cookie map / `bpf_get_socket_cookie` | hash + pin | 地板 | Trace CP / OS-min |
| TCP Option CP | sockops + hdr_opt | **约 5.10+** **[推断]** | Trace CP |
| sk_msg / SOCKHASH / SK_STORAGE | sk_msg 等 | 受 5.8 门槛约束 | Trace CP |
| `bpf_loop` HTTP | helper | **5.17+** 或 override **[仓库]** | Trace L7 |
| OS-min retransmit/RTT | kprobe；符号缺失 `Required=false` | 地板 | Trace 子 span |
| sock iter | load ≥5.11；attach ≥6.4 **[仓库]** | CP 完整度 | Trace CP |
| NetO11y TCX | 运行时探测，可回退 | **[推断]** ~6.6 | Metric |
| StatsO11y raw_tp 等 | kprobe/tp/raw_tp | 地板 | Metric |
| rdns XDP | 避免 `bpf_xdp_load_bytes`（**5.18+**） | 地板友好 | 旁路 |

### 5.1 选型速查

| 目标 | 建议 | 内核 |
|------|------|------|
| 未知协议 + 连接 Trace | L4 only | 5.8+；Option→5.10+ |
| 业务延迟/状态码 | L7 或 L4+L7 | 5.8+；`bpf_loop`→5.17+ |
| 传输事件进 **同一 Trace** | `enable_os_spans`（E2） | 5.8+ + 符号存在 |
| 节点级重传/RTT **不要**进 Trace | StatsO11y | 5.8+ |
| 流量字节 | NetO11y | 5.8+ |

---

## 6. OS-min（E2）因果链——仅传输、仅 Trace 子 span

```text
建连/首包
  → upsert trace_context_map[cookie]
  → 导出 TCP connection span

连接存活期间
  → tcp_retransmit_skb(sk) / tcp_rtt_estimator(sk)
  → cookie = bpf_get_socket_cookie(sk)
  → lookup(trace_context_map) → EVENT_TCP_OS → 子 span（parent=连接 span_id）

无 cookie / L7 only 未建真源
  → lookup miss → 不发射（不污染 Trace）
  → 若仍需统计 → 走 StatsO11y Metric，不挂 trace_id
```

要点：

- OS-min 时间窗是 **连接级**，与单次 L7 请求窗不对齐；parent **故意**指向连接 span。  
- **不做** syscall/CPU/mem 的 Trace 挂载（metric 归 metric）。  
- StatsO11y 可与 OS-min **并行**：一个出节点指标，一个出 Trace 子 span。

---

## 7. 速查表

| 问题 | L4 only | L7 only |
|------|---------|---------|
| 主时间窗 | 连接 | 单次协议消息/流 |
| 未知 TCP | 能见 | 不能 |
| HTTP 状态码类 | 不能 | 能 |
| OS-min 进同一 Trace | 能（开开关） | 默认不能 |
| StatsO11y / NetO11y | 可并行（Metric） | 同左 |
| syscall/CPU/mem 进 Trace | **不做** | **不做** |
| Option CP | ~5.10+ | 同 |
| 全局地板 | 5.8+BTF / RHEL4.18 | 同 |

---

## 8. 维护说明

- 新增传输 OS-min 钩子：更新 §2.2、§4、§5；保持 sk→cookie、Trace 子 span。  
- 新增主机/syscall 观测：走 **Metric** 设计（另文档），**不要**扩进本文 Trace 范围。  
- 内核门控以 [`obi-ebpf-kernel-dependencies.md`](obi-ebpf-kernel-dependencies.md) 为准。
