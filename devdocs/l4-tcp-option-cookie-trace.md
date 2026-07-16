# L4 TCP Option + Socket Cookie Trace 设计方案

> 状态：**决策已锁定 · 代码已落地（需 `make docker-generate` / `make generate` 后编译）**  
> 决策录入日期：2026-07-15  
> 使用与自测：[l4-tcp-option-cookie-trace-usage.md](l4-tcp-option-cookie-trace-usage.md)  
> 原本能力基线：[obi-original-capabilities.md](obi-original-capabilities.md)  
> 模块详设：[l4-cookie-trace-module-design.md](l4-cookie-trace-module-design.md)  
> 开发计划：[l4-cookie-trace-dev-plan.md](l4-cookie-trace-dev-plan.md)  
> 目标读者：基于本仓库改造「L4 为 Trace 起点、可选 L7 增强」分布式观测的研发 / SRE  
> 相关现状文档：[context-propagation.md](context-propagation.md)、[pipeline-map.md](pipeline-map.md)、[trace-log-correlation.md](trace-log-correlation.md)、[grpc-context-propagation.md](grpc-context-propagation.md)

## 0. 已锁定决策一览

| ID | 决策 | 结论 |
|----|------|------|
| A1 | Span 默认粒度 | **连接级**；burst 可后续配置，非默认 |
| A2 | 是否接受非 per-RPC | **接受**；**不关闭 L7**，保留业务侧打点 / 协议解析增强可能 |
| A3 | per-stream 边界 | **仅**在走 L7 且协议可解析时做 per-stream；不可解析则不做 |
| B1 | 跨节点传播 | TCP Option 为主；**保留 L7 Traceparent 兜底** |
| B2 | Option 路径拨测 | **本期跳过强制确认**；风险必须在文档中明示（见 §10.1） |
| B3 | Option 丢失策略 | **新开 root + 打点**（如 `obi.cp_missing`） |
| C1 | L7 能力 | **不关闭**；保留配置开关；能解析则解析；**TraceID 起点在 L4** |
| C2 | `trace_context_map` | **`LIBBPF_PIN_BY_NAME` 只读暴露**；OS 可读；**权限必须控制** |
| C3 | Option 格式 | Phase 1 **保持现有 26 字节**；`parent_id`/`version` 仅文档化利弊（见 §5.4） |
| C4 | 与上游 OBI 关系 | **本期不考虑**合流 / 回馈策略 |
| D1 | P0 桥接 | **同意**（同线程 + clone + connect 通用路径） |
| D2 | P1 语言覆盖 | **Go / Java / Python / Node / C / C++** |
| D3 | 未桥接丢 parent | **可接受**；必须打点 `cp_missing` 并在文档/运行中可观测（见 §6.4.4） |
| E1 | 应用侧最小 span | **默认**：CLIENT + SERVER 连接级 span |
| E2 | OS 子 span | **做最小集**；cookie→钩子→eBPF 流程见 §6.6 |
| E3 | TraceID 在 TCP 头可见 | **接受** |
| F1 | Phase 0 验收 | 功能向：E2 最小集 span 与 L4 TraceID 关联正确；L7 可解析时产生正确 per-stream span |
| F2 | MVP 性能 | E2E 影响（CPU + 网络）**不高于 10%** |
| F3 | 异步达标 | 线程池场景 parent 保持率 **≥ 90%** |

---

## 1. 背景与诉求

### 1.1 业务约束

- 历史业务应用**从未引入 OpenTelemetry SDK**，默认不希望在应用侧植入 Trace 逻辑；但**保留**将来业务打点 / SDK 接入的可能。
- 协议形态覆盖：私有二进制 TCP、TLS/加密长连接、自定义 RPC，以及可被 OBI 识别的 HTTP/gRPC 等。
- 观测体系以 **L4 为 Trace 入口与 TraceID 起点**；L7 为**可选增强**，而非依赖。

### 1.2 目标效果

| 目标 | 说明 |
|------|------|
| TraceID 起点在 L4 | 连接建立 / Option 注入提取时即确定（或继承）`trace_id` |
| 同 Trace 串接前后 TCP | 跨进程、跨主机共享同一 `trace_id`（Option 为主，L7 头兜底） |
| OS 可提取 TraceID | pin 的 `trace_context_map[cookie]` 只读，供 OS 遥测挂子 span |
| 不可解析协议仍完整 | 至少具备连接级 L4 span + 跨节点关联 |
| 可解析协议可增强 | 开启 L7 时产出 per-stream / 业务语义 span，挂在同一 `trace_id` 下 |
| Map 尽量不丢上下文 | cookie 主键 + 线程桥接；失败可观测（`cp_missing`） |

### 1.3 本方案四条硬约束（已修订）

1. **保留 L7 能力**（可配置开关）；**不**以关闭 L7 为前提。能解析则解析并产生 per-stream 遥测。
2. **开启 eBPF TCP 私有 Option 注入 / 提取 TraceID**；并**保留 L7 Traceparent 兜底**。
3. **`trace_context_map` 统一以 `socket_cookie` 为主键**，且 pin 只读供 OS。
4. **搭配 uprobe / 通用路径线程上下文桥接**，覆盖约定语言栈；失败打点不静默。

---

## 2. 能力边界（必须先认清）

本节固化「当前方案能做什么 / 不能做什么」，避免验收时预期错位。

### 2.1 能做到

| 能力 | 说明 |
|------|------|
| L4 连接级 Trace | 每条 TCP 连接（默认）一条 CLIENT / SERVER span，带 `socket.cookie` |
| 跨节点同 TraceID | 依赖 TCP Option（主）或 HTTP Traceparent（兜底） |
| 不可解析私有/加密流量 | 仍有 L4 span + cookie map；不依赖载荷 |
| 可解析协议的 per-stream | **仅当** L7 开关打开且探测器识别成功（如 HTTP/1、部分 gRPC 路径） |
| OS 最小子 span | 通过 cookie 关联到同一 `trace_id`（见 §6.6） |
| 异步桥接（约定语言） | Go/Java/Python/Node/C/C++ + P0 通用路径；目标 parent 保持率 ≥ 90% |

### 2.2 做不到 / 不做

| 边界 | 说明 |
|------|------|
| 不可解析协议的 per-stream | **明确不做**；不会假装每个自定义 RPC 一条业务 span |
| L4 Option 表达多路复用 | TCP Option 是**连接级**一组 `trace_id+span_id`；并发多 stream 的精确拆分只走 **L7 span** |
| 改业务代码 / 改语言运行时源码 | 桥接在 agent 侧完成 |
| 保证任意网络都保留 Option | 中间盒可能剥离；本期**不强制** Phase 0 拨测通过，但风险成立（§10.1） |
| 与上游 OBI 社区合流策略 | 本期不考虑（C4） |

### 2.3 Span 分层模型（默认）

```
Trace (同一 trace_id，起点在 L4)
├── [L4] CLIENT connection span     ← 默认始终尝试产出
├── [L4] SERVER connection span
├── [OS] tcp.rtt / tcp.retransmit / …  ← E2 最小集，parent→连接 span
└── [L7] per-stream spans             ← 仅协议可解析且开关开启
        （http/gRPC/…；parent 继承自 L4/线程上下文）
```

**小白理解**：L4 先开一张「航班总单」；能认出座位号（L7）再补「每位旅客小票」；认不出就只有总单 + 机务记录（OS）。

---

## 3. 设计原则

1. **L4 为 TraceID 真源起点**：先有连接态上下文，再谈 L7 装饰。
2. **L7 是增强不是前提**：关闭或解析失败时，系统仍可用（连接级）。
3. **传播双通道**：Option 为主，HTTP Traceparent 兜底（与现有 ingress「后解析可覆盖」可对齐，但 **L4 已写入 cookie 的 trace_id 不应被无端随机改写为无关 ID**——实现时需定义合并规则，见 §6.2）。
4. **主键唯一**：连接态 = `socket_cookie`；线程态 = `pid_tgid` / 运行时 task，桥接回 cookie。
5. **失败可观测**：Option 丢失、桥接失败 → 新 root + `obi.cp_missing`（或等价指标/属性）。
6. **最小改动复用**：`tpinjector`、`tp_info_t`、`find_parent_trace`、现有 L7 探测器。

---

## 4. 总体架构

```mermaid
flowchart TB
  subgraph L4["L4 层（TraceID 起点）"]
    SockOps[sock_ops 注入/提取 Option]
    TCM["trace_context_map<br/>key=socket_cookie PIN 只读"]
    L4Span[连接级 CLIENT/SERVER span]
    SockOps --> TCM --> L4Span
  end

  subgraph Bridge["进程内桥接"]
    Uprobe[uprobe: Go/Java/Python/Node/C/C++]
    P0[P0: clone / connect 通用路径]
    Uprobe --> TCM
    P0 --> TCM
  end

  subgraph L7["L7 层（可选增强）"]
    Detect[协议探测开关]
    StreamSpan[per-stream 业务 span]
    HeaderCP[HTTP Traceparent 兜底]
    Detect --> StreamSpan
    HeaderCP --> TCM
  end

  subgraph OS["OS 遥测最小集"]
    Hooks[内核钩子取 cookie]
    OSSpan[OS 子 span]
    Hooks --> TCM
    TCM --> OSSpan
  end
```

### 4.1 角色划分

| 组件 | 职责 |
|------|------|
| **L4 Span 引擎** | ESTABLISHED→CLOSE（默认）产出连接级 span；写/读 cookie map |
| **TCP Option CP** | kind 25 注入/提取；作为跨节点主通道 |
| **L7 探测器** | 配置开启时分类；成功则 per-stream span；失败则仅 L4 |
| **L7 Header CP** | Traceparent 兜底（与 Option 的合并规则见 §6.2） |
| **`trace_context_map`** | 连接态真源；pin 只读 |
| **线程桥接** | 异步不丢 parent；失败 `cp_missing` |
| **OS 最小集程序** | 按 cookie 挂 RTT/重传等子 span |

---

## 5. 核心数据模型

### 5.1 `tp_info_t`（沿用）

```c
// bpf/common/tp_info.h — 保持不变
typedef struct tp_info {
    unsigned char trace_id[16];
    unsigned char span_id[8];
    unsigned char parent_id[8];
    u64 ts;
    u8 flags;
    u8 _pad[7];
} tp_info_t;
```

### 5.2 新增：`trace_context_map`

```c
// 设计草案 — 建议路径: bpf/maps/trace_context_map.h

enum tc_role : u8 {
    TC_ROLE_UNKNOWN = 0,
    TC_ROLE_CLIENT  = 1,
    TC_ROLE_SERVER  = 2,
};

enum tc_flags : u8 {
    TC_FLAG_SAMPLED     = 1 << 0,
    TC_FLAG_FROM_OPTION = 1 << 1,
    TC_FLAG_FROM_HEADER = 1 << 2, // L7 Traceparent 兜底写入
    TC_FLAG_LOCAL_ROOT  = 1 << 3,
    TC_FLAG_INJECTED    = 1 << 4,
    TC_FLAG_CP_MISSING  = 1 << 5, // 本跳未能继承 parent
};

typedef struct tp_info_cookie {
    tp_info_t tp;
    u32 pid;
    u32 _pad0;
    u64 socket_cookie;
    u64 last_seen_ns;
    u8  role;
    u8  flags;
    u8  valid;
    u8  _pad1;
} tp_info_cookie_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65535);
    __type(key, u64);                    // socket_cookie
    __type(value, tp_info_cookie_t);
    __uint(pinning, LIBBPF_PIN_BY_NAME); // OS 只读；权限见 §5.2.1
} trace_context_map SEC(".maps");
```

#### 5.2.1 Pin 权限控制（C2）

- Map pin 到约定 bpffs 路径（如 `/sys/fs/bpf/obi/trace_context_map`）。
- 目录/节点权限：**仅 root 或专用观测 GID 可读**；禁止 world-readable。
- OS 侧 eBPF 程序以同节点特权加载，**只 lookup、不 update**（若内核/加载器无法强制，则在程序内不做写辅助，并由加载策略约束）。
- 文档与部署清单必须包含：pin 路径、systemd/容器 capability、审计方式。

### 5.3 线程桥接 map

```c
typedef struct thread_ctx {
    u64 socket_cookie;
    tp_info_t tp;
    u8  valid;
    u8  _pad[7];
} thread_ctx_t;
```

| 现有 map | 在本方案中的角色 |
|----------|------------------|
| `server_traces` / `*_aux` | 逐步与 cookie 回查对齐 |
| `go_trace_map` / `java_tasks` / Python / Node maps | **保留并扩展**到 D2 语言列表 |
| `traces_ctx_v1` | 日志关联；由 cookie/线程上下文刷新 |
| `incoming_trace_map` / `outgoing_trace_map` | 可双写过渡；连接态真源迁到 cookie |
| L7 协议 maps / detectors | **保留**；受配置开关控制 |

### 5.4 TCP Option 载荷：Phase 1 保持现状；演进利弊

**Phase 1（已定）**：保持现有 26 字节：

```
kind=25 | len=26 | trace_id[16] | span_id[8]
```

**未来可选演进**（未实施）：

```
kind=25 | len=N | version(u8) | flags(u8) | trace_id[16] | span_id[8] | [parent_id[8]]
```

| | 带 `version` + `parent_id` 的好处 | 风险 / 代价 |
|---|-----------------------------------|-------------|
| 语义 | 对端可直接看到 parent，便于校验与排障；version 便于灰度兼容 | 选项变长，更容易触发 `bpf_reserve_hdr_opt` 失败 |
| 互操作 | 多版本 agent 可并存 | 必须实现「按 len/version 分支」；旧 agent 可能只认定长 26 |
| 安全/隐私 | parent 亦暴露在路径上 | 观察面更大（仍属元数据，非载荷） |
| 中间盒 | 无本质改善 | **更长 Option 被剥或被截断的概率可能上升** |
| 实现复杂度 | 协议演进清晰 | 双写/双读、测试矩阵膨胀 |

**结论（C3）**：先闭环现有格式；确认 Option 路径与性能达标后，再评估是否升级。

---

## 6. 关键路径设计

### 6.1 L7：保留能力 + 配置开关（C1）

**不是**关闭 L7，而是：

1. **始终**走 L4：创建/继承 `trace_id`，维护 `trace_context_map[cookie]`，产出连接级 span。
2. **若**协议探测开关开启且识别成功 → 再产出 L7 per-stream span，**复用同一 `trace_id`**，`parent` 指向连接 span 或请求级上下文（与现有 OBI 语义对齐时需在实现中固定优先级）。
3. **若**不可解析 → 仅 L4（+ OS 最小集），**不**伪造 per-stream。

配置示意：

```yaml
ebpf:
  context_propagation: headers,tcp   # Option 主 + L7 头兜底
  # protocol_mode 不再默认 l4_only；保留细粒度开关
  protocols:
    http: true                       # 可配
    http2: true
    # …
  l4_connection_spans: true          # 新增：始终产出连接级 span

traces:
  instrumentations: [tcp, http, grpc, ...]  # 按需
```

### 6.2 传播：Option 为主，L7 头兜底（B1）

#### Egress

```
1. 解析/继承 parent（线程桥接 / cookie / 新建）
2. 写入 trace_context_map[cookie]          ← TraceID 起点或继承点在此固化
3. schedule_write_tcp_option（主通道）
4. 若为明文 HTTP 且开启 headers：注入 Traceparent（兜底通道）
5. 导出 CLIENT L4 connection span（若尚未导出）
```

#### Ingress

```
1. sock_ops 解析 Option → 写入 cookie map（优先建立 L4 上下文）
2. 若后续 L7 解析到 Traceparent：
   - 合并规则（实现必须二选一并测全）：
     a) 推荐：cookie 中已有 FROM_OPTION 且 trace_id 有效 →
        L7 仅用于补齐 span/flags，或校验一致；冲突则打点，不盲目覆盖 trace_id
     b) 兼容旧行为：header last-wins（需论证，易破坏「L4 起点」）
3. 绑定线程上下文；导出 SERVER L4 span
4. L7 可解析则继续导出 per-stream span
```

**推荐采用 2a**，以落实「TraceID 起点在 L4」。

#### Option 丢失（B3）

- 对端未见 Option（且无可用 Traceparent 兜底）→ **新开 root**，`flags |= TC_FLAG_CP_MISSING`，导出属性/指标 `obi.cp_missing=true`（或计数器）。
- **不阻断**业务流量。

### 6.3 `socket_cookie` 生命周期

与前版相同：ESTABLISHED 创建槽位 → Option/头/本地 root 填充 → 线程绑定 → close/LRU 删除。  
**禁止**在 Option 写成功后删除 cookie 条目。

### 6.4 线程上下文桥接

#### 6.4.1 通用模型

同前：入站绑定 cookie → handoff 复制 → 出站继承；失败则新 root + `cp_missing`。

#### 6.4.2 与 `find_parent_trace()` 

查找链末端（或优先）增加：`thread_ctx.socket_cookie → trace_context_map`。

#### 6.4.3 语言覆盖（D2）

| 优先级 | 运行时 | 策略 |
|--------|--------|------|
| P0 | 通用 | `clone` / `cp_support_connect_info`；不依赖语言 |
| P1 | Go | `go_trace_map` + dial/send 绑 cookie |
| P1 | Java | `java_tasks` / VT；线程池 submit/execute |
| P1 | Python | asyncio / 线程池 task map |
| P1 | Node | fd / 连接映射（现有路径扩展） |
| P1 | C / C++ | 无统一运行时：侧重 **P0 通用路径** + 常见线程库符号（如 `pthread_create` 包装、业务常用线程池若可识别）；无法识别的自定义线程池走 D3 |

> C/C++ 没有单一「语言运行时」，验收时以 P0 + 可识别线程库为准；完全自研线程池可能计入 `cp_missing` 预算。

#### 6.4.4 `cp_missing` 异常语义（D3，必须可观测）

| 触发条件 | 行为 | 可观测性 |
|----------|------|----------|
| 出站时线程上下文无效 | 新 `trace_id`（root），本端 CLIENT span 无正确 parent | span 属性 `obi.cp_missing=true`；原因码如 `bridge_miss` |
| 入站无 Option 且无 header 兜底 | 新 root SERVER | `obi.cp_missing=true`；原因码 `option_or_header_miss` |
| Option reserve/store 失败 | 可能对端断链 | 指标 `option_inject_fail`；本端仍保留 cookie 上下文 |
| 语言未覆盖的异步 handoff | 同 bridge_miss | 指标按 runtime 标签聚合 |

**验收（F3）**：在约定线程池场景下，`parent` 正确保持率 **≥ 90%**（分母=应继承的出站 span 数；分子=parent 指向预期上游 span 的数量）。其余 ≤10% 必须以 `cp_missing` 暴露，禁止静默错挂到无关 trace。

### 6.5 L4 Span 语义（A1）

| 模式 | 默认 | 边界 |
|------|------|------|
| `connection` | **是** | ESTABLISHED→CLOSE，一端一条方向 span |
| `burst` | 否（可后续加） | 空闲超时切开 |
| L7 per-stream | 条件开启 | 仅协议可解析时 |

连接级属性：`network.*`、`socket.cookie`、`trace_id/span_id/parent_span_id`。  
L7 span 另带 `http.*` / `rpc.*` 等（仅解析成功时）。

### 6.6 OS 遥测最小集：cookie → 钩子 → eBPF（E2）

#### 6.6.1 最小 span 集合（MVP）

| Span 名（示意） | 钩子 / 来源 | 关联 |
|-----------------|-------------|------|
| `tcp.connection`（L4，已有） | sock_ops / send-recv 生命周期 | 真源 |
| `tcp.retransmit` | `tcp_retransmit_skb` 或等价 tracepoint | cookie → parent=连接 span |
| `tcp.rtt` | TCP_INFO 采样或 `tcp_probe` 类路径（按内核选型） | 同上 |
| `socket.send_block`（可选第三优先） | `tcp_sendmsg` 长时间阻塞检测 / 等待队列 | 同上 |

> 最小集以 **retransmit + rtt** 为 Phase 0/1 必达；`send_block` 可作紧随其后的加分项。

#### 6.6.2 逻辑流程

```mermaid
sequenceDiagram
  participant App as 应用 send/recv
  participant L4 as L4/tpinjector
  participant Map as trace_context_map(pin)
  participant Hook as OS eBPF 钩子
  participant Out as Userspace 导出

  App->>L4: 建连 / 首包
  L4->>Map: update(cookie, tp_info)
  L4->>Out: L4 connection span (trace_id, span_id)

  Note over Hook: 后续任意时刻
  Hook->>Hook: 从 sk/skb 取 socket_cookie
  Hook->>Map: lookup(cookie) 只读
  alt valid
    Hook->>Out: OS 子 span (同 trace_id, parent=连接 span_id)
  else miss
    Hook->>Out: 丢弃或独立指标（不污染业务 trace）
  end
```

伪代码：

```
// OS 旁路程序（与主 agent 可同进程或独立加载）
on_tcp_retransmit(sk):
    cookie = bpf_get_socket_cookie(sk)
    tp = bpf_map_lookup_elem(&trace_context_map, &cookie)
    if !tp || !tp->valid: return
    event = { trace_id: tp->tp.trace_id,
              parent_span_id: tp->tp.span_id,
              span_id: new_span_id(),
              name: "tcp.retransmit", ... }
    ringbuf_output(event)
```

权限：OS 程序仅打开 pin map 的 **读** 路径；写仍由主 L4 路径负责。

---

## 7. 端到端时序（修订）

### 7.1 不可解析协议（仅 L4）

同前：Option → cookie map → 连接级 CLIENT/SERVER span；无 L7 per-stream。

### 7.2 可解析协议（L4 + L7）

```
L4 先写入 cookie / 连接 span（确定 trace_id）
  → L7 识别 HTTP/gRPC/…
  → 每个 stream/request 产生子 span（同 trace_id）
  → 明文路径可额外写 Traceparent 兜底
```

### 7.3 异步线程池 + `cp_missing`

成功：W1 绑定 → enqueue 复制 → W2 出站继承（计入 F3 分子）。  
失败：W2 新 root + `obi.cp_missing=true`（计入分母、不计分子）。

---

## 8. 与现有模块的改造映射

| 模块 | 改造动作 | 优先级 |
|------|----------|--------|
| `bpf/tpinjector/tpinjector.c` | Ingress/Egress 以 cookie map 为真源；保留 header 注入能力 | P0 |
| `bpf/maps/trace_context_map.h` | **新建** + pin + 权限部署说明 | P0 |
| `bpf/generictracer/protocol_*.c/h` | L4 连接 span 始终可走；L7 保持开关 | P0 |
| `bpf/common/trace_parent.h` | cookie 回查；`cp_missing` | P0 |
| OS 最小集 BPF | retransmit/rtt 等 + 只读 lookup | P0（F1） |
| Go/Java/Python/Node/C/C++ 桥接 | 绑到 cookie；C/C++ 偏 P0+pthread | P1（F3） |
| `pkg/export/...` | L4 `tcp` instrumentation + `cp_missing` 属性 | P0 |
| 性能基准 | E2E ≤10%（F2） | MVP 门禁 |

---

## 9. 配置与默认行为建议

```yaml
ebpf:
  context_propagation: headers,tcp
  l4_connection_spans: true
  # L7 协议开关保持可用（示例全开；生产按需）
  # protocols: ...

traces:
  instrumentations: [tcp, http, grpc]  # 按环境

# pin 路径与权限在部署清单中给出，不写进业务配置
```

| 项 | 本方案（已决策） |
|----|------------------|
| TraceID 起点 | **L4**（cookie / Option） |
| L7 | **保留**，能解析则 per-stream |
| CP | **tcp + headers 兜底** |
| 未知协议 | **L4 span**，不丢弃为「无观测」 |
| 与上游合流 | 本期不考虑 |

---

## 10. 风险、限制与对策

### 10.1 TCP Option 被中间盒剥离（B2：明示风险，本期不强制拨测）

| 项目 | 内容 |
|------|------|
| 现象 | 跨节点 **Trace 断链**（业务 TCP 仍通） |
| 原因 | 部分云 LB / 防火墙 / 网关丢弃 unknown TCP options |
| 本期策略 | **不阻断**立项与开发；文档与发布说明必须列出该风险 |
| 运行时对策 | 无 Option 时尝试 L7 Traceparent 兜底；仍无则 **新 root + `cp_missing`** |
| 建议（非门禁） | 上线前在目标网络做抽样拨测；失败则依赖兜底或接受断链率 |

### 10.2 其它风险

| 风险 | 对策 |
|------|------|
| 多路复用 per-stream | 只在 L7 可解析时做；L4 保持连接级 |
| Option 空间不足 | 指标 `option_inject_fail`；Phase 1 保持短载荷 |
| 异步未覆盖 | `cp_missing`；F3 ≥90% |
| Pin map 泄 TraceID | 目录权限 + 非 world-readable（§5.2.1） |
| L7 覆盖 L4 trace_id | 采用 §6.2 合并规则 2a |
| 性能超过 10% | F2 门禁；裁剪 OS 钩子频率 / 采样 |

---

## 11. 分阶段落地计划

### Phase 0 — 功能验证（F1，不强制 Option 网络拨测）

1. cookie map + L4 连接 span + TraceID 固化。
2. E2 最小集（retransmit、rtt）与 L4 `trace_id` 关联正确。
3. 打开 L7 时：可解析流量出现正确 per-stream span（同 `trace_id`）。
4. Option 剥离场景用本地 iptables/模拟均可，验证 `cp_missing` 路径。

### Phase 1 — MVP（含 F2）

1. 双通道 CP（Option + header 兜底）与合并规则 2a。
2. P0 桥接 + D2 语言主路径。
3. 性能基准：相对基线 E2E（CPU + 网络开销综合口径需在测试计划中定义）**≤ 10%**。

### Phase 2 — 异步达标（F3）

1. 线程池场景 parent 保持率 ≥ 90%。
2. `cp_missing` 仪表盘与原因码。
3. C/C++ 常见线程库补齐评估。

### Phase 3 — 硬化

1. LRU/close 治理；可选 Option version 升级评估（§5.4）。
2. 权限与 pin 路径生产加固。

---

## 12. 验证与验收（按已定 F1–F3）

### 12.1 Phase 0 / 功能（F1）

| 编号 | 场景 | 期望 |
|------|------|------|
| F1a | 私有 TCP | L4 CLIENT/SERVER 同 `trace_id` |
| F1b | E2 最小集 | OS span 的 `trace_id` 与连接 span 一致，parent 指向连接 `span_id` |
| F1c | HTTP/gRPC 可解析 | 同 Trace 下存在正确 per-stream L7 span |
| F1d | 不可解析 | **无**伪造 per-stream；仅 L4（+OS） |

### 12.2 MVP 性能（F2）

| 编号 | 场景 | 期望 |
|------|------|------|
| F2 | 代表性负载 E2E | CPU 与网络影响综合 **≤ 10%**（基线对比方法在测试计划中写明） |

### 12.3 异步（F3）

| 编号 | 场景 | 期望 |
|------|------|------|
| F3 | 约定线程池出站 | parent 保持率 **≥ 90%**；其余 `cp_missing` 可观测 |

### 12.4 回归

| 编号 | 场景 | 期望 |
|------|------|------|
| N1 | 无 Option、无 header | 新 root + `cp_missing`，业务不受损 |
| N2 | 高连接 churn | 无内核路径崩溃；丢失可计数 |

---

## 13. 威胁模型与合规（E3：接受可见性）

- TraceID（及可选未来 parent_id）可出现在 TCP Option / 明文头：路径观察者可关联流量。
- **已接受**该风险；载荷仍由 TLS 保护。
- Pin map 按 §5.2.1 控权，降低本机横向读取面。

---

## 14. 决策摘要（终态）

| 决策点 | 选择 |
|--------|------|
| Span 默认 | 连接级 |
| per-stream | 仅 L7 可解析时 |
| L7 | 保留开关；TraceID 起点在 L4 |
| CP | Option 主 + header 兜底 |
| Option 拨测 | 本期不强制；风险明示 |
| Option 丢失 | 新 root + 打点 |
| Pin | 只读 + 权限控制 |
| Option 格式 | 先保持 26 字节 |
| OBI 上游关系 | 本期不考虑 |
| 桥接语言 | Go/Java/Python/Node/C/C++ + P0 |
| 丢 parent | 可接受 + `cp_missing` |
| OS | 最小集 + §6.6 流程 |
| 验收 | F1 功能 / F2 ≤10% / F3 ≥90% |

---

## 15. 开放问题（已关闭）

原 §15 五项已由 2026-07-15 决策关闭，见文首 **§0**。  
实施期若需再议，仅建议重开：

- F2「E2E ≤10%」的具体基线口径（CPU 均值？P99？是否含 collector？）
- C/C++ 自定义线程池的覆盖声明范围
- §6.2 合并规则若与旧 OBI 行为冲突时的兼容开关命名

---

## 16. 附录：关键文件索引

| 路径 | 说明 |
|------|------|
| `bpf/tpinjector/tpinjector.c` | TCP Option + sk_msg / header 注入 |
| `bpf/tpinjector/sock_iter.c` | 存量 cookie → `sock_dir` |
| `bpf/maps/sock_dir.h` | SOCKHASH(cookie) |
| `bpf/common/tp_info.h` | Trace 结构 |
| `bpf/common/trace_parent.h` | Parent 查找 |
| `bpf/generictracer/protocol_handler.c` | L7 调度（保留） |
| `bpf/generictracer/protocol_tcp.h` | TCP 生命周期 |
| `pkg/config/ebpf_tracer.go` | CP 等配置 |
| `pkg/ebpf/common/tcp_detect_transform.go` | Userspace 协议识别（保留） |
| `pkg/export/otel/tracesgen/` | Span 导出 |
| `devdocs/context-propagation.md` | 现有 CP 说明 |

---

## 17. 结论

本方案在仓库现有 TCP Option 与 L7 能力之上，将 **`socket_cookie` 定为连接态主键**，并规定 **TraceID 在 L4 固化**；L7 作为可配置增强以支持 per-stream，同时保留 header 兜底。OS 通过 pin 只读 map 挂最小子 span。异步以 P0 + Go/Java/Python/Node/C/C++ 桥接冲击 **≥90% parent 保持率**，其余用 **`cp_missing`** 暴露。Option 被剥离的风险已明示且本期不作为开工门禁；MVP 另受 **E2E ≤10%** 性能约束。
