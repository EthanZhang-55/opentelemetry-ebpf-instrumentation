# L4 TCP Option + Socket Cookie Trace — 模块详细设计

> 依据：[l4-tcp-option-cookie-trace.md](l4-tcp-option-cookie-trace.md) 已锁定决策与改造映射  
> 对照基线：[obi-original-capabilities.md](obi-original-capabilities.md)  
> 使用说明：[l4-tcp-option-cookie-trace-usage.md](l4-tcp-option-cookie-trace-usage.md)  
> 本文聚焦：**每个修改点的目标、接口、流程、状态机、与上下游依赖**（模块详设）

---

## 1. 改造总览

### 1.1 设计目标（相对原本）

| 维度 | 改造前 | 改造后 |
|------|--------|--------|
| TraceID 起点 | 分散；未知 TCP 无 span | **L4 固化**（Option / 本地 root → cookie map） |
| 连接态主键 | 4-tuple / egress_key / tid | **`socket_cookie` 为真源** |
| 未知协议 | 丢弃 | **L4 连接 span**（可配） |
| L7 | 常开探测；导出可过滤 | **保留** + `enable_l7_parsing`；能解析则 per-stream |
| OS | 无 cookie Trace 面 | **pin map 只读** + retransmit/RTT 子 span |
| 失败 | 易静默断链 | **`obi.cp_missing` 可观测** |

### 1.2 模块分解

```
M1  trace_context_map + connection_cookie_map + helpers
M2  tpinjector（Option 注入/提取 ↔ cookie）
M3  L4 Trace 生命周期（protocol_tcp / trace_lifecycle）
M4  L7 开关与 userspace 回落（tcp_detect_transform）
M5  L4 / OS Span 模型与导出（request / instrumentations / tracesgen）
M6  OS 最小集探针（tcp_os_spans + k_tracer + generictracer 注册）
M7  配置面（ebpf_tracer / obi DefaultConfig）
M8  异步桥接收敛到 cookie（复用 find_parent_trace + 写回）
M9  文档与示例配置
```

依赖关系：

```
M7 ──► M4, M5, M6
M1 ──► M2, M3, M6, M8
M2 ──► M3 ──► M4 ──► M5
M6 ──► M5
M9 贯穿
```

---

## 2. M1：`trace_context_map` 与辅助层

### 2.1 职责

- 以 `socket_cookie` 存储连接级 `tp_info`（TraceID 真源）。
- 提供 `connection_info → cookie` 反查，供无 `sock*` 的 kprobe 路径使用。
- Pin 后供 OS / 旁路程序只读 lookup。

### 2.2 文件

| 文件 | 动作 |
|------|------|
| `bpf/maps/trace_context_map.h` | **新建** |
| `bpf/common/trace_context.h` | **新建** helpers |

### 2.3 数据结构

```c
typedef struct tp_info_cookie {
    tp_info_t tp;
    u32 pid;
    u64 socket_cookie;
    u64 last_seen_ns;
    u8  role;   // CLIENT / SERVER / UNKNOWN
    u8  flags;  // FROM_OPTION / FROM_HEADER / LOCAL_ROOT / INJECTED / CP_MISSING
    u8  valid;
} tp_info_cookie_t;
```

| Map | Type | Key | Value | Pinning |
|-----|------|-----|-------|---------|
| `trace_context_map` | LRU_HASH | `u64` cookie | `tp_info_cookie_t` | `LIBBPF_PIN_BY_NAME` |
| `connection_cookie_map` | LRU_HASH | `connection_info_t` | `u64` cookie | `OBI_PIN_INTERNAL` |

### 2.4 API（内核侧）

| 函数 | 行为 |
|------|------|
| `trace_context_upsert(cookie, tp, pid, role, flags_or)` | 创建/更新；**不因 Option 写完而删除** |
| `trace_context_merge_from_header(cookie, header_tp, pid)` | 规则 2a：已有 FROM_OPTION 且 trace_id 有效则不覆盖；冲突打 CP_MISSING |
| `trace_context_bind_connection(conn, cookie)` | 写反查表 |
| `trace_context_cookie_for_conn(conn)` | 反查 |
| `trace_context_lookup` / `trace_context_delete` | 读/删 |

### 2.5 Pin 与权限

- 路径：`{bpf_fs_path}/otel/trace_context_map`（默认 `/sys/fs/bpf/otel/...`）。
- 目录权限：`0700`（沿用 otel bpffs 目录策略）；禁止 world-readable。
- OS 程序约定：只 lookup，不 update。

### 2.6 自验证要点

- `bpftool map dump name trace_context_map` 可见条目。
- 建连后 `connection_cookie_map` 有反查。
- close 路径删除 cookie 与反查，无泄漏（LRU 为兜底）。

---

## 3. M2：tpinjector 模块详设

### 3.1 职责

- 出站：调度并写出 TCP Option kind 25；同步写入 cookie map。
- 入站：解析 Option；**优先**写入 cookie map；兼容双写 `incoming_trace_map`。
- 建连：`ACTIVE`/`PASSIVE_ESTABLISHED` 绑定 cookie↔连接；维护 `sock_dir`。

### 3.2 文件

| 文件 | 动作 |
|------|------|
| `bpf/tpinjector/tpinjector.c` | 改造 ingress/egress/est 回调 |
| `pkg/internal/ebpf/tpinjector/tpinjector.go` | 已有 `inject_flags`；保持 headers+tcp 能力 |

### 3.3 出站流程

```
schedule_write_tcp_option(msg, tp_p)
  → sock storage 暂存（现有）
  → trace_context_upsert(cookie, CLIENT, …)   // TraceID 起点
WRITE_HDR_OPT_CB
  → store kind 25
  → upsert + TC_FLAG_INJECTED
  → 删除 sock storage（不删 cookie map）
```

### 3.4 入站流程

```
PARSE_HDR_OPT_CB
  → load kind 25
  → incoming_trace_map[conn] = tp          // 兼容 shim
  → bind_connection + upsert(SERVER, FROM_OPTION)  // 真源
```

### 3.5 与 L7 Header 的关系

- 出站：仍可按 `inject_flags` 写 Traceparent（兜底通道）。
- 入站：L7 解析到头后走 `merge_from_header`（见 M3/M4），**禁止无脑覆盖 L4 trace_id**。

### 3.6 Option 载荷（Phase 1）

```
kind=25 | len=26 | trace_id[16] | span_id[8]
```

不扩展 `parent_id`/`version`（决策 C3）。

### 3.7 自验证要点

- 双进程 `context_propagation=tcp`：对端 cookie map / incoming 可见同 TraceID。
- `reserve/store` 失败有 dbg/计数路径（可后续加指标）。
- SSL 路径仍只走 Option（不写载荷）。

---

## 4. M3：L4 Trace 生命周期

### 4.1 职责

- 在 TCP 请求生命周期中解析/生成 tp，写入 cookie map。
- 服务端查找优先 cookie，再 fallback `incoming_trace_map` / black-box。
- 标记 `k_flag_cp_missing` / `TC_FLAG_CP_MISSING`。
- 在 ringbuf `tcp_req_t` 上携带 `socket_cookie`。

### 4.2 文件

| 文件 | 动作 |
|------|------|
| `bpf/common/tp_info.h` | 增加 `k_flag_cp_missing` |
| `bpf/common/common.h` | `tcp_req_t.socket_cookie`；`tcp_os_event_t` |
| `bpf/common/event_defs.h` | `EVENT_TCP_OS` |
| `bpf/common/trace_lifecycle.h` | `find_trace_for_server_request` 优先 cookie |
| `bpf/generictracer/protocol_tcp.h` | `tcp_get_or_set_trace_info` 同步 cookie |
| `bpf/generictracer/k_tracer.c` | `tcp_close` 清理 cookie |

### 4.3 服务端 parent 查找顺序（改造后）

1. `connection_cookie_map` → `trace_context_map`（L4 真源）  
2. `incoming_trace_map`（兼容；不覆盖已命中的 cookie trace_id）  
3. black-box `trace_map`（若未 disable）  

客户端：沿用 `find_trace_for_client_request` / `find_parent_trace`；结果写回 cookie。

### 4.4 `cp_missing` 语义

| 场景 | 行为 |
|------|------|
| 出站找不到 parent | `init_new_trace` + `k_flag_cp_missing` + `TC_FLAG_LOCAL_ROOT` |
| 入站无 Option/头 | 同上 |
| Option 与 Header trace_id 冲突 | 保留 L4；`TC_FLAG_CP_MISSING` |

Userspace 导出：`TraceFlags & TPFlagCPMissing` → 属性 `obi.cp_missing=true`。

### 4.5 连接关闭

```
tcp_close
  → finish_ongoing_tcp_req（现有）
  → delete connection_cookie_map[conn]
  → trace_context_delete(cookie)
```

### 4.6 自验证要点

- 有 Option：SERVER parent 正确。  
- 无 Option：新 root + `cp_missing`。  
- close 后 map 条目消失。

---

## 5. M4：L7 开关与 userspace 回落

### 5.1 职责

- `enable_l7_parsing`：控制是否跑 kernel-assigned / generic / heuristic 探测器。  
- `l4_connection_spans`：分类失败或 L7 关闭时，生成连接级 span。  
- 保持「能解析则 per-stream」的决策（C1/A3）。

### 5.2 文件

| 文件 | 动作 |
|------|------|
| `pkg/ebpf/common/tcp_detect_transform.go` | 闸门 + 回落 |
| `pkg/ebpf/common/l4_tcp_span.go` | TCP 事件 → L4 span |
| `pkg/l4trace/` | 可单测的纯逻辑（不依赖 bpf2go） |

### 5.3 控制流

```
ReadTCPRequestIntoSpan
  if EnableL7Parsing:
       dispatchKernelAssigned / detectGeneric / detectHeuristic
  if matched → return L7 span
  else → maybeL4ConnectionSpan(L4ConnectionSpans)
```

| EnableL7 | L4ConnectionSpans | 未知 TCP |
|----------|-------------------|----------|
| true | false | ignore（兼容旧） |
| true | true | L4 span |
| false | true | L4 span |
| false | false | ignore |

### 5.4 说明（能力边界）

- 本开关主要作用在 **userspace**。BPF HTTP/HTTP2 分支仍可能运行；彻底不导出 HTTP 需从 `traces.instrumentations` 去掉 `http`/`grpc`。  
- 后续若需 BPF 级短路，可再加 `protocol_selector` 常量改写（非本期必达）。

### 5.5 自验证要点

- L7 开 + HTTP：有 HTTP span，同 TraceID（与 L4 并存时）。  
- L7 关 + L4 开：仅 L4，无 SQL/Kafka 误识别。  
- `pkg/l4trace` 单测通过。

---

## 6. M5：Span 模型与导出

### 6.1 职责

- 新增事件类型与 instrumentation。  
- OTLP 接受、命名、span.kind、属性。

### 6.2 文件

| 文件 | 动作 |
|------|------|
| `pkg/appolly/app/request/span.go` | `EventTypeTCPClient/Server/TCPOS`；`SocketCookie` 字段 |
| `pkg/export/instrumentations/instr_options.go` | `InstrumentationTCP` |
| `pkg/export/otel/tracesgen/tracesgen.go` | `acceptSpan` / `spanKind` / attributes |
| `pkg/export/attributes/names/attrs.go` | `socket.cookie` / `obi.cp_missing` / `network.transport` |
| `pkg/ebpf/common/common.go` | `TPFlagCPMissing`；`EventTypeTCPOS`；`TCPOSEvent` 别名 |

### 6.3 Span 规格

| Type | TraceName | Kind | 关键属性 |
|------|-----------|------|----------|
| TCPClient / TCPServer | `TCP connection` | CLIENT / SERVER | `network.transport=tcp`, `socket.cookie`, 可选 `obi.cp_missing` |
| TCPOS | `tcp.retransmit` / `tcp.rtt` | INTERNAL | `socket.cookie`, `obi.os.span_kind`, 可选 `tcp.rtt.us` |

默认 `traces.instrumentations` **不含** `tcp`（opt-in，避免行为突变）。

### 6.4 与 L7 span 的父子关系

- 同 `trace_id`（L4 已固化）。  
- L7 per-stream 的 parent：沿用现有请求级逻辑；实现上应能挂到连接 span 或入站 span（与现网 OBI 一致处保持，冲突时以「不破坏 L4 trace_id」为硬约束）。

### 6.5 自验证要点

- `InstrumentationTCP` 开关生效。  
- 属性键名稳定；`cp_missing` 仅在 flag 置位时出现。

---

## 7. M6：OS 最小集

### 7.1 职责

- 在能取到 `socket_cookie` 的内核钩子上 lookup pin map，发射 `EVENT_TCP_OS`。  
- Userspace 转为 INTERNAL 子 span，parent = 连接 span_id。

### 7.2 文件

| 文件 | 动作 |
|------|------|
| `bpf/generictracer/tcp_os_spans.h` | `emit_tcp_os_span`；`g_bpf_os_spans_enabled` |
| `bpf/generictracer/k_tracer.c` | `tcp_retransmit_skb` / `tcp_rtt_estimator` |
| `bpf/common/common.c` | 强制导出 `tcp_os_event_t` 类型给 bpf2go |
| `pkg/internal/ebpf/generictracer/generictracer.go` | Constants + 可选 KProbes 注册 |
| `pkg/ebpf/common/l4_tcp_span.go` | `ReadTCPOSEventIntoSpan` |
| `pkg/ebpf/common/common.go` | ringbuf 分发 `EventTypeTCPOS` |

### 7.3 事件结构

```c
typedef struct tcp_os_event {
    u8 flags;           // EVENT_TCP_OS
    u8 kind;            // retransmit=1, rtt=2
    u64 socket_cookie;
    u64 ts_ns;
    u32 rtt_us;
    tp_info_t tp;       // 自 cookie map 拷贝（含 trace_id / 连接 span_id）
    pid_info pid;
    connection_info_t conn_info;
} tcp_os_event_t;
```

### 7.4 流程

```
钩子(sk) → cookie → lookup(trace_context_map)
  → 无效则丢弃（不污染业务 Trace）
  → ringbuf EVENT_TCP_OS
  → userspace Span(parent=tp.span_id, 新 span_id)
```

### 7.5 开关

- `ebpf.enable_os_spans` → 改写 `g_bpf_os_spans_enabled` 并注册 kprobe（Required=false，内核符号缺失不致命）。

### 7.6 自验证要点

- 有活跃 cookie 上下文时，制造重传可见 `tcp.retransmit` 且 `trace_id` 一致。  
- 无上下文时不产生孤儿 OS span。  
- 钩子缺失时 agent 仍可启动。

---

## 8. M7：配置面

### 8.1 新增字段（`pkg/config/ebpf_tracer.go`）

| YAML | Env | 默认 | 含义 |
|------|-----|------|------|
| `l4_connection_spans` | `OTEL_EBPF_BPF_L4_CONNECTION_SPANS` | false | 未知协议出 L4 span |
| `enable_l7_parsing` | `OTEL_EBPF_BPF_ENABLE_L7_PARSING` | **true** | userspace L7 探测 |
| `enable_os_spans` | `OTEL_EBPF_BPF_ENABLE_OS_SPANS` | false | OS 最小集 |

`pkg/obi/config.go` DefaultConfig 同步上述默认。

### 8.2 与现有 CP 配置组合

| 场景 | 推荐 |
|------|------|
| 决策态推荐 | `context_propagation: headers,tcp` + L4/OS 开 + L7 开 + instrumentations 含 tcp,http,… |
| 纯 L4 | `tcp` + L7 关 + instrumentations=`[tcp]` |
| 兼容旧 | CP 任意；`l4_connection_spans=false` |

### 8.3 自验证要点

- 环境变量 / YAML 解析正确。  
- 默认行为：不开 L4 span、开 L7，与上游尽量兼容。

---

## 9. M8：异步桥接收敛（详设）

### 9.1 职责

- 不改业务 / 语言源码。  
- P0：clone / `cp_support_connect_info`。  
- P1：Go / Java / Python / Node / C·C++（C/C++ 侧重 pthread + P0）。  
- 出站前：`find_parent_trace` → 写新 cookie 条目。  
- 失败：`cp_missing`（决策 D3）。

### 9.2 改造策略

| 步骤 | 内容 |
|------|------|
| 复用 | 现有各语言 uprobe 与 `find_parent_trace` 顺序 |
| 增量 | handoff / dial 成功后 `trace_context_upsert`；线程 ctx 记录当前 cookie |
| 度量 | parent 保持率分母=应继承出站数；分子=parent 正确；其余必须带 `cp_missing` |

### 9.3 与已落地代码的关系

当前分支已完成 cookie 真源与 L4/OS 主路径；**各语言 handoff 显式写回 cookie 的补齐**按开发计划 P1 推进，不阻塞 M1–M7 自验证。

### 9.4 自验证要点

- 同线程同步调用：parent 保持。  
- 约定线程池：目标 ≥90%（计划阶段统计方法）。  
- 未覆盖路径：可见 `cp_missing`，无错误串到无关 Trace。

---

## 10. M9：文档与示例

| 产物 | 路径 |
|------|------|
| 总设计 | `devdocs/l4-tcp-option-cookie-trace.md` |
| 使用/自测 | `devdocs/l4-tcp-option-cookie-trace-usage.md` |
| 原本能力 | `devdocs/obi-original-capabilities.md`（本文档系列） |
| 模块详设 | 本文 |
| 开发计划 | `devdocs/l4-cookie-trace-dev-plan.md` |
| 示例配置 | `configs/l4-cookie-trace-example.yml` |

---

## 11. 跨模块时序（汇聚）

### 11.1 同步短连接 + 可选 L7

```
Client: parent查找 → upsert(cookie_c) → Option
Server: parse Option → upsert(cookie_s) → bind线程 → L4 SERVER span
        → (可选) L7 识别 → per-stream span 同 trace_id
OS:     retransmit → lookup(cookie_s) → OS span
```

### 11.2 合并规则（Header vs Option）

```
if cookie 已有 FROM_OPTION && valid(trace_id):
    if header.trace_id == cookie.trace_id: 刷新 span/parent/flags + FROM_HEADER
    else: 保留 L4，CP_MISSING
else:
    upsert FROM_HEADER
```

---

## 12. 风险与非目标（模块级）

| 项 | 处理 |
|----|------|
| Option 被剥离 | Header 兜底 → 仍无则 root + `cp_missing` |
| 多路复用 | L4 连接级；per-stream 仅 L7 |
| bpf2go | 改 `tcp_req_t` / 新事件后必须 `make generate` |
| 性能 | OS 钩子可采样；详设不绑定 E2E≤10%（见开发计划范围外） |

---

## 13. 模块验收对照（自验证，非 E2E）

| 模块 | 完成定义 |
|------|----------|
| M1 | map 创建/更新/删除/pin 路径可用 |
| M2 | Option 往返写入 cookie；shim 双写不破旧路径 |
| M3 | SERVER/CLIENT tp 与 cookie 一致；close 清理 |
| M4 | L7 开关真生效；回落 L4 |
| M5 | tcp instrumentation 导出属性正确 |
| M6 | OS span 同 TraceID；无上下文不发射 |
| M7 | 配置默认与文档一致 |
| M8 | P0 路径稳定；P1 按语言清单推进 |
| M9 | 文档与示例可独立阅读落地 |
