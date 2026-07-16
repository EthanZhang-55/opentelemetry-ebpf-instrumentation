# L4 TCP Option + Socket Cookie Trace — 使用与自测指南

配套文档：

- 总设计：[l4-tcp-option-cookie-trace.md](l4-tcp-option-cookie-trace.md)
- 原本能力：[obi-original-capabilities.md](obi-original-capabilities.md)
- 模块详设：[l4-cookie-trace-module-design.md](l4-cookie-trace-module-design.md)
- 开发计划：[l4-cookie-trace-dev-plan.md](l4-cookie-trace-dev-plan.md)
- L4 vs L7 / 钩子与时间窗：[l4-vs-l7-metrics-and-hooks.md](l4-vs-l7-metrics-and-hooks.md)

## 1. 功能概览

| 能力 | 配置项 | 默认 |
|------|--------|------|
| TCP Option / HTTP Traceparent 传播 | `ebpf.context_propagation` | `disabled` |
| L4 连接级 span（未知协议也导出） | `ebpf.l4_connection_spans` | `false` |
| Userspace L7 协议解析 | `ebpf.enable_l7_parsing` | `true` |
| OS 子 span（retransmit / RTT） | `ebpf.enable_os_spans` | `false` |
| 导出 TCP / OS span | `traces.instrumentations` 含 `tcp` | 默认列表**不含** `tcp` |

**TraceID 起点在 L4**：TCP Option（或本地 root）写入 pin 的 `trace_context_map[socket_cookie]`；L7 可解析时再挂 per-stream span。

**Pin 路径**：`{bpf_fs_path}/otel/trace_context_map`（默认 `/sys/fs/bpf/otel/trace_context_map`）。目录权限由 agent 创建（通常 `0700`），请勿改为 world-readable。

---

## 2. 推荐配置

### 2.1 业务无关 L4 + 保留 L7 增强（决策态推荐）

```yaml
ebpf:
  context_propagation: headers,tcp   # Option 主通道 + HTTP 头兜底
  l4_connection_spans: true
  enable_l7_parsing: true            # 能解析则 per-stream
  enable_os_spans: true              # OS 最小集
  bpf_fs_path: /sys/fs/bpf/

traces:
  instrumentations:
    - tcp                            # L4 + OS
    - http
    - grpc
    # 按需保留 sql/redis/...
```

环境变量等价写法：

```bash
export OTEL_EBPF_BPF_CONTEXT_PROPAGATION=headers,tcp
export OTEL_EBPF_BPF_L4_CONNECTION_SPANS=true
export OTEL_EBPF_BPF_ENABLE_L7_PARSING=true
export OTEL_EBPF_BPF_ENABLE_OS_SPANS=true
export OTEL_EBPF_TRACES_INSTRUMENTATIONS=tcp,http,grpc
```

### 2.2 关闭 L7 解析（仅 L4 + OS）

```yaml
ebpf:
  context_propagation: tcp
  l4_connection_spans: true
  enable_l7_parsing: false           # 跳过 userspace 协议探测
  enable_os_spans: true

traces:
  instrumentations: [tcp]
```

```bash
export OTEL_EBPF_BPF_ENABLE_L7_PARSING=false
export OTEL_EBPF_TRACES_INSTRUMENTATIONS=tcp
```

> 说明：`enable_l7_parsing=false` 主要关闭 **userspace** 二次分类（SQL/Kafka/Redis 启发式等）。BPF 侧 HTTP/HTTP2 路径仍可能运行；若要彻底避免 HTTP span，请同时从 `traces.instrumentations` 去掉 `http`/`grpc`。

### 2.3 只开 CP、不导出 L4 span（兼容旧行为）

```yaml
ebpf:
  context_propagation: tcp
  l4_connection_spans: false
  enable_l7_parsing: true
```

未知 TCP 仍会被忽略（与改造前一致）；HTTP 等可解析协议行为不变，跨节点可走 TCP Option。

---

## 3. 配置开关说明

| YAML | Env | 作用 |
|------|-----|------|
| `ebpf.context_propagation` | `OTEL_EBPF_BPF_CONTEXT_PROPAGATION` | `disabled` / `headers` / `tcp` / `all` / `headers,tcp` |
| `ebpf.l4_connection_spans` | `OTEL_EBPF_BPF_L4_CONNECTION_SPANS` | 未知协议导出 `TCP connection` CLIENT/SERVER span |
| `ebpf.enable_l7_parsing` | `OTEL_EBPF_BPF_ENABLE_L7_PARSING` | `false` 时跳过 userspace L7 探测器 |
| `ebpf.enable_os_spans` | `OTEL_EBPF_BPF_ENABLE_OS_SPANS` | 挂载 `tcp_retransmit_skb` / `tcp_rtt_estimator`，查 cookie map 出 OS span |
| `traces.instrumentations` | `OTEL_EBPF_TRACES_INSTRUMENTATIONS` | 必须包含 `tcp` 才会导出 L4/OS span |
| `ebpf.bpf_fs_path` | `OTEL_EBPF_BPF_FS_PATH` | pin 根路径 |

### 3.1 Span 与属性

| Span | `span.kind` | 关键属性 |
|------|-------------|----------|
| `TCP connection` | CLIENT / SERVER | `network.transport=tcp`, `socket.cookie`, 可选 `obi.cp_missing` |
| `tcp.retransmit` / `tcp.rtt` | INTERNAL | `socket.cookie`, `obi.os.span_kind`, RTT 时 `tcp.rtt.us` |
| HTTP/gRPC/… | 原有 | 同 TraceID（L7 开启且可解析时） |

`obi.cp_missing=true`：本跳未能继承 parent（Option/桥接丢失），已新开 root。

---

## 4. 构建注意

本次改动了 `bpf/`（含 `tcp_req_t` 追加 `socket_cookie`、新增 `tcp_os_event_t` / map）。**必须先重新生成 bpf2go 绑定再编译**：

```bash
make docker-generate   # 推荐（使用 ghcr.io/open-telemetry/obi-generator）
# 或本机已装 clang：
make generate
```

再：

```bash
make compile
```

不跑 generate 时，`pkg/ebpf/common` / `pkg/internal/ebpf/generictracer` 会因缺少 `*_bpfel.go` 无法编译（生成物默认 gitignore）。

与 bpf 无关的单元测试可直接跑：

```bash
go test ./pkg/l4trace/ ./pkg/export/instrumentations/ -count=1
```

---

## 5. 自测用例

### 5.1 单元测试（不依赖 root / 真机 eBPF）

```bash
# 需先 make docker-generate（或 make generate）以生成 BpfTcpReqT 等类型
go test ./pkg/ebpf/common/ -run 'TestTCPToL4|TestMaybeL4|TestEnableL7|TestInstrumentationTCP' -count=1
go test ./pkg/export/instrumentations/ -count=1
go test ./pkg/appolly/app/request/ -run 'TCP' -count=1
```

覆盖点：

| 用例 | 期望 |
|------|------|
| `TestTCPToL4ConnectionSpan_Client` | CLIENT span、`socket.cookie`、`cp_missing` flag |
| `TestTCPToL4ConnectionSpan_Server` | SERVER span |
| `TestMaybeL4ConnectionSpan_RespectsFlags` | 开关关则 ignore |
| `TestEnableL7ParsingGate` | L7 关 + L4 开 → L4 span |

### 5.2 手工 / 集成自测清单

在具备 CAP_BPF / CAP_SYS_ADMIN 的节点上：

#### T1 — L4 私有 TCP 同 TraceID

1. 配置：`context_propagation=tcp`, `l4_connection_spans=true`, `enable_l7_parsing=false`, `instrumentations=[tcp]`
2. 两进程私有二进制 TCP（或 `nc`/`socat` 互发任意字节）
3. **期望**：两端各有 `TCP connection` span，`trace_id` 相同；服务端 `parent` 指向客户端 span（Option 未被剥离时）

#### T2 — L7 可解析 per-stream

1. 配置：`enable_l7_parsing=true`, `instrumentations=[tcp,http]`, `context_propagation=headers,tcp`
2. 打 HTTP 请求
3. **期望**：存在 L4 连接 span（若开启）+ HTTP span，**同一 `trace_id`**

#### T3 — 关闭 L7

1. `enable_l7_parsing=false`, `instrumentations=[tcp]`
2. 打 HTTP
3. **期望**：**没有** HTTP span（或仅有 L4）；不应出现 SQL/Kafka 等

#### T4 — `cp_missing`

1. 模拟对端无 Option（单端只收、或不对端开 CP）
2. **期望**：SERVER span `obi.cp_missing=true`，业务流量正常

#### T5 — OS 最小集

1. `enable_os_spans=true`, `instrumentations=[tcp]`
2. 制造重传或观察 RTT 采样
3. **期望**：`tcp.retransmit` / `tcp.rtt` span 与连接 span **同 `trace_id`**，`parent` 为连接 `span_id`，`socket.cookie` 一致

#### T6 — Pin map 可读

```bash
ls -la /sys/fs/bpf/otel/
# 期望含 trace_context_map；目录非 world-readable
sudo bpftool map dump name trace_context_map | head
```

#### T7 — 现有 TCP CP 回归

```bash
# 集成测试（环境具备时）
go test -v -run TestMultiProcessAppCPTCPOnly -timeout 10m ./internal/test/integration/
```

### 5.3 验收对照（决策 F1–F3）

| ID | 标准 | 自测映射 |
|----|------|----------|
| F1 | OS 最小集与 L4 TraceID 关联；L7 可解析时 per-stream 正确 | T2 + T5 |
| F2 | E2E 影响 ≤10% | 压测对比基线（需自建基线口径） |
| F3 | 线程池 parent ≥90% | 语言/线程池场景专项（Go/Java…） |

---

## 6. 风险提示（运维必读）

1. **中间盒可能剥离 TCP Option** → 跨节点 Trace 断链；业务不断。运行时见 `obi.cp_missing`。
2. **TraceID 在 TCP 头可见** → 路径观察者可关联流量（已接受）。
3. **连接级语义** → 不可解析的多路复用协议没有 per-RPC span。
4. **`tcp` instrumentation 默认未加入** → 忘记加则看不到 L4/OS span。

---

## 7. 代码入口速查

| 组件 | 路径 |
|------|------|
| cookie map | `bpf/maps/trace_context_map.h` |
| cookie 辅助 | `bpf/common/trace_context.h` |
| Option 读写 | `bpf/tpinjector/tpinjector.c` |
| TCP 生命周期同步 cookie | `bpf/generictracer/protocol_tcp.h` |
| OS 钩子 | `bpf/generictracer/tcp_os_spans.h`, `k_tracer.c` |
| L4/OS userspace | `pkg/ebpf/common/l4_tcp_span.go` |
| L7 开关 | `pkg/ebpf/common/tcp_detect_transform.go` |
| 配置 | `pkg/config/ebpf_tracer.go` |
