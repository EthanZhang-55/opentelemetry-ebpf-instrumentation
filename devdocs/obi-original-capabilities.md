# OBI 项目原本能力梳理

> 范围：改造前（上游 OpenTelemetry eBPF Instrumentation / OBI）的既有能力  
> 目的：作为后续「L4 TCP Option + Socket Cookie Trace」改造的对照基线  
> 参考：[features.md](features.md)、[context-propagation.md](context-propagation.md)、[pipeline-map.md](pipeline-map.md)、[trace-log-correlation.md](trace-log-correlation.md)、[grpc-context-propagation.md](grpc-context-propagation.md)

---

## 1. 产品定位（原本）

OBI 是**无应用埋点**的 eBPF 观测 agent：发现进程 → 加载内核/用户态探针 → 解析协议或库调用 → 生成 OpenTelemetry Traces / Metrics，并可选做 Context Propagation。

核心前提：

- 默认以 **L7 协议识别或语言库 uprobe** 作为「有业务语义 span」的条件。
- **未知 / 不可分类的 TCP 流量通常不导出 Trace span**。
- Context Propagation 默认 **关闭**（`context_propagation: disabled`）。

---



## 2. 能力清单



### 2.1 发现与附着


| 能力                 | 说明                                         | 主要入口                               |
| ------------------ | ------------------------------------------ | ---------------------------------- |
| 进程发现               | 按 exe / 端口 / K8s 标签等选择目标                   | `discovery.*`                      |
| 可执行文件类型识别          | Go / 通用 ELF 等，决定挂 generictracer 或 gotracer | `ExecTyper` / TraceAttacher        |
| K8s / Docker 元数据装饰 | Pod、容器等属性 enrich                           | WatcherKubeEnricher、DockerEnricher |
| 多进程 / 多可执行文件       | 每目标一套 eBPF Tracer                          | pipeline-map                       |




### 2.2 Context Propagation（跨进程 Trace 串联）


| 能力                       | 通道                                     | 默认         | 边界                                                   |
| ------------------------ | -------------------------------------- | ---------- | ---------------------------------------------------- |
| HTTP Traceparent 注入/解析   | L7 明文 HTTP 头                           | 关          | 仅明文 HTTP；加密载荷不可写头                                    |
| TCP Option kind 25 注入/解析 | L4 TCP 头                               | 关          | 连接级一组 `trace_id+span_id`；H2/gRPC 多路复用**故意不用** Option |
| 同机 black-box CP          | `trace_map` 按连接关联                      | 可关         | 依赖同节点可见性与时间窗                                         |
| 配置组合                     | `headers` / `tcp` / `all` / `disabled` | `disabled` | 出站互斥；入站「后解析覆盖」                                       |


相关 map（原本主键，非 cookie）：


| Map                  | Key                        | 作用                               |
| -------------------- | -------------------------- | -------------------------------- |
| `outgoing_trace_map` | egress_key（端口等）            | 出站注入层协调                          |
| `incoming_trace_map` | `connection_info`（4-tuple） | 入站 Option/头解析结果                  |
| `trace_map`          | connection + CLIENT/SERVER | black-box 关联                     |
| `server_traces`      | PID/TID(+ns) + extra_id    | 服务端线程上下文                         |
| `sock_dir`           | **socket_cookie**          | 仅 SOCKHASH，挂 sk_msg；**不存 Trace** |
| `sk_tp_info_pid_map` | sock storage               | 待写 Option 的短生命周期暂存               |
| `traces_ctx_v1`      | pid_tgid                   | 日志关联（pin by name）                |




### 2.3 L7 协议 Trace / Metrics（语言无关网络路径）

详见 [features.md](features.md)。摘要：


| 协议族                                          | Trace 语义                   | 是否默认 CP          |
| -------------------------------------------- | -------------------------- | ---------------- |
| HTTP/1.x                                     | 请求级 span                   | 可（headers / tcp） |
| HTTP/2                                       | 请求级；CP 主要靠 Go 库路径          | 网络路径弱            |
| gRPC                                         | 请求级；长连接晚附着时 method 可能为 `*` | 可（H2/header 路径）  |
| MySQL / Postgres / MSSQL                     | DB 客户端/服务端 span            | 否                |
| Redis / Mongo / Couchbase / Memcached        | DB/缓存 span                 | 否                |
| Kafka / MQTT / NATS / AMQP                   | 消息 produce/process 等       | 否                |
| SunRPC                                       | TCP 程序 CALL                | 否                |
| GraphQL / JSON-RPC / ES / S3 / SQS / GenAI 等 | HTTP 载荷增强                  | 否                |


**关键行为：** BPF + userspace 双端探测；**分类失败 → 事件忽略，不产生 span**（`ReadTCPRequestIntoSpan` 末尾 `ignore=true`）。

### 2.4 语言特定 Tracer


| 运行时     | 能力要点                                                                              |
| ------- | --------------------------------------------------------------------------------- |
| Go      | net/http、http2、gRPC、sql、redis、kafka、mongo 等 uprobe；可替代网络路径；channel span links（实验） |
| Java    | TLS、线程池 / 虚拟线程桥接                                                                  |
| Python  | asyncio（含 uvloop）任务桥接                                                             |
| Node.js | async_hooks / fd 映射                                                               |
| Ruby    | Puma 任务连接桥接                                                                       |
| SSL/TLS | OpenSSL 等 uprobe；加密流量 CP 依赖 TCP Option                                            |


关闭 Go 专用 tracer：`discovery.skip_go_specific_tracers` / `OTEL_EBPF_SKIP_GO_SPECIFIC_TRACERS`。

### 2.5 异步 / 线程上下文桥接（原本）

`find_parent_trace()` 按序尝试（摘要）：

1. Node fd 映射
2. Go lw_thread / goroutine
3. Python asyncio
4. Nginx upstream
5. Ruby Puma
6. Java 线程池 / VT
7. `clone_map` 线程父子
8. `cp_support_connect_info` 线程池 connect

**能力：** 不改业务代码，在常见运行时 handoff 点抄上下文。  
**边界：** 未覆盖的自定义线程池会丢 parent；连接态仍多挂在 tuple / tid，而非统一 cookie。

### 2.6 导出与过滤


| 能力                                 | 说明                                           |
| ---------------------------------- | -------------------------------------------- |
| OTLP Traces / Metrics              | gRPC/HTTP exporter                           |
| Prometheus                         | 指标端点                                         |
| `traces.instrumentations`          | **导出侧**过滤（http/grpc/sql/…）；**默认不含**「裸 TCP」类型 |
| Attributes / routes / K8s decorate | 用户态流水线装饰                                     |


注意：关掉某 instrumentation **不会**停止 BPF 侧协议探测，只影响是否导出。

### 2.7 其它能力（原本有、与本改造弱相关）


| 能力              | 说明                                 |
| --------------- | ---------------------------------- |
| 网络流指标（NetO11y）  | 独立 pipeline                        |
| 进程/运行时指标        | process collector、JVM/Go runtime 等 |
| Payload capture | 按协议 buffer 上限，默认 0（关）              |
| GPU CUDA 原语     | kernel launch / malloc / memcpy    |
| Log enricher    | `traces_ctx_v1` 关联日志与 TraceID      |
| 内核要求            | ≥ 5.8 + BTF；部分 RHEL 4.18 回移植路径     |


---



## 3. 能力边界（原本「做得到 / 做不到」）



### 3.1 做得到

1. 对**可识别协议**或 **Go 等库路径**生成带业务语义的 span。
2. 在打开 CP 时，用 **HTTP 头和/或 TCP Option** 跨进程传递 Trace 上下文。
3. 对 SSL，用 TCP Option（而非写加密载荷）做 CP。
4. 在同 OS 线程及部分异步框架内维持 parent 关系。
5. 无 SDK 改造业务代码（agent 侧附着）。



### 3.2 做不到 / 明确不做（原本）


| 边界                                   | 说明                                                         |
| ------------------------------------ | ---------------------------------------------------------- |
| 未知私有 TCP / 自定义 RPC 完整 Trace          | 分类失败即丢弃，**无稳定 L4 连接 span**                                 |
| Trace 主键统一为 socket_cookie            | cookie 仅用于 `sock_dir`；Trace 分散在 tuple / tid / sock storage |
| OS 遥测按 cookie 挂同一 TraceID            | 无面向 OS 的 pin 版 `trace_context_map`                         |
| 不解析载荷的 per-RPC                       | 无 framing 时无法切请求级 span                                     |
| H2/gRPC 用 TCP Option 做 per-stream CP | 文档明确拒绝（连接级 Option 无法表达多 stream）                            |
| 一键关闭全部 L7 解析                         | 无全局 `l4_only`；instrumentations 只挡导出                        |
| 保证中间盒保留 TCP Option                   | 依赖网络路径；剥离则断链                                               |




### 3.3 与「业务无关观测」诉求的差距（改造动机）


| 诉求                  | 原本状态                                    |
| ------------------- | --------------------------------------- |
| TraceID 以 L4 为起点    | 部分有 Option，但未统一为连接态真源；未知 TCP 无 span     |
| 私有/加密长连接完整 Trace    | CP 可开，但常无导出 span；依赖 L7/库路径              |
| OS 可提取 TraceID      | 仅有 `traces_ctx_v1[pid]` 等，非 cookie 连接真源 |
| Map 主键不因异步/tuple 易丢 | 多 map、多主键，异步依赖各语言桥接                     |
| L7 可关可开             | 无干净的 userspace L7 总开关 + L4 回落           |


---



## 4. 数据面骨架（原本）

```
进程发现 → eBPF 附着（generictracer / gotracer / tpinjector）
         → ringbuf 事件
         → userspace 协议分类 / 库事件解析
         → request.Span
         → 装饰（route/k8s/…）
         → OTLP / Prometheus
```

Context Propagation 旁路：

```
出站: uprobe/kprobe → outgoing_trace_map → sk_msg(tpinjector) 写头或调度 Option
入站: sock_ops 解析 Option → incoming_trace_map[conn]
      → protocol_* 解析 Traceparent（可覆盖）
```

---



## 5. 配置旋钮速查（原本）


| 旋钮                      | Env / YAML                            | 默认倾向                    |
| ----------------------- | ------------------------------------- | ----------------------- |
| CP                      | `OTEL_EBPF_BPF_CONTEXT_PROPAGATION`   | disabled                |
| Track headers           | `OTEL_EBPF_BPF_TRACK_REQUEST_HEADERS` | 关                       |
| Black-box CP            | `OTEL_EBPF_BPF_DISABLE_BLACK_BOX_CP`  | 开 black-box（除非 disable） |
| Traces instrumentations | `OTEL_EBPF_TRACES_INSTRUMENTATIONS`   | http/grpc/sql/…（无裸 tcp） |
| Skip Go tracers         | `OTEL_EBPF_SKIP_GO_SPECIFIC_TRACERS`  | 否                       |
| BPF FS                  | `OTEL_EBPF_BPF_FS_PATH`               | `/sys/fs/bpf/`          |


---



## 6. 小结

上游 OBI 是一套**成熟的 L7 / 语言库优先**的无埋点观测系统，并已具备 **TCP Option + HTTP Traceparent** 的 CP 基础设施。其边界是：

- **有协议语义才有 Trace span**；  
- **连接态 Trace 主键不统一到 socket_cookie**；  
- **不为 OS 留 cookie 级只读 Trace 面**；  
- **关闭 L7 后没有一等公民的 L4 观测回落**。

后续改造文档在此基线上增加：cookie 主键、`trace_context_map` pin、L4 连接 span、L7 开关、OS 最小集与 `cp_missing` 可观测性。