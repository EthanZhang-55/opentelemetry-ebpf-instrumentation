# OBI eBPF 程序内核依赖梳理

> 状态：基于当前仓库代码与文档的只读梳理（含 L4 cookie-trace 相关改动）  
> 相关：[`SUPPORT_MATRIX.md`](../SUPPORT_MATRIX.md)、[`pkg/obi/os.go`](../pkg/obi/os.go)、[`AGENTS.md`](../AGENTS.md)、[`l4-vs-l7-metrics-and-hooks.md`](l4-vs-l7-metrics-and-hooks.md)  
> 说明：标注 **[推断]** 的版本来自常见 BPF 特性引入历史；标注 **[仓库]** 的版本以本仓库代码/文档为准。

---

## 1. 文档目标与结论摘要

本文回答四件事：

1. OBI 有哪些 eBPF 子系统、挂什么钩子。
2. 哪些能力**必须**较高内核，哪些可在较低内核上跑（含已有回退）。
3. 不兼容的**直接原因**（helper / attach / map / verifier / 内核 bug）。
4. 对不兼容项，是否具备「回合低版本内核补丁 / 发行版回移植」的可能性。

**一句话结论：**

| 层级 | 结论 |
|------|------|
| 进程启动门槛 | 通用内核 **≥ 5.8 + BTF**；RHEL 系仅放宽到 **精确 4.18** 且需发行版 eBPF 回移植 + BTF（[`pkg/obi/os.go`](../pkg/obi/os.go)） |
| 推荐基线 | **5.10+**（TCP Option CP、能力模型更完整；[`cmd/obi/doc.go`](../cmd/obi/doc.go)） |
| 完整能力 | 随功能叠加：`bpf_loop` → **5.17+**；tpinjector sock iter 安全附着 → **6.4+**；TCX 可选 → 运行时探测（约 **6.6+**） |
| CI 实验证 | 主要在 **5.15.152 / 6.10.6**（x86_64）做 verifier / VM（[`SUPPORT_MATRIX.md`](../SUPPORT_MATRIX.md)） |
| 未使用的高阶 attach | 仓库**未使用** `fentry`/`fexit`、`netkit`、`sk_lookup`、`cgroup/skb`、LSM |

---

## 2. 全局门槛（所有子系统共同依赖）

### 2.1 硬性条件（启动即检查）

| 条件 | 来源 | 不满足时行为 |
|------|------|--------------|
| 内核 ≥ 5.8，或 RHEL 系且版本为 4.18 | `CheckOSSupport` | 直接失败退出 |
| 存在 vmlinux BTF（`/sys/kernel/btf/vmlinux` 或 libbpf 风格回退路径） | 同上 | 直接失败退出 |
| 架构 amd64 / arm64 | `SUPPORT_MATRIX.md` | 不在支持矩阵内 |

RHEL 例外要点：

- 仅当 `major==4 && minor==18` **且** 判定为 RHEL 系（`os-release` 的 `id`/`id_like` 含 rhel/centos/rocky/alma，或 `/proc/version` 匹配 `.elN` / Red Hat banner）。
- **不是**「任意 4.x」；4.17 或非 RHEL 的 4.18 都会被拒。
- 依赖发行版已回移植的 eBPF 能力集 + BTF；本仓库不内置内核补丁。

### 2.2 横切技术依赖

| 依赖 | 说明 | 低版本可行性 |
|------|------|--------------|
| **CO-RE + BTF** | 几乎所有 C 程序使用 `bpf_core_*` / `BPF_CORE_READ`，编译依赖 `bpf/bpfcore/` | **不具备**「无 BTF 运行」路径；回合只能靠发行版提供 BTF 或改写为非 CO-RE（工作量极大，不现实） |
| **`BPF_MAP_TYPE_RINGBUF`** | AppO11y / 多数事件出口 | **[推断]** 5.8 引入，与 OBI 地板对齐；再往下需改成 perf event array（大改造） |
| **`OBI_PIN_INTERNAL` / bpffs PinByName** | 进程内 map 替换；少数 map pin 到 `/sys/fs/bpf/otel` | pin 失败可降级为 PinNone（影响跨组件相关能力），非内核版本硬门槛 |
| **能力模型** | &lt;5.8：`CAP_SYS_ADMIN`；≥5.8：`CAP_BPF` + 特性 cap；&lt;5.11 另需 `CAP_SYS_RESOURCE` | 能力问题可用特权绕过；不是功能不可用 |

---

## 3. eBPF 子系统清单与挂载形态

| 子系统 | BPF 路径 | Loader | 主要 attach | 职责摘要 |
|--------|----------|--------|-------------|----------|
| **generictracer** | `bpf/generictracer/` | `pkg/internal/ebpf/generictracer/` | kprobe/kretprobe、socket filter、uprobe/uretprobe、USDT、`iter/tcp`、PROG_ARRAY tail call | 语言无关 L4/L7 协议追踪、TLS、部分运行时桥接；含 L4 连接 span / OS span 钩子 |
| **gotracer** | `bpf/gotracer/` | `pkg/internal/ebpf/gotracer/` | uprobe（Go 符号） | Go 库级 HTTP/gRPC/SQL/Redis/…；可选 `bpf_probe_write_user` 注入 header |
| **tpinjector** | `bpf/tpinjector/` | `pkg/internal/ebpf/tpinjector/` | cgroup **sockops**、**sk_msg**、独立 `iter/tcp` | SOCKHASH 跟踪、HTTP/H2 `traceparent` 注入、TCP Option R/W、L4 cookie map 绑定 |
| **watcher** | `bpf/watcher/` | `pkg/internal/ebpf/watcher/` | kprobe `sys_bind` | 发现新监听端口 |
| **logenricher** | `bpf/logenricher/` | `pkg/internal/ebpf/logenricher/` | kprobe（tty/pipe/write 路径） | 向日志缓冲注入 trace 上下文（`bpf_probe_write_user`） |
| **gpuevent** | `bpf/gpuevent/` | `pkg/internal/ebpf/gpuevent/` | uprobe（CUDA） | GPU 相关 span |
| **netolly** | `bpf/netolly/` | `pkg/internal/netolly/ebpf/` | TC ingress/egress 或 socket filter | 网络流聚合指标 |
| **statsolly** | `bpf/statsolly/` | `pkg/internal/statsolly/ebpf/` | kprobe、tracepoint、raw_tracepoint | TCP RTT / IO / 重传 / 失败连接等统计 |
| **rdns** | `bpf/rdns/` | `pkg/internal/rdns/ebpf/xdp/` | XDP | DNS 响应抓取（反向 DNS） |
| **logger** | `bpf/logger/` | 头文件复用 | — | `bpf_dbg_*` 调试 ringbuf，非独立业务 tracer |
| 共享 | `bpf/common/`、`bpf/maps/`、`bpf/pid/`、`bpf/shared/`、`bpf/bpfcore/` | — | — | 类型、map、PID 过滤、CO-RE、pin 约定 |

---

## 4. 按子系统：必须高内核 vs 可低版本兼容

下列「有效地板」指**该能力可用**所需内核，不等于进程能否启动。启动仍受 §2 约束。

### 4.1 generictracer（核心 AppO11y）

| 能力块 | 挂载 / 特性 | 有效地板 | 兼容性 | 不兼容原因 | 低版本回合可能性 |
|--------|-------------|----------|--------|------------|------------------|
| 连接生命周期 + 载荷抓取 | kprobe/kretprobe（accept/connect/sendmsg/recvmsg/close…） | **5.8 + BTF**（RHEL 4.18 例外） | 可兼容到仓库地板 | ringbuf + CO-RE | RHEL：依赖发行版回移植；通用 5.4/5.5：**难**（缺 ringbuf/BTF 需大改） |
| L7 HTTP/协议解析（legacy） | PROG_ARRAY + `bpf_tail_call`；`*_legacy` 路径 | 与地板一致 | **已有回退** | — | 已实现：`FixupSpec` 在无 `bpf_loop` 时换 legacy |
| L7 HTTP 扫描（`bpf_loop`） | `bpf_loop` | **5.17+** **[仓库]**；可用 `OverrideBPFLoopEnabled` 声明回移植 | &lt;5.17 走 legacy | helper 不存在 / 未回移植 | **高**：发行版回移植 `bpf_loop` 后设 override；或不依赖 loop 的 legacy |
| HTTP/2 解析 | 刻意避免 `bpf_loop`，用 tail-call 混合 | 接近地板 | 较好 | verifier 复杂度 | 已按低版本策略设计 |
| Socket filter | `SEC("socket/...")` | 远早于 5.8 | 兼容 | — | 无需 |
| OpenSSL / nginx / Node / Python / Ruby uprobe | uprobe/uretprobe | 地板即可（符号/库版本另论） | 兼容 | 用户态库差异非内核 | 内核侧回合价值低 |
| `iter/tcp`（监听端口枚举） | `obi_iter_tcp` | 加载侧约 **5.11+** **[推断/对照 tpinjector 注释]** | **风险点**：loader **未像 tpinjector 一样做 5.11/6.4 门控** | iter 类型/verifier；与 sockhash 组合在 &lt;6.4 有 RCU 问题（tpinjector 已避开） | **中**：应对 generictracer 增加与 tpinjector 同款门控；或关掉 iter、改用户态扫 `/proc/net` |
| L4 连接 span / `cp_missing` | 复用现有 kprobe + ringbuf + cookie map | 地板；TCP Option 来源见 tpinjector | 随 CP 开关 | 见 §4.3 | 同 tpinjector |
| OS span（retransmit/RTT） | kprobe `tcp_retransmit_skb`、`tcp_rtt_estimator` | 地板（符号存在即可） | 较好 | 内核符号/结构差异用 CO-RE | **中高**：靠 CO-RE；极端老内核可禁用 `enable_os_spans` |

### 4.2 gotracer

| 能力块 | 特性 | 有效地板 | 兼容性 | 不兼容原因 | 低版本回合可能性 |
|--------|------|----------|--------|------------|------------------|
| Go 库 uprobe 观测 | uprobe | 地板 | 兼容 | Go 版本/符号 | 非内核问题 |
| MIME header 解析（`bpf_loop`） | `obi_uprobe_readMimeHeader` | **5.17+** 或 override | &lt;5.17 改挂 `readContinuedLineSlice`，且 FixupSpec 用 dummy 规避 **pre-5.13** `func_info` 问题 | `bpf_loop`；&lt;5.13 func_info/subprog | **高**：legacy 路径已存在 |
| 库级 header 注入 | `bpf_probe_write_user` | &lt;5.10：较宽；**≥5.10** 需 `CAP_SYS_ADMIN` + lockdown=none **[仓库]** | 常被安全策略禁用 | lockdown / 能力 / Integrity 模式 | **中**：安全策略不可「补丁回合」；可改走 tpinjector sk_msg/Option，或接受只观测不注入 |

### 4.3 tpinjector（上下文传播 + L4 Option/cookie）

| 能力块 | 特性 | 有效地板 | 兼容性 | 不兼容原因 | 低版本回合可能性 |
|--------|------|----------|--------|------------|------------------|
| sockops 跟踪 + SOCKHASH | `SEC("sockops")`、`BPF_MAP_TYPE_SOCKHASH` | **[推断]** sockops ~4.13、sockhash ~4.18；实践上受 5.8/RHEL4.18 门槛约束 | RHEL 4.18 路径理论上可覆盖 | cgroup v2 attach、CAP_NET_ADMIN | **中高**：RHEL 已有回移植先例 |
| sk_msg 注入 HTTP/H2 | `bpf_msg_push/pull_data` + PROG_ARRAY | **[推断]** ~4.17–5.x | 较好（在地板之上） | verifier、msg 边界 | **中** |
| `SK_STORAGE`（H2 标志 / tp_info） | `BPF_MAP_TYPE_SK_STORAGE` | **[推断]** 5.2+ | 在 5.8 地板上可用 | map 类型不存在 | 再往下需改成 sockhash 外挂 LRU（中等工作量） |
| **TCP header option** R/W | `bpf_reserve/store/load_hdr_opt` + WRITE/PARSE_HDR_OPT | **[推断]** **5.10+**（与「推荐 5.10+」一致） | **高内核倾向** | helper/回调在老内核不存在 | **中**：需内核回移植 TCP hdr opt BPF API；否则 Phase1 L4 Option CP **不可用**，只能退 HTTP header / 新建 root |
| sock iter **加载** | `BpfIter` / `iter/tcp` | **≥ 5.11** **[仓库]** | &lt;5.11 跳过加载 | `bpf_iter_tcp_get_func_proto` 等 verifier 支持 | **中**：回移植 iter 支持；或接受「启动前已有连接无法 seed」 |
| sock iter **附着** | 写入 sockhash | **≥ 6.4** **[仓库]** | &lt;6.4 **故意禁用** | 内核 bug：`iter/tcp` + sockhash → RCU stall / panic | **低–中**：应优先合入上游修复；自研补丁风险高；产品上接受「仅跟踪 OBI 启动后新建连接」即可 |
| L4 `trace_context_map`（cookie 键） | hash map + pin；读写在 sockops/生命周期 | 地图类型无额外高版本要求；**写入 Option 仍依赖 5.10+ hdr_opt** | map 本身可兼容；端到端 CP 受 Option/sk_msg 约束 | 同 Option / sk_msg | map 回合容易；完整 L4 CP 仍绑 Option helper |

### 4.4 watcher

| 能力块 | 有效地板 | 兼容性 | 原因 / 回合 |
|--------|----------|--------|-------------|
| `sys_bind` kprobe → ringbuf | 5.8 + BTF | 高兼容 | 无特殊 helper；回合需求低 |

### 4.5 logenricher

| 能力块 | 有效地板 | 兼容性 | 不兼容原因 | 回合可能性 |
|--------|----------|--------|------------|------------|
| 写用户日志缓冲 | 地板 + `CAP_SYS_ADMIN` + lockdown 允许（`SupportsLogInjection`） | 常被策略挡 | `bpf_probe_write_user` 安全限制，**非版本** | **低**（策略）；可改为只读旁路上报，不写进程内存 |

### 4.6 gpuevent

| 能力块 | 有效地板 | 兼容性 | 说明 |
|--------|----------|--------|------|
| CUDA uprobe | 地板 | 内核侧兼容；依赖 NVIDIA 用户态库 | 无额外高内核 helper |

### 4.7 netolly（NetO11y）

| 能力块 | 特性 | 有效地板 | 兼容性 | 不兼容原因 | 回合可能性 |
|--------|------|----------|--------|------------|------------|
| Socket filter 模式（默认） | `SEC("socket/filter")` | 地板 | 高 | — | 已是低版本友好默认 |
| TC clsact | TC classifier | 较老即可 | 高 | — | — |
| **TCX** attach | 运行时 `IsTCXSupported()` | **[推断]** ~6.6；**探测失败则回退 netlink TC** **[仓库]** | 可选增强 | 新 attach API | **高**：无需回合，已有回退 |
| 流 map 批量读 | userspace batch lookup/delete | **[推断]** 5.6+；**RHEL8 常缺** → legacy 遍历 **[仓库]** | 已有 `ForceBPFMapReader` / auto | 回移植未带 batch syscall | **高**：用户态已兼容；内核回移植可选 |

### 4.8 statsolly（StatsO11y）

| 能力块 | attach | 有效地板 | 兼容性 | 说明 |
|--------|--------|----------|--------|------|
| RTT / IO | kprobe `tcp_close` / `tcp_sendmsg` / `tcp_cleanup_rbuf` | 地板 | 高 | 可用配置关掉未用 prog |
| 连接角色 / 失败连接 | tracepoint `sock/inet_sock_set_state` | 较老 | 高 | — |
| 重传 | raw_tracepoint `tcp_retransmit_skb` | **[推断]** 4.17+ | 在地板上可用 | 无则禁对应 metric |

### 4.9 rdns（XDP）

| 能力块 | 有效地板 | 兼容性 | 不兼容原因 | 回合可能性 |
|--------|----------|--------|------------|------------|
| XDP 解析 DNS | 刻意**不用** `bpf_xdp_load_bytes`（该 helper **5.18+** **[仓库注释]**） | 面向地板内核 | 若改用新 helper 会抬高地板 | **已规避**；保持手动解析即可 |

---

## 5. 特性视角总表（跨子系统）

| 特性 | 约略最低内核 | 依据 | 使用方 | 仓库内回退 / 门控 | 回合低版本可能性 |
|------|--------------|------|--------|-------------------|------------------|
| BTF + CO-RE | 需 BTF 暴露 | **[仓库]** 硬门槛 | 几乎全部 | 无「无 BTF」模式 | **低**（除非发行版提供 BTF） |
| Ringbuf | 5.8 | **[推断]** + 地板对齐 | 多数 tracer | 无 | **低**（改 perfbuf 工程量大） |
| `bpf_loop` | 5.17 | **[仓库]** | generictracer HTTP、gotracer MIME | legacy + `OverrideBPFLoopEnabled` | **高** |
| TCP hdr opt helpers | 5.10 | **[推断]** + 推荐 5.10 | tpinjector Option CP / L4 cookie 写入线 | 无自动回退到「假 Option」 | **中**（内核补丁） |
| `iter/tcp` 加载 | 5.11 | **[仓库]** tpinjector | tpinjector；generictracer 亦用 | tpinjector 跳过；generictracer 未对称门控 | **中** |
| `iter/tcp` + sockhash 附着 | 6.4 | **[仓库]** 防 panic | tpinjector | &lt;6.4 禁用 iter | **低–中**（合上游修复优先） |
| TCX | ~6.6 | **[推断]** + 运行时探测 | netolly TC | 回退 clsact | **高**（已回退） |
| Map batch ops | ~5.6；RHEL8 常无 | **[推断]** + **[仓库]** | netolly userspace | legacy reader | **高**（已回退） |
| `bpf_xdp_load_bytes` | 5.18 | **[仓库]** | rdns **刻意不用** | 手动解析 | 已处理 |
| `bpf_snprintf`（调试） | 5.13 | **[仓库]** docs | `bpf_dbg` | CO-RE 探测后回退 | 仅调试路径 |
| `bpf_probe_write_user` | 老 helper + 新安全模型 | **[仓库]** ≥5.10 能力/lockdown | gotracer、logenricher | 禁用注入 | **低**（策略） |
| SOCKHASH / sk_msg / sockops | 4.x 后半–5.x | **[推断]** | tpinjector | 关 CP 即可降级 | **中高**（RHEL 先例） |
| SK_STORAGE | 5.2 | **[推断]** | tpinjector | 无单独门控 | **中**（可改 map 设计） |

---

## 6. 「必须高内核」与「可低版本」分组（产品视角）

### 6.1 必须较高内核（或必须发行版强回移植）才能完整拥有

1. **完整 TCP Option 上下文传播 / L4 Option→cookie 写入** → 实质需要 **hdr_opt API（约 5.10+）** 或等价内核补丁。  
2. **`bpf_loop` 优化路径** → **5.17+**（可用 override 声明回移植）。  
3. **tpinjector 对「OBI 启动前已存在 TCP 连接」的 sockhash 播种** → 安全附着要 **6.4+**。  
4. **TCX 加速路径** → 新内核；但非必须（有 TC 回退）。  
5. **无 BTF 环境** → 当前架构下视为不支持。

### 6.2 在 5.8（或 RHEL 4.18 + 回移植）上可工作的主干

1. generictracer kprobe + socket filter + L7 legacy 解析（功能可能弱于 loop 版）。  
2. gotracer 观测（注入可能关）。  
3. watcher、statsolly 主路径、netolly socket/TC(netlink)、rdns（手动 XDP）。  
4. tpinjector：**新建连接**上的 sockops/sk_msg CP（在 sockhash/sk_msg/cgroup 可用的前提下）；**不含** &lt;6.4 的 iter 播种。  
5. L4 cookie **map 与连接级 span 导出框架**（若无 Option，则更多 `cp_missing` / 本地 root）。

### 6.3 已具备的低版本兼容手段（仓库已实现）

| 手段 | 位置 | 作用 |
|------|------|------|
| RHEL 4.18 OS 放行 | `pkg/obi/os.go` | 启动门槛例外 |
| `FixupSpec` + HTTP legacy | `pkg/ebpf/common/common.go` | 无 `bpf_loop` |
| `OverrideBPFLoopEnabled` | `pkg/config/ebpf_tracer.go` | 声明内核已回移植 loop |
| tpinjector iter 5.11 / 6.4 门控 | `tpinjector.go` | 避免加载失败 / panic |
| TCX → netlink TC | `tcmanager` | 自动回退 |
| Map batch → legacy | netolly `ForceBPFMapReader` | RHEL8 |
| rdns 避免 5.18 helper | `rdns_xdp.c` | 保持低地板 |
| Integrity / lockdown 禁用 probe write | tracer / gotracer / logenricher | 安全降级 |
| bpffs pin 失败降级 | `tracer_linux.go` | 降级 PinNone |

---

## 7. 不兼容原因分类与回合策略

| 原因类别 | 典型例子 | 回合低版本内核的可行性 | 建议策略 |
|----------|----------|------------------------|----------|
| **A. 内核未提供 helper/map/attach** | ringbuf、hdr_opt、`bpf_loop`、SK_STORAGE、iter proto | 取决于发行版是否愿意回移植；单点 helper **中等**，整包 BPF **难** | 优先：功能门控 + 用户态/legacy 路径；次选：跟发行版要补丁 |
| **B. Verifier / 类型系统限制** | &lt;5.11 iter ctx；&lt;5.13 func_info vs subprog | 回移植 verifier 变化 **难且险** | 用 dummy/legacy/跳过加载（已做部分） |
| **C. 已知内核 bug** | &lt;6.4 iter/tcp+sockhash RCU | 合入上游 fix **中**；自维护补丁 **低** | 保持禁用；文档写清「仅新连接」 |
| **D. 安全策略（非版本）** | lockdown、缺 CAP_SYS_ADMIN | **不能**靠内核版本回合 | 关注入、改 sk_msg/Option、或接受只读 |
| **E. 发行版回移植不全** | RHEL8 无 map batch | **高**（用户态已兼容） | 保持 auto/legacy |
| **F. CO-RE/BTF 缺失** | 无 vmlinux BTF | **低**（架构绑定） | 要求开启 `CONFIG_DEBUG_INFO_BTF` 或发行版 debug 包 |

**回合优先级建议（若目标是「更多 5.10–5.15 主机完整 CP」）：**

1. 确认 **TCP hdr opt** helpers 是否在目标发行版可用（L4 Option / cookie 线的关键）。  
2. 对齐 **generictracer `iter/tcp`** 与 tpinjector 的门控，避免 5.8–5.10 上静默风险。  
3. `bpf_loop`：能回移植则 `OverrideBPFLoopEnabled`，否则继续 legacy。  
4. **不要**为 &lt;6.4 强行打开 sockhash+iter 播种。

---

## 8. 与 L4 TCP Option + cookie 设计的交叉依赖

| 设计点 | 内核依赖 | 低版本含义 |
|--------|----------|------------|
| Option 作为 TraceID 主路径 | hdr_opt（约 5.10+） | &lt;5.10 或无回移植 → 无法写/读 Option，退 HTTP fallback / `obi.cp_missing` |
| `socket_cookie` 键 map | `bpf_get_socket_cookie`（较老）+ 普通 hash | map 路径可较低；端到端仍受 Option/sk_msg 限制 |
| 连接建立时 bind cookie | sockops / 生命周期 kprobe | 跟 tpinjector + generictracer 地板走 |
| OS 最小集 span | 普通 kprobe | 相对友好 |
| Pin 只读给 OS | bpffs + 权限 | 非内核版本问题 |

---

## 9. 有效能力地板速查

```
启动：     5.8 + BTF  |  RHEL 4.18 + 回移植 + BTF
推荐：     5.10+      （TCP Option CP）
较好体验： 5.15+      （接近 CI；iter 可加载）
完整 CP：  5.17+      （bpf_loop）+ 6.4+（启动前连接 sockhash 播种）
可选：     TCX ~6.6+  （有回退）
```

---

## 10. 关键源码索引

| 主题 | 路径 |
|------|------|
| 启动门槛 / RHEL / BTF | `pkg/obi/os.go`、`pkg/obi/os_test.go` |
| 支持矩阵 / CI 内核 | `SUPPORT_MATRIX.md` |
| bpf_loop / FixupSpec / probe write | `pkg/ebpf/common/common.go` |
| tpinjector iter 门控 | `pkg/internal/ebpf/tpinjector/tpinjector.go` |
| TCX | `pkg/internal/ebpf/tcmanager/tcmanager.go` |
| Netolly map reader | `pkg/internal/netolly/ebpf/flow_map_reader*.go` |
| TCP Option helpers | `bpf/tpinjector/tpinjector.c` |
| rdns 避开 5.18 helper | `bpf/rdns/rdns_xdp.c` |
| 配置开关 | `pkg/config/ebpf_tracer.go`（`OverrideBPFLoopEnabled`、`TCBackend`、`ForceBPFMapReader`、`ContextPropagation` 等） |

---

## 11. 维护说明

- 新增 eBPF 子系统或引入新 helper/attach 时，应同步更新本文 §3–§5，并区分 **[仓库]** 门控与 **[推断]** 历史版本。  
- 若为某发行版合入内核补丁以启用某能力，应在配置/文档中写明「等价内核版本」与对应 override（如 `OverrideBPFLoopEnabled`）。  
- generictracer 的 `iter/tcp` 门控若在代码中补齐，应回写 §4.1 与 §7。
