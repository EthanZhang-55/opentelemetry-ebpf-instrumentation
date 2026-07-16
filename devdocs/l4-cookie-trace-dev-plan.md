# L4 TCP Option + Socket Cookie Trace — 开发计划与工作量

> 依据：[l4-cookie-trace-module-design.md](l4-cookie-trace-module-design.md)  
> 范围口径：  
> - **包含**：编码、单测、模块级自验证（本机/单节点、bpftool、OTLP debug 导出等）  
> - **不包含**：多节点 E2E 验收、性能门禁 F2（≤10%）、生产拨测、社区回馈  
> 人力单位：**人日（pd）**，按熟悉本仓库的中级工程师估算；含评审返工缓冲约 15%

---

## 1. 计划原则

1. **先真源后导出**：M1 → M2 → M3 → M4/M5，再挂 M6。  
2. **配置与文档同步交付**：避免「能跑不会用」。  
3. **异步（M8）可并行收尾**：不阻塞 L4 主路径自验证。  
4. **每模块 Definition of Done = 详设「自验证要点」通过**。

---

## 2. 阶段划分

| 阶段 | 目标 | 模块 | 累计人日（估） |
|------|------|------|----------------|
| P0-A | Cookie 真源 + Option 闭环 | M1, M2, M7（配置骨架） | 4.5 |
| P0-B | L4 生命周期 + 导出 | M3, M4, M5 | 5.5 |
| P0-C | OS 最小集 | M6 | 3.0 |
| P0-D | 文档/示例打磨 | M9 | 1.5 |
| P1 | 异步桥接补齐 | M8 | 8.0 |
| — | 集成联调（模块间，非 E2E 验收） | 缓冲 | 2.5 |
| **合计** | | | **≈ 25 pd** |

> 当前分支已完成大量 P0 编码；下表同时给出 **「从零估算」** 与 **「相对当前分支剩余」**，便于排期。

---

## 3. 分模块工作量

### 3.1 工作量总表

| 模块 | 内容摘要 | 从零（pd） | 当前剩余（pd） | 自验证内容（计入工作量） |
|------|----------|------------|----------------|--------------------------|
| **M1** Map + helpers | 新建 map/API、pin、生命周期 | 2.0 | 0.5 | bpftool dump；close 清理；权限检查清单 |
| **M2** tpinjector | Option↔cookie；est 绑定；兼容双写 | 2.5 | 0.5 | 双进程 Option；SSL 路径；失败 dbg |
| **M3** Trace 生命周期 | server 优先 cookie；cp_missing；tcp_req 字段 | 2.5 | 0.5 | 有/无 Option；flag 导出；generate 后结构对齐 |
| **M4** L7 开关与回落 | EnableL7 闸门；L4 回落 | 1.5 | 0.3 | 四象限配置矩阵；l4trace 单测 |
| **M5** 导出模型 | EventType / instrumentation / attrs | 2.0 | 0.5 | acceptSpan；属性键；默认不含 tcp |
| **M6** OS 最小集 | 钩子 + 事件 + 注册 + 解析 | 3.0 | 1.0 | 重传/RTT；无上下文不发射；符号缺失容错 |
| **M7** 配置 | 字段、DefaultConfig、示例 YAML | 1.0 | 0.2 | env/yaml 解析；默认兼容 |
| **M8** 异步桥接 | P0 + Go/Java/Python/Node/C·C++ 写回 cookie | 8.0 | **7.0** | 同线程；线程池抽样；cp_missing 比率统计脚本 |
| **M9** 文档 | 设计/使用/能力/详设/计划交叉链接 | 1.5 | 0.5 | 按 usage 清单走通一遍配置 |
| **联调缓冲** | generate、编译、模块串接问题 | 2.5 | 1.5 | `make generate` + 本地冒烟 |
| **合计** | | **≈ 26.5** | **≈ 12.5** | |

说明：

- 「当前剩余」假设已合入分支 `l4-tcp-option-cookie-trace` 上现有提交；主要缺口在 **M8**、**M6 硬化**、**generate/编译环境** 与文档收口。  
- 若从干净上游重做，按「从零」列排期。

### 3.2 M8 语言拆分（P1）

| 子项 | 工作量（pd） | 自验证 |
|------|--------------|--------|
| P0 clone / cp_support 写回 cookie | 1.0 | 同线程 + clone 子进程出站 |
| Go goroutine / dial | 1.5 | 常见 net/http 或自定义 dial 线程池 |
| Java 线程池 / VT | 1.5 | Executor 提交后出站 |
| Python asyncio | 1.0 | uvloop 任务切换后出站 |
| Node fd / async | 1.0 | 异步回调出站 |
| C/C++ pthread 与声明边界 | 1.5 | 可识别线程库；自研池计入 cp_missing |
| 保持率统计小工具 / 用例 | 0.5 | 分子分母定义与日志 |

---

## 4. 里程碑与依赖

```mermaid
gantt
    title L4 Cookie Trace 开发节奏（示意）
    dateFormat  X
    axisFormat  %s

    section P0-A
    M1 Map真源           :a1, 0, 2
    M7 配置骨架          :a2, 0, 1
    M2 tpinjector        :a3, after a1, 3

    section P0-B
    M3 生命周期          :b1, after a3, 3
    M4 L7开关            :b2, after b1, 2
    M5 导出              :b3, after b2, 2

    section P0-C
    M6 OS最小集          :c1, after b3, 3

    section P0-D
    M9 文档收口          :d1, after c1, 2

    section P1
    M8 异步桥接          :e1, after b3, 8
```

**硬依赖：**

- M2/M3/M6 依赖 M1。  
- M4/M5 依赖 M3 的 `socket_cookie` / flags 字段（需 bpf2go）。  
- M8 可与 M6 并行，但需 M3 upsert API 稳定。

---

## 5. 每模块任务清单（执行用）

### M1（剩余 ≈ 0.5 pd）

- [ ] 确认 pin 失败降级策略与文档一致  
- [ ] close/LRU 泄漏抽查  
- [ ] 权限检查步骤写入 usage  

### M2（剩余 ≈ 0.5 pd）

- [ ] Option 失败计数（可选指标）  
- [ ] 与 headers 同开时的互斥回归（现有 CP 测试）  

### M3（剩余 ≈ 0.5 pd）

- [ ] `make generate` 后确认 `BpfTcpReqT.SocketCookie` / `TCPOSEvent`  
- [ ] merge_from_header 冲突用例  

### M4（剩余 ≈ 0.3 pd）

- [ ] 配置四象限自动化单测（可 mock 事件）  

### M5（剩余 ≈ 0.5 pd）

- [ ] tracesgen 属性单测或 table-driven  
- [ ] 确认默认 instrumentations 不含 tcp  

### M6（剩余 ≈ 1.0 pd）

- [ ] 内核符号探测与 Required=false 行为确认  
- [ ] RTT 采样频率评估（避免热路径过重，属自验证非 E2E）  
- [ ] OS span parent 指向连接 span_id  

### M7（剩余 ≈ 0.2 pd）

- [ ] config schema / 示例 YAML 与字段对齐  

### M8（剩余 ≈ 7.0 pd）

- [ ] 按语言清单逐项写回 cookie  
- [ ] parent 保持率统计脚本  
- [ ] cp_missing 原因码（可选增强）  

### M9（剩余 ≈ 0.5 pd）

- [ ] README 索引三份新文档  
- [ ] 与 usage 交叉链接无死链  

### 联调缓冲（剩余 ≈ 1.5 pd）

- [ ] docker-generate / generate  
- [ ] 编译 `obi`  
- [ ] 单节点冒烟：L4 span + Option +（可选）OS  

---

## 6. 风险对工作量的影响

| 风险 | 可能增加 | 应对 |
|------|----------|------|
| 无 clang/docker 权限导致 generate 阻塞 | +1～2 pd | 提前准备 generator 镜像或本机工具链 |
| `tcp_rtt_estimator` 符号因内核版本缺失 | +0.5 pd | Required=false；换等价采样点 |
| C/C++ 自研线程池不可识别 | 不计入延期 | 文档声明边界；计入 cp_missing |
| Option 环境不可用 | 不阻塞开发 | 本地环回自验证；网络拨测不在范围 |

---

## 7. 建议排期（1～2 人）

### 单人全职

| 周次 | 交付 |
|------|------|
| W1 | 收口 M1–M5 + generate/编译冒烟 |
| W2 | M6 + M9 + 联调 |
| W3～W4 | M8 语言桥接与保持率自验证 |

**合计约 3～4 周**（对应剩余 ≈ 12.5 pd + 沟通缓冲）。

### 双人并行

| 角色 | 焦点 |
|------|------|
| A | M6 + 联调 + 文档 |
| B | M8 全语言 |

**合计约 2～2.5 周** 完成剩余工作。

---

## 8. 明确不在本计划内的项

| 项 | 原因 |
|----|------|
| F2 E2E 性能 ≤10% | 用户指定本计划不考虑 E2E 验收 |
| 多集群 / 中间盒 Option 拨测门禁 | 决策 B2；风险文档化即可 |
| 上游 OBI 社区 PR 合流 | 决策 C4 |
| Option 扩展 parent_id/version | 决策 C3 Phase 1 不做 |
| BPF 级彻底关闭 HTTP 探测器 | 详设标明为后续增强 |

---

## 9. 进度跟踪建议

用模块 DoD 勾选（第 5 节）作为唯一完成标准；周报只报：

1. 本周关闭的模块 DoD  
2. 阻塞（工具链 / 内核符号 / 权限）  
3. M8 保持率当前抽样结果（若已开始）  

---

## 10. 一句话结论

- **从零做完整 P0+P1（含自验证、不含 E2E）≈ 25～27 人日。**  
- **在当前已推送分支上收口 ≈ 12～13 人日，其中约一半是 M8 异步桥接。**  
- 建议优先完成 generate/编译冒烟与 M6 硬化，再投入 M8，避免「主路径未稳却铺开语言适配」。
