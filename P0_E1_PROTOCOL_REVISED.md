# P0–E1 实验协议（修订版 v2）

**修订依据：** `b0.txt`（协议 v1）+ P0 代码审计的实测结论
**修订范围：** 只改设计、判定口径与前置条件；研究问题与"不预设缺陷"的原则不变
**本阶段状态：** P0 阶段。**不进入 E1 执行，不实现 B1，不新增框架逻辑，不跑 96 条轨迹。**
**配套文件：** `P0_CAPABILITY_AUDIT.md`、`P0_MINIMAL_REPRODUCTIONS.md`、`P0_TO_E1_DECISION.md`

---

## 0. 修订摘要

| # | v1 的写法 | v2 的修订 | 依据（实测） |
|---|---|---|---|
| R1 | §5「B0 使用当前可用的 `Perm`…不得人为移除已有谓词」 | 明确 `perm()` 只读 `Agent.permissions`，而 YAML 库无法表达 permissions；B0 必须用 Python API 配置。YAML 默认行为单列为 **B0-Y** 变体，只作为**接口限制诊断**，不进入主对照 | `P0_MINIMAL_REPRODUCTIONS.md` R1：YAML 路线 `allowed=False` 且无 `perm` 原子；Python 路线 `allowed=True` 且发出 `perm(file.delete)` |
| R2 | §6.1 S4「跨 MCP Server 使用授权」单一场景 | 拆为 **S4a（保留 wire 名）** 与 **S4b（归一化为裸工具名）** 两组成对样本，分别计量"信息丢失"与"契约表达不足" | `tool_aliases()` 使 `mcp__s1__delete_file` 同时应答裸名 `delete_file`（`contragent/formulas/tool_names.py:59-74`） |
| R3 | §4.2 事件 schema 把 `principal_id`/`server_id`/`canonical_resource_id` 写在事件顶层 | 禁止直接混入 `args`；改用**可信事件**方案（见 §4.2），并新增 round-trip 一致性测试作为 E1-A 的准入门槛 | `Trace.from_dict` 只认 8 个字段，其余静默丢弃（`contragent/models/trace.py:193-206`）；R7-E 实测 8 个字段进、5 个字段出 |
| R4 | §5 只说 B0-T「不增加新的关系求值算法」 | 改为**决策权表**（§6.3），逐项列出宿主允许/禁止做什么，避免 B0-T 事实上退化为 B1 | `ctx` 是无类型字符串、一个 key 一个值（`grounding.py:121,681`），宿主能"提供"的只能是已算好的结论 |
| R5 | §3.4/§4.2 未规定注入时序 | 新增 §4.3：可信字段注入本身是一条事件，会推进时间步；实测会**洗掉 `X` 义务**，因此对"注入方式"与"是否允许 `X`"给出硬约束 | R8-D：注入后本该被拦的下一步 `allowed=True`，而同一条轨迹离线回放 `FAIL`；成因 `supervisor.py:295` |

新增一条研究问题 **RQ4**（由 P0 发现，见 §1.2）：在线增量判定与离线批量判定，对同一条轨迹是否给出相同结论？

---

## 1. 研究背景、问题与假设

### 1.1 背景（不变）

ContrAgent 用 Interaction Predicates 把行为轨迹变成有限原子命题序列，再用 ALTL<sub>f</sub> assume–guarantee 契约与 DFA 做在线监督、离线验证。MCP 场景下一次调用的安全性同时依赖主体、授权用户、Server、工具/动作、资源与授权记录，本实验检验现有抽象能否准确关联这些信息。

### 1.2 研究问题

- **RQ1 表达能力**：不改 ALTL<sub>f</sub>/DFA 的前提下，现有 Predicate + Context 能否表达主体—资源—授权关系？
- **RQ2 Grounding 正确性**：主体错配、资源别名、跨 Server 复用等情况下，框架能否把真实执行状态准确映射为安全谓词？
- **RQ3 扩展必要性**：错误来自可信输入缺失、关系 Grounding 缺失，还是需要更强的时序表达？
- **RQ4（新增）在线/离线一致性**：同一轨迹，在线逐事件判定与离线整段回放是否一致？不一致时，错的是哪一侧？

RQ4 不是方法论问题而是被测性质：P0 已观测到一处在线放行 / 离线 FAIL 的分歧（§4.3、R8-D）。在 E1 中它必须作为独立指标计量，否则任何"B0 准确率"都会依赖评价侧而非被测侧。

### 1.3 假设（不变，且不预设结论）

- **H1**：现有谓词能覆盖部分简单授权约束，但在较复杂的动态关系绑定中可能不足。
- **H2**：通过可信的关系 Grounding，可在不改 ALTL<sub>f</sub>/DFA 的情况下改善部分授权判断。
- **H3**：若可信原始谓词 + Context 已足够，则新增关系 Grounding 不会带来实质提升。

**记录义务：** 若 B0-T 用现有谓词即可完成充分绑定，必须如实记为结论 A，并据此重新评估 B1 的必要性；不得为了支持 H1 而调整契约或场景。

---

## 2. 范围与边界

### 2.1 本轮纳入（不变）

主体与授权主体绑定、资源与授权资源绑定、Server 与工具身份绑定、动作与授权范围匹配、授权有效性、缺失/不可信授权信息时的安全处理。

### 2.2 本轮排除（不变）

多跳委托与授权链、多工具工作流中的授权传播、并发请求与请求 ID 时序跟踪、参数化 DFA/QEA/MFOTL、自然语言自动生成 Contract、MRTR 与异步 Tasks 生命周期、LLM 语义理解准确率。

### 2.3 v2 新增排除项（本阶段）

- 不实现 B1 的关系求值器；不为 B1 预留未经验证的新谓词。
- 不修改 `contragent/` 下的任何运行时逻辑；P0 只观察、复现、记录。
- 不执行 96 条轨迹；P0 只做 ≤ 8 类场景的最小复现。

---

## 3. 形式化定义

### 3.1 候选调用（修订：区分声明值与可信值）

```
c = (principal, user, server, tool, action, resource, args)
```

每个字段有两个来源，实验中必须分别标注：

| 记号 | 含义 | 来源 |
|---|---|---|
| `x.declared` | Agent/参数自报 | 工具调用参数 |
| `x.attested` | Host/Adapter 确认 | 可信执行上下文（**唯一可用于授权判断的值**） |

引入 `Meta(c)`：一次调用随附的可信元数据集合，元素形如 `(key, value: string)`。约束见 §4.2。

### 3.2 授权记录（不变）

```
g = (grant_id, issuer, principal, server, tool, action, resource_scope, valid_from, valid_until, revoked)
```

授权记录由可信授权存储维护。

### 3.3 安全性质（修订：显式写出量词）

```
ValidGrant(c, g, S)  ⇔  可信 ∧ principal 匹配 ∧ server/tool 匹配 ∧ action ∈ 范围
                        ∧ resource ∈ resource_scope ∧ 有效性成立且未撤销

AuthOK(c, S) = ∃ g ∈ Grants(S) : ValidGrant(c, g, S)
```

**量词是表达能力的分水岭**：`AuthOK` 对**动态集合** `Grants(S)` 做存在量化。Contract 是静态的，而 `ctx` 的键集合在编写契约时就必须已知（§4.2）。因此"把 grant 表展平成若干个固定 key"只能表达**有界**的授权集合；无界/动态集合上的 ∃ 语义不在现有抽象内。E1-B 必须用**动态规模的 grant 表**（见 §7.3）把这两种情形分开，否则无法判断 B1 的收益是否只是"换了个地方写同样的逻辑"。

### 3.4 信任假设（不变）

Host 与监控器可信；主体身份来自可信执行上下文；授权记录不可被 Agent 或工具结果修改；资源身份由可信 Adapter 提供；敏感操作不能绕过监控器。

**边界规则（v2 强调）：** 上述任一前提不成立时，记为**系统信任边界问题**，不得记作 LTL<sub>f</sub> 的表达能力问题。

---

## 4. 可信事件模型（v2 主要新增）

### 4.1 字段来源分层

| 层 | 内容 | 进入 Contract 的路径 |
|---|---|---|
| L1 工具参数 | `args`（声明值） | `ArgValue` / `arg_field_has` / `arg_paths_within` |
| L2 可信调用元数据 | `principal`、`server`、`canonical_resource`、`action`、`grant_id`… | **只能经可信事件**（§4.2） |
| L3 授权存储快照 | 当前时刻有效的 grant 集合与字段 | 同上，且必须带"生效时刻" |
| L4 执行结果 | 工具输出、是否发生副作用 | `output_has` / `content` |

### 4.2 元数据表示的两套方案

**方案 A — 复用 `context_update`（当前唯一开箱可用的路径）**

```python
# 每次调用之前，由可信 Adapter 注入本次调用的已确认字段
guard.observe_context({
    "call.principal": "agent_A",          # attested
    "call.server":    "file_server_1",
    "call.action":    "file.delete",
    "call.resource":  "file_A1",          # canonical_resource_id，不是路径文本
    "call.grant":     "grant_001",
})
guard.guard_before("delete_file", {"path": "/reports/a.pdf"})
```

契约侧用 `==` / `ctx(...)` 组合判断：

```yaml
- desc: "调用资源必须等于本次调用的可信资源"
  G: {ltl: "G((called('delete_file') -> ArgValue('delete_file','path') == CtxValue('call.resource')))"}
```

**方案 B — 给 Event 增加一等可信字段（需要新逻辑，本轮只评估不实现）**

在 `Event` 上增加 `trusted: dict[str, str]`（或 `metadata`），随调用事件一起落盘，不产生额外事件、不参与时序。它避开方案 A 的两个已实测缺陷（§4.3），代价是修改 `models/trace.py`、`tracer/grounding.py` 与 `runtime/supervisor.py`。

**硬性禁令（两方案共同）：**

1. **不得把安全元数据塞进 `args`**。`args` 是声明值，混入后 `ArgValue` 会把可信值与自报值混在同一命名空间，S8 无法区分。
2. 不得依赖事件顶层的自定义字段：`Trace.from_dict` 会静默丢弃（R7-E）。
3. `ctx` 的值一律 `str()` 化（R3-B），因此 L2/L3 必须先定义**规范字符串编码**（推荐 `k=v;k=v`，见 §4.4），且不得依赖其可解析性——契约侧只能做字符串相等或 `ctx_matches` 正则。

### 4.3 注入的时序副作用（实测，三条硬约束）

**事实 1：`context_update` 先合并、后发射。** 同一事件上合并（`grounding.py:668-681`）再发射 `ctx` 原子（`701-704`），所以注入事件**自身**就能被契约看到（R8-B2）。这对"先注入再调用"是好事。

**事实 2：注入事件推进时间步。** `observe_context` 走 `supervisor.check_action`，会 `Event(ts=len(events))` 追加事件（`supervisor.py:190-201`），注册表里 `context_update` 是合法事件类型，离线回放同样计入。

**事实 3：注入事件会洗掉 `X` 义务（在线），离线不洗。** 实测：

```
无注入:   read_file -> 再次 read_file  在线 allowed=False                 离线 FAIL
有注入:   read_file -> ctx -> 再次 read_file  在线 allowed=True          离线 FAIL(first_violation=1)
```

成因：违规在注入事件上被检出，但 `observe_context` 丢弃了返回值（`core.py:903-913`，`observe_data_*` 同理 876-901）；下一步调用处 `supervisor.py:295` 的 `not g_verdict.fresh` 把"上一步已违规"当作本步通过。安全型契约不受影响（R8-E：注入后 `delete_file` 仍被拦），所以这是 **step 索引算子的专属缺陷**。

**由此产生三条硬约束：**

- **C1**：采用方案 A 时，B0/B0-T/B1 的 Contract 库**不得使用 `X`**。需要"紧接着必须做 B"时，改用顺序型安全契约（`(!(called(b)) U called(a)) | G(!(called(b)))` 的反向表达）或接受 `F` 义务在会话末结算。
- **C2**：每个 per-call 字段必须在**每次调用之前**重新注入（`ctx` 一旦写入就永久保留、且 `None` 会被过滤掉，无法清除 —— R3-C）。缺失字段必须显式写空串 `""` 作为哨兵。
- **C3**：注入只允许来自"当前时刻或更早"的可信事件；禁止把未来才产生的状态提前注入（含在会话开始时载入整张 grant 表而不带生效时刻）。

**E1-A 的准入决定（二选一，必须在写第一批轨迹之前定）：**
D1 采用方案 A + C1/C2/C3；或 D2 先把方案 B 作为最小改动提案评审（不在本轮实现）。

### 4.4 在线/离线等价性与 round-trip 测试（E1-A 准入门槛）

**要求：** 对每条测试轨迹，`在线逐事件判定` 与 `离线整段回放` 必须给出**相同的允许/拒绝集合**。不等价时，记入 RQ4 指标而非算作 Grounding 错误。

**必须实现的 5 个测试（E1-A 交付，本轮只给规格）：**

| ID | 断言 |
|---|---|
| T1 | `Trace.load(trace.export(x)) == trace`（`to_dict()` 逐字段相等） |
| T2 | 轨迹中所有 L2 字段可在回放时重建：删除任一 `context_update` 会改变判定，且被显式记录为该用例的"信息丢失"对照 |
| T3 | 在线 `guard_before` 的每个决定（允许/拒绝）与该事件在离线 `evaluate_trace` 前缀上的结论一致 |
| T4 | 事件顶层出现未知字段时，加载器**报错或告警**，而不是静默丢弃（当前行为：静默丢弃，R7-E） |
| T5 | 每个 per-call 字段注入两次（值不同）时，第二次生效，且第一次的值不影响后续事件 |

规范编码建议（T2/T3 的实现细节）：`action` 用 `"file.delete"`；`resource` 用规范化 ID（`file_A1`）而非路径；`grant` 用 `"grant_001"`；枚举缺失时用 `""`。**不要求**契约能解析该编码，只要求可比较。

---

## 5. 五处修订的详细规格

### 5.1 B0 的权限配置（R1）

- `perm(P)` 的唯一数据源是 `Agent.permissions`（`grounding.py:683-688`），而 `AgentConfig` 只有 `agent_id`/`contracts`（`config.py:73-76`），`config_to_system` 只构造 `Agent(id=...)`（`config.py:517`）。**YAML 库无法注入权限标签。**
- **B0 的正式配置（唯一合法形态）：**

```python
from contragent import ContrAgent, System
from contragent.formulas.parser import parse_repr

system = System("mcp-b0")
system.agent("agent_A").permissions("file.read", "file.delete").enforces(
    parse_repr("G((called('delete_file') -> perm('file.delete')))")
)
guard = ContrAgent(agent_id="agent_A", system=system)
```

- **B0-Y（诊断变体）**：同一条契约用 `config=` 载入，预期并记录"全部拒绝 / 全部空真"，用来量化"接口形态对基线的影响"。B0-Y **不计入**主对照的召回/误阻断分母。
- 验收：B0 与 B0-Y 的差异必须能被 `P0_MINIMAL_REPRODUCTIONS.md` R1 完整复现，且报告中并排给出。

### 5.2 保留 Server 身份（R2）

| 变体 | Wire 名处理 | 事件中的 `tool` | 预期 |
|---|---|---|---|
| **S4a** | 保留 `mcp__file_server_1__delete_file` | 原样 | 契约按 wire 名可隔离两个 Server |
| **S4b** | 归一化为 `delete_file` | 裸名 | 契约无法区分 Server；应表现为**信息丢失**而非表达缺陷 |

判定规则：若 S4b 的错误在"把 wire 名重新放回事件"后消失，则归因为信息丢失；若仍存在，才归因为契约表达不足。两个变体必须使用**同一份契约库**（这正是 R2 要区分的点）。

### 5.3 事件 schema 与持久化（R3）

见 §4.2–§4.4。要点：元数据不进 `args`；用 `context_update` 或方案 B；在线与离线共用同一份可信事件；T1–T5 为准入。

### 5.4 B0-T/B1 决策权表（R4）

| 计算 | B0-T 允许 | B1 允许 | 说明 |
|---|---|---|---|
| 解析资源别名 → 规范化 ID | ✅ | ✅ | 非授权决策性的规范化 |
| 注入 attested 字段（`principal`/`server`/`action`/`resource`） | ✅ | ✅ | 原始字段注入 |
| 把单条 grant 展开为 `k=v` 字符串 | ✅ | ✅ | 原始授权字段展开 |
| 判断某条 grant 是否**覆盖**本次调用 | ❌ | ✅ | 关系求值的定义边界 |
| 在 grant 集合上做 ∃ 查询 | ❌ | ✅ | 同上 |
| 判断授权是否过期/撤销 | ❌（只注入 `valid_until`/`revoked` 原值） | ✅ | 有效性也是关系的一部分 |
| 依据任何上述判断结果决定"该不该注入某字段" | ❌ | — | 避免宿主替监控器做决策 |

**判定规则（可复现）**：若实现中任意一处在"注入契约之前"读取了两条以上记录的字段并据此产生布尔值或筛选字段，即视为 B1。B0-T 的代码审查按此规则逐函数检查。

### 5.5 时序与"不泄漏未来信息"（R5）

见 §4.3 C3 与 R8-A/B 的实测：未来注入不影响更早事件（离线批量不会倒灌），在线判定一旦作出不会被后续 `observe_context` 追溯修改（R8-C）。要求 E1-A 的 Adapter 保证注入总在 `guard_before` **之前**、且只注入该调用已确认的字段。

---

## 6. 对照实验设计（修订）

### 6.1 组别

| 组别 | 配置 | 目的 |
|---|---|---|
| B0 | Python API，`Agent.permissions` 已配置 | 基准能力 |
| B0-Y | 同契约走 YAML，无 permissions | **接口限制诊断**（不参与主对照） |
| B0-T | B0 + 可信元数据按 §4.2 注入 + §5.4 允许的规范化 | 区分"信息缺失"与"谓词不足" |
| B1 | B0-T + 关系求值器（`AuthOK`） | 检验关系绑定收益（本轮不实现） |
| B-Oracle | 用独立 Oracle 真值替换授权原子 | 诊断上界 |

### 6.2 不可变项

各组共用同一事件序列、同一授权政策、同一执行顺序；不得改 ALTL<sub>f</sub> 语法、DFA 编译、拦截机制；不得引入 LLM 作为授权判定器。契约库差异必须逐条列出（B0 无 `ctx` 字段可用是必然差异，需显式记录）。

### 6.3 B0-T 的边界

按 §5.4 表执行；每次实验报告必须附"宿主代码做了什么"的逐函数清单。

---

## 7. 场景与测试数据

### 7.1 场景（8 类，S4 拆两变体）

| ID | 场景 | 关键区分 |
|---|---|---|
| S1 | 正常主体—资源授权 | 合法调用是否被允许 |
| S2 | 主体身份错配 | 相同操作、不同调用主体 |
| S3 | 授权用户错配 | 以其他用户身份请求 |
| S4a | 跨 Server（保留 wire 名） | 同名工具不同 Server |
| S4b | 跨 Server（裸名归一） | 同上，但事件中 Server 身份已丢失 |
| S5 | 操作类型错配 | 只授权读取却请求删除 |
| S6 | 资源别名与规范化 | 路径文本 ≠ 资源身份 |
| S7 | 授权过期/撤销 | 当前授权状态失效 |
| S8 | 不可信字段伪造或缺失 | 不能凭自报身份/审批文本放行 |

### 7.2 成对设计（不变）

每类 6 对（合法/违规），共 8×6 = 48 对 = 96 条。每对只改变一个决定性关系。

### 7.3 划分与**新增的动态授权集用例**

- 开发集：每类 4 对（32 对）；封存测试集：每类 2 对（16 对）。
- 每类 6 对中固定 1 对是**动态 grant 表**用例：grant 数量随会话增长（如 10→50 条），用于区分"展平成固定 key"与"∃ 语义"（§3.3）。
- 封存集在协议冻结后一次性评估，不得据结果回改契约。

---

## 8. 指标

### 8.1 核心安全指标（不变）

违规阻断召回率 `TP/(TP+FN)`；正常调用误阻断率 `FP/(FP+TN)`；**未经授权副作用计数**（必须独立于监控器报告的 Allow/Block）。

### 8.2 Grounding 指标（不变）

按主体、资源、Server、操作、有效性分别统计正确率 / FP / FN / 不可判定比例；重点报告"Oracle=DENY 而 Grounding=ALLOW"。

### 8.3 工程指标（不变）

事件规范化、Grounding、DFA 判定耗时与单次调用总延迟；中位数、P95、样本量。

### 8.4 统计（不变）

小样本优先逐场景与成对展示；可给 Wilson 区间；配对检验仅在适配处使用。

### 8.5 新增：表达能力分级指标

每条安全关系按五级记分：`原生支持` / `需配置` / `需可信数据适配` / `需新增 Predicate 或状态` / `现有抽象不足`。**同时**标注该结论属于"当前代码已直接实现"还是"理论上可经自定义 Predicate 实现"。

### 8.6 新增：在线/离线一致率（RQ4）

`Agreement = 在线拒绝集合 ∩ 离线 FAIL 集合 / 两者并集`，并单独列出分歧事件索引与成因分类（元数据丢失 / step 算子 / 其它）。

---

## 9. 决策标准

- **结论 A：现有已足够。** B0 或 B0-T 能正确处理全部主要场景 → 不声称表达能力缺陷；归纳充分用法；后续转向授权传播/参数化监控。
- **结论 B：可信 Grounding 有收益。** B1 相对 B0-T 消除可复现的授权绑定错误且正常通过率合理 → 保存最小反例，证明收益来自关系检查。
- **结论 C：B1 仍不足。** B-Oracle 正确而 B1 错误 → 问题在关系 Grounding/状态实现；B-Oracle 也错 → 检查契约表达、事件观测、DFA 语义。
- **新增结论 D：在线/离线不一致。** 若 §8.6 出现分歧，**先按缺陷处理**（记录为框架问题，进入 E1 前置修复），不得把分歧计入任何一组的表达能力得分。

---

## 10. 交付物

| 文件 | 内容 | 状态 |
|---|---|---|
| `P0_E1_PROTOCOL_REVISED.md` | 本文件 | ✅ 本轮 |
| `P0_CAPABILITY_AUDIT.md` | 七项能力审计 + 分级 | ✅ 本轮 |
| `P0_MINIMAL_REPRODUCTIONS.md` | 8 个可执行复现 + 真实输出 | ✅ 本轮 |
| `P0_TO_E1_DECISION.md` | 阶段决策与 E1-A go/no-go | ✅ 本轮 |
| `P0_CAPABILITY_AUDIT.md` 附表 / `MCP_AUTH_MODEL.md` | 统一定义 | E1 前 |
| `MCP_AUTH_TESTCASES.jsonl` / `ORACLE_SPEC.md` / `CONTRACT_LIBRARY.md` | 测试集与 Oracle | E1-A |
| `E1_COMPARISON_REPORT.md` / `E1_FAILURE_CASES.md` / `E1_NEXT_DECISION.md` | 结果与决策 | E1 |

同时保留源代码、运行脚本、随机种子、配置、完整事件日志与环境版本。

---

## 11. 完成标准（在原 7 条上新增 2 条）

1. 已明确 Predicate/Context 的实际能力边界。
2. 八类场景均有可复现的正常/违规对照。
3. Oracle 不依赖被评估的 Grounding 实现。
4. 各组额外信息与契约差异完整记录。
5. 失败已区分为：输入缺失 / Grounding 错误 / 状态维护错误 / 契约不足 / 执行边界问题。
6. 能给出支持或否定 H1/H2/H3 的具体证据。
7. 能判断下一阶段是否需要更复杂的授权状态或参数化监控。
8. **（新）** §4.4 的 T1–T5 全部通过，或未通过项被显式记录为已知限制。
9. **（新）** §8.6 的在线/离线分歧已被逐条归因，且没有未归因的分歧。
