# P0 能力审计：ContrAgent 的 Predicate / Context / State 在 MCP 授权场景下的实际边界

**审计对象：** `contragent` 1.1.0（本仓库 `main`，本轮修复了文本编码问题）
**审计方式：** 静态代码路径 + 可执行最小复现（`p0/repro/`），全部输出见 `P0_MINIMAL_REPRODUCTIONS.md`
**审计范围：** 仅原协议 §7 的 7 项；不新增框架逻辑、不跑 96 条轨迹
**重要限定：** 本文区分两类结论 —— **「当前代码已直接实现」**（有谓词、有 grounding、有测试）与 **「理论上可经自定义 Predicate 实现」**（能写进公式、但 grounding 里没有它，目前恒为 False）。

---

## 0. 结论速览

| # | 审计项 | 能力分级 | 一句话结论 |
|---|---|---|---|
| 1 | `Perm` 的权限来源 | **需配置**（谓词原生，数据源只走 Python API） | 权限标签只来自 `Agent.permissions`；**YAML 库无法表达，`perm(P)` 恒为 False** |
| 2 | `Match` 的比较能力 | **原生支持**（单字段×单 key）／**现有抽象不足**（跨事件） | 只能比"当前调用的一个字段"与"一个 ctx 字符串"；`==` 不做数值归一；无跨事件参数记忆 |
| 3 | `Ctx` 的承载能力 | **需可信数据适配**／**现有抽象不足**（动态集合） | `dict[str,str]`，一个 key 一个字符串；不能清空；跨 agent 共享；无法表达 ∃ 语义 |
| 4 | Session State 的更新时序 | **原生支持** | before 追加事件（ts=事件数），after 把输出挂到**同一条**事件；被拒调用回滚；`observe_context` 是独立事件 |
| 5 | 新增 Predicate 是否要改编译器 | **需新增 Predicate 或状态** | 解析器/DFA 完全不用改；但必须在 grounding 注册并派发，否则**恒为 False 且静默** |
| 6 | 在线拦截点 | **原生支持**（钩子）／**需可信数据适配**（MCP 适配层不存在） | `wrap` 保证"执行前"；仓库内没有任何 MCP 层，只有工具名规范化 |
| 7 | 离线回放能否重建状态 | **原生支持**（`context_update` 路径）／**现有抽象不足**（schema 扩展） | 可信字段以 `context_update` 落盘可完整重建；事件顶层自定义字段会被静默丢弃 |

---

## 1. `Perm`：权限信息从哪里来

### 1.1 结论

- **当前代码已直接实现**：`perm(P)` 谓词存在、有 grounding、有测试（`tests/test_eval_runner.py` 等使用 `permissions`）。
- **但数据源只有一个**：`Agent.permissions`（一个字符串列表）。**没有**任何权限存储、授权记录或动态查询。
- **YAML 库无法注入权限**：`AgentConfig` 不含 permissions，`config_to_system` 只构造 `Agent(id=...)`。因此纯 YAML 模式下 `perm(P)` 对所有 P 恒为 False。

### 1.2 代码路径与调用链

| 位置 | 作用 |
|---|---|
| `contragent/models/agent.py:24` | `permissions: list[str] = field(default_factory=list)` —— 唯一数据源 |
| `contragent/config.py:73-76` | `AgentConfig(agent_id, contracts)` —— **没有 permissions 字段** |
| `contragent/config.py:516-528`（尤其是 `517`） | `config_to_system` 构造 `Agent(id=agent_id)`，permissions 为空 |
| `contragent/models/system.py:41-43` | `AgentBuilder.permissions(*perms)` —— 唯一公开注入接口 |
| `contragent/core.py:666, 937, 1023` | `verifier.set_agents({c.agent.id: c.agent ...})` |
| `contragent/runtime/verifier.py:371-373` / `444` | `set_agents` / `sync_from_contracts` |
| `contragent/tracer/grounding.py:683-688` | `for p in agent_obj.permissions: v[pred_key("perm", p)] = True` |
| `contragent/formulas/nl_gen.py:209-210` | 读回为 "agent has permission `P`" |

调用链：

```
ContrAgent(config=YAML)                    core.py:134-207
  → load_config → config_to_system         config.py:278 / 498
      → Agent(id=...)                      config.py:517          ← permissions 为空
  → Supervisor.check_action                supervisor.py:170
      → _check_contracts                   supervisor.py:250
          → verifier.set_agents            core.py:666 / supervisor.py:257
          → sync_from_contracts            verifier.py:444
              → ground_event(agents=...)   verifier.py:438
                  → perm 原子              grounding.py:683-688
```

### 1.3 预期 vs 实际（复现 R1）

| 场景 | 预期（docs/predicates.md："caller holds permission P"） | 实际 |
|---|---|---|
| YAML 库 + `G(called('delete_file') -> perm('file.delete'))` | 库未声明权限 → 拒绝 | **拒绝**（`allowed=False`），且轨迹上**没有** `perm(...)` 原子 |
| Python `System().agent().permissions("file.delete")` + 同契约 | 放行 | **放行**（`allowed=True`），发出 `perm(file.delete)` |
| YAML 库 + `G(perm('file.delete'))` | 无权限 → 拒绝 | 拒绝（恒假，与"无权限"不可区分） |

### 1.4 对 E1 的含义

B0 若用 YAML 库，其"权限检查"永远失败，任何基于 `perm` 的契约都会表现为"全部拒绝"，这会被误读成"契约过严"而不是"接口缺字段"。**B0 必须走 Python API 配置**（协议 v2 §5.1），YAML 行为单列为 B0-Y 诊断。

---

## 2. `Match`：能比较什么

### 2.1 结论

- **当前代码已直接实现**：`Eq(ArgValue(T,f), CtxValue(k))`，即 `arg == ctx`。
- 三种边界：
  1. **单字段 × 单 key**：一个字段对一个上下文值，没有元组/集合比较。多维关系必须拆成多个 `==` 并用 `&` 合取。
  2. **无类型归一**：`_safe_compare` 在 `op == "eq"` 时**跳过**数值强转（`evaluator.py:173`），所以 `ctx="1200"` 与 `arg=1200`（int）不相等。
  3. **无跨事件记忆**：`ArgValue(tool, field)` 只读**当前事件**的 `args`；写成 `ArgValue('read_file',...) == ArgValue('write_file',...)` 永远为 False（前者在当前事件上不存在）。
  4. **缺失 ctx 时 `==` 为 False** → 否定形态 `G(call -> !(arg == ctx))` 在字段缺失时**静默放行**。

### 2.2 代码路径

| 位置 | 作用 |
|---|---|
| `contragent/formulas/formula.py:503-538` | `ArgValue(tool, field)` / `CtxValue(key)` Term |
| `contragent/formulas/evaluator.py:153-155` | Term 多态求值（可返回 `None`） |
| `contragent/formulas/evaluator.py:159-180` | `_safe_compare`：`None` → False；**eq 不做数值归一**（`173`） |
| `contragent/formulas/parser.py:372-388` | 中缀 `==`（`parse_repr` 方言） |
| `contragent/formulas/parser.py:151-152` | 前缀 `Eq(...)`（`parse_formula` 方言） |
| `contragent/config.py:345-362` | YAML `ltl:` 先 `parse_repr`、失败再 `parse_formula` |
| `contragent/core.py:567-570` | `Eq` 的操作数进入 `_arg_readers`，用于缺参拒绝（`core.py:584-624`） |

### 2.3 预期 vs 实际（复现 R2）

| 用例 | 预期 | 实际 |
|---|---|---|
| A1 ctx=`/srv/file_A1`，调用同路径 | 放行 | `True` |
| A2 ctx=`/srv/file_A1`，调用 `/srv/file_B1` | 拒绝 | `False` |
| B1 ctx=`"1200"`，arg `1200`(int) | 视作相等 | **`False`**（不做数值归一） |
| B2 ctx=`"1200"`，arg `"1200"`(str) | 相等 | `True` |
| C1 先 `read_file(path=X)` | 放行 | `True` |
| C2 再 `write_file(path=X)`，契约要求两者相等 | 相等 | **`False`**（跨事件不可见） |
| D1 ctx 缺失，正向形态 | 拒绝 | `False`（拒绝，符合 fail-closed） |
| D2 ctx 缺失，**否定**形态 | 拒绝 | **`True`（放行）** |
| E 前缀 `Eq(...)` 与中缀 `->` 混写 | 应报错 | `ParseError`（两种方言互斥） |

### 2.4 对 E1 的含义

授权判断是**多维合取**（principal ∧ server ∧ tool ∧ action ∧ resource ∧ validity）。用现有谓词表达，每条 grant 要写成 5~6 个 `==` 的合取；"存在某条 grant 满足"则无法表达（见 §3）。协议 §5.4 因此禁止 B0-T 做"覆盖判断"，只允许注入原始字段。

---

## 3. `Ctx`：能承载什么

### 3.1 结论

- **当前代码已直接实现**：`ctx(k, v)`、`ctx_value(k)`、`ctx_matches(k, regex)`，由 `observe_context` 注入，形成持久上下文。
- **承载能力上限**：
  - 一个 key 只能有**一个字符串值**（`dict[str, str]`），多主体/多 grant 必须摊平成多个 key；
  - 值被 `str()` 化，传 dict 会变成 Python repr（不可靠解析）；
  - **无法清除**：`observe_context` 过滤 `None`，全为 `None` 时直接 return；
  - **不按 agent 隔离**：`current_ctx` 挂在每个 verifier 上，是全局状态；
  - **没有集合/元组语义**：`ctx_matches` 只是正则，不能做"属于集合"或"存在一条"。

### 3.2 代码路径

| 位置 | 作用 |
|---|---|
| `contragent/tracer/grounding.py:121` | `current_ctx: dict[str, str]` |
| `grounding.py:668-681` | `context_update` 合并（先合并后发射；值 `str()` 化） |
| `grounding.py:701-704` | 每个事件发射 `ctx(k,v)` 与 `ctx_value(k)` |
| `grounding.py:708-717` | `ctx_matches(k, pattern)`：对当前值做正则 |
| `contragent/core.py:903-913` | `observe_context`：过滤 `None`，**丢弃** `check_action` 返回值 |
| `contragent/core.py:876-901` | `observe_data_*` / `observe_delegation`：同样丢弃返回值 |

### 3.3 预期 vs 实际（复现 R3）

| 用例 | 预期 | 实际 |
|---|---|---|
| A 两条 grant 摊成 `grant.g1`/`grant.g2` | 两条并存 | 两条 `ctx(...)` 原子并存，各占一个 key |
| B 注入 dict | 结构化保存 | `ctx_value(grant) == "{'id': 'g1', 'principal': 'agent_A'}"`（repr 字符串） |
| C 先注入 A1，再注入 `None` | 清空 | 仍是 `/srv/file_A1`；第二次调用**未产生事件** |
| D agent_A 注入事实，agent_B 的事件 | 应互不可见 | `agent_B` 的事件上看到 `ctx(caller, agent_A)` |

### 3.4 对 E1 的含义

这是"动态 grant 集合"的硬边界：`AuthOK = ∃ g. ValidGrant` 需要**运行时可变的集合**，而 `ctx` 的键空间是**契约编写时固定**的。因此：

- 有界授权集合（例如每个场景固定 4 条 grant）→ 可以展平成 4 组 key，用 `|` 连接，属"需可信数据适配"；
- 动态/无界集合 → **现有抽象不足以直接表达**，需要新的 Predicate/状态（例如接受 `ForEach`-style 或新的 `grant_matches` 谓词）。

这条必须在 E1-B 用协议 §7.3 的"动态 grant 表"用例实测，不能先验断言。

---

## 4. Session State 的更新时序

### 4.1 结论

- **当前代码已直接实现**且行为明确：
  - `guard_before` **先追加事件**（`ts = len(events)`）再评估；被拒调用**回滚**该事件，不占 ts、不进轨迹。
  - `guard_after` 把输出挂到**同一条**事件的 `content` 上（不新增事件），随后 `recheck` 重新评估整条轨迹。
  - 所有 `observe_*` 都是**独立事件**，`ts` 递增，且同样会被契约评估。
- 隐患：违规在非工具事件上被判出时，结果只被 `observe_llm_call` 返回，其余 `observe_*` 丢弃；下一步调用处 `not fresh` 会把它当"已报告过"而放行（见 §8.1）。

### 4.2 代码路径与调用链

| 位置 | 作用 |
|---|---|
| `contragent/core.py:352-375` | `guard_before` 公开入口（统计、decision 记录） |
| `core.py:452-494` | `_guard_before`：缺参门 → `supervisor.check_action` |
| `contragent/runtime/supervisor.py:170-211` | `check_action`：`Event(ts=len(trace.events))`（190-201）→ `_evaluate` |
| `supervisor.py:250-308` | `_check_contracts`：set_agents → sync → 逐契约 `check_contract` |
| `supervisor.py:293-300` | `if g_verdict.holds or not g_verdict.fresh:` —— "上一步已违规"视为本步通过 |
| `core.py:799-810` | `_finish_check`：被 block/redirect 且非 flag → `rollback_last_event` |
| `supervisor.py:147` | `rollback_last_event` |
| `core.py:626-649` | `_guard_after`：attach → `recheck` → assumption 破裂时回滚 content |
| `core.py:818-833` | `observe_tool_output`：写回**同一条**事件的 content |
| `core.py:903-913` | `observe_context`：新增 `context_update` 事件 |

### 4.3 预期 vs 实际（复现 R4）

| 用例 | 预期 | 实际 |
|---|---|---|
| A before 之后 | 事件 +1，带 args | `events=1, ts=0, args={'path': ...}, content=None` |
| A after 之后 | 仍是同一事件 | `events=1`，`content='FILE CONTENTS'` |
| B observe_context | 新增事件 | `events=2, ts=1, type=context_update` |
| C 被拒调用 | 不进轨迹 | `allowed=False, rollback=True, events=0` |
| D2 output 阶段命中 guarantee | 判违规，但无法撤销执行 | `allowed=False, suppressed=False`，content 留在轨迹里 |
| D3 assumption 破裂 | 扣留结果 | `allowed=False, suppressed=True`，content 回滚为 `None` |

### 4.4 对 E1 的含义

- 授权判断必须放在 `guard_before`：只有这里能阻止执行，`guard_after` 只能事后判违规或扣留结果。
- `context_update` 会占用一个时间步，这直接引出 §8.1 的 `X` 缺陷与协议 §4.3 的注入约束。

---

## 5. 新增自定义 Predicate 是否需要改编译器

### 5.1 结论

- **解析器与 DFA 编译器完全不用改**：任意 `name(arg1, arg2)` 都被解析成 `Atom(name, *args)`，DFA 把原子当作**不透明命题**。
- **但必须在 grounding 侧注册并派发**：不在 `_CONTENT_PREDICATES` 里的参数化谓词不会被收集，也不会被发射 → **恒为 False，且没有任何告警**。
- 因此分级是 **「需新增 Predicate 或状态」**，不是"现有抽象不足"，也不是"已实现"。

### 5.2 代码路径

| 位置 | 作用 |
|---|---|
| `contragent/formulas/parser.py:178-197` | 通用 `Atom(predicate, *args)`，无白名单 |
| `contragent/formulas/det.py` | `DetFormula` 包装；DFA 对原子不透明 |
| `contragent/tracer/grounding.py:244-270` | `_CONTENT_PREDICATES` 注册表（12 个参数化谓词） |
| `grounding.py:273+` | `collect_content_atoms`：只收集注册表中出现的 `(args)` 元组 |
| `grounding.py:326-819` | `ground_event` 的逐谓词派发分支 |
| `contragent/core.py:497-507` | `_ARG_PREDICATES`：决定"缺参拒绝"是否生效 |

### 5.3 预期 vs 实际（复现 R5）

| 用例 | 预期 | 实际 |
|---|---|---|
| 解析并编译 `grant_matches('g1','r1')` | 能构造监视器 | 成功；`DetFormula` 正常 |
| `collect_content_atoms` 是否含它 | 若已实现则应含 | `{}`（未注册） |
| `G(!(grant_matches(...)))` | 若已实现则依赖真值 | **`allowed=True`（空真通过）** |
| `G(grant_matches(...))` | 若已实现则依赖真值 | **`allowed=False`（恒假）** |
| 轨迹里的原子 | 应有 `grant_matches(...)` | 无 |

### 5.4 实现成本估计（仅为评估，本轮不实施）

- `_CONTENT_PREDICATES` 加一行；
- `ground_event` 加一个分支（按参数查可信状态、比较、写 `pred_key`），约 10–15 行；
- 若读参数，再把谓词名加入 `core._ARG_PREDICATES`；
- **不需要**改 ALTL<sub>f</sub>/DFA/契约文件格式。

结论：新增"关系谓词"在工程上是**局部改动**；真正的问题是**状态从哪来、谁是可信源**，而不是逻辑层。

---

## 6. 在线拦截点：请求发送前还是后

### 6.1 结论

- **当前代码已直接实现**"执行前"语义：`wrap()` 的调用顺序是 `guard_before → 工具函数 → guard_after`，被拒的调用不会执行。
- **仓库内没有任何 MCP 适配层**。唯一的 MCP 相关代码是工具名规范化 `mcp__server__tool`。因此"发送前拦截"是**集成约定**，不是框架保证。
- `mode="flag"` 是事后观察：不拦截、不写 decisions（详见 §8.2）。

### 6.2 代码路径

| 位置 | 作用 |
|---|---|
| `contragent/core.py:325-343` | `guarded()`：`bind_partial` → `guard_before` → `stop_original` 则返回 → 执行 → `guard_after` |
| `core.py:352-375` / `377-397` | 两个公开钩子 |
| `core.py:799-810` | 拦截即回滚事件 |
| `contragent/formulas/tool_names.py:36-74` | `MCP_TOOL_RE`、`canonical_tool`、`tool_aliases` |
| `tests/test_namespaced_tool_names.py` | 名字规范化的既有测试 |

### 6.3 预期 vs 实际（复现 R6）

| 用例 | 预期 | 实际 |
|---|---|---|
| A 被拒调用 | 工具不执行 | 返回拒文；执行日志 `[]`，计数 0 |
| A 合法调用 | 执行 | `ok`，日志 `['read_file(...)']` |
| B 公开钩子 | 可被外部循环调用 | `guard_before/guard_after/guard_finish/finish_session` 均存在 |
| C `mode="flag"` | 记录但不拦 | 工具执行；`violations` 有两条 `OBSERVED`；`decisions` 0 条 |
| D MCP 适配层 | 应存在或明确缺失 | `dir(contragent)` 无任何 mcp 名字；仅名字规范化 |

### 6.4 对 E1 的含义

E1-A 必须自己实现 Adapter，并显式保证 `observe_context(...)` → `guard_before(tool, args)` → 发送 MCP 请求的顺序。这个顺序是实验结论正确性的前提，必须写进 Adapter 代码并用 T3/T5 测试固定。

---

## 7. 离线回放能否重建授权事件发生时的状态

### 7.1 结论

- **当前代码已直接实现**（对 `context_update` 路径）：轨迹里包含 `context_update` 事件时，离线回放能完整重建 `ctx` 状态，结论与在线一致（R7-B）。
- **但 schema 有两个缺口**：
  1. 事件顶层的自定义字段（`principal_id`/`server_id`/`canonical_resource_id`）会被 `Trace.from_dict` **静默丢弃**，不报错、不告警；
  2. 缺失元数据时，回放结论会**翻转**（PASS → FAIL），且不会被标记为"信息丢失"。

### 7.2 代码路径

| 位置 | 作用 |
|---|---|
| `contragent/models/trace.py:34-69` | `Event` 的 9 个字段 |
| `trace.py:182-207` | `from_dict`：只读已知键，其余忽略 |
| `trace.py:174-180` / `209-220` | `export` / `load`（UTF-8，本轮已修） |
| `contragent/core.py:436-450` | `save_trace`：写 `metadata`（含 `library_fingerprint`、`decisions`、`pending_obligations`） |
| `core.py:1011-1047` | `evaluate_trace`：`TraceVerifier` + `sync_from_contracts` 后逐契约判定 |
| `core.py:1059+` | `audit_trace`：在线记录 vs 离线重放分开报告 |
| `grounding.py:668-681` | 回放时重建 `current_ctx` |

### 7.3 预期 vs 实际（复现 R7）

| 用例 | 预期 | 实际 |
|---|---|---|
| A 在线：注入可信字段 → 合法放行、违规拒绝 | 允许/拒绝正确 | `True` / `False` |
| B 离线回放同轨迹 | 与在线一致 | `PASS`，`与在线一致: True` |
| B2 当时被拒调用在新库下是否也被拒 | 应可回答 | `[('delete_file', ['删除的资源必须等于可信的当前资源'])]` |
| C 可信字段是否落盘 | 是 | 事件序列 `['context_update','tool_call']`，字段完整 |
| C3 round-trip | 完全一致 | `True` |
| D 删掉 `context_update` | 结论应变化 | `PASS -> FAIL` |
| E 顶层自定义字段 | 应保留或报错 | 8 个字段进，**5 个字段出**（`principal_id`/`server_id`/`canonical_resource_id` 丢失） |

### 7.4 对 E1 的含义

`context_update` 是当前唯一"能落盘 + 能回放"的可信元数据通道，方案 A 因此可用；但必须在 Adapter 里强制"每次调用前注入全部 per-call 字段"，并实现 T1–T5（协议 §4.4）。若要更干净的 schema，只能走方案 B（需改代码，本轮不实施）。

---

## 8. 审计中发现的额外问题（不在原协议 7 项内，但影响 E1）

### 8.1 `X` 义务可被 `observe_*` 事件"洗掉"（在线放行、离线 FAIL）

- **现象**（R8-D）：`read_file` → 注入 `context` → 本应被 `X(called('close_file'))` 拦住的第二次 `read_file` **被放行**；同一条轨迹离线回放 `FAIL`，`first_violation=1`。不注入时同样的调用**被拦住**。
- **成因**：违规在注入事件上被判出，但 `observe_context` / `observe_data_*` / `observe_delegation` **丢弃**判定结果（`core.py:876-913`）；下一步调用处 `supervisor.py:295` 的 `not g_verdict.fresh` 把"上一步已违规"当作本步通过。
- **范围**：安全型契约不受影响（R8-E）；只有 step 索引算子（`X`）受影响。`llm_call` 会记录违规但仍不拦后续调用。
- **处置**：协议 v2 §4.3 给出硬约束 C1–C3；在 E1 前必须决定是否修（属"在线/离线一致性"缺陷，建议单列为 RQ4 的已知项）。

### 8.2 `mode="flag"` 不把决定写进轨迹

- `flag` 模式不拦截，`result.stop_original` 为 False → `guard_before` 不追加 decision 记录（`core.py:356-372`），`save_trace` 的 `metadata.decisions` 因此为空；同一违规还会因 before+after 两次评估在 `violations` 里出现两次。
- **影响**：`docs/authoring.md` §8 建议"先用 flag 模式跑真实会话，看它会拒什么"，但轨迹里留不下这份证据；只能在同一进程里读 `guard.violations`。
- **对协议的影响**：B0-T/B1 的"影子运行"如果要留下可审计记录，必须直接读内存或另存日志，不能依赖 trace metadata。

### 8.3 两种解析方言互斥

- 中缀（`->`、`==`）只被 `parse_repr` 接受；前缀（`Implies(...)`、`Eq(...)`）只被 `parse_formula` 接受。YAML 的 `ltl:` 先试前者再退回后者（`config.py:359-362`），所以两种都能载入，但**混用会直接报错**，且 `docs/predicates.md` 用前缀拼写描述 `Match`，与仓库里所有 YAML 示例（中缀）风格不同。
- **对协议的影响**：多人写契约时必须在 `CONTRACT_LIBRARY.md` 里固定一种方言，否则会出现"能写但载不进去"的假失败。

### 8.4 `ctx` 的注入结果被丢弃（同 8.1 的另一面）

`observe_context` 返回 `None`，调用方无法知道这次注入是否触发了违规。若 E1 需要"注入失败即中止"，必须在 Adapter 里另做检查（或把该缺陷修掉）。

---

## 9. 表达能力 × 关系维度矩阵

针对协议 §3.3 的 `ValidGrant` 六个条件，按"当前代码"评估（非"理论上"）：

| 关系 | 现有谓词能否表达 | 当前代码是否已实现 | 分级 |
|---|---|---|---|
| 授权来源可信 | `ctx` + `perm` 的静态标签 | 部分（无来源概念） | 需可信数据适配 |
| principal 匹配 | `ArgValue == CtxValue` | 是 | 原生支持（配置后） |
| server + tool 匹配 | wire 名 `called('mcp__s__t')` | 是 | 原生支持（需保留 wire 名） |
| action ∈ 范围 | 多字段 `==` + `&` | 是 | 需配置 |
| resource ∈ 集合 | 只能逐值 `==`；无集合语义 | 否（集合需展平） | 需可信数据适配 / 有界时可行 |
| valid_from/until/revoked | 只有字符串比较；无"当前时间"谓词；`Var('time_since')` 是事件间时长 | 否 | 需新增 Predicate 或状态 |
| `∃ g. ValidGrant` | 静态契约 + 固定 key 空间 | 否 | **现有抽象不足**（动态集合） |
