# P0 最小复现集

对应 `P0_CAPABILITY_AUDIT.md` 的七项审计，外加一项时序检查。每个脚本**独立可运行**，只依赖仓库自身与 `pyyaml`/`click`，不写临时文件到仓库之外，不修改任何框架代码。

**环境**

```powershell
# 仓库根目录；Python >= 3.10，需要 pyyaml + click
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install pyyaml click
$env:PYTHONIOENCODING = 'utf-8'      # 只为控制台正常显示中文，不影响被测代码
```

**运行全部**

```powershell
Get-ChildItem p0\repro\*.py | ForEach-Object { .venv\Scripts\python.exe $_.FullName }
```

| 脚本 | 对应审计项 | 证明什么 |
|---|---|---|
| `r1_perm.py` | §1 `Perm` 来源 | YAML 无法注入权限，`perm` 恒假；Python API 可以 |
| `r2_match.py` | §2 `Match` 边界 | 单字段×单 key；`==` 不归一数字；无跨事件记忆；否定形态 fail-open；两种方言互斥 |
| `r3_ctx.py` | §3 `Ctx` 承载 | 一 key 一字符串；dict 变 repr；`None` 无法清除；跨 agent 共享 |
| `r4_state.py` | §4 状态时序 | before 追加事件 / after 挂同一事件 / 被拒回滚 / assumption 扣留 |
| `r5_predicate.py` | §5 新谓词 | 解析与 DFA 不用改；未注册则静默恒假 |
| `r6_intercept.py` | §6 拦截点 | 被拒调用不执行；flag 只观察；无 MCP 适配层 |
| `r7_replay.py` | §7 离线回放 | 元数据落盘可重建；顶层字段被丢弃；丢字段导致判定翻转 |
| `r8_future_leak.py` | 时序补充 | 未来字段不倒灌；注入事件推进时间步；**注入会洗掉 `X` 义务** |

---

## R1 `perm(P)` 的权限来源

**目的**：确认 `perm` 的信息来源，以及 YAML 库路线与 Python 路线的差异。

```python
FORMULA = "G((called('delete_file') -> perm('file.delete')))"

# A. YAML 路线
guard_yaml = ContrAgent(agent_id="agent_A", config=lib)   # lib 是上面 FORMULA 的 YAML

# B. Python 路线
system = System("mcp")
system.agent("agent_A").permissions("file.delete").enforces(parse_repr(FORMULA))
guard_py = ContrAgent(agent_id="agent_A", system=system)
```

**实际输出**

```
== A. YAML 库路线（config=）==
  A guard_before(delete_file) -> allowed=False
  A Agent.permissions = {'agent_A': []}
  A 最后一个事件上的 perm 原子 = （无）

== B. Python API 路线（System + AgentBuilder.permissions）==
  B guard_before(delete_file) -> allowed=True
  B Agent.permissions = {'agent_A': ['file.delete']}
  B 最后一个事件上的 perm 原子 = ['perm(file.delete)']

== C. 反方向：G(perm(...)) 在 YAML 路线上恒假 ==
  C guard_before(read_file) -> allowed=False（若权限标签已注入应为 True）
```

**结论**：`perm` 谓词本身是"原生支持"的，但**数据源只有 `Agent.permissions`**，而 YAML 库不提供该字段 → 纯 YAML 配置下 `perm(P)` 对所有 P 恒假，且**不报错、不告警**。B0 必须用 Python API（协议 §5.1）。

---

## R2 `Match` 的比较能力与边界

**目的**：测 `Eq(ArgValue, CtxValue)` 的适用范围，以及它的四个边界。

```python
# A 正常匹配
"G((called('delete_file') -> ArgValue('delete_file','path') == CtxValue('call.resource')))"
# B 类型归一
"G((called('write_file') -> ArgValue('write_file','size') == CtxValue('call.size')))"
# C 跨事件
"G((called('write_file') -> ArgValue('read_file','path') == ArgValue('write_file','path')))"
# D 否定形态（fail-open 检查）
"G((called('delete_file') -> !(ArgValue('delete_file','path') == CtxValue('call.resource'))))"
```

**实际输出**

```
== A. Match(f,k) 的正常形态：ArgValue(T,f) == CtxValue(k) ==
  A1 ctx=/srv/file_A1, call path=/srv/file_A1 -> True
  A2 ctx=/srv/file_A1, call path=/srv/file_B1 -> False

== B. `==` 对字符串/数字不做数值归一 ==
  B1 ctx='1200'(str), arg size=1200(int) -> False
  B2 ctx='1200'(str), arg size='1200'(str) -> True

== C. 跨事件比较：两个 ArgValue 只读当前这一次调用的参数 ==
  C1 先 read_file(path=/srv/file_A1) -> True
  C2 再 write_file(same path)          -> False
     （同一条路径仍判 False：read_file 的参数在 write_file 这一步已不可见）

== D. 缺失的 context key 让 `==` 为 False：否定形态会静默放行 ==
  D1 从未 push ctx，正向形态 -> False
  D2 从未 push ctx，否定形态 -> True
     （ctx 缺失时否定形态放行；这是 §4 要显式规避的 fail-open 形状）

== E. 两种解析方言互斥：YAML 里 Eq(...) 与 -> 不能混用 ==
  infix 方言   -> parse_repr=OK  parse_formula=ParseError
  prefix 方言  -> parse_repr=ParseError  parse_formula=OK
  混用         -> parse_repr=ParseError  parse_formula=ParseError
  YAML 的 ltl: 先试 parse_repr 再退回 parse_formula（config.py:359-362），
  所以两种方言都能载入，但只有内部一致的那一种；混用会在 YAML 载入时直接报错。
```

**结论**：`Match` = 一个参数 × 一个上下文值，**没有元组/集合/跨事件语义**；`==` 不做数值归一（`ctx` 恒为字符串，因此与数值参数比对必须先把参数写成字符串，或改用有序比较）；`ctx` 缺失时否定形态 fail-open。

---

## R3 `Ctx` 的承载能力

**目的**：测键空间、值类型、能否清除、是否按 agent 隔离。

```python
g.observe_context({
    "grant.g1": "principal=agent_A;server=file_server_1;action=file.delete;resource=/srv/file_A1",
    "grant.g2": "principal=agent_B;server=file_server_2;action=file.read;resource=/srv/file_B1",
})
g2.observe_context({"grant": {"id": "g1", "principal": "agent_A"}})   # dict 值
g3.observe_context({"call.resource": "/srv/file_A1"}); g3.observe_context({"call.resource": None})
```

**实际输出**

```
== A. 一个 key 一条记录：两条 grant 必须摊平成两个 key ==
  当前 ctx 原子: ['ctx(grant.g1, principal=agent_A;server=file_server_1;action=file.delete;resource=/srv/file_A1)', 'ctx(grant.g2, principal=agent_B;server=file_server_2;action=file.read;resource=/srv/file_B1)']

== B. 值一律被 str() 化：dict 变成 Python repr ==
  ctx 原子: ["ctx(grant, {'id':\\ 'g1'\\,\\ 'principal':\\ 'agent_A'})"]
  ctx_value: {'ctx_value(grant)': "{'id': 'g1', 'principal': 'agent_A'}"}

== C. observe_context 会丢弃 None：无法“清除”一个事实 ==
  push A1 之后 push None，最终 ctx_value = {'ctx_value(call.resource)': '/srv/file_A1'}
  事件数: 1 （第二次 observe_context 因全为 None 直接 return）

== D. ctx 是每个 verifier 一份全局状态，不按 agent 隔离 ==
  agent_B 的事件上看到的 ctx 原子: ['ctx(caller, agent_A)']
  （agent_A 推入的事实，agent_B 的调用可以直接读到）
```

**结论**：`ctx` 是"扁平的字符串字典"。多主体/多 grant 只能靠命名约定摊平；**无法清除**（只能用 `""` 覆盖）；**跨 agent 共享**，多主体场景必须在 key 里编码 agent，否则会串味。

---

## R4 一次调用前后的状态更新

**目的**：确认事件何时生成、输出何时可见、被拒调用如何处理、guarantee 与 assumption 的区别。

```python
g.guard_before("read_file", {"path": "/srv/file_A1"})   # 追加事件
g.guard_after("read_file", "FILE CONTENTS")             # 同一事件挂 content
g.observe_context({"caller": "agent_A"})                # 新事件，ts 递增
gbad.guard_before("delete_file", {...})                 # 被拒 -> 回滚
```

**实际输出**

```
== A. guard_before 追加事件；guard_after 把输出挂到同一条事件上 ==
  A0 会话开始 events = 0
  A1 before 之后 events = 1, 末事件 ts=0 type=tool_call tool=read_file args={'path': '/srv/file_A1'} content=None
  A2 after  之后 events = 1, 同一事件 content='FILE CONTENTS'

== B. observe_context 自己也是一条事件，会推进 ts ==
  B  events = 2, 末事件 ts=1 type=context_update args={'caller': 'agent_A'}

== C. 被拒调用会从轨迹里回滚，不占 ts ==
  C0 events = 0
  C1 allowed=False rollback=True events=0

== D. 输出在 after 阶段才可见；guarantee 与 assumption 的处置不同 ==
  D1 before 阶段（还没有 content）allowed = True
  D2 guarantee 命中：allowed=False suppressed=False 落盘 content='TOP SECRET MATERIAL'
     （调用已经执行过；guarantee 只能在拿到输出后判违规，不能撤销执行）
  D3 assumption 破裂：allowed=False suppressed=True 落盘 content=None
     （结果被扣留，content 回滚为 None：assumption 由环境侧维持）
```

**结论**：唯一能"阻止执行"的位置是 `guard_before`；`guard_after` 只能判违规或扣留结果。`observe_*` 是独立事件，会改变时间步 —— 这与 R8 的缺陷直接相关。

---

## R5 新增自定义谓词要改哪里

**目的**：区分"改语法/改 DFA 编译器"与"改 grounding"。

```python
det = DetFormula(formula=parse_repr("G((called('delete_file') -> grant_matches('g1','r1')))"),
                 desc="unknown predicate", kind="ltl")
print(collect_content_atoms([det]))          # 注册表里没有它
```

**实际输出**

```
== A. 未知谓词照样能被解析、编译成监视器（DFA 把它当不透明命题）==
  DetFormula 构造成功: unknown predicate
  公式读回: G((called('delete_file') -> grant_matches('g1', 'r1')))

== B. 但 grounding 不会为它产出任何原子：取值恒为 False ==
  collect_content_atoms(...) = {}
  G(!(未知谓词)) -> allowed=True（空真通过）
  G(未知谓词)  -> allowed=False（恒假，每个事件都违反）
  轨迹里出现的 grant 相关原子: （无）

== C. 结论性检查：新谓词落点不在 ALTLf/DFA，而在 grounding 的注册表与派发 ==
  grant_matches 在 _CONTENT_PREDICATES 中: False
  已注册的参数化谓词: ['arg_field_has', 'arg_has', 'arg_length_exceeds', 'arg_numeric', 'arg_paths_within', 'called_with', 'count_with', 'ctx_matches', 'llm_said', 'output_has', 'prompt_contains', 'time_since']
```

**结论**：**解析器和 DFA 编译器不需要改**；但落地必须改 `grounding._CONTENT_PREDICATES` + `ground_event` 派发（约 10–15 行），否则谓词恒假且**静默**。分级：需新增 Predicate 或状态，而非"现有抽象不足"。

---

## R6 拦截发生在执行前还是执行后

**目的**：确认被拒调用是否真的不执行，以及仓库里是否有 MCP 适配层。

```python
@g.wrap
def delete_file(path: str) -> str:
    RAN.append(f"delete_file({path})")     # 只有真的执行才会进来
    return "deleted"
```

**实际输出**

```
== A. 被拒的调用根本不执行 ==
  A1 返回给调用方: The action `delete_file` was rejected by policy: no delete. Choose a different approach.
  A2 工具函数实际执行次数: 0 | 执行日志: []
  A3 合法调用: ok | 执行日志: ['read_file(/srv/file_A1)']

== B. guard_before / guard_after 是公开钩子，顺序由集成方保证 ==
  B1 ContrAgent 上的公开方法: ['guard_before', 'guard_after', 'guard_finish', 'finish_session']
  B2 wrap() 内部顺序见 core.py:334-343：before -> 工具函数 -> after

== C. mode='flag'：只记录不拦截（事后检测）==
  C1 返回值: deleted
  C2 工具是否执行: True
  C3 观察到的违规: [('delete_file', 'OBSERVED'), ('delete_file', 'OBSERVED')]
  C4 轨迹条数: 1 | 决策记录条数: 0

== D. 仓库里没有 MCP 适配层 ==
  D1 contragent 包导出的 MCP 相关名字: （无）
  D2 唯一的 MCP 支持是工具名规范化：contragent/formulas/tool_names.py:36-74
```

**结论**：`wrap` 保证"执行前"；但"在 MCP 请求发送前"必须由 Adapter 自己保证（仓库内没有 MCP 层）。另注：`flag` 模式的 `decisions` 为 0 —— 它**不把判断写进轨迹**，且同一违规会被 before+after 记两次。

---

## R7 离线回放与元数据持久化

**目的**：确认可信字段能否落盘、回放是否与在线一致、以及 schema 的丢弃行为。

```python
guard = ContrAgent(agent_id="agent_A", config=lib, trace_path=path)
guard.observe_context({"call.resource": "/srv/file_A1"})
guard.guard_before("delete_file", {"path": "/srv/file_A1"})     # 合法
guard.guard_after("delete_file", "deleted")
guard.guard_before("delete_file", {"path": "/srv/file_B1"})     # 违规，被拒
guard.finish_session()
fresh = ContrAgent(agent_id="agent_A", config=lib)
print(fresh.evaluate_trace(Trace.load(path)))
```

**实际输出**

```
== A. 在线会话：push 可信字段 -> 合法放行 -> 违规被拒 ==
  A1 合法调用 allowed=True | 违规调用 allowed=False
  A2 在线轨迹自身的判定: PASS

== B. 离线回放：同一条轨迹、同一份库 ==
  B1 replay verdict: PASS | 与在线一致: True
  B2 当时被拒的调用在新库下是否也被拒: [('delete_file', ['删除的资源必须等于可信的当前资源'])]

== C. 可信字段确实在轨迹里 ==
  C1 事件类型序列: ['context_update', 'tool_call']
  C2 context_update 携带的字段: [{'call.resource': '/srv/file_A1'}]
  C3 round-trip 一致: True

== D. 去掉 context_update 后，回放结论翻转（元数据丢失的后果）==
  D1 去掉可信字段后: FAIL | 带字段: PASS
  D2 事件数: 2 -> 1

== E. 事件顶层的未知字段会被静默丢弃 ==
  E1 写进去的字段: ['agent', 'args', 'canonical_resource_id', 'principal_id', 'server_id', 'tool', 'ts', 'type']
  E2 读回来剩下: ['agent', 'args', 'tool', 'ts', 'type']
```

**结论**：`context_update` 是当前唯一"可落盘 + 可回放"的可信通道，round-trip 完全一致；但事件顶层自定义字段会被静默丢弃，且元数据缺失会让判定翻转（PASS → FAIL）而不被标记。→ 协议 §4.2 方案 A 可用，§4.4 的 T1–T5 必须实现。

---

## R8 时序：未来信息与注入副作用

**目的**：验证"字段在调用之后出现不会倒灌"，并检查注入事件对时序算子的影响。

```python
future = Trace(events=[CALL, CTX])      # 调用在前，可信字段在后
past   = Trace(events=[CTX, CALL])      # 可信字段在前
```

**实际输出**

```
== A. 可信字段在调用之后才出现：早期事件不受影响 ==
  A1 判定: FAIL | first_violation: 0
  A2 第 0 个事件的 ctx 原子: （无）
  A3 第 1 个事件的 ctx 原子: ['ctx(call.resource, /srv/file_A1)']

== B. 可信字段在调用之前出现：正常放行 ==
  B1 判定: PASS | first_violation: None
  B2 第 0 个事件（context_update 自身）上已可见 ctx: ['ctx(call.resource, /srv/file_A1)']
  B3 第 1 个事件（调用）上 ctx: ['ctx(call.resource, /srv/file_A1)']

== C. 在线：先判定后 push，不会追溯改变已作出的决定 ==
  C1 push 之前: allowed=False | push 之后: allowed=True
  C2 事件序列: ['context_update', 'tool_call']

== D. 注入事件会“洗掉” X（下一步）义务：在线放行，离线判 FAIL ==
  D1 read_file -> True
  D2 注入 context 时被丢弃的违规记录: （无）
  D3 本该被 X 拦住的错误下一步 -> allowed=True
  D4 离线回放同一条轨迹: {'verdict': 'FAIL', 'violations': [{'contract': None, 'guarantee': 'read then close next'}], 'first_violation': 1}
  D5 对照（不注入）同样的错误下一步 -> allowed=False
     成因: supervisor.py:295 `not g_verdict.fresh` 把“上一步已违规”当作本步通过，
     而 observe_context / observe_data_* 丢弃了那一步的判定结果。

== E. 对照：安全型契约不受影响（违规发生在调用事件上，当场拦住）==
  E1 注入之后 delete_file -> False
```

**结论**：

1. 离线批量评估**不会**把未来的 ctx 倒灌到更早的事件（A），在线判定也不会被后续 push 追溯修改（C）。→ "不泄漏未来信息"在框架层面成立，剩下的是 Adapter 的注入顺序纪律。
2. **但注入事件会洗掉 `X` 义务**：违规在注入事件上被判出后，被 `observe_*` 丢弃，下一步调用因 `not fresh` 被放行；同一条轨迹离线是 FAIL。→ **在线/离线不一致**，属框架缺陷（RQ4），协议 §4.3 用 C1–C3 规避，E1 前需决定是否修。

---

## 附录：完整输出归档

全部 8 个脚本的原始输出（含未经整理的中间行）保存在 `p0/tmp/repro_outputs.txt`，可用

```powershell
.venv\Scripts\python.exe p0\repro\r1_perm.py    # 逐个运行查看
```

重新生成归档：

```powershell
Get-ChildItem p0\repro\*.py | Sort-Object Name |
  ForEach-Object { "##### $($_.Name)"; .venv\Scripts\python.exe $_.FullName } |
  Set-Content p0\tmp\repro_outputs.txt -Encoding utf8
```
