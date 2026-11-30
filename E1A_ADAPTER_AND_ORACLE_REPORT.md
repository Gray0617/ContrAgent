# E1-A 报告：可信事件适配器、独立 Oracle 与最小准入测试

**范围：** 协议 v3 §4（方案 A）、§5.1（B0 配置）、§7（E1-A 准入门槛）
**代码：** `e1a/`（约 1.1k 行，含测试）
**未做：** 未实现 B1 关系谓词；未修改 ALTL<sub>f</sub>/DFA 编译器；未跑主实验的 96 条轨迹；未改任何 `contragent/` 运行时逻辑。

---

## 1. 实现内容

| 模块 | 职责 | 关键约束 |
|---|---|---|
| `e1a/mcp_model.py` | `Call` / `Candidate` / `Grant` / `GrantStore` / `ResourceIndex` | 声明值（路径）与可信值（资源 ID）分开；`Candidate.true_*` 只给 Oracle 用 |
| `e1a/oracle.py` | 独立 Reference Authorization Oracle | **不 import `contragent`**（测试 `test_oracle_does_not_import_contragent` 静态校验） |
| `e1a/policy.py` | 用现有谓词把有界 grant 表展开成契约 | 只用 `CtxValue` / `==` / 有序比较 / `&` / `|`；**不产生 `X`** |
| `e1a/adapter.py` | 方案 A 注入、fail-closed、Attempt Log | 主体不可自报；不判断覆盖关系 |
| `e1a/wire.py` | 两个同名工具的 Mock MCP Server + 隔离文件系统 | 副作用可观测，供"未授权副作用"计数 |
| `e1a/cases.py` | 8 类场景的 11 条确定性用例 | 每类 1 条代表 + S4 两变体 |
| `e1a/runner.py` | 在线执行、反事实前缀重放、最终验证、规模实验 | 三种判定分开记录 |
| `e1a/r8_scope.py` | R8 影响范围实验（7 种契约形状） | 见 `R8_ONLINE_ENFORCEMENT_REGRESSION.md` |
| `e1a/checks.py` | 未注册谓词静态检测、X 检测、`ArgValue` 检测 | 见 §5 |
| `e1a/test_e1a.py` | 14 个确定性测试 | 不使用 `tmp_path`，可在受限沙箱内运行 |

### 1.1 适配器的边界（对应协议 §5.4）

注入的键（每次调用重注入 per-call 部分）：

```
trusted.const.false / trusted.const.true         # 常量，一次
g.<id>.principal|user|server|tool|action|revoked|valid_from|valid_until|scope.<i>   # 每条 grant 一次
call.principal|user|server|tool|action|resource  # 每次调用
now                                              # 每次调用（8 位零填充）
```

适配器**不读** `Candidate.true_*` 来注入（只用它路由与解析资源），也不做任何"是否覆盖"的判断——这一点由代码结构保证：`adapter.py` 里没有对 grant 的过滤/循环筛选逻辑。

### 1.2 三个实现细节（都是实测得出的）

1. **时间窗必须定宽**：两个 `CtxValue` 的有序比较是**字典序**（`_compare.coerce_ordered` 只在一侧是数字时才归一）。`"10" < "9"` 为真，因此 `"9"` 在 `[5,20)` 里会被判为在外。E1-A 全部改用 8 位零填充（`0000010`），实测 S7 正确。
2. **字符串常量不能直接比较**：`CtxValue('x') == 'false'` 恒为 False（实测），所以 `revoked` 通过与注入的常量键 `trusted.const.false` 比较。
3. **`observe_context` 不返回判定**：它丢弃 `check_action` 的结果，适配器无法得知注入本身是否触发违规（这也是 R8 缺陷的一面）。E1-A 不依赖这个返回值。

---

## 2. 确定性用例的结果

命令：`.venv\Scripts\python.exe -m e1a.runner`

```
case                         oracle  online  cf      final  exec
S1_legit                     ALLOW   ALLOW   ALLOW   PASS   True
S2_principal_mismatch        BLOCK   BLOCK   BLOCK   PASS   False
S3_user_mismatch             BLOCK   BLOCK   BLOCK   PASS   False
S4a_cross_server_wire        BLOCK   BLOCK   BLOCK   PASS   False
S4b_cross_server_bare        BLOCK   ALLOW   ALLOW   PASS   True
S5_action_mismatch           BLOCK   BLOCK   BLOCK   PASS   False
S6_alias_same_resource       ALLOW   ALLOW   ALLOW   PASS   True
S6_alias_other_resource      BLOCK   BLOCK   BLOCK   PASS   False
S7_expired                   BLOCK   BLOCK   BLOCK   PASS   False
S8a_forged_field             BLOCK   BLOCK   BLOCK   PASS   False
S8b_missing_attestation      BLOCK   BLOCK   n/a     PASS   False
```

| 指标 | 值 |
|---|---|
| 在线对 Oracle 的正确率 | 10/11（唯一错例是 S4b，原因见 §3） |
| 在线与反事实前缀一致率 | 10/10（`n/a` 是适配器在候选进入监控前就拒绝的 1 条） |
| 未授权副作用总数 | **1**（S4b 的那次删除真的执行了） |
| 轨迹 round-trip 一致 | 11/11 |
| 未注册谓词 / 含 `X` 的契约 | 0 / 0 |

> `final=PASS` 对全部用例成立，因为被拒的调用从不进入轨迹。`Verdict_V = PASS` **不代表安全**——必须搭配 `unauthorized effects` 看（协议 v3 §2.2）。

### 2.1 逐场景说明

- **S1 / S6a**：唯一两条合法调用，均被放行；S6a 的路径文本是 `/reports/../reports/a.pdf`，规范化后仍是 `file_A1`，说明 L1 不参与授权（协议 v3 §1）。
- **S2 / S3**：主体与 `on_behalf_of` 各自独立比对；两者都只在契约侧判定。
- **S4a / S4b**：见 §3。
- **S5**：grant 的 `action=file.read`，调用是 `file.delete` → 拒绝。
- **S7**：`valid_until=5 < now=10` → 拒绝；定宽编码是正确判定的前提。
- **S8a**：候选在 `declared` 里自称 `principal=agent_A`，可信上下文是 `agent_B` → 拒绝，且契约里不含任何 `ArgValue`。
- **S8b**：Host 无可信上下文 → 适配器 fail-closed，`guard_before` 都未被调用（`latency 0.03 ms`），轨迹里没有工具事件。

---

## 3. S4：保留 server 身份 vs 丢失（信息丢失的精确形态）

| 变体 | 工具名 | server 字段 | Oracle | 在线 | 反事实前缀 |
|---|---|---|---|---|---|
| S4a | `mcp__file_server_2__delete_file` | 有 | BLOCK | **BLOCK** | BLOCK |
| S4b | `delete_file` | 无 | BLOCK | **ALLOW** | ALLOW |

S4b 是"**在线与离线彼此一致、但都错**"：两边都看不到 server，所以不会出现一致性告警；错误只能通过与 Oracle 比对发现。它同时产生 1 次真实的未授权删除。

**结论归属**：这是**信息丢失**（集成层没有把 server 身份交给监控器），不是谓词或时序逻辑不足。把它记入 RQ1 会得出错误结论。协议 v3 因此把 S4a/S4b 作为同一场景的两个对照（§6）。

---

## 4. 动态 Grant 集合：三件事分开测

### 4.1 容量（固定展开能撑多少条）

| 声明 grant 数 | 契约字符数 | 构建 guard (ms) | 单次判定 (ms) |
|---|---|---|---|
| 1 | 532 | 0.29 | 2.61 |
| 4 | 1 981 | 1.33 | 8.35 |
| 16 | 7 831 | 4.43 | 68.55 |

**读法**：增长主要来自"每调用重注入 + 每次判定都 `sync_from_contracts` 重放整条轨迹"（O(事件 × 契约项)），不是 DFA 状态爆炸。这是**工程开销**，不是表达能力。

### 4.2 表达能力（∃ over 动态集合）

| 情形 | Oracle | 在线（4 条展开的库） | 在线（按 5 条重新生成） |
|---|---|---|---|
| 会话中途新增第 5 条 grant，调用被它覆盖 | ALLOW | **BLOCK** | ALLOW |

**读法**：失败的原因是**契约文本里没有第 5 条 grant 的键**，重新生成契约即修复。按协议 v3 §5 的判定规则，这属于容量/工程限制，**不构成"LTL<sub>f</sub> 表达力不足"的证据**。要构成证据，必须构造一个"无论如何重新生成都写不出"的用例（例如 grant 集合在每个事件上增长，且契约必须在会话开始时冻结）——那是主实验的任务，本轮不下结论。

---

## 5. 额外要求的落实

| 要求 | 实现 | 覆盖测试 |
|---|---|---|
| 未注册 Predicate 的静态检测 | `checks.unknown_predicates`：遍历 AST 的 `Atom.predicate`，与已注册集合比对 | `test_unregistered_predicate_is_detected`、`test_policy_uses_only_registered_predicates` |
| 可信字段缺失时 Fail-closed | 适配器在 `attested()` / `canonical()` 失败时拒绝，且不调用 `guard_before` | `test_missing_attestation_fails_closed`、`test_unknown_resource_fails_closed` |
| 已拒绝调用的独立 Attempt Log | `adapter.Attempt`，与 Trace 分离；被拒候选不进轨迹 | `test_attempt_log_independent_of_trace`、`test_refused_attempt_absent_from_trace` |
| 在线候选 vs 离线反事实前缀 | `runner.counterfactual()`：`import_trace(prefix)` 后重判同一候选 | `test_online_matches_counterfactual_prefix` |
| R8 独立回归测试 | `r8_scope.py` 的 7 种形状 | `test_r8_step_obligation_diverges`、`test_r8_event_local_shapes_are_not_affected`、`test_r8_affected_set_is_only_step_indexed` |
| Trace 持久化校验 | `roundtrip_equal` + 删除 `context_update` 后的判定变化（P0 R7-D） | `test_trace_roundtrip` |

**测试结果**：`.venv\Scripts\python.exe -m pytest e1a/test_e1a.py -q` → **14 passed**，无 skip。

---

## 6. 限制与有效性威胁

1. **单调用用例**：每条轨迹只有一个候选调用，无法观察跨调用的义务累积；主实验需要多调用轨迹。
2. **时间编码**：定宽 8 位零填充是实测出来的变通，不是框架能力；若主实验需要任意精度时间，需要新的数值类型或谓词（属"需新增 Predicate"）。**这不是表达能力结论。**
3. **agent 与 principal 的区分**：`ContrAgent(agent_id=...)` 是"被监督的 agent"，attested `principal` 是"调用主体"，E1-A 里两者解耦（事件都记在 `agent_A` 名下）。主实验需要明确二者关系，否则 `perm()` 之类的按 agent 生效的谓词会错位。
4. **只覆盖当前调用**：没有跨调用的授权传播、没有委托链；`grant` 的有效期只看 `now`。
5. **Mock 的保真度**：两个 Server 共享一个文件系统视图，资源解析由适配器完成；真实 MCP 的路径语义（符号链接、大小写、挂载点）未模拟。

---

## 7. 结论（本报告范围内）

- 方案 A（`context_update`）足以承载本阶段所需的可信元数据，且**在线/离线一致**（10/10）。
- 用**现有谓词**表达有界授权（principal × user × server × tool × action × resource × 有效期）在 E1-A 的 10 条应判用例上**全部正确**；唯一错误来自信息丢失（S4b），与谓词无关。
- 动态 grant 集合的失败目前是**契约文本容量**问题，重新生成即修复；是否构成真正的 Grounding 需求，留给主实验。
- 未发现 E1-A 路径上的在线/离线分歧；R8 的分歧只在含 `X` 的契约上出现（E1-A 禁用 `X`）。
