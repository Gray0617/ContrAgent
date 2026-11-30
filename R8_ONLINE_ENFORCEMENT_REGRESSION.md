# R8 回归问题：在线违规漏拦（独立于 MCP）

**状态：** 已确认、已定范围、**未修复**
**复现：** `e1a/r8_scope.py`（9 种契约形状）；回归测试 `e1a/test_e1a.py::test_r8_*`
**性质：** 在线监督的执行一致性问题 —— 不是 LTL<sub>f</sub> 的表达能力问题，也与 MCP、Grounding 无关。

---

## 1. 现象

在某类契约下，一条经 `observe_*` 注入的事件会**吞掉**一次本应发生的拦截：

```
read_file <a>            -> ALLOW
observe_context({"noise": "1"})   # 任意一次注入
read_file <again>        -> ALLOW   ← 本应被 G(a -> X(b)) 拦住
```

同一条轨迹离线回放判 **FAIL**（`first_violation` 指向注入事件）。也就是说：

| | 在线 | 离线 |
|---|---|---|
| 同一条轨迹 | 放行 | FAIL |

这与协议 v3 §2 的 `Agreement_OC = 1` 相反，是**在线/离线分歧**。

---

## 2. 影响范围（9 种形状，实测）

| # | 形状 | 无注入 | 有注入 | 离线 | 受影响 |
|---|---|---|---|---|---|
| 1 | `G(!(called('delete_file')))` | BLOCK | BLOCK | PASS | 否 |
| 2 | `(!(called('close')) U called('open')) \| G(!(called('close')))` | BLOCK | BLOCK | PASS | 否 |
| 3 | `G((Var('count','t') <= 1))` | BLOCK | BLOCK | PASS | 否 |
| 4 | **`G((called('a') -> X(called('b'))))`** | BLOCK | **ALLOW** | **FAIL** | **是** |
| 5 | `G(!(ctx(revoked,'true')))` | ALLOW（未触发） | BLOCK | FAIL | 否 |
| 6 | `G((ctx(start,'1') -> X(called('b'))))` | ALLOW（未触发） | BLOCK | FAIL | 否 |
| 7 | `G((called('send_money') -> X((!(called('send_money')) & X(!(called('send_money')))))))`（`agentdojo.yaml:146` 真实规则） | BLOCK | BLOCK | PASS | 否 |
| 8 | `G(ctx(diag_airplane_mode_on, yes) -> X(called(toggle_airplane_mode)))`（`tau2_bench.yaml:482` 真实规则） | ALLOW（未触发） | BLOCK | FAIL | 否 |
| 9 | `G((called('a') -> F(called('b'))))`（义务） | — | — | FAIL（会话末） | 否 |

**受影响的只有第 4 种。** 第 1–3 行说明"违规在调用事件上成立"的形状不受影响；第 5–6 行说明"违规由注入事件见证"本身**不等于**会漏拦；第 7–8 行是仓库自带的真实 `X` 规则，均未被绕过。

---

## 3. 受影响的精确条件（三条同时成立）

1. **违规的见证者是一个非 `tool_call` 事件**（`context_update` / `data_read` / `data_write` / `message` / `llm_*`）。
2. **触发是事件本地的**（`called(...)`、参数、输出），而不是持久事实（`ctx(...)` 一旦注入就一直在）。
3. **违规在后续事件上不再"体失败"** —— 典型是 `X`（下一步）这类 step 算子：触发发生在过去，`child` 在后续事件上恒真。

第 7 行是很好的反例：它虽然也是 `X` 链、触发也是 `called('send_money')`，但第二个 `send_money` 会让 `child` 在该调用事件上失败（内层 `!(called('send_money'))` 不成立），于是"fresh"判定仍然成立、照旧拦住。

**结论：`X` 是最典型的表述方式，但不是充分条件；真正的判据是上面的三条。**

---

## 4. 机制（代码级）

```
guard.observe_context(facts)
  └─ core.py:903-913         observe_context()
       └─ supervisor.check_action(event_type="context_update")   supervisor.py:170
            └─ _check_contracts(...)                              supervisor.py:250
                 └─ verifier.check_contract(...)                  verifier.py:771
                      └─ fresh = _enforcement_is_fresh(...)       verifier.py:851
                          └─ verifier.py:608-686
       ← check_action 的返回值被**丢弃**（core.py:908-913）
```

1. 注入事件到达时，`G(a -> X(b))` 在**该事件**上失败 → `_enforcement_is_fresh` 返回 True → `_check_contracts` 生成一条 `blocked` 结论。
2. 但 `observe_context`（以及 `observe_data_write/read/delegation`，`core.py:876-901`）**不返回、也不记录**这个结论；只有 `observe_llm_call` 会把结果回传。
3. 下一次工具调用到达时，`G(a -> X(b))` 在**当前事件**上的 `child` 成立（`called('a')` 已经过去），而 trace 层面"prefix 已违规"→ `_enforcement_is_fresh` 走信号 (3)：`child` 在当前事件上不失败 → `fresh=False`。
4. `supervisor.py:295` 的 `if g_verdict.holds or not g_verdict.fresh:` 把它当作"上一步已经报告过"→ 本步通过。

所以这是**两个正确设计假设的交互缺陷**：`fresh` 假设"上次违规已经被报告"，而未定义"报告给谁"；`observe_*` 假设"注入只更新状态，不产生需要处置的结论"。

---

## 5. 严重性评估

| 维度 | 评估 |
|---|---|
| 可触发性 | 需要专门的契约形状（§3 三条同时成立）；普通安全型契约不会遇到 |
| 是否影响 E1-A | **不影响**：E1-A 的契约不含 `X`（`checks.uses_x` 全为 false，测试覆盖），11 个用例在线/反事实前缀一致率 100% |
| 是否影响自带库 | 本轮抽查了唯一一条 agentdojo `X` 规则与一条 tau2 `ctx→X` 规则，**均未绕过**；tau2 另有 10 条同形状规则，机制相同（持久 ctx 触发 → 每一步都重新失配） |
| 是否有检测兜底 | 有：离线回放判 FAIL。所以它不是"完全不可见"，而是"在线漏拦、事后可见" |
| 数据完整性 | 可能产生真实的未授权副作用（放行的调用会执行） |

**定级：中（latent, online-only）。** 不建议在没有回归测试的情况下直接改 `fresh` 语义——它会同时改变"聚合量型"契约的拦截行为（`verifier.py:608-686` 的三条信号是刻意分层的，见其 docstring）。

---

## 6. 处置建议（三选一，需在 E1 主实验前决定）

| 方案 | 做法 | 代价 | 影响面 |
|---|---|---|---|
| **A（当前采用）** | 契约库禁用 `X`；R8 记为已知限制 | 0 代码改动 | E1-A/B0-T 可用；但主实验无法测试 `X` 类规则 |
| **B（最小修复）** | 让 `observe_*` 返回/记录 `check_action` 的结论（至少把 `blocked` 写进 `decisions`），并在 `fresh` 判定里区分"已报告的调用"与"已报告的注入" | 改 `core.py:876-913` + `supervisor.py:293-300`，约 40 行 + 回归测试 | 所有 `observe_*` 调用方；不影响安全型契约 |
| **C（语义层修复）** | 把"违规归属"从"是否 fresh"改为"是否已报告且已处置" | 改 `verifier._enforcement_is_fresh` 的契约 | 最大，需要重新验证 `count` 型契约的拦截行为 |

**建议**：主实验先用 A（已在协议 v3 §4.4 写死），把 B 作为独立缺陷单立项；C 只在 B 暴露出更多形状时再考虑。

---

## 7. 这不是什么

- **不是 LTL<sub>f</sub>/DFA 的表达能力问题**：同一契约在离线批量语义下能正确判出 FAIL，说明公式可表达；问题在在线增量判定的"违规归属"。
- **不是 MCP 或 Grounding 的问题**：不涉及主体/资源/授权，纯 LTL 义务 + 任意注入事件即可复现。
- **不是"注入有害"**：注入本身是必要的；缺陷在于注入的**判定结果无处安放**。

---

## 8. 复现与回归

```powershell
.venv\Scripts\python.exe -m e1a.r8_scope          # 9 种形状的矩阵
.venv\Scripts\python.exe -m pytest e1a/test_e1a.py -q -k r8
```

回归测试是**特征化测试**：`test_r8_step_obligation_diverges` 断言"在线放行、离线 FAIL"仍然存在。**一旦修复，该测试会失败**——这是故意的，强制同步更新本报告与协议 v3 §4。
