"""P0-3：`Ctx` 能承载多少——键值空间、值类型、能否清除、是否按 agent 隔离。

运行：.venv\\Scripts\\python.exe p0\\repro\\r3_ctx.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402
from contragent.models.trace import Event, Trace  # noqa: E402
from contragent.tracer.grounding import ground  # noqa: E402


def ctx_keys(vals: dict, prefix: str = "ctx") -> list[str]:
    return sorted(k for k in vals if k.startswith(prefix + "("))


print("== A. 一个 key 一条记录：两条 grant 必须摊平成两个 key ==")
g = ContrAgent(agent_id="agent_A", contracts=[
    {"guarantee": DetFormula(formula=parse_repr("G(true)"), desc="noop", kind="ltl")}
])
g.observe_context({
    "grant.g1": "principal=agent_A;server=file_server_1;action=file.delete;resource=/srv/file_A1",
    "grant.g2": "principal=agent_B;server=file_server_2;action=file.read;resource=/srv/file_B1",
})
print("  当前 ctx 原子:", ctx_keys(ground(g.trace)[-1]))

print()
print("== B. 值一律被 str() 化：dict 变成 Python repr ==")
g2 = ContrAgent(agent_id="agent_A", contracts=[
    {"guarantee": DetFormula(formula=parse_repr("G(true)"), desc="noop", kind="ltl")}
])
g2.observe_context({"grant": {"id": "g1", "principal": "agent_A"}})
vals = ground(g2.trace)[-1]
print("  ctx 原子:", ctx_keys(vals))
print("  ctx_value:", {k: vals[k] for k in vals if k.startswith("ctx_value(")})

print()
print("== C. observe_context 会丢弃 None：无法“清除”一个事实 ==")
g3 = ContrAgent(agent_id="agent_A", contracts=[
    {"guarantee": DetFormula(formula=parse_repr("G(true)"), desc="noop", kind="ltl")}
])
g3.observe_context({"call.resource": "/srv/file_A1"})
g3.observe_context({"call.resource": None})
vals = ground(g3.trace)[-1]
print("  push A1 之后 push None，最终 ctx_value =",
      {k: vals[k] for k in vals if k.startswith("ctx_value(")})
print("  事件数:", len(g3.trace.events), "（第二次 observe_context 因全为 None 直接 return）")

print()
print("== D. ctx 是每个 verifier 一份全局状态，不按 agent 隔离 ==")
trace = Trace(events=[
    Event(ts=0, agent="agent_A", event_type="context_update", args={"caller": "agent_A"}),
    Event(ts=1, agent="agent_B", event_type="tool_call", tool="delete_file", args={"path": "/srv/file_B1"}),
])
vals = ground(trace)
print("  agent_B 的事件上看到的 ctx 原子:", ctx_keys(vals[1]))
print("  （agent_A 推入的事实，agent_B 的调用可以直接读到）")
