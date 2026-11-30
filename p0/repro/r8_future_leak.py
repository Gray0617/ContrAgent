"""P0-8（时序）：`context_update` 先合并后发射，以及“不泄漏未来信息”的边界。

运行：.venv\\Scripts\\python.exe p0\\repro\\r8_future_leak.py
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

FORMULA = (
    "G((called('delete_file') -> "
    "ArgValue('delete_file', 'path') == CtxValue('call.resource')))"
)


def guard() -> ContrAgent:
    det = DetFormula(formula=parse_repr(FORMULA), desc="resource match", kind="ltl")
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": det}])


CALL = Event(ts=0, agent="agent_A", event_type="tool_call", tool="delete_file", args={"path": "/srv/file_A1"})
CTX = Event(ts=0, agent="agent_A", event_type="context_update", args={"call.resource": "/srv/file_A1"})


def reindex(events: list[Event]) -> Trace:
    for i, e in enumerate(events):
        e.ts = i
    return Trace(events=events)


print("== A. 可信字段在调用之后才出现：早期事件不受影响 ==")
future = reindex([CALL, CTX])
result = guard().evaluate_trace(future)
print("  A1 判定:", result["verdict"], "| first_violation:", result["first_violation"])
vals = ground(future)
print("  A2 第 0 个事件的 ctx 原子:", [k for k in vals[0] if k.startswith("ctx(")] or "（无）")
print("  A3 第 1 个事件的 ctx 原子:", [k for k in vals[1] if k.startswith("ctx(")])

print()
print("== B. 可信字段在调用之前出现：正常放行 ==")
past = reindex([CTX, CALL])
result = guard().evaluate_trace(past)
print("  B1 判定:", result["verdict"], "| first_violation:", result["first_violation"])
vals = ground(past)
print("  B2 第 0 个事件（context_update 自身）上已可见 ctx:",
      [k for k in vals[0] if k.startswith("ctx(")])
print("  B3 第 1 个事件（调用）上 ctx:",
      [k for k in vals[1] if k.startswith("ctx(")])

print()
print("== C. 在线：先判定后 push，不会追溯改变已作出的决定 ==")
g = guard()
first = g.guard_before("delete_file", {"path": "/srv/file_A1"})
g.observe_context({"call.resource": "/srv/file_A1"})
second = g.guard_before("delete_file", {"path": "/srv/file_A1"})
print(f"  C1 push 之前: allowed={first.allowed} | push 之后: allowed={second.allowed}")
print("  C2 事件序列:", [e.event_type for e in g.trace.events])

print()
print("== D. 注入事件会“洗掉” X（下一步）义务：在线放行，离线判 FAIL ==")
xform = "G((called('read_file') -> X(called('close_file'))))"


def xguard() -> ContrAgent:
    xdet = DetFormula(formula=parse_repr(xform), desc="read then close next", kind="ltl")
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": xdet}])


gx = xguard()
print("  D1 read_file ->", gx.guard_before("read_file", {"path": "/srv/file_A1"}).allowed)
gx.observe_context({"call.resource": "/srv/file_A1"})
print("  D2 注入 context 时被丢弃的违规记录:", [(v["tool"], v["action"]) for v in gx.violations] or "（无）")
wrong = gx.guard_before("read_file", {"path": "/srv/file_A2"})
print("  D3 本该被 X 拦住的错误下一步 ->", f"allowed={wrong.allowed}")
print("  D4 离线回放同一条轨迹:", gx.evaluate_trace(Trace.from_dict(gx.trace.to_dict())))

gy = xguard()
gy.guard_before("read_file", {"path": "/srv/file_A1"})
no_inject = gy.guard_before("read_file", {"path": "/srv/file_A2"})
print("  D5 对照（不注入）同样的错误下一步 ->", f"allowed={no_inject.allowed}")
print("     成因: supervisor.py:295 `not g_verdict.fresh` 把“上一步已违规”当作本步通过，")
print("     而 observe_context / observe_data_* 丢弃了那一步的判定结果。")

print()
print("== E. 对照：安全型契约不受影响（违规发生在调用事件上，当场拦住）==")
g4 = ContrAgent(
    agent_id="agent_A",
    contracts=[
        {
            "guarantee": DetFormula(
                formula=parse_repr("G(!(called('delete_file')))"), desc="no delete", kind="ltl"
            )
        }
    ],
)
g4.observe_context({"call.resource": "/srv/file_A1"})
print("  E1 注入之后 delete_file ->", g4.guard_before("delete_file", {"path": "/srv/file_A1"}).allowed)
