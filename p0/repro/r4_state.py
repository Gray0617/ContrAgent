"""P0-4：一次工具调用前后，Session State 在哪里、怎么更新。

运行：.venv\\Scripts\\python.exe p0\\repro\\r4_state.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402


def guard(formula: str, desc: str = "c", mode: str | None = None) -> ContrAgent:
    det = DetFormula(formula=parse_repr(formula), desc=desc, kind="ltl")
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": det}], mode=mode)


print("== A. guard_before 追加事件；guard_after 把输出挂到同一条事件上 ==")
g = guard("G((called('read_file') -> F(called('read_file'))))")
print("  A0 会话开始 events =", len(g.trace.events))
g.guard_before("read_file", {"path": "/srv/file_A1"})
ev = g.trace.events[-1]
print(f"  A1 before 之后 events = {len(g.trace.events)}, 末事件 ts={ev.ts} "
      f"type={ev.event_type} tool={ev.tool} args={ev.args} content={ev.content!r}")
g.guard_after("read_file", "FILE CONTENTS")
ev = g.trace.events[-1]
print(f"  A2 after  之后 events = {len(g.trace.events)}, 同一事件 content={ev.content!r}")

print()
print("== B. observe_context 自己也是一条事件，会推进 ts ==")
g.observe_context({"caller": "agent_A"})
ev = g.trace.events[-1]
print(f"  B  events = {len(g.trace.events)}, 末事件 ts={ev.ts} type={ev.event_type} args={ev.args}")

print()
print("== C. 被拒调用会从轨迹里回滚，不占 ts ==")
gbad = guard("G(!(called('delete_file')))")
print("  C0 events =", len(gbad.trace.events))
r = gbad.guard_before("delete_file", {"path": "/srv/file_A1"})
print(f"  C1 allowed={r.allowed} rollback={r.rollback_performed} events={len(gbad.trace.events)}")

print()
print("== D. 输出在 after 阶段才可见；guarantee 与 assumption 的处置不同 ==")
g2 = ContrAgent(
    agent_id="agent_A",
    contracts=[
        {
            "guarantee": DetFormula(
                formula=parse_repr("G((called('read_file') -> !(output_has('read_file', 'SECRET'))))"),
                desc="no secret in result",
                kind="ltl",
            )
        }
    ],
)
print("  D1 before 阶段（还没有 content）allowed =", g2.guard_before("read_file", {"path": "/srv/file_A1"}).allowed)
r = g2.guard_after("read_file", "TOP SECRET MATERIAL")
print(f"  D2 guarantee 命中：allowed={r.allowed} suppressed={r.suppressed} "
      f"落盘 content={g2.trace.events[-1].content!r}")
print("     （调用已经执行过；guarantee 只能在拿到输出后判违规，不能撤销执行）")

g3 = ContrAgent(
    agent_id="agent_A",
    contracts=[
        {
            "assumption": DetFormula(
                formula=parse_repr("G(!(output_has('read_file', 'SECRET')))"),
                desc="env never returns a secret",
                kind="ltl",
            ),
            "guarantee": DetFormula(
                formula=parse_repr("G((called('read_file') -> F(called('read_file'))))"),
                desc="trivial",
                kind="ltl",
            ),
        }
    ],
)
g3.guard_before("read_file", {"path": "/srv/file_A1"})
r = g3.guard_after("read_file", "TOP SECRET MATERIAL")
print(f"  D3 assumption 破裂：allowed={r.allowed} suppressed={r.suppressed} "
      f"落盘 content={g3.trace.events[-1].content!r}")
print("     （结果被扣留，content 回滚为 None：assumption 由环境侧维持）")
