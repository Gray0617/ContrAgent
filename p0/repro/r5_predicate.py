"""P0-5：新增一个谓词要不要改编译器/时序逻辑；不改的话它会怎样。

运行：.venv\\Scripts\\python.exe p0\\repro\\r5_predicate.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402
from contragent.tracer.grounding import collect_content_atoms, ground  # noqa: E402


def det(text: str, desc: str = "c") -> DetFormula:
    return DetFormula(formula=parse_repr(text), desc=desc, kind="ltl")


print("== A. 未知谓词照样能被解析、编译成监视器（DFA 把它当不透明命题）==")
f = det("G((called('delete_file') -> grant_matches('g1', 'r1')))", "unknown predicate")
print("  DetFormula 构造成功:", f.desc)
print("  公式读回:", repr(f.formula)[:100])

print()
print("== B. 但 grounding 不会为它产出任何原子：取值恒为 False ==")
print("  collect_content_atoms(...) =", collect_content_atoms([f]))
g_vacuous = ContrAgent(
    agent_id="agent_A",
    contracts=[{"guarantee": det("G(!(grant_matches('g1', 'r1')))", "never-true")}],
)
r = g_vacuous.guard_before("delete_file", {"path": "/srv/file_A1"})
print(f"  G(!(未知谓词)) -> allowed={r.allowed}（空真通过）")
g_always = ContrAgent(
    agent_id="agent_A",
    contracts=[{"guarantee": det("G(grant_matches('g1', 'r1'))", "always-false")}],
)
r = g_always.guard_before("read_file", {"path": "/srv/file_A1"})
print(f"  G(未知谓词)  -> allowed={r.allowed}（恒假，每个事件都违反）")
vals = ground(g_vacuous.trace)
print("  轨迹里出现的 grant 相关原子:",
      [k for k in vals[-1] if "grant" in k] or "（无）")

print()
print("== C. 结论性检查：新谓词落点不在 ALTLf/DFA，而在 grounding 的注册表与派发 ==")
from contragent.tracer.grounding import _CONTENT_PREDICATES  # noqa: E402

print("  grant_matches 在 _CONTENT_PREDICATES 中:", "grant_matches" in _CONTENT_PREDICATES)
print("  已注册的参数化谓词:", sorted(_CONTENT_PREDICATES))
