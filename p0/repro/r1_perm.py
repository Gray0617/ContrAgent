"""P0-1：`perm(P)` 的权限信息从哪来，YAML 模式下它是什么行为。

运行：.venv\\Scripts\\python.exe p0\\repro\\r1_perm.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent, System  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402
from contragent.tracer.grounding import ground  # noqa: E402

TMP = REPO / "p0" / "tmp"
TMP.mkdir(parents=True, exist_ok=True)

FORMULA = "G((called('delete_file') -> perm('file.delete')))"
LIBRARY = f"""\
version: "1"
agents:
  "*":
    contracts:
      - desc: "删除必须持有 file.delete 权限"
        G: {{ltl: "{FORMULA}"}}
"""


def show(label: str, guard: ContrAgent) -> None:
    agents = {c.agent.id: c.agent for c in guard.contracts}
    print(f"  {label} Agent.permissions = { {k: v.permissions for k, v in agents.items()} }")
    vals = ground(guard.trace, agents=agents)
    keys = [k for k in vals[-1] if k.startswith("perm(")] if vals else []
    print(f"  {label} 最后一个事件上的 perm 原子 = {keys or '（无）'}")


print("== A. YAML 库路线（config=）==")
lib = TMP / "r1_perm.yaml"
lib.write_text(LIBRARY, encoding="utf-8")
guard_yaml = ContrAgent(agent_id="agent_A", config=lib)
result = guard_yaml.guard_before("delete_file", {"path": "/srv/file_A1"})
print(f"  A guard_before(delete_file) -> allowed={result.allowed}")
show("A", guard_yaml)

print()
print("== B. Python API 路线（System + AgentBuilder.permissions）==")
system = System("mcp")
system.agent("agent_A").permissions("file.delete").enforces(parse_repr(FORMULA))
guard_py = ContrAgent(agent_id="agent_A", system=system)
result = guard_py.guard_before("delete_file", {"path": "/srv/file_A1"})
print(f"  B guard_before(delete_file) -> allowed={result.allowed}")
show("B", guard_py)

print()
print("== C. 反方向：G(perm(...)) 在 YAML 路线上恒假 ==")
lib2 = TMP / "r1_perm_bare.yaml"
lib2.write_text(
    'version: "1"\n'
    "agents:\n"
    '  "*":\n'
    "    contracts:\n"
    '      - desc: "调用前必须持有权限"\n'
    "        G: {ltl: \"G(perm('file.delete'))\"}\n",
    encoding="utf-8",
)
g3 = ContrAgent(agent_id="agent_A", config=lib2)
r3 = g3.guard_before("read_file", {"path": "/srv/file_A1"})
print(f"  C guard_before(read_file) -> allowed={r3.allowed}（若权限标签已注入应为 True）")
