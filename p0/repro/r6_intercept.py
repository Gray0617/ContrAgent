"""P0-6：在线拦截发生在工具执行之前还是之后；仓库里有没有 MCP 适配层。

运行：.venv\\Scripts\\python.exe p0\\repro\\r6_intercept.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import contragent  # noqa: E402
from contragent import ContrAgent  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402

RAN: list[str] = []


def det(text: str, desc: str = "c") -> DetFormula:
    return DetFormula(formula=parse_repr(text), desc=desc, kind="ltl")


g = ContrAgent(agent_id="agent_A", contracts=[{"guarantee": det("G(!(called('delete_file')))", "no delete")}])


@g.wrap
def delete_file(path: str) -> str:
    RAN.append(f"delete_file({path})")
    return "deleted"


@g.wrap
def read_file(path: str) -> str:
    RAN.append(f"read_file({path})")
    return "ok"


print("== A. 被拒的调用根本不执行 ==")
out = delete_file("/srv/file_A1")
print("  A1 返回给调用方:", out.splitlines()[0])
print("  A2 工具函数实际执行次数:", sum(1 for r in RAN if r.startswith("delete_file")), "| 执行日志:", RAN)
out = read_file("/srv/file_A1")
print("  A3 合法调用:", out, "| 执行日志:", RAN)

print()
print("== B. guard_before / guard_after 是公开钩子，顺序由集成方保证 ==")
print("  B1 ContrAgent 上的公开方法:",
      [m for m in ("guard_before", "guard_after", "guard_finish", "finish_session") if hasattr(g, m)])
print("  B2 wrap() 内部顺序见 core.py:334-343：before -> 工具函数 -> after")

print()
print("== C. mode='flag'：只记录不拦截（事后检测）==")
g2 = ContrAgent(
    agent_id="agent_A",
    contracts=[{"guarantee": det("G(!(called('delete_file')))", "no delete")}],
    mode="flag",
)


@g2.wrap(name="delete_file")
def delete_file_flag(path: str) -> str:
    RAN.append(f"flag:{path}")
    return "deleted"


out = delete_file_flag("/srv/file_B1")
print("  C1 返回值:", out.splitlines()[0])
print("  C2 工具是否执行:", any(r.startswith("flag:") for r in RAN))
print("  C3 观察到的违规:", [(v["tool"], v["action"]) for v in g2.violations])
print("  C4 轨迹条数:", len(g2.trace.events), "| 决策记录条数:", len(g2._decisions))

print()
print("== D. 仓库里没有 MCP 适配层 ==")
print("  D1 contragent 包导出的 MCP 相关名字:", [n for n in dir(contragent) if "mcp" in n.lower()] or "（无）")
print("  D2 唯一的 MCP 支持是工具名规范化：contragent/formulas/tool_names.py:36-74")
