"""P0-2：`Match` 能比较什么——单字段 vs 单个 Context Key，以及类型/跨事件/解析方言边界。

运行：.venv\\Scripts\\python.exe p0\\repro\\r2_match.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_formula, parse_repr  # noqa: E402


def guard(formula: str, desc: str) -> ContrAgent:
    det = DetFormula(formula=parse_repr(formula), desc=desc, kind="ltl")
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": det}])


def attempt(g: ContrAgent, tool: str, args: dict) -> bool:
    return g.guard_before(tool, args).allowed


print("== A. Match(f,k) 的正常形态：ArgValue(T,f) == CtxValue(k) ==")
g = guard(
    "G((called('delete_file') -> "
    "ArgValue('delete_file', 'path') == CtxValue('call.resource')))",
    "resource match",
)
g.observe_context({"call.resource": "/srv/file_A1"})
print("  A1 ctx=/srv/file_A1, call path=/srv/file_A1 ->", attempt(g, "delete_file", {"path": "/srv/file_A1"}))
print("  A2 ctx=/srv/file_A1, call path=/srv/file_B1 ->", attempt(g, "delete_file", {"path": "/srv/file_B1"}))

print()
print("== B. `==` 对字符串/数字不做数值归一 ==")
g2 = guard(
    "G((called('write_file') -> ArgValue('write_file', 'size') == CtxValue('call.size')))",
    "size match",
)
g2.observe_context({"call.size": "1200"})
print("  B1 ctx='1200'(str), arg size=1200(int) ->", attempt(g2, "write_file", {"path": "/x", "size": 1200}))
print("  B2 ctx='1200'(str), arg size='1200'(str) ->", attempt(g2, "write_file", {"path": "/x", "size": "1200"}))

print()
print("== C. 跨事件比较：两个 ArgValue 只读当前这一次调用的参数 ==")
g3 = guard(
    "G((called('write_file') -> ArgValue('read_file', 'path') == ArgValue('write_file', 'path')))",
    "path continuity",
)
print("  C1 先 read_file(path=/srv/file_A1) ->", attempt(g3, "read_file", {"path": "/srv/file_A1"}))
print("  C2 再 write_file(same path)          ->", attempt(g3, "write_file", {"path": "/srv/file_A1"}))
print("     （同一条路径仍判 False：read_file 的参数在 write_file 这一步已不可见）")

print()
print("== D. 缺失的 context key 让 `==` 为 False：否定形态会静默放行 ==")
g4 = guard(
    "G((called('delete_file') -> ArgValue('delete_file', 'path') == CtxValue('call.resource')))",
    "resource match",
)
print("  D1 从未 push ctx，正向形态 ->", attempt(g4, "delete_file", {"path": "/srv/file_A1"}))
g5 = guard(
    "G((called('delete_file') -> "
    "!(ArgValue('delete_file', 'path') == CtxValue('call.resource'))))",
    "negative shape",
)
print("  D2 从未 push ctx，否定形态 ->", attempt(g5, "delete_file", {"path": "/srv/file_A1"}))
print("     （ctx 缺失时否定形态放行；这是 §4 要显式规避的 fail-open 形状）")

print()
print("== E. 两种解析方言互斥：YAML 里 Eq(...) 与 -> 不能混用 ==")
INFIX = "G((called('t') -> ArgValue('t','f') == CtxValue('k')))"
PREFIX = "G(Implies(called('t'), Eq(ArgValue('t','f'), CtxValue('k'))))"
MIXED = "G((called('t') -> Eq(ArgValue('t','f'), CtxValue('k'))))"
for label, text in (("infix 方言", INFIX), ("prefix 方言", PREFIX), ("混用", MIXED)):
    row = []
    for name, fn in (("parse_repr", parse_repr), ("parse_formula", parse_formula)):
        try:
            fn(text)
            row.append(f"{name}=OK")
        except Exception as e:  # noqa: BLE001
            row.append(f"{name}={type(e).__name__}")
    print(f"  {label:10s} -> {'  '.join(row)}")
print("  YAML 的 ltl: 先试 parse_repr 再退回 parse_formula（config.py:359-362），")
print("  所以两种方言都能载入，但只有内部一致的那一种；混用会在 YAML 载入时直接报错。")
