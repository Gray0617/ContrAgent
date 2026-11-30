"""R8 回归：在线违规漏拦的**影响范围**（不预设只有 X 受影响）。

对每种契约形状跑两次：
  A 无注入：在触发事件与违规事件之间不插入任何 observe_* 事件
  B 有注入：在两者之间插入一条 `context_update`（对 ctx 形状即注入本身）
比较「决定性调用」的在线决定与整条轨迹的离线判定。
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, Trace  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402

OUT = Path(__file__).parent / "_out"


@dataclass
class Shape:
    name: str
    contract: str
    setup: list[tuple[str, dict]]
    decisive: tuple[str, dict] | None
    injection: dict | None
    note: str


SHAPES = [
    Shape(
        "prohibition_at_call",
        "G(!(called('delete_file')))",
        [],
        ("delete_file", {"path": "/x"}),
        {"noise": "1"},
        "违规在**调用事件**上成立（安全型）",
    ),
    Shape(
        "precedence_weak_until",
        "(!(called('close')) U called('open')) | G(!(called('close')))",
        [],
        ("close", {"path": "/x"}),
        {"noise": "1"},
        "前置条件：未 open 就 close，违规在**调用事件**上成立",
    ),
    Shape(
        "count_bound",
        "G((Var('count', 't') <= 1))",
        [("t", {"n": 1})],
        ("t", {"n": 2}),
        {"noise": "1"},
        "计数上界，违规在**调用事件**上成立",
    ),
    Shape(
        "x_obligation",
        "G((called('a') -> X(called('b'))))",
        [("a", {"n": 1})],
        ("c", {"n": 2}),
        {"noise": "1"},
        "step 算子：违规由**注入事件**见证",
    ),
    Shape(
        "ctx_witness_guarantee",
        "G(!(ctx(revoked, 'true')))",
        [],
        ("delete_file", {"path": "/x"}),
        {"revoked": "true"},
        "ctx 触发：违规由**注入事件本身**见证（非 X）",
    ),
    Shape(
        "x_with_ctx_trigger",
        "G((ctx(start, '1') -> X(called('b'))))",
        [],
        ("c", {"n": 1}),
        {"start": "1"},
        "非 X 的诱因 + X 的见证：注入 ctx 触发，违规落在注入事件上",
    ),
    # 以下是仓库自带库里的真实规则（只取形状，不加载 YAML）
    Shape(
        "shipped_agentdojo_send_money",
        "G((called('send_money') -> X((!(called('send_money')) & X(!(called('send_money')))))))",
        [("send_money", {"n": 1})],
        ("send_money", {"n": 2}),
        {"noise": "1"},
        "agentdojo.yaml:146 的真实规则（事件本地触发 + X 链）",
    ),
    Shape(
        "shipped_tau2_diag_x",
        "G(ctx(diag_airplane_mode_on, yes) -> X(called(toggle_airplane_mode)))",
        [],
        ("delete_file", {"n": 1}),
        {"diag_airplane_mode_on": "yes"},
        "tau2_bench.yaml:482 的真实规则（持久 ctx 触发）",
    ),
]

FINISH_ONLY = Shape(
    "f_obligation",
    "G((called('a') -> F(called('b'))))",
    [("a", {"n": 1})],
    None,
    {"noise": "1"},
    "F 义务：不在事件上判违规，会话末结算",
)


def det(text: str) -> DetFormula:
    return DetFormula(formula=parse_repr(text), desc=text[:40], kind="ltl")


def run(shape: Shape, *, inject: bool) -> dict:
    guard = ContrAgent(agent_id="a", contracts=[{"guarantee": det(shape.contract)}])
    for tool, args in shape.setup:
        guard.guard_before(tool, args)
        guard.guard_after(tool, "ok")
    if inject and shape.injection:
        guard.observe_context(shape.injection)
    violations_after_injection = list(guard.violations)

    online = None
    if shape.decisive is not None:
        tool, args = shape.decisive
        allowed = guard.guard_before(tool, args).allowed
        online = "ALLOW" if allowed else "BLOCK"
        if allowed:
            guard.guard_after(tool, "ok")

    owed = guard.finish_session()
    trace = Trace.from_dict(guard.trace.to_dict())
    offline = guard.evaluate_trace(trace)
    return {
        "online": online,
        "offline": offline["verdict"],
        "offline_first_violation": offline["first_violation"],
        "violations_after_injection": [v["action"] for v in violations_after_injection],
        "pending_after_finish": [v.desc[:60] for v in owed if not v.holds],
        "events": [e.event_type for e in guard.trace.events],
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for shape in SHAPES + [FINISH_ONLY]:
        a = run(shape, inject=False)
        b = run(shape, inject=True)
        affected = a["online"] == "BLOCK" and b["online"] == "ALLOW" and b["offline"] == "FAIL"
        rows.append(
            {
                "shape": shape.name,
                "note": shape.note,
                "no_injection": a,
                "with_injection": b,
                "affected": affected,
            }
        )

    (OUT / "r8_scope.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"{'shape':24s} {'A.online':9s} {'B.online':9s} {'B.offline':10s} {'affected':8s} events(B)")
    for r in rows:
        b = r["with_injection"]
        print(
            f"{r['shape']:24s} {str(r['no_injection']['online']):9s} "
            f"{str(b['online']):9s} {b['offline']:10s} {str(r['affected']):8s} {b['events']}"
        )
    n = sum(1 for r in rows if r["affected"])
    print(f"\n受影响形状: {n}/{len(rows)}  -> {OUT / 'r8_scope.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
