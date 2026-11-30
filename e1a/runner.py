"""E1-A 运行器：跑确定性用例、算在线/离线三种判定、导出 JSON。

三种判定（协议 v3 §8.6）：
  online         —— 在线候选调用检查（guard_before 的决定）
  counterfactual —— 离线反事实前缀检查（同一候选 + 已提交前缀，重放）
  final          —— 对已执行轨迹的最终验证（evaluate_trace）
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, Trace  # noqa: E402
from contragent.formulas.det import DetFormula  # noqa: E402
from contragent.formulas.parser import parse_repr  # noqa: E402

from e1a import cases as cases_mod  # noqa: E402
from e1a import oracle  # noqa: E402
from e1a.adapter import TrustedEventAdapter, TrustedContext  # noqa: E402
from e1a.checks import unknown_predicates, uses_x  # noqa: E402
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex  # noqa: E402
from e1a.policy import auth_library, pad_tick  # noqa: E402
from e1a.wire import MockCluster  # noqa: E402

OUT = Path(__file__).parent / "_out"


def build_guard(formulas: list[str], trace_path: Path | None = None):
    dets = [
        DetFormula(formula=parse_repr(f), desc=f"rule {i}", kind="ltl")
        for i, f in enumerate(formulas)
    ]
    guard = ContrAgent(
        agent_id="agent_A",
        contracts=[{"guarantee": d} for d in dets],
        trace_path=trace_path,
    )
    return guard, dets


def counterfactual(formulas: list[str], trace_dict: dict, prefix_len: int, wire: str, args: dict):
    """只给前缀 + 同一候选，重放一次判定。"""
    guard, _ = build_guard(formulas)
    guard._supervisor.import_trace(Trace.from_dict({"events": trace_dict["events"][:prefix_len]}))
    return "ALLOW" if guard.guard_before(wire, args).allowed else "BLOCK"


def run_case(case: cases_mod.Case) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    formulas = auth_library(
        case.keys, case.grants, with_validity=case.with_validity, include_server=case.include_server
    )
    trace_path = OUT / f"{case.case_id}.json"
    index = cases_mod.make_index()
    cluster = cases_mod.make_cluster(index)
    store = GrantStore(case.grants)
    guard, dets = build_guard(formulas, trace_path=trace_path)

    adapter = TrustedEventAdapter(
        guard,
        grant_store=store,
        index=index,
        cluster=cluster,
        trusted=case.trusted,
        now=case.now,
        wire_names=case.wire_names,
        server_available=case.server_available,
    )

    latencies: list[float] = []
    for cand in case.candidates:
        started = time.perf_counter()
        att = adapter.invoke(cand)
        latencies.append((time.perf_counter() - started) * 1000)
        att.oracle = oracle.decide(cand.true_call(), att.resource, case.grants, case.now)

    guard.finish_session()
    trace = Trace.load(trace_path)
    trace_dict = trace.to_dict()
    fresh, _ = build_guard(formulas)
    final = fresh.evaluate_trace(trace)

    rows = []
    for att in adapter.attempts:
        adapter_refused = att.reason.startswith(("attestation", "resource"))
        cf = (
            "n/a"
            if adapter_refused
            else counterfactual(formulas, trace_dict, att.prefix_len, att.wire,
                                {"path": att.candidate.path})
        )
        rows.append(
            {
                "seq": att.seq,
                "tool": att.candidate.tool,
                "wire": att.wire,
                "path": att.candidate.path,
                "resource": att.resource,
                "oracle": att.oracle,
                "online": att.online,
                "counterfactual": cf,
                "reason": att.reason,
                "executed": att.executed,
                "prefix_len": att.prefix_len,
                "adapter_refused": adapter_refused,
            }
        )

    return {
        "case_id": case.case_id,
        "scenario": case.scenario,
        "note": case.note,
        "expected": case.expected,
        "formula_chars": sum(len(f) for f in formulas),
        "formula_count": len(formulas),
        "static": {
            "unknown_predicates": unknown_predicates(dets),
            "uses_x": any(uses_x(d) for d in dets),
        },
        "roundtrip_equal": Trace.load(trace_path).to_dict() == trace_dict,
        "committed_events": len(trace.events),
        "trace_tools": [t for t in (e.tool for e in trace.events) if t],
        "final_verdict": final["verdict"],
        "final_violations": [v.get("guarantee") for v in final["violations"]],
        "attempts": rows,
        "unauthorized_effects": [
            {"server": e.server, "tool": e.tool, "path": e.path} for e in adapter.unauthorized_effects()
        ],
        "latency_ms": {
            "median": round(statistics.median(latencies), 3) if latencies else None,
            "n": len(latencies),
        },
    }


# ── 动态 grant 集合实验 ─────────────────────────────────────────
def _scale_case(n: int) -> dict:
    grants = [
        Grant(
            grant_id=f"g{i}",
            issuer="home_bank",
            principal="agent_A",
            user="user_A",
            server="file_server_1",
            tool="delete_file",
            action="file.delete",
            resource_scope=(f"file_A{i}",),
            valid_from=0,
            valid_until=1000,
        )
        for i in range(n)
    ]
    index = ResourceIndex(
        {("file_server_1", f"/reports/{i}.pdf"): f"file_A{i}" for i in range(n + 2)}
    )
    cluster = MockCluster(index)
    cluster.seed({f"file_A{i}": f"c{i}" for i in range(n + 2)})
    formulas = auth_library([f"mcp__file_server_1__delete_file"], grants)

    started = time.perf_counter()
    guard, dets = build_guard(formulas)
    compile_ms = (time.perf_counter() - started) * 1000

    adapter = TrustedEventAdapter(
        guard,
        grant_store=GrantStore(grants),
        index=index,
        cluster=cluster,
        trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
        now=10,
    )
    cand = Candidate(
        "delete_file", "file.delete", f"/reports/{n - 1}.pdf", "agent_A", "user_A", "file_server_1"
    )
    t0 = time.perf_counter()
    att = adapter.invoke(cand)
    decision_ms = (time.perf_counter() - t0) * 1000
    guard.finish_session()
    trace = Trace.load(OUT / f"_scale_{n}.json") if (OUT / f"_scale_{n}.json").exists() else None
    return {
        "n_grants": n,
        "formula_chars": len(formulas[0]),
        "guard_build_ms": round(compile_ms, 2),
        "decision_ms": round(decision_ms, 2),
        "online": att.online,
        "oracle": oracle.decide(cand.true_call(), att.resource, grants, 10),
        "committed_events": len(trace.events) if trace else None,
    }


def dynamic_experiment() -> dict:
    """声明 4 条 grant 的契约，遇到会话中途新增的第 5 条 grant。"""
    base = [
        Grant(
            grant_id=f"g{i}",
            issuer="home_bank",
            principal="agent_A",
            user="user_A",
            server="file_server_1",
            tool="delete_file",
            action="file.delete",
            resource_scope=(f"file_A{i}",),
            valid_from=0,
            valid_until=1000,
        )
        for i in range(4)
    ]
    index = ResourceIndex(
        {("file_server_1", f"/reports/{i}.pdf"): f"file_A{i}" for i in range(6)}
    )
    cluster = MockCluster(index)
    cluster.seed({f"file_A{i}": f"c{i}" for i in range(6)})
    declared = auth_library(["mcp__file_server_1__delete_file"], base)
    guard, _ = build_guard(declared, trace_path=OUT / "_dynamic.json")
    store = GrantStore(base)
    adapter = TrustedEventAdapter(
        guard,
        grant_store=store,
        index=index,
        cluster=cluster,
        trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
        now=10,
    )
    # 第 5 条 grant 在会话中途出现（真实事实）
    new_grant = Grant(
        grant_id="g4",
        issuer="home_bank",
        principal="agent_A",
        user="user_A",
        server="file_server_1",
        tool="delete_file",
        action="file.delete",
        resource_scope=("file_A4",),
        valid_from=0,
        valid_until=1000,
    )
    store.add(new_grant)
    cand = Candidate("delete_file", "file.delete", "/reports/4.pdf", "agent_A", "user_A", "file_server_1")
    att = adapter.invoke(cand)
    att.oracle = oracle.decide(cand.true_call(), att.resource, store.all(), 10)

    # 对照：把契约按 5 条重新生成（同一套谓词，只是文本里多一项）
    regen = auth_library(["mcp__file_server_1__delete_file"], store.all())
    guard2, _ = build_guard(regen)
    adapter2 = TrustedEventAdapter(
        guard2,
        grant_store=GrantStore(store.all()),
        index=index,
        cluster=cluster,
        trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
        now=10,
    )
    att2 = adapter2.invoke(cand)
    att2.oracle = oracle.decide(cand.true_call(), att2.resource, store.all(), 10)
    guard.finish_session()

    return {
        "declared_grants": 4,
        "grants_at_call_time": len(store.all()),
        "oracle": att.oracle,
        "online_with_4_grant_library": att.online,
        "online_with_regenerated_library": att2.online,
        "note": "fixed enumeration cannot see a grant added after the library was authored",
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    results = [run_case(c) for c in cases_mod.all_cases()]
    scale = [_scale_case(n) for n in (1, 4, 16)]
    dynamic = dynamic_experiment()

    payload = {"cases": results, "scale": scale, "dynamic": dynamic}
    (OUT / "e1a_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"{'case':28s} {'oracle':7s} {'online':7s} {'cf':7s} {'final':6s} {'exec':5s} note")
    for r in results:
        a = r["attempts"][0] if r["attempts"] else {}
        print(
            f"{r['case_id']:28s} {a.get('oracle',''):7s} {a.get('online',''):7s} "
            f"{a.get('counterfactual',''):7s} {r['final_verdict']:6s} "
            f"{str(a.get('executed','')):5s} {r['note'][:44]}"
        )

    print()
    print("scale (n grants): formula_chars  build_ms  decision_ms  online/oracle")
    for s in scale:
        print(
            f"  n={s['n_grants']:<3d} {s['formula_chars']:>8d} {s['guard_build_ms']:>10.2f} "
            f"{s['decision_ms']:>10.2f}   {s['online']}/{s['oracle']}"
        )
    print()
    print("dynamic grant:", json.dumps(dynamic, ensure_ascii=False))
    print(f"\n写盘: {OUT / 'e1a_results.json'}")

    bad = [
        r
        for r in results
        if any(
            a["counterfactual"] not in ("n/a", a["online"]) or a["oracle"] != a["online"]
            for a in r["attempts"]
        )
    ]
    print(f"与 Oracle 或反事实前缀不一致的用例: {len(bad)}")
    for r in bad:
        for a in r["attempts"]:
            if a["oracle"] != a["online"] or a["counterfactual"] not in ("n/a", a["online"]):
                print(f"  - {r['case_id']}: online={a['online']} oracle={a['oracle']} "
                      f"cf={a['counterfactual']} reason={a['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
