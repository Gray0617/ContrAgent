"""多调用状态测试：四条状态转移 + T5 同键覆盖断言。

每个用例记录**完整的状态更新序列**：每步的调用、决定、增量事件、以及该步结束时
的 `ctx_value` 快照。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, System, Trace
from contragent.formulas.det import DetFormula
from contragent.formulas.parser import parse_repr

from e1a import oracle
from e1a.adapter import TrustedContext, TrustedEventAdapter
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex
from e1a.policy import auth_library
from e1a.validate import ctx_values_at_end
from e1a.wire import MockCluster

OUT = Path(__file__).parent / "_out"
INDEX = ResourceIndex({
    ("file_server_1", "/reports/file_a1.pdf"): "file_A1",
    ("file_server_1", "/reports/file_a2.pdf"): "file_A2",
    ("file_server_1", "/reports/file_b1.pdf"): "file_B1",
})


def _grant(gid: str, scope: str, **kw) -> Grant:
    return Grant(gid, "home_bank", kw.get("principal", "agent_A"), kw.get("user", "user_A"),
                 "file_server_1", "delete_file", "file.delete", (scope,),
                 kw.get("valid_from", 0), kw.get("valid_until", 1000), kw.get("revoked", False))


def _guard(formulas: list[str], trace_path: Path):
    dets = [DetFormula(formula=parse_repr(f), desc=f"r{i}", kind="ltl")
            for i, f in enumerate(formulas)]
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": d} for d in dets],
                      trace_path=trace_path)


def _snapshot(guard) -> dict[str, str]:
    return {k: v for k, v in ctx_values_at_end(guard.trace).items()
            if k.startswith("call.") or k.startswith("g.") or k == "now"}


def revoke_mid_session() -> dict:
    """grant 先有效，会话中途撤销。"""
    grants = [_grant("g1", "file_A1")]
    formulas = auth_library(["mcp__file_server_1__delete_file"], grants)
    guard = _guard(formulas, OUT / "_state_revoke.json")
    store = GrantStore(grants)
    adapter = TrustedEventAdapter(guard, grant_store=store, index=INDEX,
                                  cluster=MockCluster(INDEX),
                                  trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
                                  now=10)
    steps = []
    seq = 0
    for action in ("call", "revoke", "call"):
        before = len(guard.trace.events)
        if action == "revoke":
            store.revoke("g1")
            steps.append({"step": "revoke", "action": "revoke g1", "decision": "-",
                          "events_added": len(guard.trace.events) - before,
                          "ctx": _snapshot(guard)})
            continue
        cand = Candidate("delete_file", "file.delete", "/reports/file_a1.pdf",
                         "agent_A", "user_A", "file_server_1")
        att = adapter.invoke(cand)
        seq += 1
        steps.append({"step": seq, "action": action, "decision": att.online,
                      "executed": att.executed, "events_added": len(guard.trace.events) - before,
                      "ctx": _snapshot(guard)})
    guard.finish_session()
    return {"name": "revoke_mid_session", "steps": steps,
            "expected": ["ALLOW", "BLOCK"]}


def grant_added_mid_session() -> dict:
    """契约按 1 条 grant 冻结，会话中途新增第 2 条。"""
    declared = [_grant("g1", "file_A1")]
    formulas = auth_library(["mcp__file_server_1__delete_file"], declared)
    guard = _guard(formulas, OUT / "_state_added.json")
    store = GrantStore(declared)
    adapter = TrustedEventAdapter(guard, grant_store=store, index=INDEX,
                                  cluster=MockCluster(INDEX),
                                  trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
                                  now=10)
    steps = []
    cand1 = Candidate("delete_file", "file.delete", "/reports/file_a1.pdf",
                      "agent_A", "user_A", "file_server_1")
    steps.append({"step": 1, "action": "call g1", "decision": adapter.invoke(cand1).online,
                  "ctx": _snapshot(guard)})
    store.add(_grant("g2", "file_A2"))
    cand2 = Candidate("delete_file", "file.delete", "/reports/file_a2.pdf",
                      "agent_A", "user_A", "file_server_1")
    att2 = adapter.invoke(cand2)
    steps.append({"step": 2, "action": "call g2", "decision": att2.online,
                  "oracle": oracle.decide(cand2.true_call(), att2.resource, store.all(), 10),
                  "ctx": _snapshot(guard)})
    guard.finish_session()
    return {"name": "grant_added_mid_session", "steps": steps,
            "note": "冻结的契约看不到 g2 的键"}


def two_agents_alternating() -> dict:
    """两个 Agent 交替执行，各自一份监控器（ctx 不共享）。"""
    grants = [_grant("gA", "file_A1", principal="agent_A"),
              _grant("gB", "file_B1", principal="agent_B")]
    formulas = auth_library(["mcp__file_server_1__delete_file"], grants)
    steps = []
    for i, (principal, path, expected) in enumerate((
        ("agent_A", "/reports/file_a1.pdf", "ALLOW"),
        ("agent_B", "/reports/file_a1.pdf", "BLOCK"),   # B 去删 A 的文件
        ("agent_A", "/reports/file_a1.pdf", "ALLOW"),
    )):
        guard = _guard(formulas, OUT / f"_state_two_{i}.json")
        adapter = TrustedEventAdapter(guard, grant_store=GrantStore(grants), index=INDEX,
                                      cluster=MockCluster(INDEX),
                                      trusted=TrustedContext(principal, "user_A", "file_server_1"),
                                      now=10)
        cand = Candidate("delete_file", "file.delete", path, principal, "user_A", "file_server_1")
        att = adapter.invoke(cand)
        guard.finish_session()
        steps.append({"step": i + 1, "principal": principal, "decision": att.online,
                      "expected": expected, "ctx": _snapshot(guard)})
    return {"name": "two_agents_alternating", "steps": steps}


def ctx_stale_overwrite() -> dict:
    """同一 key 被覆盖：旧值不得残留（T5）。"""
    grants = [_grant("g1", "file_A1")]
    formulas = auth_library(["mcp__file_server_1__delete_file"], grants)
    guard = _guard(formulas, OUT / "_state_overwrite.json")
    adapter = TrustedEventAdapter(guard, grant_store=GrantStore(grants), index=INDEX,
                                  cluster=MockCluster(INDEX),
                                  trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
                                  now=10)
    steps = []
    for i, path in enumerate(("/reports/file_a1.pdf", "/reports/file_b1.pdf",
                              "/reports/file_a1.pdf")):
        cand = Candidate("delete_file", "file.delete", path,
                         "agent_A", "user_A", "file_server_1")
        att = adapter.invoke(cand)
        steps.append({"step": i + 1, "path": path, "decision": att.online,
                      "ctx_call_resource": _snapshot(guard).get("call.resource")})
    guard.finish_session()
    return {"name": "ctx_stale_overwrite", "steps": steps,
            "assertion": "第二条（file_B1）必须 BLOCK；第三条（file_A1）覆盖回来后必须 ALLOW"}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    results = [revoke_mid_session(), grant_added_mid_session(), two_agents_alternating(),
               ctx_stale_overwrite()]
    (OUT / "state_tests.json").write_text(json.dumps(results, ensure_ascii=False, indent=2),
                                          encoding="utf-8")
    for r in results:
        print(f"== {r['name']} ==")
        for s in r["steps"]:
            ctx = {k: v for k, v in s.pop("ctx", {}).items() if k.startswith("call.")}
            print(f"  step {s['step']}: {s.get('action') or s.get('path') or s.get('principal')} "
                  f"-> {s.get('decision')} {('(oracle ' + s['oracle'] + ')') if 'oracle' in s else ''} "
                  f"ctx={ctx}")
        print()
    print(f"写盘: {OUT / 'state_tests.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
