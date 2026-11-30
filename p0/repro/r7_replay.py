"""P0-7：离线回放能否重建授权事件发生时的状态；以及元数据在 Trace 中的持久化边界。

运行：.venv\\Scripts\\python.exe p0\\repro\\r7_replay.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from contragent import ContrAgent, Trace  # noqa: E402

TMP = REPO / "p0" / "tmp"
TMP.mkdir(parents=True, exist_ok=True)

LIBRARY = """\
version: "1"
agents:
  "*":
    contracts:
      - desc: "删除的资源必须等于可信的当前资源"
        G: {ltl: "G((called('delete_file') -> ArgValue('delete_file', 'path') == CtxValue('call.resource')))"}
"""
lib = TMP / "r7_lib.yaml"
lib.write_text(LIBRARY, encoding="utf-8")
path = TMP / "r7_session.json"

print("== A. 在线会话：push 可信字段 -> 合法放行 -> 违规被拒 ==")
guard = ContrAgent(agent_id="agent_A", config=lib, trace_path=path)
guard.observe_context({"call.resource": "/srv/file_A1"})
ok = guard.guard_before("delete_file", {"path": "/srv/file_A1"})
guard.guard_after("delete_file", "deleted")
bad = guard.guard_before("delete_file", {"path": "/srv/file_B1"})
print(f"  A1 合法调用 allowed={ok.allowed} | 违规调用 allowed={bad.allowed}")
guard.finish_session()
live = guard.evaluate_trace(guard.trace)
print("  A2 在线轨迹自身的判定:", live["verdict"])

print()
print("== B. 离线回放：同一条轨迹、同一份库 ==")
saved = Trace.load(path)
fresh = ContrAgent(agent_id="agent_A", config=lib)
replayed = fresh.evaluate_trace(saved)
audit = fresh.audit_trace(saved)
print("  B1 replay verdict:", replayed["verdict"], "| 与在线一致:", replayed == live)
print("  B2 当时被拒的调用在新库下是否也被拒:",
      [(r["tool"], r["replayed_contracts"]) for r in audit["refusals"]])

print()
print("== C. 可信字段确实在轨迹里 ==")
print("  C1 事件类型序列:", [e.event_type for e in saved.events])
print("  C2 context_update 携带的字段:",
      [e.args for e in saved.events if e.event_type == "context_update"])
print("  C3 round-trip 一致:", Trace.load(path).to_dict() == saved.to_dict())

print()
print("== D. 去掉 context_update 后，回放结论翻转（元数据丢失的后果）==")
data = saved.to_dict()
data["events"] = [e for e in data["events"] if e["type"] != "context_update"]
for i, e in enumerate(data["events"]):
    e["ts"] = i
mutated = Trace.from_dict(data)
print("  D1 去掉可信字段后:", fresh.evaluate_trace(mutated)["verdict"],
      "| 带字段:", replayed["verdict"])
print("  D2 事件数:", len(saved.events), "->", len(mutated.events))

print()
print("== E. 事件顶层的未知字段会被静默丢弃 ==")
raw = {
    "events": [
        {
            "ts": 0,
            "agent": "agent_A",
            "type": "tool_call",
            "tool": "delete_file",
            "args": {"path": "/srv/file_A1"},
            "principal_id": "agent_A",
            "server_id": "file_server_1",
            "canonical_resource_id": "file_A1",
        }
    ]
}
back = Trace.from_dict(raw).to_dict()
print("  E1 写进去的字段:", sorted(raw["events"][0]))
print("  E2 读回来剩下:", sorted(back["events"][0]))
