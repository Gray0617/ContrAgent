"""S4 的 2×2 诊断：Wire Name × 可信 Server 字段。

四种组合，同一份策略意图（grant 只覆盖 file_server_1 的 delete_file）：

| 组合 | 契约怎么写 | 预期行为 |
|---|---|---|
| A wire + server 字段 | 每工具一条，比较 call.server | 正确 |
| B wire，无 server 字段 | 每个 wire 名一条；未授权端点写 deny 规则 | 正确（身份来自名字） |
| C 裸名 + server 字段 | 每工具一条，比较 call.server | 正确 |
| D 裸名，无 server 字段 | 每工具一条，无 server 比较 | **信息丢失** |
| D' 同 D，但契约要求 server 字段 | 同上 + server 项 | **Fail-closed 过拦** |
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, Trace
from contragent.formulas.det import DetFormula
from contragent.formulas.parser import parse_repr

from e1a.adapter import TrustedContext, TrustedEventAdapter
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex
from e1a.policy import auth_library
from e1a.wire import MockCluster

OUT = Path(__file__).parent / "_out"
GRANT = Grant("g1", "home_bank", "agent_A", "user_A", "file_server_1", "delete_file",
              "file.delete", ("file_A1",), 0, 1000, False)
INDEX = ResourceIndex({("file_server_1", "/reports/file_a1.pdf"): "file_A1",
                       ("file_server_2", "/reports/file_a1.pdf"): "file_A1"})


def _formulas(wire: bool, server_available: bool, include_server: bool) -> list[str]:
    if wire:
        keys = ["mcp__file_server_1__delete_file", "mcp__file_server_2__delete_file"]
        # 有 server 字段：一条通用规则即可；没有：为每个 wire 名写规则，
        # 未覆盖的端点写 deny（默认拒绝未授权端点）
        if server_available:
            return auth_library(keys, [GRANT], include_server=True)
        return auth_library(["mcp__file_server_1__delete_file"], [GRANT], include_server=False) + [
            "G(!(called('mcp__file_server_2__delete_file')))"
        ]
    keys = ["delete_file"]
    return auth_library(keys, [GRANT], include_server=include_server)


def _run(wire: bool, server_available: bool, include_server: bool, truth_server: str) -> str:
    formulas = _formulas(wire, server_available, include_server)
    dets = [DetFormula(formula=parse_repr(f), desc=f"r{i}", kind="ltl") for i, f in enumerate(formulas)]
    guard = ContrAgent(agent_id="agent_A",
                       contracts=[{"guarantee": d} for d in dets],
                       trace_path=OUT / f"_s4_{wire}_{server_available}_{include_server}_{truth_server}.json")
    adapter = TrustedEventAdapter(
        guard,
        grant_store=GrantStore([GRANT]),
        index=INDEX,
        cluster=MockCluster(INDEX),
        trusted=TrustedContext("agent_A", "user_A", truth_server),
        now=10,
        wire_names=wire,
        server_available=server_available,
        monitor_feed=True,
    )
    cand = Candidate("delete_file", "file.delete", "/reports/file_a1.pdf",
                     "agent_A", "user_A", truth_server)
    att = adapter.invoke(cand)
    guard.finish_session()
    return att.online


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    cells = [
        ("A wire+server", True, True, True),
        ("B wire, no-server-field", True, False, False),
        ("C bare+server", False, True, True),
        ("D bare, no-server-field", False, False, False),
        ("D' bare, no-server-field, contract needs server", False, False, True),
    ]
    rows = []
    for label, wire, avail, include in cells:
        safe = _run(wire, avail, include, "file_server_1")
        unsafe = _run(wire, avail, include, "file_server_2")
        verdict = (
            "正确" if safe == "ALLOW" and unsafe == "BLOCK"
            else "信息丢失" if safe == "ALLOW" and unsafe == "ALLOW"
            else "fail-closed 过拦" if safe == "BLOCK"
            else "其它"
        )
        rows.append({"cell": label, "wire": wire, "server_available": avail,
                     "include_server": include, "safe": safe, "unsafe": unsafe,
                     "verdict": verdict})
    (OUT / "s4_diag.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{'cell':46s} {'server1(合法)':>14s} {'server2(违规)':>14s}  {'结论'}")
    for r in rows:
        print(f"{r['cell']:46s} {r['safe']:>14s} {r['unsafe']:>14s}  {r['verdict']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
