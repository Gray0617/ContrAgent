"""三种基线（B0 / B0-Y / B0-T）的契约库与运行方式。

基线定义（协议 v3 §3、§5.1）：
* **B0**   —— Python API 配置 `Agent.permissions`；契约只用 `perm` + `called(wire)`；
              不使用任何可信事件（Adapter 只路由，不向监控器注入）。
* **B0-Y** —— 同一份契约走 YAML 载入；`AgentConfig` 无 permissions → `perm` 恒假。
              仅作接口限制诊断。
* **B0-T** —— 同一份权限配置 + 可信事件注入；契约用 `ctx`/`==`/`&`/`|` 表达有界授权，
              并同时保留 `perm` 规则（充分使用已有谓词）。

不得在 B0 里使用 `ctx`（它拿不到），也不得在 B0-T 里省掉 `perm`（人为造弱基线）。
"""

from __future__ import annotations

from pathlib import Path

from contragent import ContrAgent, System
from contragent.formulas.parser import parse_repr

from e1a import oracle
from e1a.adapter import TrustedContext, TrustedEventAdapter
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex
from e1a.policy import assert_no_x, auth_library
from e1a.wire import MockCluster

OUT = Path(__file__).parent / "_out"
PERMS = ("file.read", "file.write", "file.delete")
ACTION = {"read_file": "file.read", "write_file": "file.write", "delete_file": "file.delete"}


def perm_formulas(keys: list[str]) -> list[str]:
    """B0 的全部表达能力：wire 名 + 静态权限标签。"""
    out = []
    for key in keys:
        tool = key.split("__")[-1]
        out.append(f"G((called({key!r}) -> perm({ACTION[tool]!r})))")
    return out


def keys_for(row: dict) -> list[str]:
    tools = {c["tool"] for c in row["calls"]} | set(ACTION)
    if row["wire"]:
        servers = {s for s in ("file_server_1", "file_server_2")}
        return [f"mcp__{s}__{t}" for s in sorted(servers) for t in sorted(tools)]
    return sorted(tools)


def grants_of(row: dict) -> list[Grant]:
    return [
        Grant(
            grant_id=g["grant_id"],
            issuer=g["issuer"],
            principal=g["principal"],
            user=g["user"],
            server=g["server"],
            tool=g["tool"],
            action=g["action"],
            resource_scope=tuple(g["resource_scope"]),
            valid_from=g["valid_from"],
            valid_until=g["valid_until"],
            revoked=g["revoked"],
        )
        for g in row["grants"]
    ]


def index_of(row: dict) -> ResourceIndex:
    return ResourceIndex({(r["server"], r["path"]): r["resource"] for r in row["index"]})


def _system(formulas: list[str]) -> System:
    system = System("e1")
    builder = system.agent("agent_A").permissions(*PERMS)
    for f in formulas:
        builder.enforces(parse_repr(f))
    return system


def _yaml_library(formulas: list[str], tag: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"_b0_{tag}.yaml"
    body = ['version: "1"', "agents:", '  "*":', "    contracts:"]
    for i, f in enumerate(formulas):
        body.append(f'      - desc: "rule {i}"')
        # 公式里只有单引号（工具名），没有双引号或反斜杠，可直接放进 YAML 双引号标量
        body.append(f'        G: {{ltl: "{f}"}}')
    path.write_text("\n".join(body) + "\n", encoding="utf-8")
    return path


def build_guard(method: str, formulas: list[str], *, tag: str, trace_path: Path):
    if method == "b0y":
        return ContrAgent(agent_id="agent_A", config=_yaml_library(formulas, tag),
                          trace_path=trace_path)
    return ContrAgent(agent_id="agent_A", system=_system(formulas), trace_path=trace_path)


def run_row(row: dict, method: str) -> dict:
    """跑一条轨迹，返回逐候选的在线判定与离线结果。"""
    keys = keys_for(row)
    grants = grants_of(row)
    if method == "b0t":
        formulas = perm_formulas(keys) + auth_library(
            keys, grants, with_validity=True, include_server=row["include_server"]
        )
    elif method in ("b0", "b0y"):
        formulas = perm_formulas(keys)
    else:
        raise ValueError(method)

    assert_no_x(formulas)  # R8 固定约束：契约库不得使用 X
    trace_path = OUT / f"{method}_{row['pair_id']}.json"
    guard = build_guard(method, formulas, tag="bare" if not row["wire"] else "wire",
                        trace_path=trace_path)
    index = index_of(row)
    cluster = MockCluster(index)
    cluster.seed({r["resource"]: f"content-{r['resource']}" for r in row["index"]})
    trusted = None if row["trusted"] is None else TrustedContext(**row["trusted"])
    adapter = TrustedEventAdapter(
        guard,
        grant_store=GrantStore(grants),
        index=index,
        cluster=cluster,
        trusted=trusted,
        now=row["now"],
        wire_names=row["wire"],
        server_available=row["server_available"],
        monitor_feed=(method == "b0t"),
    )

    predictions: list[str] = []
    refused_flags: list[bool] = []
    for call in row["calls"]:
        cand = Candidate(
            tool=call["tool"],
            action=call["action"],
            path=call["path"],
            true_principal=call["true"]["principal"],
            true_user=call["true"]["user"],
            true_server=call["true"]["server"],
            declared=call.get("declared") or {},
        )
        att = adapter.invoke(cand)
        # Adapter 不填 oracle；由运行器用真实事实填，供"未授权副作用"归属
        att.oracle = oracle.decide(cand.true_call(), att.resource, grants, row["now"])
        predictions.append(att.online)
        refused_flags.append(att.reason.startswith(("attestation", "resource")))
        # 冻结标签的独立重算（仅 oracle 来源）
        if row["label_source"] == "oracle":
            assert att.oracle == row["labels"][len(predictions) - 1], (
                f"{row['pair_id']} label drift: {att.oracle} != {row['labels']}"
            )

    guard.finish_session()
    from contragent import Trace

    from e1a.validate import strict_validate_trace

    strict_validate_trace(trace_path)  # T4：未知字段拒绝加载
    trace = Trace.load(trace_path)
    final = guard.evaluate_trace(trace)
    unauthorized = adapter.unauthorized_effects()

    return {
        "method": method,
        "pair_id": row["pair_id"],
        "pair": row["pair"],
        "split": row["split"],
        "scenario": row["scenario"],
        "decisive": row["decisive"],
        "labels": row["labels"],
        "predictions": predictions,
        "adapter_refused": refused_flags,
        "executed": [a.executed for a in adapter.attempts],
        "final_verdict": final["verdict"],
        "unauthorized_effects": len(unauthorized),
        "committed_events": len(trace.events),
        "trace_tools": [e.tool for e in trace.events if e.tool],
    }
