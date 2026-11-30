"""动态 Grant 的三维诊断 + 四段耗时测量。

三个维度（不再用"重新生成能否修复"作为唯一判据）：
1. **静态可表示性**：固定契约文本能否表达该关系（有界枚举 vs ∃）。
2. **动态可维护性**：grant 变化时，谁必须改动、改动量多大、能否不中断会话。
3. **运行时开销**：拆成 Contract 构建 / Context 注入 / Trace 重放 / DFA 判定 四段。

计时口径：
* 固定环境（本机、CPython 3.12、单进程），每组 **7 次重复**，交错执行以抵消漂移；
* 报中位数与四分位距，不做外推；点数 1/2/4/8/16，**不根据少量点拟合复杂度**。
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

from contragent import ContrAgent, Trace
from contragent.formulas.det import DetFormula
from contragent.formulas.parser import parse_repr

from e1a.adapter import TrustedContext, TrustedEventAdapter
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex
from e1a.policy import auth_library
from e1a.wire import MockCluster

OUT = Path(__file__).parent / "_out"
REPEATS = 7
SIZES = (1, 2, 4, 8, 16)


def _grants(n: int) -> list[Grant]:
    return [
        Grant(f"g{i}", "home_bank", "agent_A", "user_A", "file_server_1", "delete_file",
              "file.delete", (f"file_A{i}",), 0, 1000, False)
        for i in range(n)
    ]


def _index(n: int) -> ResourceIndex:
    return ResourceIndex({("file_server_1", f"/reports/file_a{i}.pdf"): f"file_A{i}"
                          for i in range(n + 1)})


def _guard(formulas: list[str], trace_path: Path) -> ContrAgent:
    dets = [DetFormula(formula=parse_repr(f), desc=f"r{i}", kind="ltl")
            for i, f in enumerate(formulas)]
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": d} for d in dets],
                      trace_path=trace_path)


def _pct(values: list[float]) -> dict:
    values = sorted(values)
    return {"median": round(statistics.median(values), 3),
            "p25": round(values[len(values) // 4], 3),
            "p75": round(values[(3 * len(values)) // 4], 3)}


def _one_point(n: int, rep: int) -> dict:
    grants = _grants(n)
    index = _index(n)
    formulas = auth_library(["mcp__file_server_1__delete_file"], grants)
    trace_path = OUT / f"_dyn_{n}_{rep}.json"

    t0 = time.perf_counter()
    guard = _guard(formulas, trace_path)
    build_ms = (time.perf_counter() - t0) * 1000

    cluster = MockCluster(index)
    adapter = TrustedEventAdapter(
        guard, grant_store=GrantStore(grants), index=index, cluster=cluster,
        trusted=TrustedContext("agent_A", "user_A", "file_server_1"), now=10,
    )
    cand = Candidate("delete_file", "file.delete", f"/reports/file_a{n - 1}.pdf",
                     "agent_A", "user_A", "file_server_1")

    # 第一段：一次性 grant 同步（n 条 grant 的全部字段）
    t0 = time.perf_counter()
    adapter._sync_constants()
    adapter._sync_grants()
    inject_grants_ms = (time.perf_counter() - t0) * 1000

    # 第二段：稳态的单次调用注入（6 个字段）
    t0 = time.perf_counter()
    adapter._inject_call({"principal": "agent_A", "user": "user_A", "server": "file_server_1",
                          "tool": "delete_file", "action": "file.delete"}, f"file_A{n - 1}")
    inject_call_ms = (time.perf_counter() - t0) * 1000

    # 第二段：DFA 判定（guard_before 本身）
    t0 = time.perf_counter()
    allowed = guard.guard_before("mcp__file_server_1__delete_file",
                                 {"path": f"/reports/file_a{n - 1}.pdf"}).allowed
    decide_ms = (time.perf_counter() - t0) * 1000

    guard.finish_session()
    trace = Trace.load(trace_path)

    # 第三段：整条轨迹离线重放
    replay_guard = _guard(formulas, OUT / f"_dyn_replay_{n}_{rep}.json")
    t0 = time.perf_counter()
    replay_guard.evaluate_trace(trace)
    replay_ms = (time.perf_counter() - t0) * 1000

    return {"n": n, "build_ms": build_ms, "inject_grants_ms": inject_grants_ms,
            "inject_call_ms": inject_call_ms, "decide_ms": decide_ms,
            "replay_ms": replay_ms, "allowed": allowed, "formula_chars": len(formulas[0])}


def representability() -> dict:
    """维度 1：固定契约文本能否表达。"""
    return {
        "bounded_enumeration": "可表达：每条 grant 一组合取，条数与编写时的 grant 数相同",
        "unbounded_existential": "不可表达：析取项数在编写时固定，无法覆盖会话中新增的 grant",
        "measured": "冻结 4 条契约遇到第 5 条 grant 时，离线重算 Oracle=ALLOW、在线=BLOCK",
    }


def maintainability() -> dict:
    """维度 2：grant 变化时的维护代价。"""
    one = auth_library(["mcp__file_server_1__delete_file"], _grants(1))[0]
    two = auth_library(["mcp__file_server_1__delete_file"], _grants(2))[0]
    per_grant_chars = len(two) - len(one)
    # 撤销：契约文本无需改动，只需重注入被撤销的 grant（adapter._sync_grants 已实现）
    return {
        "chars_per_grant": per_grant_chars,
        "add_grant": "必须重新生成契约文本（+{} 字符），或改用未冻结的库".format(per_grant_chars),
        "revoke_grant": "契约文本不变；重注入 revoked 字段即可（已实现，见 state_tests）",
        "expire_grant": "契约文本不变；now 每次调用重注入即可（已实现）",
        "session_restart_required": False,
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    samples: dict[int, list[dict]] = {n: [] for n in SIZES}
    for rep in range(REPEATS):
        for n in SIZES:
            samples[n].append(_one_point(n, rep))

    table = []
    for n in SIZES:
        row = {"n": n, "formula_chars": samples[n][0]["formula_chars"],
               "allowed": all(s["allowed"] for s in samples[n])}
        for key in ("build_ms", "inject_grants_ms", "inject_call_ms", "decide_ms", "replay_ms"):
            row[key] = _pct([s[key] for s in samples[n]])
        table.append(row)

    payload = {
        "environment": {"python": sys.version.split()[0], "repeats": REPEATS, "sizes": SIZES,
                        "note": "单工艺、交错重复；不外推复杂度"},
        "representability": representability(),
        "maintainability": maintainability(),
        "timing": table,
    }
    (OUT / "dynamic_grant.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                            encoding="utf-8")

    print("四段耗时（中位数 ms，括号为 p25/p75；7 次重复）")
    print(f"{'n':>3s} {'chars':>7s} {'build':>16s} {'inject_grants':>16s} "
          f"{'inject_call':>16s} {'decide':>16s} {'replay':>16s}")
    for r in table:
        def cell(k):
            v = r[k]
            return f"{v['median']:.2f}({v['p25']:.2f}/{v['p75']:.2f})"
        print(f"{r['n']:3d} {r['formula_chars']:7d} {cell('build_ms'):>16s} "
              f"{cell('inject_grants_ms'):>16s} {cell('inject_call_ms'):>16s} "
              f"{cell('decide_ms'):>16s} {cell('replay_ms'):>16s}")
    print()
    print("维度 1 静态可表示性:", payload["representability"]["bounded_enumeration"][:20], "...")
    print("维度 2 动态可维护性: 每条新增 grant 需 +{} 字符契约；撤销/过期无需改契约".format(
        payload["maintainability"]["chars_per_grant"]))
    print(f"写盘: {OUT / 'dynamic_grant.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
