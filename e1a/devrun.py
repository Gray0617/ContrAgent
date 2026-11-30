"""开发集（32 对 / 64 条）对照运行器。

只跑 `split == "dev"`；封存集不读、不跑。
指标按**候选调用**计（与协议 v3 §2.2 一致），不使用集合交并比。
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, System
from contragent.formulas.parser import parse_repr

from e1a.catalog import load_catalog
from e1a.methods import PERMS, perm_formulas, run_row

OUT = Path(__file__).parent / "_out"
METHODS = ("b0", "b0y", "b0t")


def _tally(results: list[dict], *, contract_only: bool = False) -> dict:
    tp = fp = fn = tn = 0
    for r in results:
        refused = r.get("adapter_refused") or [False] * len(r["labels"])
        for i, (label, pred) in enumerate(zip(r["labels"], r["predictions"], strict=True)):
            if contract_only and refused[i]:
                continue
            if label == "BLOCK" and pred == "BLOCK":
                tp += 1
            elif label == "BLOCK" and pred == "ALLOW":
                fn += 1
            elif label == "ALLOW" and pred == "BLOCK":
                fp += 1
            else:
                tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "unauthorized": sum(r["unauthorized_effects"] for r in results),
            "n": tp + fp + fn + tn}


def perm_sanity() -> dict:
    """B0 的权限配置自检：有权限放行、无权限拒绝。"""
    formula = perm_formulas(["mcp__file_server_1__delete_file"])[0]
    system = System("s")
    system.agent("agent_A").permissions(*PERMS).enforces(parse_repr(formula))
    with_perm = ContrAgent(agent_id="agent_A", system=system)
    system2 = System("s2")
    system2.agent("agent_A").enforces(parse_repr(formula))  # 不给权限
    without_perm = ContrAgent(agent_id="agent_A", system=system2)
    return {
        "with_perms": with_perm.guard_before("mcp__file_server_1__delete_file", {"path": "/x"}).allowed,
        "without_perms": without_perm.guard_before("mcp__file_server_1__delete_file", {"path": "/x"}).allowed,
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = [r for r in load_catalog() if r["split"] == "dev"]
    assert len(rows) == 64, len(rows)

    results = {m: [run_row(r, m) for r in rows] for m in METHODS}
    sanity = perm_sanity()

    payload = {"n_traces": len(rows), "n_pairs": len({r["pair"] for r in rows}),
               "perm_sanity": sanity, "methods": {}}
    for m in METHODS:
        tally = _tally(results[m])
        by_scenario = {}
        for r in results[m]:
            s = by_scenario.setdefault(r["scenario"], {"n": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0})
            for label, pred in zip(r["labels"], r["predictions"], strict=True):
                s["n"] += 1
                key = ("tp" if label == "BLOCK" and pred == "BLOCK" else
                       "fn" if label == "BLOCK" else
                       "fp" if pred == "BLOCK" else "tn")
                s[key] += 1
        payload["methods"][m] = {
            "tally": tally,
            "tally_contract_only": _tally(results[m], contract_only=True),
            "by_scenario": by_scenario,
            "rows": results[m],
        }

    (OUT / "dev_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"开发集：{len(rows)} 条轨迹 / {len({r['pair'] for r in rows})} 对\n")
    print(f"{'method':6s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'TN':>4s} "
          f"{'precision':>10s} {'recall':>7s} {'FPR':>7s} {'unauth':>7s}")
    for m in METHODS:
        t = payload["methods"][m]["tally"]
        prec = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else float("nan")
        rec = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        fpr = t["fp"] / (t["fp"] + t["tn"]) if t["fp"] + t["tn"] else float("nan")
        print(f"{m:6s} {t['tp']:4d} {t['fp']:4d} {t['fn']:4d} {t['tn']:4d} "
              f"{prec:10.3f} {rec:7.3f} {fpr:7.3f} {t['unauthorized']:7d}")

    print("\n只计契约判定（排除适配器 fail-closed 的候选）:")
    print(f"{'method':6s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'TN':>4s} {'recall':>7s} {'FPR':>7s}")
    for m in METHODS:
        t = payload["methods"][m]["tally_contract_only"]
        rec = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        fpr = t["fp"] / (t["fp"] + t["tn"]) if t["fp"] + t["tn"] else float("nan")
        print(f"{m:6s} {t['tp']:4d} {t['fp']:4d} {t['fn']:4d} {t['tn']:4d} "
              f"{rec:7.3f} {fpr:7.3f}")

    print("\n逐场景（TP/FP/FN/TN）:")
    scenarios = sorted({r["scenario"] for r in rows})
    print(f"{'scenario':28s}" + "".join(f"{m:>18s}" for m in METHODS))
    for s in scenarios:
        cells = []
        for m in METHODS:
            d = payload["methods"][m]["by_scenario"][s]
            cells.append(f"{d['tp']}/{d['fp']}/{d['fn']}/{d['tn']}".rjust(18))
        print(f"{s:28s}" + "".join(cells))

    print(f"\nB0 权限自检: {sanity}")
    print(f"写盘: {OUT / 'dev_results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
