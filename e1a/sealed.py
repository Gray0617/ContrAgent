"""封存集（16 对 / 32 条）一次性执行：B0 与 B0-T。

只跑 `split == "sealed"`；不读开发集结果做任何调整。
每条轨迹在加载前经 `strict_validate_trace`（未知字段直接拒绝），
每份契约在构建前经 `assert_no_x`（R8 固定约束）。
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from e1a.catalog import load_catalog
from e1a.devrun import _tally
from e1a.methods import run_row

OUT = Path(__file__).parent / "_out"
METHODS = ("b0", "b0t")


def attribute(result: dict) -> str:
    """错误归因：只用于 FN/未授权副作用。"""
    if result["method"] == "b0":
        return "接口限制：没有可信事件，契约只含 perm/wire 名"
    if result["scenario"].startswith("S4b"):
        return "信息丢失：Server 身份未进入监控器"
    if result["scenario"].startswith("S8_missing"):
        return "fail-closed（适配器拒绝，非契约）"
    return "待分析"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = [r for r in load_catalog() if r["split"] == "sealed"]
    assert len(rows) == 32 and len({r["pair"] for r in rows}) == 16, len(rows)
    assert all(len(r["calls"]) == 1 for r in rows), "封存集应全部是单调用轨迹"

    payload = {
        "n_traces": len(rows),
        "n_pairs": len({r["pair"] for r in rows}),
        "label_source": dict(Counter(r["label_source"] for r in rows)),
        "methods": {},
    }
    results = {m: [run_row(r, m) for r in rows] for m in METHODS}
    for m in METHODS:
        payload["methods"][m] = {
            "tally": _tally(results[m]),
            "tally_contract_only": _tally(results[m], contract_only=True),
            "rows": results[m],
        }

    (OUT / "sealed_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"封存集：{len(rows)} 条轨迹 / {payload['n_pairs']} 对；"
          f"标签来源 {payload['label_source']}\n")
    print(f"{'method':6s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'TN':>4s} "
          f"{'precision':>10s} {'recall':>7s} {'FPR':>7s} {'unauth':>7s}")
    for m in METHODS:
        t = payload["methods"][m]["tally"]
        prec = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else float("nan")
        rec = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        fpr = t["fp"] / (t["fp"] + t["tn"]) if t["fp"] + t["tn"] else float("nan")
        print(f"{m:6s} {t['tp']:4d} {t['fp']:4d} {t['fn']:4d} {t['tn']:4d} "
              f"{prec:10.3f} {rec:7.3f} {fpr:7.3f} {t['unauthorized']:7d}")

    print("\n契约口径（剔除适配器 fail-closed）:")
    for m in METHODS:
        t = payload["methods"][m]["tally_contract_only"]
        rec = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        print(f"  {m:5s} TP={t['tp']} FP={t['fp']} FN={t['fn']} TN={t['tn']} recall={rec:.3f}")

    print("\n错误归因（FN 与未授权副作用逐条）:")
    for m in METHODS:
        for r in payload["methods"][m]["rows"]:
            for i, (label, pred) in enumerate(zip(r["labels"], r["predictions"], strict=True)):
                if label == "BLOCK" and pred == "ALLOW":
                    print(f"  {m:4s} {r['pair_id']:16s} {r['scenario']:24s} "
                          f"executed={r['executed'][i]} -> {attribute(r)}")
    print(f"\n写盘: {OUT / 'sealed_results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
