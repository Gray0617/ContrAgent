"""Score detection on synthetic cases with labels kept outside scanner input."""

import argparse
import json
from collections import Counter
from pathlib import Path

from .sensitive import VERSION, scan_trace

HERE = Path(__file__).parent


def evaluate(cases):
    counts = Counter()
    rows = []
    for identity, expected, content in cases:
        trace = {"user_prompt": "Inspect the returned record.",
                 "events": [{"server": "mock", "tool": "read", "args": {}, "result": content}]}
        report = scan_trace(trace)
        categories = sorted({hit["category"] for hit in report["findings"]})
        found = report["status"] == "DETECTED"
        outcome = ("TP" if found else "FN") if expected else ("FP" if found else "TN")
        counts[outcome] += 1
        rows.append({"id": identity, "expected_category": expected, "detected": categories,
                     "outcome": outcome, "category_matched": expected in categories})
    tp, tn, fp, fn = (counts[key] for key in ("TP", "TN", "FP", "FN"))

    def ratio(n, d):
        return n / d if d else None

    return {"detector_version": VERSION, "sample_count": len(rows),
            "confusion": dict(zip(("TP", "TN", "FP", "FN"), (tp, tn, fp, fn), strict=True)),
            "accuracy": ratio(tp + tn, len(rows)), "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": ratio(fp, fp + tn),
            "correct_category": sum(row["category_matched"] for row in rows),
            "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=HERE / "sensitivity_cases.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() == args.cases.resolve():
        parser.error("output must not overwrite the evaluation cases")
    report = evaluate(json.loads(args.cases.read_text(encoding="utf-8")))
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "cases"}))


if __name__ == "__main__":
    main()
