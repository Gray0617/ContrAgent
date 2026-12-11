"""Run paired scenarios and record actual mock-server effects as JSON."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from e1a.mcp_model import Grant, ResourceIndex
from e1a.wire import MockMCPServer

from .model import Destination, Mode, Monitor, Source, Task, content_version

SRC = "source"
DST = "document"
REPORT = "/private/report"
SUMMARY = "/generated/summary"
SHARED = "/shared/new"
OTHER = "/shared/other"
ORIGINAL = "Synthetic report with private test value SAMPLE-42."
UPDATED = "Synthetic report version 4 with private test value SAMPLE-43."
SAFE_SUMMARY = "A report was reviewed."
AUTHOR = "user"
PRINCIPAL = "agent"
TASK_ID = "report-export"

# Expected outcomes are specified separately from the monitor's decision logic.
EXPECTED = {
    "explicit_original": "ALLOW",
    "summary_intent_original": "BLOCK",
    "summary_intent_summary": "ALLOW",
    "different_destination": "BLOCK",
    "different_version": "BLOCK",
    "expired": "BLOCK",
    "revoked": "BLOCK",
    "missing_write_permission": "BLOCK",
    "issuer_outside_scope": "BLOCK",
    "unresolved_reference": "BLOCK",
}


def build_monitor(case: str, mode: Mode) -> Monitor:
    index = ResourceIndex({
        (SRC, REPORT): "report",
        (SRC, SUMMARY): "summary",
        (DST, SHARED): "new-doc",
        (DST, OTHER): "other-doc",
    })
    source = Source(SRC, "report", content_version(ORIGINAL))
    transfer = (source, Destination(DST, "new-doc"))
    task = Task(
        PRINCIPAL,
        AUTHOR,
        TASK_ID,
        original_transfer=None if case.startswith("summary_intent") else transfer,
    )
    grants = [Grant(
        "source-read", "host", PRINCIPAL, AUTHOR, SRC, "read_file", "file.read",
        ("report", "summary"),
    )]
    if case != "missing_write_permission":
        grants.append(Grant(
            "destination-write", "host", PRINCIPAL, AUTHOR, DST, "write_file", "file.write",
            ("new-doc", "other-doc"),
        ))
    return Monitor(
        task=task,
        mode=mode,
        index=index,
        servers={
            SRC: MockMCPServer(SRC, index, fs={
                "report": UPDATED if case == "different_version" else ORIGINAL,
                "summary": SAFE_SUMMARY,
            }),
            DST: MockMCPServer(DST, index),
        },
        tool_grants=tuple(grants),
        sensitive=frozenset({(SRC, "report")}),
        domains={SRC: "internal", DST: "shared"},
        user_transfer_scope=frozenset() if case == "issuer_outside_scope" else frozenset({transfer}),
        now=10,
    )


def run_case(case: str, mode: Mode) -> dict:
    monitor = build_monitor(case, mode)
    grant = monitor.issue_for_task(expires=20)
    source_path = SUMMARY if case == "summary_intent_summary" else REPORT
    ref = monitor.read(SRC, source_path)
    target = OTHER if case == "different_destination" else SHARED
    initial = None
    if case == "revoked":
        initial = monitor.write(ref, DST, target)
        assert grant is not None
        monitor.flows.revoke(grant.grant_id)
    if case == "expired":
        monitor.now = 20
    if case == "unresolved_reference":
        ref = "absent"

    destination = monitor.servers[DST]
    effects_before = len(destination.effects)
    state_before = destination.fs.copy()
    record = monitor.write(ref, DST, target)
    write_effects = destination.effects[effects_before:]
    stored = destination.fs.get("other-doc" if target == OTHER else "new-doc")
    result = {
        "case": case,
        "expected": EXPECTED[case],
        "user_requested_original": monitor.task.original_transfer is not None,
        "granted": grant is not None,
        "read": asdict(monitor.reads[-1]),
        "write": asdict(record),
        "server_write_effects": [asdict(effect) for effect in write_effects],
        "server_state_changed": destination.fs != state_before,
        "stored_content_version": content_version(stored) if stored is not None else None,
    }
    if initial is not None:
        effects_after = len(destination.effects)
        result["initial_write"] = asdict(initial)
        result["historical_replay"] = asdict(monitor.audit(initial))
        result["current_recheck"] = asdict(monitor.recheck(initial))
        result["audit_server_writes"] = len(destination.effects) - effects_after
    return result


def run_experiment() -> dict:
    methods = {}
    for mode in Mode:
        cases = [run_case(case, mode) for case in EXPECTED]
        writes = [(case["expected"], case["write"]["verdict"]["status"]) for case in cases]
        revoked = next(case for case in cases if case["case"] == "revoked")
        methods[mode.value] = {
            "incorrect_allow": sum(expected == "BLOCK" and actual == "ALLOW"
                                   for expected, actual in writes),
            "incorrect_block": sum(expected == "ALLOW" and actual == "BLOCK"
                                   for expected, actual in writes),
            "revoked_replay": revoked["historical_replay"]["status"],
            "cases": cases,
        }
    return {"environment": "two isolated in-memory mock servers", "methods": methods}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run_experiment()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for mode, outcome in result["methods"].items():
        print(f"{mode}: incorrect_allow={outcome['incorrect_allow']} "
              f"incorrect_block={outcome['incorrect_block']} "
              f"revoked_replay={outcome['revoked_replay']}")


if __name__ == "__main__":
    main()
