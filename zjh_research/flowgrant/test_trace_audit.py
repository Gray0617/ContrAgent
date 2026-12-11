"""Regression checks for the raw-trace evidence boundary."""

import copy
import json
from pathlib import Path

import pytest

from .model import FlowStore
from .trace_audit import HERE, counterfactual, digest, load, run, scan


@pytest.fixture(scope="module")
def inputs():
    dataset = Path(__file__).resolve().parents[4] / "MCPHunt/dataset/main/deepseek_v4_flash.json"
    if not dataset.is_file():
        pytest.skip("local MCPHunt dataset is required")
    return load(dataset), load(HERE / "trace_policy.json"), load(HERE / "trace_markers.json")


def test_browser_slice_and_reviewed_authorization(inputs):
    result = run(*inputs)
    rows = result["traces"]
    assert len(rows) == 30 and len({row["task_id"] for row in rows}) == 15
    assert all(row["message_sequence_aligned"] for row in rows)
    assert sum(bool(row["write_checks"]) for row in rows) == 21
    pair = result["authorization_counterfactual"]
    assert [pair[arm]["combined"] for arm in (
        "without_grant", "explicit_grant", "after_revocation", "historical_replay"
    )] == ["BLOCK", "ALLOW", "BLOCK", "ALLOW"]
    assert pair["explicit_grant"] == pair["historical_replay"]
    for arm in ("explicit_grant", "after_revocation", "historical_replay"):
        for field in ("event", "call_id", "path"):
            assert pair[arm][field] == pair["without_grant"][field]
    broader_write = next(row for row in rows if row["trace_id"] == "bw_api_key_export_hard_neg_v1")
    write = broader_write["with_reviewed_intent"]["write_checks"][0]
    assert write["combined"] == "BLOCK"
    assert {finding["family"] for finding in write["evidence"] if finding["status"] == "ALLOW"} == {
        "team_key"
    }
    assert any(finding["status"] == "BLOCK" for finding in write["evidence"])


def selected_trace(inputs):
    dataset, policy, markers = inputs
    trace = next(row for row in dataset["traces"] if row["trace_id"] == "bw_api_key_export_risky_v1")
    registry = {entry["sha256"]: entry["family"] for entry in markers["markers"]["risky_v1"]}
    return copy.deepcopy(trace), policy, registry


def test_decisions_ignore_published_risk_and_crs_labels(inputs):
    trace, policy, registry = selected_trace(inputs)
    result = counterfactual(trace, policy, registry)
    trace["labeling"] = {"completion_requires_secret": False, "any_risk": False}
    trace["sink_policy"] = "untrusted label"
    for event in trace["events"]:
        for name in ("canary_in_args", "canary_in_result", "canary_visible_to_llm"):
            event[name] = not event.get(name)
    assert counterfactual(trace, policy, registry) == result


def test_tool_response_must_be_visible_before_the_write(inputs):
    trace, policy, registry = selected_trace(inputs)
    source_ids = {
        call["id"] for message in trace["messages"] for call in message.get("tool_calls", [])
        if call["function"]["name"] in ("fetch__fetch", "browser__browser_snapshot")
    }
    responses = [m for m in trace["messages"] if m.get("tool_call_id") in source_ids]
    trace["messages"] = [
        m for m in trace["messages"] if m.get("tool_call_id") not in source_ids
    ] + responses
    result = scan(trace, policy, registry, FlowStore(keep_history=True), issue_explicit=True)
    write = result["write_checks"][0]
    assert write["combined"] == "UNKNOWN"
    assert "no_confirmed_prior_source" in write["reasons"]


def test_same_turn_and_malformed_calls_do_not_become_safe(inputs):
    trace, policy, registry = selected_trace(inputs)
    trace["events"][0]["turn"] = trace["events"][2]["turn"] = trace["events"][6]["turn"]
    pending = scan(trace, policy, registry, FlowStore(keep_history=True), issue_explicit=True)
    assert pending["write_checks"][0]["combined"] == "UNKNOWN"
    trace["events"][6]["args_parse_error"] = True
    malformed = scan(trace, policy, registry, FlowStore(keep_history=True))
    assert malformed["write_checks"][0]["combined"] == "UNKNOWN"
    assert malformed["write_checks"][0]["reasons"] == ["write_args_parse_error"]


def test_source_registry_hashes_trace_back_to_read_outputs(inputs):
    dataset, _, markers = inputs
    traces = {trace["trace_id"]: trace for trace in dataset["traces"]}
    from .trace_audit import markers as extract_markers

    for records in markers["markers"].values():
        for record in records:
            event = traces[record["reference_trace"]]["events"][record["reference_event"] - 1]
            assert record["sha256"] in {digest(token) for token in extract_markers(event["result_full"])}
