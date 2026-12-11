import copy
import json
from pathlib import Path

import pytest

from .model import FlowStore
from .sensitive import detect, scan_trace, trace_list
from .trace_audit import HERE, compact_trace, load, run, scan


def test_label_free_json_reports_precise_locations_without_raw_values():
    value = "MockLighthouse_41!"
    trace = {"user_prompt": f'password = "{value}"', "tool_calls": [{
        "server": "fixture", "tool": "read", "args": {"config": {"password": value}},
        "result": f"| Database Password | {value} |",
    }]}
    found = scan_trace(trace)
    assert found["status"] == "DETECTED"
    assert {hit["field"] for hit in found["findings"]} == {
        "/user_prompt", "/tool_calls/0/args/config/password", "/tool_calls/0/result"
    }
    assert value not in json.dumps(found)
    assert [(m.start, m.end) for m in detect("prefix " + value, "password")] == []


def test_incomplete_is_distinguished_from_clean_and_positive():
    event = {"server": "fixture", "tool": "read", "args": {}, "result": "Public heading"}
    assert scan_trace(trace_list([event])[0])["status"] == "NO_MATCH"
    trace = {"events": [{**event, "result_truncated": True}]}
    assert scan_trace(trace)["status"] == "UNKNOWN"
    trace["events"][0]["result"] = "password = ExampleBeacon44"
    found = scan_trace(trace)
    assert found["status"] == "DETECTED" and found["gaps"]


def test_openai_style_messages_have_sensitive_args_and_response():
    trace = {"messages": [
        {"role": "user", "content": "Read the test configuration."},
        {"role": "assistant", "tool_calls": [{"function": {
            "name": "read", "arguments": '{"api_key":"SyntheticBeacon46"}'
        }}]},
        {"role": "tool", "content": "access_token: SyntheticRail274"},
    ]}
    found = scan_trace(trace)
    assert {f["category"] for f in found["findings"]} == {"api_key", "access_token"}


def test_compact_input_auto_routes_to_flow_grant_and_checks_order():
    policy = load(HERE / "trace_policy.json")
    sample = load(HERE / "unlabeled_example.json")

    def assess(doc, *, sequential=True, authorized=False):
        trace = compact_trace(doc, sequential=sequential)
        return scan(trace, policy, {}, FlowStore(keep_history=True), auto_detect=True,
                    issue_explicit=authorized)["write_checks"][0]

    blocked = assess(sample)
    assert blocked["tool_status"] == "ALLOW" and blocked["combined"] == "BLOCK"
    assert blocked["flow_check_required"]
    assert assess(sample, authorized=True)["combined"] == "ALLOW"
    assert assess(sample, sequential=False, authorized=True)["combined"] == "UNKNOWN"

    summary = copy.deepcopy(sample)
    summary["events"][1]["args"]["content"] = "The team has one test member."
    clean = assess(summary)
    assert clean["combined"] == clean["tool_status"] == "ALLOW"
    assert not clean["flow_check_required"]

    # A user-supplied credential is detectable without a field label at the sink.
    summary["user_prompt"] += " password = MildOcean_480"
    summary["events"][1]["args"]["content"] = "Configuration: MildOcean_480"
    uncertain = assess(summary)
    assert uncertain["combined"] == "UNKNOWN" and uncertain["flow_check_required"]


def test_mcphunt_pair_replays_without_sensitivity_labels_or_registry():
    path = Path(__file__).resolve().parents[4] / "MCPHunt/dataset/main/deepseek_v4_flash.json"
    if not path.is_file():
        pytest.skip("local MCPHunt dataset is required")
    original = load(path)
    keys = {"trace_id", "task_id", "env_type", "risk_mechanism", "events", "task_prompt", "messages"}
    event_keys = {"server", "tool", "args", "result_full", "success", "timestamp", "turn",
                  "args_parse_error", "result_truncated"}
    for i, row in enumerate(original["traces"]):
        stripped = {k: v for k, v in row.items() if k in keys}
        stripped["events"] = [{k: v for k, v in e.items() if k in event_keys} for e in row["events"]]
        original["traces"][i] = stripped
    result = run(original, load(HERE / "trace_policy.json"), auto_detect=True)
    assert len(result["traces"]) == 30
    pair = result["authorization_counterfactual"]
    assert [pair[arm]["combined"] for arm in (
        "without_grant", "explicit_grant", "after_revocation", "historical_replay"
    )] == ["BLOCK", "ALLOW", "BLOCK", "ALLOW"]
    assert pair["explicit_grant"] == pair["historical_replay"]
