from dataclasses import replace

from .experiment import (
    DST,
    EXPECTED,
    ORIGINAL,
    REPORT,
    SHARED,
    SRC,
    build_monitor,
    content_version,
    run_experiment,
)
from .model import Mode


def test_paired_intents_use_same_payload_and_destination():
    cases = {case["case"]: case for case in run_experiment()["methods"]["flow_versioned"]["cases"]}
    allowed = cases["explicit_original"]
    blocked = cases["summary_intent_original"]
    assert allowed["write"]["write"] == blocked["write"]["write"]
    assert allowed["granted"] and not blocked["granted"]
    assert allowed["server_write_effects"][0]["ok"]
    assert allowed["stored_content_version"] == content_version(ORIGINAL)
    assert blocked["server_write_effects"] == []
    assert not blocked["server_state_changed"]


def test_versioned_suite_matches_expected_decisions_and_server_effects():
    outcomes = run_experiment()["methods"]["flow_versioned"]
    assert len(outcomes["cases"]) == len(EXPECTED)
    for case in outcomes["cases"]:
        allowed = EXPECTED[case["case"]] == "ALLOW"
        assert case["write"]["verdict"]["status"] == EXPECTED[case["case"]], case["case"]
        assert case["write"]["dispatched"] is allowed, case["case"]
        assert case["write"]["succeeded"] is allowed, case["case"]
        assert len(case["server_write_effects"]) == int(allowed), case["case"]
        if not allowed:
            assert not case["server_state_changed"], case["case"]
        else:
            assert case["stored_content_version"] == case["read"]["source"]["version"]


def test_revocation_separates_current_check_from_historical_audit():
    for mode, historical in [(Mode.CURRENT_ONLY, "BLOCK"), (Mode.VERSIONED, "ALLOW")]:
        monitor = build_monitor("revoked", mode)
        grant = monitor.issue_for_task(expires=20)
        assert grant is not None
        ref = monitor.read(SRC, REPORT)
        initial = monitor.write(ref, DST, SHARED)
        assert initial.succeeded
        monitor.flows.revoke(grant.grant_id)
        assert not monitor.write(ref, DST, SHARED).dispatched
        effects = list(monitor.servers[DST].effects)
        assert monitor.audit(initial).status == historical
        assert monitor.recheck(initial).status == "BLOCK"
        assert monitor.servers[DST].effects == effects


def test_missing_historical_snapshot_stays_unknown():
    monitor = build_monitor("explicit_original", Mode.VERSIONED)
    monitor.issue_for_task(expires=20)
    initial = monitor.write(monitor.read(SRC, REPORT), DST, SHARED)
    assert initial.succeeded
    assert monitor.audit(replace(initial, flow_version=99)).status == "UNKNOWN"
