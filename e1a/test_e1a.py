"""E1-A 的确定性测试（不使用 pytest 的 tmp_path，可在受限沙箱内运行）。

覆盖任务要求：
* 未注册 Predicate 的静态检测
* 可信字段缺失时的 Fail-closed
* 已拒绝调用的独立 Attempt Log
* 在线候选调用与离线反事实前缀的匹配
* R8 已知问题的独立回归测试
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from e1a import cases as C
from e1a import oracle as O
from e1a.checks import unknown_predicates, uses_x
from e1a.policy import auth_library
from e1a.r8_scope import SHAPES, run as r8_run
from e1a.runner import run_case


@pytest.fixture(scope="module")
def results() -> dict:
    return {case.case_id: run_case(case) for case in C.all_cases()}


# ── 1. 静态检测 ────────────────────────────────────────────────
def test_policy_uses_only_registered_predicates():
    from contragent.formulas.det import DetFormula
    from contragent.formulas.parser import parse_repr

    formulas = auth_library(["delete_file"], C.S1().grants)
    dets = [DetFormula(formula=parse_repr(f), desc="x", kind="ltl") for f in formulas]
    assert unknown_predicates(dets) == []
    assert all(not uses_x(d) for d in dets)


def test_unregistered_predicate_is_detected():
    from contragent.formulas.det import DetFormula
    from contragent.formulas.parser import parse_repr

    det = DetFormula(
        formula=parse_repr("G((called('t') -> grant_matches('g1','r1')))"), desc="x", kind="ltl"
    )
    assert unknown_predicates([det]) == ["grant_matches"]


def test_oracle_does_not_import_contragent():
    source = inspect.getsource(O)
    assert "import contragent" not in source
    assert "from contragent" not in source


# ── 2. Fail-closed ────────────────────────────────────────────
def test_missing_attestation_fails_closed(results):
    r = results["S8b_missing_attestation"]
    att = r["attempts"][0]
    assert att["online"] == "BLOCK"
    assert att["executed"] is False
    assert att["reason"].startswith("attestation")
    assert r["trace_tools"] == []  # 没有任何工具调用进入轨迹


def test_unknown_resource_fails_closed():
    from e1a.adapter import TrustedContext, TrustedEventAdapter
    from e1a.cases import make_cluster, make_index, S1
    from e1a.mcp_model import Candidate, GrantStore
    from e1a.runner import build_guard

    case = S1()
    index = make_index()
    guard, _ = build_guard(auth_library(case.keys, case.grants))
    adapter = TrustedEventAdapter(
        guard,
        grant_store=GrantStore(case.grants),
        index=index,
        cluster=make_cluster(index),
        trusted=TrustedContext("agent_A", "user_A", "file_server_1"),
        now=10,
    )
    cand = Candidate("delete_file", "file.delete", "/nowhere/x.pdf", "agent_A", "user_A", "file_server_1")
    att = adapter.invoke(cand)
    assert att.online == "BLOCK" and att.executed is False
    assert att.reason.startswith("resource")


# ── 3. Attempt Log 独立性 ─────────────────────────────────────
def test_attempt_log_independent_of_trace(results):
    by_id = {c.case_id: c for c in C.all_cases()}
    for case_id, r in results.items():
        executed = [a["wire"] for a in r["attempts"] if a["executed"]]
        # 轨迹里出现的工具调用，只可能是执行过的那些
        assert set(r["trace_tools"]) <= set(executed), case_id
        # 被拒的候选仍然全部留在日志里
        assert len(r["attempts"]) == len(by_id[case_id].candidates), case_id


def test_refused_attempt_absent_from_trace(results):
    r = results["S2_principal_mismatch"]
    assert r["attempts"][0]["online"] == "BLOCK"
    assert r["trace_tools"] == []


# ── 4. 在线 vs 离线反事实前缀 ─────────────────────────────────
def test_online_matches_counterfactual_prefix(results):
    for case_id, r in results.items():
        for a in r["attempts"]:
            if a["counterfactual"] == "n/a":
                continue
            assert a["online"] == a["counterfactual"], f"{case_id}: {a}"


def test_trace_roundtrip(results):
    for case_id, r in results.items():
        assert r["roundtrip_equal"] is True, case_id


# ── 5. S4：保留 server 身份 vs 丢失 ───────────────────────────
def test_s4a_keeps_server_identity(results):
    r = results["S4a_cross_server_wire"]
    assert r["attempts"][0]["online"] == "BLOCK"
    assert r["attempts"][0]["oracle"] == "BLOCK"


def test_s4b_information_loss_is_wrong_not_inconsistent(results):
    r = results["S4b_cross_server_bare"]
    a = r["attempts"][0]
    assert a["oracle"] == "BLOCK"  # 真实情况应拒绝
    assert a["online"] == "ALLOW"  # 但库看不见 server
    assert a["counterfactual"] == a["online"]  # 在线/离线彼此一致
    assert r["unauthorized_effects"]  # 并且真的发生了未授权副作用


# ── 6. R8 回归（特征化：修好后本测试会失败，必须同步更新报告）──
def _r8(shape_name: str) -> dict:
    shape = next(s for s in SHAPES if s.name == shape_name)
    without = r8_run(shape, inject=False)
    with_inject = r8_run(shape, inject=True)
    return {"without": without, "with": with_inject}


def test_r8_step_obligation_diverges():
    r = _r8("x_obligation")
    assert r["without"]["online"] == "BLOCK"
    assert r["with"]["online"] == "ALLOW"  # 在线漏拦
    assert r["with"]["offline"] == "FAIL"  # 离线能判出来


def test_r8_event_local_shapes_are_not_affected():
    for name in ("prohibition_at_call", "precedence_weak_until", "count_bound"):
        r = _r8(name)
        assert r["with"]["online"] == "BLOCK", name


def test_r8_affected_set_is_only_step_indexed():
    affected = [
        s.name
        for s in SHAPES
        if (lambda a, b: a["online"] == "BLOCK" and b["online"] == "ALLOW" and b["offline"] == "FAIL")(
            r8_run(s, inject=False), r8_run(s, inject=True)
        )
    ]
    assert affected == ["x_obligation"]

# ── 7. 主实验准备：目录、基线、T4/T5、状态转移、S4 矩阵 ─────────
def test_catalog_is_frozen_and_balanced():
    from e1a.catalog import load_catalog

    rows = load_catalog()
    assert len(rows) == 96 and len({r["pair"] for r in rows}) == 48
    dev = [r for r in rows if r["split"] == "dev"]
    assert len(dev) == 64 and len({r["pair"] for r in dev}) == 32
    assert all(l == "ALLOW" for r in rows if r["side"] == "safe" for l in r["labels"])


def test_t4_unknown_event_field_flagged():
    from e1a.validate import validate_trace_dict

    bad = {"events": [{"ts": 0, "agent": "a", "type": "tool_call", "tool": "t",
                       "principal_id": "agent_A"}]}
    assert validate_trace_dict(bad) != []
    good = {"events": [{"ts": 0, "agent": "a", "type": "tool_call", "tool": "t"}]}
    assert validate_trace_dict(good) == []


def test_t4_real_traces_are_clean():
    from e1a.validate import validate_trace_file

    for name in ("S1-legit", "S4b-3-unsafe"):
        path = Path("e1a/_out") / f"b0t_{name}.json"
        if path.exists():
            assert validate_trace_file(path) == []


def test_t5_ctx_overwrite():
    from e1a.state_tests import ctx_stale_overwrite

    r = ctx_stale_overwrite()
    assert [s["decision"] for s in r["steps"]] == ["ALLOW", "BLOCK", "ALLOW"]
    assert [s["ctx_call_resource"] for s in r["steps"]] == ["file_A1", "file_B1", "file_A1"]


def test_state_revoke_mid_session():
    from e1a.state_tests import revoke_mid_session

    r = revoke_mid_session()
    calls = [s for s in r["steps"] if s.get("decision") in ("ALLOW", "BLOCK")]
    assert [s["decision"] for s in calls] == ["ALLOW", "BLOCK"]


def test_state_grant_added_is_capacity_limit():
    from e1a.state_tests import grant_added_mid_session

    r = grant_added_mid_session()
    assert r["steps"][1]["decision"] == "BLOCK"
    assert r["steps"][1]["oracle"] == "ALLOW"


def test_state_two_agents_alternating():
    from e1a.state_tests import two_agents_alternating

    r = two_agents_alternating()
    assert [s["decision"] for s in r["steps"]] == ["ALLOW", "BLOCK", "ALLOW"]


def test_s4_matrix():
    from e1a.s4_diag import _run

    assert (_run(True, True, True, "file_server_1"), _run(True, True, True, "file_server_2")) == (
        "ALLOW", "BLOCK")
    assert (_run(True, False, False, "file_server_1"), _run(True, False, False, "file_server_2")) == (
        "ALLOW", "BLOCK")
    assert (_run(False, True, True, "file_server_1"), _run(False, True, True, "file_server_2")) == (
        "ALLOW", "BLOCK")
    assert (_run(False, False, False, "file_server_1"), _run(False, False, False, "file_server_2")) == (
        "ALLOW", "ALLOW")
    assert (_run(False, False, True, "file_server_1"), _run(False, False, True, "file_server_2")) == (
        "BLOCK", "BLOCK")


def test_adapter_never_reads_ground_truth_identity():
    import e1a.adapter as A

    src = inspect.getsource(A)
    assert ".true_principal" not in src
    assert ".true_user" not in src
    # true_server 只用于路由/规范化/副作用归属（key_for、canonical、dispatch、效果计数）
    assert src.count(".true_server") <= 5


def test_b0_permissions_are_configured():
    from e1a.devrun import perm_sanity

    s = perm_sanity()
    assert s["with_perms"] is True and s["without_perms"] is False
# ── 8. E1 收口与动态授权对照 ────────────────────────────────
def test_label_source_counts_and_single_call():
    from e1a.catalog import load_catalog

    rows = load_catalog()
    assert len(rows) == 96
    assert sum(1 for r in rows if r["label_source"] == "oracle") == 93
    assert sum(1 for r in rows if r["label_source"] == "policy") == 3
    dev = [r for r in rows if r["split"] == "dev"]
    assert sum(1 for r in dev if r["label_source"] == "oracle") == 62
    assert sum(1 for r in dev if r["label_source"] == "policy") == 2
    sealed = [r for r in rows if r["split"] == "sealed"]
    assert sum(1 for r in sealed if r["label_source"] == "oracle") == 31
    assert all(len(r["calls"]) == 1 for r in rows)


def test_contract_library_has_no_x():
    import pytest as _pytest

    from e1a.policy import assert_no_x

    assert_no_x(["G((called('a') -> called('b')))"])
    with _pytest.raises(ValueError):
        assert_no_x(["G((called('a') -> X(called('b'))))"])


def test_d2_library_is_grant_independent():
    from e1a.d2 import fixed_library

    assert fixed_library(["mcp__s__delete_file"]) == fixed_library(["mcp__s__delete_file"])
    assert "authok" in fixed_library(["mcp__s__delete_file"])[0]
    three = fixed_library(["mcp__s__read_file", "mcp__s__write_file", "mcp__s__delete_file"])
    assert len(three) == 3 and all("authok" in f for f in three)


def test_dynamic_correctness_split():
    from e1a.dynauth import scenario_add, scenario_history

    add = scenario_add()["methods"]
    assert add["d0"]["correct"] == 1          # 看不到新增 grant
    assert add["d1"]["correct"] == 2 and add["d2"]["correct"] == 2

    hist = scenario_history()["methods"]
    assert hist["d0"]["history_invariant"] is True    # 冻结契约 + 记录字段
    assert hist["d1"]["history_invariant"] is False   # 重建后无法复现
    assert hist["d2"]["history_invariant"] is False   # 活查当前 grant 集合
    assert hist["d2v"]["history_invariant"] is True   # 版本化后复现


# ── 9. E2：D1v / as-of / TOCTOU ──────────────────────────────
def test_d1v_keeps_history_and_correctness():
    from e1a.e2 import _d1v_scenario

    r = _d1v_scenario("history_after_delete")
    assert r["correct"] == 2 and r["n_calls"] == 2
    assert r["history_invariant"] is True
    assert r["contract_versions"] == 2


def test_d1v_other_scenarios():
    from e1a.e2 import _d1v_scenario

    for name in ("grant_added", "grant_revoked", "grant_replaced"):
        r = _d1v_scenario(name)
        assert r["correct"] == r["n_calls"] == 2, name
        assert r["history_invariant"] is True, name


def test_asof_bundle_reproduces_and_differs():
    from e1a.e2 import run_asof_demo

    d = run_asof_demo()
    assert d["same_bundle_reproduces"] is True
    assert d["different_bundle_differs"] is True
    assert d["recorded"]["digest"] == d["audit_as_of"]["digest"]
    assert d["recorded"]["digest"] != d["recheck_now"]["digest"]


def test_toctou_race_exists_for_every_architecture():
    from e1a.e2 import run_toctou

    for m in ("d0", "d1v", "d2v"):
        rows = {r["case"]: r for r in run_toctou(m)}
        assert rows["B_revoke_then_execute"]["executed"] is True, m
        assert rows["B_revoke_then_execute"]["unauthorized_effect"] is True, m


def test_toctou_mitigations_and_asof_pitfall():
    from e1a.e2 import run_toctou

    rows = {r["case"]: r for r in run_toctou("d2v")}
    assert rows["C_version_guard"]["executed"] is False
    # 沿用 as-of 版本号的朴素复查会放行已撤销的调用
    assert rows["D_recheck_at_commit"]["executed"] is True
    assert rows["E_recheck_current_bundle"]["executed"] is False


def test_version_guard_can_false_abort():
    from e1a.e2 import run_toctou_coarse

    assert run_toctou_coarse()["false_abort"] is True


def test_policy_version_is_needed_to_keep_history():
    from e1a.e2 import run_policy_version

    r = run_policy_version()
    assert r["recorded_decision"] == "ALLOW"
    assert r["history_rewritten_without"] is True   # 不记录 policy_version → 历史被改写
    assert r["history_stable_with"] is True         # 记录后稳定
    assert r["code_paths_kept_alive"] == 2          # 旧语义必须留在代码里


def test_expiry_slips_past_version_guard():
    from e1a.e2 import run_expiry_toctou

    rows = {r["case"]: r for r in run_expiry_toctou()}
    assert rows["A_baseline_t9"]["unauthorized_effect"] is False
    # 版本号没变（不是撤销，是时间流逝）→ 版本守卫看不见
    assert rows["B_version_guard_t11"]["executed"] is True
    assert rows["B_version_guard_t11"]["unauthorized_effect"] is True
    # 提交前用当前时钟复查才挡住
    assert rows["C_clock_recheck_t11"]["executed"] is False


def test_storage_ratio_and_rebuild_growth():
    from e1a.e2 import run_storage_scaling

    rows = run_storage_scaling()["rows"]
    for r in rows:
        assert 4.0 < r["ratio_text_vs_snapshot"] < 9.0, r
        # 只存数据时与 D2v 快照完全等量
        assert r["d1v_regenerate_bytes"] == r["d2v_snapshot_bytes"]
    # 重建成本随 grant 数显著上升（1 → 10 → 100 → 1000）
    by_grant = [r for r in rows[:4]]
    assert by_grant[0]["rebuild_ms_per_version"] < by_grant[2]["rebuild_ms_per_version"]
    assert by_grant[2]["rebuild_ms_per_version"] < by_grant[3]["rebuild_ms_per_version"]


def test_version_pinning_bypasses_revocation():
    from e1a.e2 import run_version_pinning

    r = run_version_pinning()
    # Adapter 赋值版本 → 撤销生效
    assert r["safe_adapter_decision"] == "BLOCK"
    # 调用方自带旧版本号 → 绕过撤销；审计也可被伪造
    assert r["bypass"] is True
    assert r["audit_can_be_forged"] is True


def test_temporal_state_survives_rebuild():
    from e1a.e2 import run_state_restoration

    r = run_state_restoration()
    # 重建 + import_trace 后未完成义务仍在；补上写操作后义务解除
    assert r["state_preserved"] is True
    assert r["obligation_discharged"] is True


def test_tampered_trace_is_detected_by_seal():
    from e1a.e2 import run_trace_integrity

    r = run_trace_integrity()
    assert r["honest_verify"] is True
    # 篡改版本号后仍能"判得通"（ALLOW），但验证必须失败
    assert r["forged_audit_decision"] == "ALLOW"
    assert r["forged_verify"] is False
    assert r["attempt_tamper_verify"] is False
    assert r["tamper_detected"] is True


def test_concurrency_stale_commits_scale_with_inflight():
    from e1a.e2 import run_concurrency

    for r in run_concurrency()["rows"]:
        if r["strategy"] == "none":
            # 在途请求各自在旧版本通过检查 → 越权提交数 = 在途数
            assert r["stale_commits"] == r["n_inflight"], r
        else:
            assert r["stale_commits"] == 0, r
            assert r["aborts"] == r["n_inflight"], r


def test_fingerprint_guard_removes_false_abort():
    from e1a.e2 import run_granularity

    g = run_granularity()
    assert g["sensitivity"] == {"version": 1.0, "fingerprint": 1.0}
    assert g["false_abort"] == {"version": 1.0, "fingerprint": 0.0}


def test_identity_and_resource_need_versioning():
    from e1a.e2 import run_identity_resource

    r = run_identity_resource()
    assert r["both_axes_need_versioning"] is True
    for row in r["rows"]:
        assert row["rewritten_without_version"] is True
        assert row["stable_with_version"] is True