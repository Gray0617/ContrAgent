"""E2：D1v（契约版本化）、as-of 授权包、TOCTOU 执行竞态。

三件事各自回答 E2 的一个问题：
1. **D1v**：给 D1 加上契约版本历史，能否在不破坏历史语义的前提下处理动态 Grant？
2. **AuthBundle**：as-of 判定的最小版本化数据结构与两个查询接口。
3. **TOCTOU**：检查通过、提交前授权被撤销，会不会真的执行；两种缓解的代价。
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import Trace  # noqa: E402

from e1a import dynauth  # noqa: E402
from e1a.adapter import TrustedEventAdapter  # noqa: E402
from e1a.mcp_model import GrantStore  # noqa: E402
from e1a.policy import assert_no_x, auth_library  # noqa: E402
from e1a.wire import MockCluster  # noqa: E402

OUT = Path(__file__).parent / "_out"


# ── D1v：契约版本化的 D1 ──────────────────────────────────────
class SessionD1v:
    """D1 + 保留每一版 Contract，并给每个事件记录当时的契约版本。"""

    def __init__(self, grants, clock: int = dynauth.NOW, tag: str = "d1v",
                 custom: list[str] | None = None) -> None:
        self.method = "d1v"
        self.custom = custom
        self.store = GrantStore(grants)
        self.clock = clock
        self.tag = tag
        self.cluster = MockCluster(dynauth.INDEX)
        self.cluster.seed({f"file_A{i}": "c" for i in (1, 2, 3)})
        self.contracts: list[list[str]] = []
        self.rebuilds = 0
        self.rebuild_ms: list[float] = []
        self.restore_ms: list[float] = []
        self.build_ms = 0.0
        self.calls: list[dict] = []
        self._build(initial=True)

    @property
    def version(self) -> int:
        return len(self.contracts) - 1

    def _formulas(self) -> list[str]:
        if self.custom is not None:
            return list(self.custom)
        return auth_library(dynauth.KEYS, self.store.all())

    def _build(self, *, initial: bool = False) -> None:
        old = None if initial else Trace.from_dict(self.guard.trace.to_dict())
        formulas = self._formulas()
        assert_no_x(formulas)
        self.contracts.append(formulas)  # 契约版本历史：每版一份
        t0 = time.perf_counter()
        self.guard = dynauth._guard(formulas, OUT / f"_d1v_{self.tag}_{self.version}.json")
        self.build_ms = (time.perf_counter() - t0) * 1000
        self.adapter = TrustedEventAdapter(
            self.guard,
            grant_store=self.store,
            index=dynauth.INDEX,
            cluster=self.cluster,
            trusted=dynauth.TRUSTED,
            now=self.clock,
            wire_names=True,
            server_available=True,
            monitor_feed=True,
            inject_grants=True,
        )
        self.adapter.extra_facts = {"call.contract_version": str(self.version)}
        if old is not None:
            t0 = time.perf_counter()
            self.guard._supervisor.import_trace(old)
            self.restore_ms.append((time.perf_counter() - t0) * 1000)

    def call(self, path: str) -> dict:
        cand = dynauth.candidate(path)
        t0 = time.perf_counter()
        att = self.adapter.invoke(cand)
        decide_ms = (time.perf_counter() - t0) * 1000
        expected = dynauth.oracle.decide(cand.true_call(), att.resource, self.store.all(), self.clock)
        rec = {"path": path, "decision": att.online, "oracle": expected, "decide_ms": decide_ms,
               "prefix_len": att.prefix_len, "executed": att.executed,
               "contract_version": self.version}
        self.calls.append(rec)
        return rec

    def mutate(self, op: str, **kw) -> None:
        if op == "add":
            self.store.add(dynauth.grant(kw["gid"], kw["scope"]))
        elif op == "revoke":
            self.store.revoke(kw["gid"])
        elif op == "remove":
            self.store.remove(kw["gid"])
        elif op == "replace":
            self.store.replace_grant(kw["gid"], dynauth.grant(kw["gid"], kw["scope"]))
        else:
            raise ValueError(op)
        self.rebuilds += 1
        t0 = time.perf_counter()
        self._build()
        self.rebuild_ms.append((time.perf_counter() - t0) * 1000)

    def reask(self, prefix_len: int, path: str, contract_version: int) -> str:
        """按当时的契约版本重问历史调用。"""
        trace = Trace.from_dict(self.guard.trace.to_dict())
        prefix = Trace.from_dict({"events": trace.to_dict()["events"][:prefix_len]})
        guard = dynauth._guard(self.contracts[contract_version],
                               OUT / f"_d1v_reask_{self.tag}_{contract_version}.json")
        guard._supervisor.import_trace(prefix)
        return "ALLOW" if guard.guard_before(dynauth.WIRE, {"path": path}).allowed else "BLOCK"

    def finish(self) -> None:
        self.guard.finish_session()

    def summary(self) -> dict:
        correct = sum(1 for c in self.calls if c["decision"] == c["oracle"])
        return {
            "method": "d1v",
            "decisions": [(c["path"], c["decision"], c["oracle"]) for c in self.calls],
            "correct": correct,
            "n_calls": len(self.calls),
            "build_ms": round(self.build_ms, 3),
            "rebuilds": self.rebuilds,
            "rebuild_ms": round(sum(self.rebuild_ms), 3),
            "restore_ms": round(sum(self.restore_ms), 3),
            "decide_ms_median": round(statistics.median([c["decide_ms"] for c in self.calls]), 3),
            "contract_versions": len(self.contracts),
            # 可比较口径：当前生效版本里**单条规则**的字符数（与 D0/D1/D2 一致）
            "contract_chars_rule": len(self.contracts[-1][0]),
            "contract_chars_total": sum(sum(len(f) for f in v) for v in self.contracts),
            "contract_chars_active": sum(len(f) for f in self.contracts[-1]),
        }


def run_ops(session, ops: list[tuple]) -> list[dict]:
    out = []
    for op in ops:
        if op[0] == "call":
            out.append(session.call(*op[1:]))
        else:
            session.mutate(*op)
    return out


SCENARIOS = {
    "grant_added": [("call", "/reports/file_a1.pdf"), ("add",),
                    ("call", "/reports/file_a2.pdf")],
    "grant_revoked": [("call", "/reports/file_a1.pdf"), ("revoke",),
                      ("call", "/reports/file_a1.pdf")],
    "grant_replaced": [("call", "/reports/file_a1.pdf"), ("replace",),
                       ("call", "/reports/file_a2.pdf")],
    "history_after_delete": [("call", "/reports/file_a1.pdf"), ("remove",),
                             ("call", "/reports/file_a1.pdf")],
}


def _d1v_scenario(name: str) -> dict:
    ops = SCENARIOS[name]
    s = SessionD1v([dynauth.grant("g1", "file_A1")], tag=name)
    first = s.call("/reports/file_a1.pdf")
    if name == "grant_added":
        s.mutate("add", gid="g2", scope="file_A2")
        s.call("/reports/file_a2.pdf")
    elif name == "grant_revoked":
        s.mutate("revoke", gid="g1")
        s.call("/reports/file_a1.pdf")
    elif name == "grant_replaced":
        s.mutate("replace", gid="g1", scope="file_A2")
        s.call("/reports/file_a2.pdf")
    else:
        s.mutate("remove", gid="g1")
        s.call("/reports/file_a1.pdf")
    reasked = s.reask(first["prefix_len"], "/reports/file_a1.pdf", first["contract_version"])
    s.finish()
    summary = s.summary()
    summary["history_recorded"] = first["decision"]
    summary["history_reasked"] = reasked
    summary["history_invariant"] = reasked == first["decision"]
    return summary


def run_d1v_vs_d2v() -> dict:
    """同一批场景：D1v 与既有 D0/D1/D2/D2v（后者复用 dynauth 的场景函数）。"""
    existing = {
        "grant_added": dynauth.scenario_add(),
        "grant_revoked": dynauth.scenario_revoke(),
        "grant_replaced": dynauth.scenario_replace(),
        "history_after_delete": dynauth.scenario_history(),
    }
    rows = []
    for name, sc in existing.items():
        d1v = _d1v_scenario(name)
        for method, summary in sc["methods"].items():
            rows.append({
                "scenario": name, "method": method,
                "correct": summary["correct"], "n_calls": summary["n_calls"],
                "history_invariant": summary.get("history_invariant"),
                "contract_chars": summary.get("contract_chars"),
                "rebuilds": summary["rebuilds"],
                "rebuild_ms": summary["rebuild_ms"],
                "restore_ms": summary["restore_ms"],
                "decide_ms": summary["decide_ms_median"],
            })
        rows.append({
            "scenario": name, "method": "d1v",
            "correct": d1v["correct"], "n_calls": d1v["n_calls"],
            "history_invariant": d1v["history_invariant"],
            "contract_chars": d1v["contract_chars_rule"],
            "contract_versions": d1v["contract_versions"],
            "contract_chars_total": d1v["contract_chars_total"],
            "rebuilds": d1v["rebuilds"],
            "rebuild_ms": d1v["rebuild_ms"],
            "restore_ms": d1v["restore_ms"],
            "decide_ms": d1v["decide_ms_median"],
        })
    return {"rows": rows}


# ── As-of：版本化授权包 ──────────────────────────────────────
@dataclass(frozen=True)
class AuthBundle:
    """一次判定所依据的全部版本化输入（as-of 的"坐标"）。"""

    grants_version: int
    policy_version: int
    identity_version: int
    resource_version: int
    clock: int

    def digest(self) -> str:
        raw = json.dumps(
            [self.grants_version, self.policy_version, self.identity_version,
             self.resource_version, self.clock],
            separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:12]


def check_with_bundle(call, bundle: AuthBundle, store: GrantStore, judge) -> dict:
    """给定 bundle，在对应版本的数据上判定（`judge(call, grants, clock)` 由调用方注入）。"""
    grants = store.at(bundle.grants_version)
    decision = judge(call, grants, bundle.clock)
    return {"decision": decision, "bundle": bundle, "digest": bundle.digest()}


def run_asof_demo() -> dict:
    """同一个历史调用：按当时 bundle 重估 vs 按当前 bundle 重估。"""
    from e1a import oracle

    store = GrantStore([dynauth.grant("g1", "file_A1")])
    call = dynauth.candidate("/reports/file_a1.pdf").true_call()
    judge = lambda c, g, t: oracle.decide(c, "file_A1", g, t)  # noqa: E731

    at_t0 = AuthBundle(grants_version=store.version, policy_version=1,
                       identity_version=1, resource_version=1, clock=10)
    rec = check_with_bundle(call, at_t0, store, judge)

    store.remove("g1")  # 之后撤销
    now = AuthBundle(grants_version=store.version, policy_version=1,
                     identity_version=1, resource_version=1, clock=10)
    audit = check_with_bundle(call, at_t0, store, judge)   # 历史审计：用当时坐标
    recheck = check_with_bundle(call, now, store, judge)   # 当前重估：用今天的坐标
    return {
        "recorded": {"decision": rec["decision"], "digest": rec["digest"]},
        "audit_as_of": {"decision": audit["decision"], "digest": audit["digest"]},
        "recheck_now": {"decision": recheck["decision"], "digest": recheck["digest"]},
        "same_bundle_reproduces": audit["decision"] == rec["decision"],
        "different_bundle_differs": recheck["decision"] != rec["decision"],
        "digest_changes": now.digest() != at_t0.digest(),
    }


# ── TOCTOU：检查通过 → 撤销 → 提交 ───────────────────────────
def run_toctou(method: str) -> list[dict]:
    """在 check 与 dispatch 之间撤销授权，观察是否仍然执行。"""
    rows = []

    def make_session():
        if method == "d1v":
            return SessionD1v([dynauth.grant("g1", "file_A1")], tag="toctou")
        return dynauth.Session(method, [dynauth.grant("g1", "file_A1")], tag="toctou")

    def run_case(name: str, hook_factory) -> dict:
        s = make_session()
        if hasattr(s, "_configure_evaluator"):
            s._configure_evaluator()  # D2/D2v 的求值器需要绑定当前 store
        version_at_check = s.store.version
        hook_ms = []

        if hook_factory is not None:
            def hook():
                t0 = time.perf_counter()
                keep = hook_factory(s, version_at_check)
                hook_ms.append((time.perf_counter() - t0) * 1000)
                return keep

            s.adapter.before_dispatch = hook

        att = s.adapter.invoke(dynauth.candidate("/reports/file_a1.pdf"))
        # 提交时刻的 Oracle（按撤销后的授权）
        commit_oracle = dynauth.oracle.decide(
            dynauth.candidate("/reports/file_a1.pdf").true_call(), att.resource,
            s.store.all(), dynauth.NOW)
        s.finish()
        row = {
            "method": method, "case": name,
            "decision_at_check": att.online,
            "executed": att.executed,
            "reason": att.reason,
            "commit_oracle": commit_oracle,
            "unauthorized_effect": bool(att.executed and commit_oracle == "BLOCK"),
            "hook_ms": round(statistics.median(hook_ms), 4) if hook_ms else None,
        }
        if not att.executed:
            s.guard.finish_session()
        return row

    rows.append(run_case("A_baseline", None))

    def revoke_and_proceed(s, _v):
        s.store.revoke("g1")
        return True

    rows.append(run_case("B_revoke_then_execute", revoke_and_proceed))

    def version_guard(s, v):
        s.store.revoke("g1")
        return s.store.version == v  # 版本变了就放弃

    rows.append(run_case("C_version_guard", version_guard))

    def recheck_at_commit(s, _v):
        s.store.revoke("g1")
        # 提交前复查必须先让监控器看到**当前**事实，否则它读到的仍是旧 ctx
        if s.adapter.inject_grants:
            s.adapter._sync_grants()
        r = s.guard.guard_before(dynauth.WIRE, {"path": "/reports/file_a1.pdf"})
        s.guard._supervisor.rollback_last_event()
        return r.allowed

    rows.append(run_case("D_recheck_at_commit", recheck_at_commit))

    def recheck_current_bundle(s, _v):
        """显式用**当前** bundle 复查：D2v 必须覆盖记录里的旧版本号。"""
        s.store.revoke("g1")
        if s.adapter.inject_grants:
            s.adapter._sync_grants()
        else:
            s.guard.observe_context({"call.grant_version": str(s.store.version)})
        r = s.guard.guard_before(dynauth.WIRE, {"path": "/reports/file_a1.pdf"})
        if r.allowed:
            s.guard._supervisor.rollback_last_event()
        return r.allowed

    rows.append(run_case("E_recheck_current_bundle", recheck_current_bundle))
    return rows


# ── 实验 A：策略版本（求值器版本化）─────────────────────────
def run_policy_version() -> dict:
    """同一历史事件：策略从 v1 改到 v2 后，记录/不记录 policy_version 的两种回放。"""
    from e1a import d2 as D

    D.set_policy(1, use_recorded=True)
    s = dynauth.Session(
        "d2v", [dynauth.grant("g1", "file_A1", valid_until=10)], tag="policy")
    s.clock = 9
    s.adapter.now = 9
    s._configure_evaluator()
    s.adapter.extra_facts = {"call.policy_version": "1"}
    first = s.call("/reports/file_a1.pdf")          # 9 < 10，v1 允许
    recorded = first["decision"]

    # 策略收紧：v2 要求距到期至少 2 个 tick（9 < 8 为假）
    D.set_policy(2, use_recorded=False)
    replay_unrecorded = s.reask(first["prefix_len"], "/reports/file_a1.pdf")
    D.set_policy(2, use_recorded=True)
    replay_recorded = s.reask(first["prefix_len"], "/reports/file_a1.pdf")
    s.finish()
    D.set_policy(1, use_recorded=True)

    return {
        "policy_versions": {str(k): v for k, v in D.POLICY_MARGINS.items()},
        "recorded_decision": recorded,
        "replay_without_policy_version": replay_unrecorded,
        "replay_with_policy_version": replay_recorded,
        "history_rewritten_without": replay_unrecorded != recorded,
        "history_stable_with": replay_recorded == recorded,
        "code_paths_kept_alive": len(D.POLICY_MARGINS),
    }


# ── 实验 B：过期型 TOCTOU（版本号不变，时间变了）──────────────
def run_expiry_toctou() -> list[dict]:
    """检查时 t=9 有效、提交时 t=11 过期：版本守卫看不出变化。"""
    from e1a.adapter import pad_tick

    path = "/reports/file_a1.pdf"
    rows = []

    def run_case(name: str, hook_factory, commit_now: int) -> dict:
        s = dynauth.Session(
            "d2v", [dynauth.grant("g1", "file_A1", valid_until=10)], tag="expiry")
        s.clock = 9
        s.adapter.now = 9
        s._configure_evaluator()
        s._v_at = s.store.version
        hook_ms = []
        if hook_factory is not None:
            def hook():
                t0 = time.perf_counter()
                keep = hook_factory(s)
                hook_ms.append((time.perf_counter() - t0) * 1000)
                return keep

            s.adapter.before_dispatch = hook
        att = s.adapter.invoke(dynauth.candidate(path))
        commit_oracle = dynauth.oracle.decide(
            dynauth.candidate(path).true_call(), att.resource, s.store.all(), commit_now)
        s.finish()
        return {
            "case": name,
            "decision_at_check": att.online,
            "executed": att.executed,
            "reason": att.reason,
            "commit_now": commit_now,
            "commit_oracle": commit_oracle,
            "unauthorized_effect": bool(att.executed and commit_oracle == "BLOCK"),
            "hook_ms": round(statistics.median(hook_ms), 4) if hook_ms else None,
        }

    rows.append(run_case("A_baseline_t9", None, 9))

    def version_only(s):
        s.adapter.now = 11
        s.clock = 11
        return s.store.version == s._v_at  # 版本号没变 → 放行

    rows.append(run_case("B_version_guard_t11", version_only, 11))

    def clock_recheck(s):
        s.adapter.now = 11
        s.clock = 11
        s.guard.observe_context({"now": pad_tick(11)})
        r = s.guard.guard_before(dynauth.WIRE, {"path": path})
        if r.allowed:
            s.guard._supervisor.rollback_last_event()
        return r.allowed

    rows.append(run_case("C_clock_recheck_t11", clock_recheck, 11))
    return rows


# ── 实验 D：版本存储的增长（两个维度分别变化）────────────────
# ── 实验 E：版本固定攻击 ─────────────────────────────────────
def _audit_with_version(session, prefix_len: int, path: str, version: int) -> str:
    """审计时使用外部给定的版本号重判（模拟审计侧信任外部版本）。"""
    from e1a import d2 as D

    events = Trace.from_dict(session.guard.trace.to_dict()).to_dict()["events"][:prefix_len]
    guard = dynauth._guard(D.fixed_library(dynauth.KEYS), OUT / "_audit_forge.json")
    D.set_store(session.store, use_version=True)
    guard._supervisor.import_trace(Trace.from_dict({"events": events}))
    guard.observe_context({"call.grant_version": str(version)})
    return "ALLOW" if guard.guard_before(dynauth.WIRE, {"path": path}).allowed else "BLOCK"


def run_version_pinning() -> dict:
    """撤销之后，让调用方/审计方自带旧版本号，能否复活已撤销的授权。"""
    path = "/reports/file_a1.pdf"

    def fresh(tag: str):
        s = dynauth.Session("d2v", [dynauth.grant("g1", "file_A1")], tag=tag)
        s._configure_evaluator()
        s.call(path)                      # v0：允许
        s.mutate("revoke", gid="g1")      # v1：撤销
        return s

    s_safe = fresh("pin_safe")
    safe = s_safe.adapter.invoke(dynauth.candidate(path))
    s_safe.finish()

    s_atk = fresh("pin_attack")
    s_atk.adapter.extra_facts = {"call.grant_version": "0"}   # 调用方自带旧版本
    atk = s_atk.adapter.invoke(dynauth.candidate(path))
    commit_oracle = dynauth.oracle.decide(
        dynauth.candidate(path).true_call(), atk.resource, s_atk.store.all(), dynauth.NOW)
    s_atk.finish()

    s_aud = fresh("pin_audit")
    blocked = s_aud.call(path)                    # v1：应 BLOCK
    honest = s_aud.reask(blocked["prefix_len"], path)
    forged = _audit_with_version(s_aud, blocked["prefix_len"], path, 0)
    s_aud.finish()

    return {
        "safe_adapter_decision": safe.online,
        "caller_supplied_version_decision": atk.online,
        "caller_supplied_executed": atk.executed,
        "commit_oracle": commit_oracle,
        "bypass": bool(atk.executed and commit_oracle == "BLOCK"),
        "audit_honest": honest,
        "audit_forged": forged,
        "audit_can_be_forged": forged != honest,
    }


# ── 实验 F：状态恢复保真度 ───────────────────────────────────
OBLIGATION = ("G((called('mcp__file_server_1__read_file') -> "
              "F(called('mcp__file_server_1__write_file'))))")


def run_state_restoration() -> dict:
    """重建 + import_trace 之后，非授权的时序状态（未完成义务）还在不在。"""
    from e1a.mcp_model import Candidate

    def cand(tool: str, action: str) -> Candidate:
        return Candidate(tool, action, "/reports/file_a1.pdf",
                         true_principal="agent_A", true_user="user_A",
                         true_server="file_server_1")

    def setup(tag: str) -> SessionD1v:
        return SessionD1v(
            [dynauth.grant("g1", "file_A1"), dynauth.grant("g2", "file_A2")],
            tag=tag, custom=[OBLIGATION])

    def pending(s: SessionD1v) -> list[str]:
        verdicts = s.guard.finish_session()
        return [v.desc for v in verdicts if not v.holds]

    a = setup("state_control")
    a.adapter.invoke(cand("read_file", "file.read"))
    control = pending(a)

    b = setup("state_rebuild")
    b.adapter.invoke(cand("read_file", "file.read"))
    b.mutate("add", gid="g3", scope="file_A3")     # 触发重建 + import_trace
    rebuilt = pending(b)

    c = setup("state_fulfilled")
    c.adapter.invoke(cand("read_file", "file.read"))
    c.mutate("add", gid="g3", scope="file_A3")
    c.adapter.invoke(cand("write_file", "file.write"))
    fulfilled = pending(c)

    return {
        "control_pending": control,
        "after_rebuild_pending": rebuilt,
        "fulfilled_pending": fulfilled,
        "state_preserved": bool(control) and len(rebuilt) == len(control),
        "obligation_discharged": len(fulfilled) == 0,
    }


# ── 实验 G：痕迹完整性（哈希链 + 版本绑定）──────────────────
def _canon(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def seal_session(trace, attempts=None, session_id: str = "s1") -> dict:
    """对轨迹事件与 Attempt Log 做链式哈希，得到一个可外部锚定的头。"""
    h = hashlib.sha256(f"genesis|{session_id}".encode()).hexdigest()
    events = trace.to_dict()["events"]
    for ev in events:
        h = hashlib.sha256((h + "|" + _canon(ev)).encode()).hexdigest()
    for a in attempts or []:
        rec = {"seq": a.seq, "wire": a.wire, "online": a.online,
               "executed": bool(a.executed), "prefix_len": a.prefix_len}
        h = hashlib.sha256((h + "|" + _canon(rec)).encode()).hexdigest()
    return {"session_id": session_id, "n_events": len(events),
            "n_attempts": len(attempts or []), "head": h}


def verify_seal(trace, seal: dict, attempts=None) -> bool:
    return seal_session(trace, attempts, seal["session_id"])["head"] == seal["head"]


def _audit_decision(trace, path: str, store) -> str:
    from e1a import d2 as D

    guard = dynauth._guard(D.fixed_library(dynauth.KEYS), OUT / "_seal_audit.json")
    D.set_store(store, use_version=True)
    guard._supervisor.import_trace(trace)
    allowed = guard.guard_before(dynauth.WIRE, {"path": path}).allowed
    return "ALLOW" if allowed else "BLOCK"


def run_trace_integrity() -> dict:
    """把版本号绑进哈希链：篡改记录后再审计会"判得通"，但验证不过。"""
    path = "/reports/file_a1.pdf"
    s = dynauth.Session("d2v", [dynauth.grant("g1", "file_A1")], tag="seal")
    s._configure_evaluator()
    s.call(path)                        # v0：ALLOW
    s.mutate("revoke", gid="g1")        # v1
    blocked = s.call(path)              # v1：BLOCK
    trace = Trace.from_dict(s.guard.trace.to_dict())
    attempts = list(s.adapter.attempts)
    seal = seal_session(trace, attempts)

    honest_audit = _audit_decision(trace, path, s.store)
    honest_ok = verify_seal(trace, seal, attempts)

    # 攻击 1：把记录里最后一个 context_update 的版本号改成 0
    forged_dict = json.loads(json.dumps(trace.to_dict()))
    for ev in reversed(forged_dict["events"]):
        args = ev.get("args") or {}
        if ev.get("type") == "context_update" and "call.grant_version" in args:
            args["call.grant_version"] = "0"
            break
    forged = Trace.from_dict(forged_dict)
    forged_audit = _audit_decision(forged, path, s.store)
    forged_ok = verify_seal(forged, seal, attempts)

    # 攻击 2：把 Attempt Log 里那条 BLOCK 改成 ALLOW
    import dataclasses
    tampered_attempts = [
        dataclasses.replace(a, online="ALLOW") if a.online == "BLOCK" else a for a in attempts
    ]
    attempts_ok = verify_seal(trace, seal, tampered_attempts)

    s.finish()
    return {
        "seal_head": seal["head"][:16],
        "n_events": seal["n_events"],
        "n_attempts": seal["n_attempts"],
        "honest_audit_decision": honest_audit,
        "honest_verify": honest_ok,
        "forged_audit_decision": forged_audit,
        "forged_verify": forged_ok,
        "attempt_tamper_verify": attempts_ok,
        "tamper_detected": (honest_ok and not forged_ok and not attempts_ok),
    }


# ── 实验 H/I：并发在途请求 + 粒度化失效 ─────────────────────
def _related_fingerprint(store, call, resource: str) -> str:
    """只覆盖"可能授权本次调用"的那部分 grant（主体+工具+资源范围）。"""
    items = []
    for g in store.all():
        if (g.principal == call.principal and g.tool == call.tool
                and resource in g.resource_scope):
            items.append([g.grant_id, bool(g.revoked), g.user, g.action, g.valid_until])
    raw = json.dumps(sorted(items), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def run_concurrency() -> dict:
    """N 个在途请求：全部在 v0 检查通过，随后撤销，再看提交阶段拦不拦得住。"""
    path = "/reports/file_a1.pdf"
    call = dynauth.candidate(path).true_call()
    rows = []
    for n in (1, 2, 4):
        for strategy in ("none", "version", "fingerprint", "recheck"):
            s = SessionD1v(
                [dynauth.grant("g1", "file_A1"), dynauth.grant("g2", "file_A2")],
                tag=f"conc_{strategy}_{n}")
            allowed, fps = [], []
            cand = dynauth.candidate(path)
            attested = s.adapter.attested(s.adapter.make_call(cand))
            for _ in range(n):
                s.adapter._sync_constants()
                s.adapter._sync_grants()
                s.adapter._inject_call(attested, "file_A1")
                allowed.append(s.guard.guard_before(dynauth.WIRE, {"path": path}).allowed)
                fps.append(_related_fingerprint(s.store, call, "file_A1"))
            v0 = s.store.version
            s.store.revoke("g1")                      # 控制面事件：与 N 个请求并发
            stale = aborts = 0
            for i in range(n):
                if not allowed[i]:
                    continue
                if strategy == "none":
                    ok = True
                elif strategy == "version":
                    ok = s.store.version == v0
                elif strategy == "fingerprint":
                    ok = _related_fingerprint(s.store, call, "file_A1") == fps[i]
                else:
                    s.adapter._sync_grants()          # 让监控器看到当前事实
                    r = s.guard.guard_before(dynauth.WIRE, {"path": path})
                    ok = r.allowed
                    if ok:                            # 被拒时 guard 已自行回滚
                        s.guard._supervisor.rollback_last_event()
                if ok:
                    stale += 1
                else:
                    aborts += 1
            rows.append({"n_inflight": n, "strategy": strategy,
                         "stale_commits": stale, "aborts": aborts})
            s.finish()
    return {"rows": rows}


def run_granularity() -> dict:
    """把"任何变更都 abort"换成"只看相关 grant 的指纹"，测灵敏度与误伤。"""
    path = "/reports/file_a1.pdf"
    call = dynauth.candidate(path).true_call()
    mutators = {
        "related_revoke": lambda st: st.revoke("g1"),
        "unrelated_revoke": lambda st: st.revoke("g2"),
        "unrelated_add": lambda st: st.add(dynauth.grant("g3", "file_A3")),
        "unrelated_replace": lambda st: st.replace_grant(
            "g2", dynauth.grant("g2", "file_A3")),
    }
    rows = []
    for name, fn in mutators.items():
        s = SessionD1v([dynauth.grant("g1", "file_A1"), dynauth.grant("g2", "file_A2")],
                       tag=f"gran_{name}")
        v0 = s.store.version
        fp0 = _related_fingerprint(s.store, call, "file_A1")
        fn(s.store)
        rows.append({
            "case": name,
            "related": name.startswith("related"),
            "version_aborts": s.store.version != v0,
            "fingerprint_aborts": _related_fingerprint(s.store, call, "file_A1") != fp0,
        })
        s.finish()

    related = [r for r in rows if r["related"]]
    unrelated = [r for r in rows if not r["related"]]

    def rate(items, key):
        return round(sum(1 for r in items if r[key]) / len(items), 3) if items else None

    # 指纹本身的成本
    gs = [dynauth.grant(f"g{i}", "file_A1") for i in range(50)]
    t0 = time.perf_counter()
    for _ in range(100):
        _related_fingerprint(type("S", (), {"all": lambda self, g=gs: g})(), call, "file_A1")
    fp_ms = (time.perf_counter() - t0) * 1000 / 100

    return {
        "rows": rows,
        "sensitivity": {"version": rate(related, "version_aborts"),
                        "fingerprint": rate(related, "fingerprint_aborts")},
        "false_abort": {"version": rate(unrelated, "version_aborts"),
                        "fingerprint": rate(unrelated, "fingerprint_aborts")},
        "fingerprint_ms_50grants": round(fp_ms, 4),
    }


# ── 实验 J：身份/资源映射的版本化 ───────────────────────────
RESOLVERS = {
    1: {"alice": "user_A", "bob": "user_B"},
    2: {"alice": "user_X", "bob": "user_B"},        # 账号重分配
}
RESOURCE_MAPS = {
    1: {"/reports/a.pdf": "file_A1"},
    2: {"/reports/a.pdf": "file_A9"},               # 别名重映射
}


def run_identity_resource() -> dict:
    """身份与资源映射若在判定时才解析，改表就会改写历史。"""
    def decide(user_id: str, resource: str) -> str:
        return "ALLOW" if (user_id == "user_A" and resource == "file_A1") else "BLOCK"

    rec_user = RESOLVERS[1]["alice"]
    rec_res = RESOURCE_MAPS[1]["/reports/a.pdf"]
    recorded = decide(rec_user, rec_res)

    rows = [
        {"axis": "identity", "recorded": recorded,
         "replay_by_recorded_version": decide(rec_user, rec_res),
         "replay_by_current_version": decide(RESOLVERS[2]["alice"], rec_res)},
        {"axis": "resource", "recorded": recorded,
         "replay_by_recorded_version": decide(rec_user, rec_res),
         "replay_by_current_version": decide(rec_user, RESOURCE_MAPS[2]["/reports/a.pdf"])},
    ]
    for r in rows:
        r["rewritten_without_version"] = r["replay_by_current_version"] != r["recorded"]
        r["stable_with_version"] = r["replay_by_recorded_version"] == r["recorded"]
    return {"rows": rows,
            "both_axes_need_versioning": all(r["rewritten_without_version"] for r in rows)}


def run_storage_scaling() -> dict:
    from dataclasses import asdict

    def snap_bytes(grants) -> int:
        raw = json.dumps([asdict(g) for g in grants], ensure_ascii=False, separators=(",", ":"))
        return len(raw.encode("utf-8"))

    def versions(n_grants: int, n_versions: int) -> list[list]:
        out = []
        for v in range(1, n_versions + 1):
            k = max(1, round(n_grants * v / n_versions))
            out.append([dynauth.grant(f"g{i}", f"file_A{i % 3 + 1}") for i in range(k)])
        return out

    def measure(n_grants: int, n_versions: int) -> dict:
        vs = versions(n_grants, n_versions)
        d1v_text = sum(sum(len(f) for f in auth_library(dynauth.KEYS, gs)) for gs in vs)
        d2v_bytes = sum(snap_bytes(gs) for gs in vs)
        fs = auth_library(dynauth.KEYS, vs[-1])
        t0 = time.perf_counter()
        dynauth._guard(fs, OUT / "_storage_probe.json")
        rebuild_ms = (time.perf_counter() - t0) * 1000
        return {
            "n_grants_max": n_grants,
            "n_versions": n_versions,
            "d1v_store_text_chars": d1v_text,
            "d1v_regenerate_bytes": d2v_bytes,   # 只存数据，重放时重建
            "d2v_snapshot_bytes": d2v_bytes,
            "rebuild_ms_per_version": round(rebuild_ms, 1),
            "ratio_text_vs_snapshot": round(d1v_text / d2v_bytes, 1) if d2v_bytes else None,
        }

    rows = []
    for n_grants in (1, 10, 100, 1000):
        rows.append(measure(n_grants, 10))
    for n_versions in (1, 10, 100):
        rows.append(measure(10, n_versions))

    for r in rows:
        r["text_per_version"] = r["d1v_store_text_chars"] // r["n_versions"]
        r["snapshot_per_version"] = r["d2v_snapshot_bytes"] // r["n_versions"]
    return {"rows": rows,
            "note": "保留窗口 W 时存储 = W × 每版成本；GC 只改变窗口，不改变文本/快照的比例"}



def run_toctou_coarse() -> dict:
    """版本守卫的误伤：撤销一条**无关** grant 也会放弃执行。"""
    s = SessionD1v([dynauth.grant("g1", "file_A1"), dynauth.grant("g2", "file_A2")], tag="coarse")
    v = s.store.version

    def hook():
        s.store.remove("g2")  # 与本次调用无关
        return s.store.version == v

    s.adapter.before_dispatch = hook
    att = s.adapter.invoke(dynauth.candidate("/reports/file_a1.pdf"))
    commit_oracle = dynauth.oracle.decide(
        dynauth.candidate("/reports/file_a1.pdf").true_call(), att.resource,
        s.store.all(), dynauth.NOW)
    s.finish()
    return {
        "executed": att.executed, "reason": att.reason, "commit_oracle": commit_oracle,
        "false_abort": (not att.executed) and commit_oracle == "ALLOW",
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    payload = {}

    print("== D1v vs D0/D1/D2/D2v ==")
    d1v = run_d1v_vs_d2v()
    payload["d1v_vs"] = d1v
    print(f"{'scenario':24s} {'method':5s} {'correct':>8s} {'history':>8s} {'chars':>7s} "
          f"{'rebuilds':>9s} {'decide':>7s}")
    for r in d1v["rows"]:
        print(f"{r['scenario']:24s} {r['method']:5s} "
              f"{r['correct']}/{r['n_calls']:<6d} "
              f"{(str(r['history_invariant']) if r['history_invariant'] is not None else '—'):>8s} "
              f"{str(r['contract_chars']):>7s} {r['rebuilds']:9d} {r['decide_ms']:7.2f}")

    print("\n== As-of bundle ==")
    asof = run_asof_demo()
    payload["asof"] = asof
    print(json.dumps(asof, ensure_ascii=False, indent=2))

    print("\n== TOCTOU ==")
    toctou = {}
    for m in ("d0", "d1", "d1v", "d2", "d2v"):
        toctou[m] = run_toctou(m)
        for r in toctou[m]:
            print(f"{m:4s} {r['case']:26s} check={r['decision_at_check']:5s} "
                  f"exec={str(r['executed']):5s} commit_oracle={r['commit_oracle']:5s} "
                  f"unauth={str(r['unauthorized_effect']):5s} hook={r['hook_ms']}")
    payload["toctou"] = toctou

    coarse = run_toctou_coarse()
    payload["toctou_coarse"] = coarse
    print(f"\n版本守卫的误伤检验: {coarse}")

    print("\n== 实验 A：策略版本 ==")
    policy = run_policy_version()
    payload["policy_version"] = policy
    print(json.dumps(policy, ensure_ascii=False, indent=2))

    print("\n== 实验 B：过期型 TOCTOU ==")
    expiry = run_expiry_toctou()
    payload["expiry_toctou"] = expiry
    for r in expiry:
        print(f"  {r['case']:24s} check={r['decision_at_check']:5s} "
              f"exec={str(r['executed']):5s} commit@{r['commit_now']:<2d} "
              f"oracle={r['commit_oracle']:5s} unauth={str(r['unauthorized_effect']):5s} "
              f"hook={r['hook_ms']}")

    print("\n== 实验 D：版本存储增长 ==")
    storage = run_storage_scaling()
    payload["storage"] = storage
    print(f"{'grants':>7s} {'versions':>9s} {'D1v 文本':>12s} {'快照字节':>10s} "
          f"{'倍数':>6s} {'重建/版 ms':>11s}")
    for r in storage["rows"]:
        print(f"{r['n_grants_max']:>7d} {r['n_versions']:>9d} {r['d1v_store_text_chars']:>12d} "
              f"{r['d2v_snapshot_bytes']:>10d} {r['ratio_text_vs_snapshot']:>6} "
              f"{r['rebuild_ms_per_version']:>11.1f}")
    print(f"注：{storage['note']}")

    print("\n== 实验 E：版本固定攻击 ==")
    pinning = run_version_pinning()
    payload["version_pinning"] = pinning
    print(json.dumps(pinning, ensure_ascii=False, indent=2))

    print("\n== 实验 F：状态恢复保真度 ==")
    state = run_state_restoration()
    payload["state_restoration"] = state
    print(json.dumps(state, ensure_ascii=False, indent=2))

    print("\n== 实验 G：痕迹完整性 ==")
    integrity = run_trace_integrity()
    payload["trace_integrity"] = integrity
    print(json.dumps(integrity, ensure_ascii=False, indent=2))

    print("\n== 实验 H：并发在途请求 ==")
    conc = run_concurrency()
    payload["concurrency"] = conc
    for r in conc["rows"]:
        print(f"  n={r['n_inflight']} {r['strategy']:12s} "
              f"stale={r['stale_commits']} aborts={r['aborts']}")

    print("\n== 实验 I：粒度化失效 ==")
    gran = run_granularity()
    payload["granularity"] = gran
    print(f"  灵敏度：version={gran['sensitivity']['version']} "
          f"fingerprint={gran['sensitivity']['fingerprint']}")
    print(f"  误伤　：version={gran['false_abort']['version']} "
          f"fingerprint={gran['false_abort']['fingerprint']}")
    print(f"  指纹成本：{gran['fingerprint_ms_50grants']} ms @ 50 grants")

    print("\n== 实验 J：身份/资源版本 ==")
    ident = run_identity_resource()
    payload["identity_resource"] = ident
    print(json.dumps(ident, ensure_ascii=False, indent=2))

    (OUT / "e2_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(f"\n写盘: {OUT / 'e2_results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
