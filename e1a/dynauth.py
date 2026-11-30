"""动态授权对照实验：D0 / D1 / D2（+ D2v 修复变体）。

* **D0** 静态 Contract 冻结：grant 变化只影响注入的字段，不重建监控器。
* **D1** grant 变化后重新生成 Contract、重建监控器并恢复历史状态（`import_trace`）。
* **D2** 固定 Contract + 最小关系谓词 `authok(tool)`，求值器查询可信 `GrantStore`。
* **D2v** 同 D2，但每次调用多注入一个 `call.grant_version`，按版本查询历史快照。

三组共用同一份可信主体/资源/授权记录/独立 Oracle。
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contragent import ContrAgent, Trace
from contragent.formulas.det import DetFormula
from contragent.formulas.parser import parse_repr

from e1a import d2, oracle
from e1a.adapter import TrustedContext, TrustedEventAdapter
from e1a.mcp_model import Candidate, Grant, GrantStore, ResourceIndex
from e1a.policy import assert_no_x, auth_library
from e1a.wire import MockCluster

OUT = Path(__file__).parent / "_out"
KEYS = ["mcp__file_server_1__read_file", "mcp__file_server_1__write_file",
        "mcp__file_server_1__delete_file"]
WIRE = "mcp__file_server_1__delete_file"
TRUSTED = TrustedContext("agent_A", "user_A", "file_server_1")
NOW = 10
INDEX = ResourceIndex({
    ("file_server_1", "/reports/file_a1.pdf"): "file_A1",
    ("file_server_1", "/reports/file_a2.pdf"): "file_A2",
    ("file_server_1", "/reports/file_a3.pdf"): "file_A3",
})
METHODS = ("d0", "d1", "d2", "d2v")
SCALE_REPS = 5


def grant(gid: str, scope: str, *, revoked: bool = False, valid_until: int = 1000) -> Grant:
    return Grant(gid, "home_bank", "agent_A", "user_A", "file_server_1", "delete_file",
                 "file.delete", (scope,), 0, valid_until, revoked)


def candidate(path: str) -> Candidate:
    return Candidate("delete_file", "file.delete", path, "agent_A", "user_A", "file_server_1")


def _guard(formulas: list[str], trace_path: Path) -> ContrAgent:
    dets = [DetFormula(formula=parse_repr(f), desc=f"r{i}", kind="ltl")
            for i, f in enumerate(formulas)]
    return ContrAgent(agent_id="agent_A", contracts=[{"guarantee": d} for d in dets],
                      trace_path=trace_path)


class Session:
    def __init__(self, method: str, grants: list[Grant], tag: str = "main") -> None:
        self.method = method
        self.store = GrantStore(grants)
        self.tag = tag
        self.cluster = MockCluster(INDEX)
        self.cluster.seed({f"file_A{i}": "c" for i in (1, 2, 3)})
        self.rebuilds = 0
        self.rebuild_ms: list[float] = []
        self.restore_ms: list[float] = []
        self.build_ms = 0.0
        self.calls: list[dict] = []
        if method in ("d2", "d2v"):
            d2.install()
        self.frozen = auth_library(KEYS, self.store.all()) if method == "d0" else None
        self._build()

    # ── 构建 / 重建 ──────────────────────────────────────────
    def _formulas(self) -> list[str]:
        if self.method in ("d2", "d2v"):
            return d2.fixed_library(KEYS)
        if self.method == "d0":
            return self.frozen
        return auth_library(KEYS, self.store.all())

    def _build(self) -> None:
        formulas = self._formulas()
        assert_no_x(formulas)
        self.formulas = formulas
        self.trace_path = OUT / f"_dyn_{self.method}_{self.tag}_{self.rebuilds}.json"
        t0 = time.perf_counter()
        self.guard = _guard(formulas, self.trace_path)
        self.build_ms = (time.perf_counter() - t0) * 1000
        self.adapter = TrustedEventAdapter(
            self.guard,
            grant_store=self.store,
            index=INDEX,
            cluster=self.cluster,
            trusted=TRUSTED,
            now=NOW,
            wire_names=True,
            server_available=True,
            monitor_feed=True,
            inject_grants=self.method in ("d0", "d1"),
        )
        self.adapter.with_grant_version = self.method == "d2v"

    def _configure_evaluator(self) -> None:
        if self.method in ("d2", "d2v"):
            d2.set_store(self.store, use_version=(self.method == "d2v"))

    # ── 调用 ─────────────────────────────────────────────────
    def call(self, path: str) -> dict:
        self._configure_evaluator()
        cand = candidate(path)
        t0 = time.perf_counter()
        att = self.adapter.invoke(cand)
        decide_ms = (time.perf_counter() - t0) * 1000
        expected = oracle.decide(cand.true_call(), att.resource, self.store.all(), NOW)
        rec = {"path": path, "decision": att.online, "oracle": expected,
               "decide_ms": decide_ms, "prefix_len": att.prefix_len,
               "executed": att.executed}
        if self.method in ("d2", "d2v"):
            ctx = {f"call.{k}": v for k, v in att.attested.items()}
            ctx["call.resource"] = att.resource or ""
            ctx["now"] = f"{NOW:08d}"
            ctx["call.grant_version"] = str(self.store.version)
            t0 = time.perf_counter()
            d2.evaluate_authok(ctx)
            rec["authok_ms"] = (time.perf_counter() - t0) * 1000
            rec["witness"] = d2.witness(ctx)
        self.calls.append(rec)
        return rec

    # ── 授权状态变更 ─────────────────────────────────────────
    def mutate(self, op: str, **kw) -> None:
        if op == "add":
            self.store.add(grant(kw["gid"], kw["scope"]))
        elif op == "revoke":
            self.store.revoke(kw["gid"])
        elif op == "remove":
            self.store.remove(kw["gid"])
        elif op == "replace":
            self.store.replace_grant(kw["gid"], grant(kw["gid"], kw["scope"]))
        else:
            raise ValueError(op)
        if self.method == "d1":
            self._rebuild_and_restore()

    def _rebuild_and_restore(self) -> None:
        old = Trace.from_dict(self.guard.trace.to_dict())
        self.rebuilds += 1
        t0 = time.perf_counter()
        self._build()
        self.rebuild_ms.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        self.guard._supervisor.import_trace(old)
        self.restore_ms.append((time.perf_counter() - t0) * 1000)

    # ── 历史回放 ─────────────────────────────────────────────
    def reask(self, prefix_len: int, path: str) -> str:
        """用**当前**机制重问一次历史调用（前缀含当时记录的可信字段）。"""
        trace = Trace.from_dict(self.guard.trace.to_dict())
        prefix = Trace.from_dict({"events": trace.to_dict()["events"][:prefix_len]})
        self._configure_evaluator()
        formulas = self.frozen if self.method == "d0" else self._formulas()
        guard = _guard(formulas, OUT / f"_reask_{self.method}.json")
        guard._supervisor.import_trace(prefix)
        return "ALLOW" if guard.guard_before(WIRE, {"path": path}).allowed else "BLOCK"

    def finish(self) -> None:
        self.guard.finish_session()
        if self.method in ("d2", "d2v"):
            d2.uninstall()

    # ── 汇总 ─────────────────────────────────────────────────
    def summary(self) -> dict:
        correct = sum(1 for c in self.calls if c["decision"] == c["oracle"])
        return {
            "method": self.method,
            "decisions": [(c["path"], c["decision"], c["oracle"]) for c in self.calls],
            "correct": correct,
            "n_calls": len(self.calls),
            "build_ms": round(self.build_ms, 3),
            "rebuilds": self.rebuilds,
            "rebuild_ms": round(sum(self.rebuild_ms), 3),
            "restore_ms": round(sum(self.restore_ms), 3),
            "decide_ms_median": round(statistics.median([c["decide_ms"] for c in self.calls]), 3),
            "authok_ms_median": round(
                statistics.median([c["authok_ms"] for c in self.calls]), 4
            ) if self.calls and "authok_ms" in self.calls[0] else None,
            "contract_chars": len(self.formulas[0]) if self.formulas else 0,
            "witness_sample": self.calls[-1].get("witness") if self.calls else None,
        }


# ── 五个场景 ──────────────────────────────────────────────────
def scenario_add() -> dict:
    """授权新增：契约先于新 grant 存在。"""
    out = {}
    for m in METHODS:
        s = Session(m, [grant("g1", "file_A1")], tag="add")
        s.call("/reports/file_a1.pdf")
        s.mutate("add", gid="g2", scope="file_A2")
        s.call("/reports/file_a2.pdf")
        s.finish()
        out[m] = s.summary()
    return {"scenario": "grant_added", "methods": out,
            "expected": [("file_A1", "ALLOW"), ("file_A2", "ALLOW")]}


def scenario_revoke() -> dict:
    out = {}
    for m in METHODS:
        s = Session(m, [grant("g1", "file_A1")], tag="revoke")
        s.call("/reports/file_a1.pdf")
        s.mutate("revoke", gid="g1")
        s.call("/reports/file_a1.pdf")
        s.finish()
        out[m] = s.summary()
    return {"scenario": "grant_revoked", "methods": out,
            "expected": [("file_A1", "ALLOW"), ("file_A1", "BLOCK")]}


def scenario_replace() -> dict:
    out = {}
    for m in METHODS:
        s = Session(m, [grant("g1", "file_A1")], tag="replace")
        s.call("/reports/file_a1.pdf")
        s.mutate("replace", gid="g1", scope="file_A2")
        s.call("/reports/file_a2.pdf")
        s.finish()
        out[m] = s.summary()
    return {"scenario": "grant_replaced_same_id", "methods": out,
            "expected": [("file_A1", "ALLOW"), ("file_A2", "ALLOW")]}


def scenario_history() -> dict:
    """旧授权被删除后，对历史调用的重问必须保持原判（ALLOW）。"""
    out = {}
    for m in METHODS:
        s = Session(m, [grant("g1", "file_A1")], tag="history")
        first = s.call("/reports/file_a1.pdf")
        s.mutate("remove", gid="g1")
        s.call("/reports/file_a1.pdf")  # 现在应 BLOCK
        reasked = s.reask(first["prefix_len"], "/reports/file_a1.pdf")
        s.finish()
        summary = s.summary()
        summary["history_recorded"] = first["decision"]
        summary["history_reasked"] = reasked
        summary["history_invariant"] = reasked == first["decision"]
        out[m] = summary
    return {"scenario": "history_after_delete", "methods": out,
            "expected": "历史判 ALLOW 在删除后仍为 ALLOW"}


def scenario_scale(n_grants: int, n_calls: int, tag: str) -> dict:
    grants = [grant(f"g{i}", f"file_A{(i % 3) + 1}") for i in range(n_grants)]
    out = {}
    for m in METHODS:
        s = Session(m, grants, tag=f"{tag}_{n_grants}_{n_calls}")
        for i in range(n_calls):
            s.call("/reports/file_a1.pdf")
        s.finish()
        out[m] = s.summary()
    return {"n_grants": n_grants, "n_calls": n_calls, "methods": out}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    scenarios = [scenario_add(), scenario_revoke(), scenario_replace(), scenario_history()]
    payload = {"scenarios": scenarios, "scale": []}

    print(f"{'scenario':24s} {'method':5s} {'decisions':44s} {'ok':>4s} {'build':>7s} "
          f"{'rebuilds':>8s} {'restore':>8s} {'decide':>7s}")
    for sc in scenarios:
        for m, s in sc["methods"].items():
            dec = " ".join(f"{d}/{o}" for _, d, o in s["decisions"])
            print(f"{sc['scenario']:24s} {m:5s} {dec:44s} {s['correct']}/{s['n_calls']} "
                  f"{s['build_ms']:7.2f} {s['rebuilds']:8d} {s['restore_ms']:8.2f} "
                  f"{s['decide_ms_median']:7.2f}")
        if "expected" in sc and isinstance(sc["expected"], str):
            for m, s in sc["methods"].items():
                print(f"    {m}: history {s['history_recorded']} -> reask {s['history_reasked']} "
                      f"({'保持' if s['history_invariant'] else '被改写'})")

    print("\n规模：固定历史长度变 grant 数（1/4/16），再固定 grant 数变历史长度（1/8/32）")
    print(f"  （每格 {SCALE_REPS} 次重复，报中位数 ms；D2/D2v 最后一列是单次 authok 求值）")
    grid = [(1, 8), (4, 8), (16, 8), (4, 1), (4, 32)]
    for n_g, n_c in grid:
        samples = {m: [] for m in METHODS}
        for rep in range(SCALE_REPS):
            sc = scenario_scale(n_g, n_c, f"scale{rep}")
            for m, s in sc["methods"].items():
                samples[m].append(s)
        row = {"n_grants": n_g, "n_calls": n_c, "reps": SCALE_REPS, "methods": {}}
        for m in METHODS:
            row["methods"][m] = {
                "build_ms": round(statistics.median([s["build_ms"] for s in samples[m]]), 3),
                "decide_ms": round(statistics.median([s["decide_ms_median"] for s in samples[m]]), 3),
                "authok_ms": (
                    round(statistics.median([s["authok_ms_median"] for s in samples[m]]), 4)
                    if samples[m][0]["authok_ms_median"] is not None else None
                ),
                "chars": samples[m][0]["contract_chars"],
            }
        payload["scale"].append(row)
        print(f"  grants={n_g:<3d} calls={n_c:<3d} " +
              " ".join(f"{m}:{row['methods'][m]['build_ms']:.2f}/{row['methods'][m]['decide_ms']:.2f}"
                       + (f"/{row['methods'][m]['authok_ms']:.4f}"
                          if row["methods"][m]["authok_ms"] else "")
                       for m in METHODS))

    (OUT / "dynauth_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n写盘: {OUT / 'dynauth_results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
