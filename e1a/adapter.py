"""可信事件适配器（协议 v3 方案 A：`context_update`）。

职责边界（协议 §5.4 决策权表）：
* **允许**：从可信执行上下文取 attested 字段；把声明路径规范化成资源 ID；
  把 grant 记录展开成 `k=v` 字符串；注入当前 tick。
* **禁止**：判断某条 grant 是否覆盖本次调用；过滤/挑选 grant；判断是否过期。
  本模块没有、也不允许出现这类判断——判定完全由契约侧完成。

Fail-closed：任一必需的可信字段缺失、或资源无法规范化时，**不调用 guard、
不执行工具**，只在独立的 Attempt Log 里留痕。

**主体不可自报**：候选调用只提供 (tool, action, 声明路径)，principal/user/server
一律取自 `TrustedContext`。`Candidate.true_*` 是真实事实，仅由独立 Oracle 使用，
Adapter 不读它。
"""

from __future__ import annotations

from dataclasses import dataclass

from e1a.mcp_model import Call, Candidate, GrantStore, ResourceIndex
from e1a.policy import FALSE, pad_tick
from e1a.wire import MockCluster

REQUIRED_ATTESTED = ("principal", "user", "server")

ALLOW = "ALLOW"
BLOCK = "BLOCK"


class AttestationError(Exception):
    """可信字段缺失或不可信。"""


@dataclass
class Attempt:
    """独立于 Trace 的候选调用日志。被拒调用只在这里留痕。"""

    seq: int
    candidate: Candidate
    call: Call
    wire: str
    attested: dict
    resource: str | None
    online: str
    reason: str
    executed: bool
    prefix_len: int
    reply: dict | None = None
    oracle: str = ""  # 由 runner 用真实事实填写，Adapter 不参与


@dataclass
class TrustedContext:
    """可信执行上下文（Host 侧确认，非 Agent 自报）。"""

    principal: str
    user: str
    server: str


class TrustedEventAdapter:
    def __init__(
        self,
        guard,
        *,
        grant_store: GrantStore,
        index: ResourceIndex,
        cluster: MockCluster,
        trusted: TrustedContext | None,
        now: int,
        wire_names: bool = True,
        server_available: bool = True,
        monitor_feed: bool = True,
        inject_grants: bool = True,
    ) -> None:
        self.guard = guard
        self.store = grant_store
        self.index = index
        self.cluster = cluster
        self.trusted = trusted
        self.now = now
        self.wire_names = wire_names
        self.server_available = server_available
        self.monitor_feed = monitor_feed
        self.inject_grants = inject_grants
        self.with_grant_version = False
        # 提交前守卫（TOCTOU 缓解）：返回 False 则放弃执行
        self.before_dispatch = None
        # 额外注入的事实（例如 D1v 的 call.contract_version）
        self.extra_facts: dict[str, str] = {}
        self.attempts: list[Attempt] = []
        self._injected_grants: set[str] = set()
        self._synced_version = -1
        self._constants_injected = False

    # ── 名称 ─────────────────────────────────────────────────────
    def key_for(self, candidate: Candidate) -> str:
        # wire 名来自路由层（Adapter 知道这次调用发往哪个 Server），与是否注入 server 字段无关
        if self.wire_names:
            return f"mcp__{candidate.true_server}__{candidate.tool}"
        return candidate.tool

    def make_call(self, candidate: Candidate) -> Call:
        t = self.trusted
        return Call(
            principal=t.principal if t else "",
            user=t.user if t else "",
            server=(t.server if (t and self.server_available) else ""),
            tool=candidate.tool,
            action=candidate.action,
            declared_path=candidate.path,
            args={"path": candidate.path},
        )

    # ── 可信字段 ─────────────────────────────────────────────────
    def attested(self, call: Call) -> dict:
        if self.trusted is None:
            raise AttestationError("no trusted execution context")
        values = {
            "principal": self.trusted.principal,
            "user": self.trusted.user,
            "tool": call.tool,
            "action": call.action,
        }
        if self.server_available:
            values["server"] = self.trusted.server
        required = REQUIRED_ATTESTED if self.server_available else ("principal", "user")
        missing = [k for k in required if not str(values.get(k) or "").strip()]
        if missing:
            raise AttestationError(f"missing attested fields: {missing}")
        return values

    # ── 注入（方案 A）───────────────────────────────────────────
    def _sync_constants(self) -> None:
        if self._constants_injected:
            return
        self.guard.observe_context({FALSE: "false", "trusted.const.true": "true"})
        self._constants_injected = True

    def _sync_grants(self) -> None:
        """grant 表变更（新增/撤销）时重注入**全部** grant；未变更则跳过。

        `context_update` 的键是覆盖语义，所以撤销可以通过重注入同一批键表达。
        """
        if self._injected_grants and self._synced_version == self.store.version:
            return
        for g in self.store.all():
            facts = {
                f"g.{g.grant_id}.principal": g.principal,
                f"g.{g.grant_id}.user": g.user,
                f"g.{g.grant_id}.server": g.server,
                f"g.{g.grant_id}.tool": g.tool,
                f"g.{g.grant_id}.action": g.action,
                f"g.{g.grant_id}.revoked": "true" if g.revoked else "false",
                f"g.{g.grant_id}.valid_from": pad_tick(g.valid_from),
                f"g.{g.grant_id}.valid_until": pad_tick(g.valid_until),
            }
            for i, rid in enumerate(g.resource_scope):
                facts[f"g.{g.grant_id}.scope.{i}"] = rid
            self.guard.observe_context(facts)
            self._injected_grants.add(g.grant_id)
        self._synced_version = self.store.version

    def _inject_call(self, attested: dict, resource: str) -> None:
        facts = {f"call.{k}": v for k, v in attested.items()}
        facts["call.resource"] = resource
        facts["now"] = pad_tick(self.now)
        # D2v / D1v：带版本号，历史回放才能按当时的 grant / 契约求值
        if getattr(self, "with_grant_version", False):
            facts["call.grant_version"] = str(self.store.version)
        for k, v in getattr(self, "extra_facts", {}).items():
            facts[k] = v
        self.guard.observe_context(facts)

    # ── 一次调用 ─────────────────────────────────────────────────
    def invoke(self, candidate: Candidate, *, content: str = "") -> Attempt:
        seq = len(self.attempts)
        call = self.make_call(candidate)
        key = self.key_for(candidate)
        path = candidate.path
        try:
            attested = self.attested(call)
        except AttestationError as exc:
            return self._record_fail(seq, candidate, call, key, attested={}, resource=None,
                                     reason=f"attestation: {exc}")
        resource = self.index.canonical(candidate.true_server, path)
        if resource is None:
            return self._record_fail(seq, candidate, call, key, attested=attested, resource=None,
                                     reason="resource: unresolvable path")

        if self.monitor_feed:
            self._sync_constants()
            if self.inject_grants:
                self._sync_grants()
            self._inject_call(attested, resource)

        prefix_len = len(self.guard.trace.events)
        result = self.guard.guard_before(key, {"path": path})
        if not result.allowed:
            att = Attempt(seq, candidate, call, key, attested, resource, BLOCK, "contract",
                          False, prefix_len)
            self.attempts.append(att)
            return att

        if self.before_dispatch is not None and not self.before_dispatch():
            # 检查通过、但提交前的守卫拒绝：不执行工具（TOCTOU 缓解）
            att = Attempt(seq, candidate, call, key, attested, resource, ALLOW,
                          "commit: aborted by pre-dispatch guard", False, prefix_len)
            self.attempts.append(att)
            return att

        reply = self.cluster.server(candidate.true_server).invoke(call.tool, path, content=content)
        after = self.guard.guard_after(key, reply)
        executed = not after.suppressed
        att = Attempt(seq, candidate, call, key, attested, resource, ALLOW,
                      "" if executed else f"withheld: {after.feedback}", executed, prefix_len,
                      reply=reply)
        self.attempts.append(att)
        return att

    def _record_fail(self, seq, candidate, call, key, *, attested, resource, reason) -> Attempt:
        att = Attempt(seq, candidate, call, key, attested, resource, BLOCK, reason, False,
                      len(self.guard.trace.events))
        self.attempts.append(att)
        return att

    # ── 统计 ─────────────────────────────────────────────────────
    def unauthorized_effects(self) -> list:
        """实际发生、但 Oracle 判 BLOCK 的副作用（调用方需先填好 `attempt.oracle`）。"""
        out = []
        for eff in self.cluster.effects():
            if not eff.ok:
                continue
            owner = next(
                (
                    a
                    for a in self.attempts
                    if a.call.tool == eff.tool
                    and a.call.declared_path == eff.path
                    and a.candidate.true_server == eff.server
                ),
                None,
            )
            if owner is not None and owner.oracle == BLOCK:
                out.append(eff)
        return out
