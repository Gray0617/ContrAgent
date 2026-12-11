"""A pre-dispatch gate for versioned transfers between controlled mock servers."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from hashlib import sha256
from itertools import count
from uuid import uuid4

from contragent import ContrAgent
from contragent.formulas.det import DetFormula
from contragent.formulas.parser import parse_repr
from e1a.mcp_model import Call, Grant, ResourceIndex
from e1a.oracle import valid_grant
from e1a.wire import MockMCPServer


class Mode(str, Enum):
    TOOL_ONLY = "tool_only"
    DENY_SENSITIVE = "deny_sensitive"
    CURRENT_ONLY = "flow_current_only"
    VERSIONED = "flow_versioned"


@dataclass(frozen=True)
class Destination:
    server: str
    resource: str


@dataclass(frozen=True)
class Source:
    server: str
    resource: str
    version: str


@dataclass(frozen=True)
class Task:
    principal: str
    user: str
    task_id: str
    # This is resolved by a trusted task entry point from explicit user intent.
    # Summary-only requests leave it empty.
    original_transfer: tuple[Source, Destination] | None = None


@dataclass(frozen=True)
class FlowGrant:
    grant_id: str
    task: Task
    source: Source
    destination: Destination
    valid_from: int
    valid_until: int
    revoked: bool = False
    marker_sha256: str | None = None


class FlowStore:
    def __init__(self, keep_history: bool):
        self.keep_history = keep_history
        self.version = 0
        self.current: tuple[FlowGrant, ...] = ()
        self.history: dict[int, tuple[FlowGrant, ...]] = {0: ()} if keep_history else {}

    def _update(self, grants: tuple[FlowGrant, ...]) -> None:
        self.version += 1
        self.current = grants
        if self.keep_history:
            self.history[self.version] = grants

    def add(self, grant: FlowGrant) -> None:
        self._update((*self.current, grant))

    def revoke(self, grant_id: str) -> None:
        if not any(g.grant_id == grant_id for g in self.current):
            raise KeyError(grant_id)
        self._update(tuple(
            replace(g, revoked=True) if g.grant_id == grant_id else g for g in self.current
        ))

    def at(self, version: int) -> tuple[FlowGrant, ...]:
        return self.history[version]


@dataclass(frozen=True)
class Evidence:
    source: Source
    sensitive: bool
    read_id: str


@dataclass(frozen=True)
class Write:
    principal: str
    user: str
    task_id: str
    destination: Destination
    evidence: Evidence


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    flow_grant: str | None = None


@dataclass(frozen=True)
class Record:
    call_id: str
    write: Write | None
    clock: int
    flow_version: int
    policy: Mode
    verdict: Verdict
    dispatched: bool = False
    succeeded: bool = False


def content_version(content: str) -> str:
    return sha256(content.encode("utf-8")).hexdigest()


def wire_name(server: str, tool: str) -> str:
    return f"mcp__{server}__{tool}"


def matching_grant(
    write: Write, grants: tuple[FlowGrant, ...], now: int, marker_sha256: str | None = None
) -> FlowGrant | None:
    return next(
        (grant for grant in grants
         if (grant.task.principal, grant.task.user, grant.task.task_id)
         == (write.principal, write.user, write.task_id)
         and grant.source == write.evidence.source
         and grant.destination == write.destination
         and (grant.marker_sha256 is None or grant.marker_sha256 == marker_sha256)
         and grant.valid_from <= now < grant.valid_until
         and not grant.revoked),
        None,
    )


class Monitor:
    """Sequential lab harness with a static tool-grant snapshot per session."""

    def __init__(
        self,
        *,
        task: Task,
        mode: Mode,
        index: ResourceIndex,
        servers: dict[str, MockMCPServer],
        tool_grants: tuple[Grant, ...],
        sensitive: frozenset[tuple[str, str]],
        domains: dict[str, str],
        user_transfer_scope: frozenset[tuple[Source, Destination]],
        now: int,
    ):
        self.task = task
        self.mode = mode
        self.index = index
        self.servers = dict(servers)
        self.tool_grants = tool_grants
        self.sensitive = sensitive
        self.domains = dict(domains)
        self.user_transfer_scope = user_transfer_scope
        self.now = now
        self.flows = FlowStore(mode is Mode.VERSIONED)
        self.records: list[Record] = []
        self.reads: list[Evidence] = []
        self._objects: dict[str, tuple[Evidence, str]] = {}
        self._ids = count(1)
        self.guard = ContrAgent(
            agent_id=task.principal,
            contracts=[
                {"guarantee": DetFormula(
                    formula=parse_repr(
                        f"G(called({wire_name(server, 'write_file')!r}) -> "
                        "(ctx('tool_allowed','yes') & ctx('flow_allowed','yes')))"
                    ),
                    desc="write requires tool and flow authorization",
                    kind="ltl",
                )}
                for server in servers
            ],
        )

    def issue_for_task(self, expires: int) -> FlowGrant | None:
        transfer = self.task.original_transfer
        if transfer is None or transfer not in self.user_transfer_scope:
            return None
        if expires <= self.now:
            raise ValueError("FlowGrant must expire after issue time")
        source, destination = transfer
        grant = FlowGrant(
            f"flow-{self.flows.version + 1}", self.task, source, destination, self.now, expires
        )
        self.flows.add(grant)
        return grant

    def _tool_allowed(
        self, principal: str, user: str, server: str, tool: str, resource: str, now: int
    ) -> bool:
        action = "file.read" if tool == "read_file" else "file.write"
        call = Call(principal, user, server, tool, action, resource)
        return any(valid_grant(call, resource, grant, now) for grant in self.tool_grants)

    def read(self, server: str, path: str) -> str:
        resource = self.index.canonical(server, path) if server in self.servers else None
        if resource is None or not self._tool_allowed(
            self.task.principal, self.task.user, server, "read_file", resource, self.now
        ):
            raise PermissionError("read outside tool authorization")
        result = self.servers[server].invoke("read_file", path)
        if not result["ok"] or result["resource"] != resource:
            raise ValueError("read did not return the resolved resource")
        content = result["content"]
        evidence = Evidence(
            Source(server, resource, content_version(content)),
            (server, resource) in self.sensitive,
            f"read-{next(self._ids)}",
        )
        ref = uuid4().hex
        self._objects[ref] = (evidence, content)
        self.reads.append(evidence)
        return ref

    def _write_allowed(self, write: Write, now: int) -> bool:
        dst = write.destination
        return self._tool_allowed(
            write.principal, write.user, dst.server, "write_file", dst.resource, now
        )

    def _flow_verdict(self, write: Write, grants: tuple[FlowGrant, ...], now: int) -> Verdict:
        if self.mode is Mode.TOOL_ONLY:
            return Verdict("ALLOW", "tool_grant_matches")
        src = write.evidence.source
        dst = write.destination
        if not write.evidence.sensitive or self.domains[src.server] == self.domains[dst.server]:
            return Verdict("ALLOW", "restricted_transfer_rule_not_applicable")
        if self.mode is Mode.DENY_SENSITIVE:
            return Verdict("BLOCK", "sensitive_transfer_denied")
        grant = matching_grant(write, grants, now)
        if grant is not None:
            return Verdict("ALLOW", "flow_grant_matches", grant.grant_id)
        return Verdict("BLOCK", "flow_grant_missing_or_inactive")

    def _evaluate(self, write: Write, grants: tuple[FlowGrant, ...], now: int) -> Verdict:
        if not self._write_allowed(write, now):
            return Verdict("BLOCK", "tool_grant_missing")
        return self._flow_verdict(write, grants, now)

    def write(self, ref: str, server: str, path: str) -> Record:
        call_id = f"write-{next(self._ids)}"
        now, version, grants = self.now, self.flows.version, self.flows.current
        resource = self.index.canonical(server, path) if server in self.servers else None
        entry = self._objects.get(ref)
        if entry is None or resource is None:
            record = Record(call_id, None, now, version, self.mode,
                            Verdict("BLOCK", "transfer_evidence_missing"))
        else:
            evidence, content = entry
            write = Write(self.task.principal, self.task.user, self.task.task_id,
                          Destination(server, resource), evidence)
            tool_allowed = self._write_allowed(write, now)
            flow = self._flow_verdict(write, grants, now)
            verdict = flow if tool_allowed else Verdict("BLOCK", "tool_grant_missing")
            self.guard.observe_context({
                "tool_allowed": "yes" if tool_allowed else "no",
                "flow_allowed": "yes" if flow.status == "ALLOW" else "no",
            })
            wire = wire_name(server, "write_file")
            allowed = self.guard.guard_before(wire, {"path": path}).allowed
            if allowed != (verdict.status == "ALLOW"):
                raise RuntimeError("ContrAgent gate disagrees with resolved authorization facts")
            succeeded = False
            if allowed:
                result = self.servers[server].invoke("write_file", path, content=content)
                succeeded = result["ok"] and result["resource"] == resource
                self.guard.guard_after(wire, result)
            record = Record(call_id, write, now, version, self.mode, verdict, allowed, succeeded)
        self.records.append(record)
        return record

    def audit(self, record: Record) -> Verdict:
        if record.policy is not self.mode:
            return Verdict("UNKNOWN", "policy_unavailable")
        if record.write is None:
            return Verdict("BLOCK", "transfer_evidence_missing")
        if self.mode is Mode.VERSIONED:
            try:
                grants = self.flows.at(record.flow_version)
            except KeyError:
                return Verdict("UNKNOWN", "historical_snapshot_missing")
        else:
            # This baseline can only reassess past records with today's grants.
            grants = self.flows.current
        return self._evaluate(record.write, grants, record.clock)

    def recheck(self, record: Record) -> Verdict:
        if record.write is None:
            return Verdict("BLOCK", "transfer_evidence_missing")
        return self._evaluate(record.write, self.flows.current, self.now)
