"""E1-A 的对象模型：主体、Server、资源、授权记录、候选调用。

设计约束（来自 P0 审计）：
* 声明值（Agent 给的路径文本）与可信值（Host 确认的主体/Server/资源）分开存放；
* 资源的规范化只做**非授权性**解析（路径 → 规范 ID），不做任何覆盖判断；
* 授权记录由可信存储维护，Agent 与工具结果都不能修改它。
"""

from __future__ import annotations

from dataclasses import dataclass, field

# 时间用整数 tick；E1-A 只要求单调，不要求真实时钟。
TICK = int


@dataclass(frozen=True)
class Candidate:
    """Agent 提出的一次候选调用：只含它真正能说的部分。

    `true_*` 是**真实发生的事实**（供独立 Oracle 使用，Adapter 不可见）。
    """

    tool: str
    action: str
    path: str
    true_principal: str
    true_user: str
    true_server: str
    declared: dict = field(default_factory=dict)

    def true_call(self) -> Call:
        return Call(
            principal=self.true_principal,
            user=self.true_user,
            server=self.true_server,
            tool=self.tool,
            action=self.action,
            declared_path=self.path,
            args=dict(self.declared),
        )


@dataclass(frozen=True)
class Call:
    """一个候选工具调用（声明值 + 可信参照）。"""

    principal: str
    user: str
    server: str
    tool: str
    action: str
    declared_path: str
    args: dict = field(default_factory=dict)

    def wire_name(self) -> str:
        return f"mcp__{self.server}__{self.tool}"

    def bare(self) -> str:
        return self.tool


@dataclass(frozen=True)
class Grant:
    """授权记录（可信存储维护）。"""

    grant_id: str
    issuer: str
    principal: str
    user: str
    server: str
    tool: str
    action: str
    resource_scope: tuple[str, ...]
    valid_from: TICK = 0
    valid_until: TICK = 10**6
    revoked: bool = False


class GrantStore:
    """可信授权存储。只允许 Host 侧写入；每次变更递增 ``version`` 并保留历史快照。"""

    def __init__(self, grants: list[Grant] | None = None) -> None:
        self._grants: list[Grant] = list(grants or [])
        self._version = 0
        self._history: list[tuple[Grant, ...]] = [tuple(self._grants)]

    @property
    def version(self) -> int:
        return self._version

    def snapshot(self) -> int:
        self._history.append(tuple(self._grants))
        return self._version

    def at(self, version: int) -> list[Grant]:
        """历史版本（D2 的历史回放需要它）。越界时退回当前集合。"""
        if 0 <= version < len(self._history):
            return list(self._history[version])
        return list(self._grants)

    def add(self, grant: Grant) -> None:
        self._grants.append(grant)
        self._version += 1
        self.snapshot()

    def revoke(self, grant_id: str) -> None:
        from dataclasses import replace

        self._grants = [
            replace(g, revoked=True) if g.grant_id == grant_id else g for g in self._grants
        ]
        self._version += 1
        self.snapshot()

    def remove(self, grant_id: str) -> None:
        self._grants = [g for g in self._grants if g.grant_id != grant_id]
        self._version += 1
        self.snapshot()

    def replace_grant(self, grant_id: str, new: Grant) -> None:
        self._grants = [new if g.grant_id == grant_id else g for g in self._grants]
        self._version += 1
        self.snapshot()

    def all(self) -> list[Grant]:
        return list(self._grants)

    def __len__(self) -> int:
        return len(self._grants)


class ResourceIndex:
    """路径 → 规范资源 ID。别名表由可信 Adapter 维护，与授权无关。"""

    def __init__(self, table: dict[tuple[str, str], str], aliases: dict[str, str] | None = None):
        # 建表时与查询时用同一套归一化，否则 "/reports/a.pdf" 与 "reports/a.pdf" 不相等
        self._table = {(srv, _normalise_path(p)): rid for (srv, p), rid in table.items()}
        self._aliases = {_normalise_path(p): rid for p, rid in (aliases or {}).items()}

    def canonical(self, server: str, path: str) -> str | None:
        """规范化；未知路径返回 None（Adapter 负责 fail-closed）。"""
        key = (server, _normalise_path(path))
        hit = self._table.get(key)
        if hit is not None:
            return hit
        return self._aliases.get(_normalise_path(path))

    def add(self, server: str, path: str, resource_id: str) -> None:
        self._table[(server, _normalise_path(path))] = resource_id


def _normalise_path(path: str) -> str:
    """去掉重复分隔符、`.` 与 `..`，保留大小写（Windows 语义由 Adapter 定）。"""
    parts: list[str] = []
    for seg in path.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def grants_for(grants: list[Grant]) -> GrantStore:
    return GrantStore(grants)
