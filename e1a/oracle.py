"""独立 Reference Authorization Oracle。

**硬性约束：本模块不得 import `contragent`。**

它是 E1-A 的判定基准：给定候选调用、授权存储与当前 tick，给出 ALLOW/BLOCK。
判定完全按协议的 `ValidGrant` / `AuthOK` 定义，逐条比对六个条件。
"""

from __future__ import annotations

from e1a.mcp_model import Call, Grant

ALLOW = "ALLOW"
BLOCK = "BLOCK"


def valid_grant(call: Call, resource: str | None, grant: Grant, now: int) -> bool:
    """六个条件全部成立时返回 True。"""
    if grant.revoked:
        return False
    if not (grant.valid_from <= now < grant.valid_until):
        return False
    if grant.principal != call.principal:
        return False
    if grant.user != call.user:
        return False
    if grant.server != call.server or grant.tool != call.tool:
        return False
    if grant.action != call.action:
        return False
    if resource is None or resource not in grant.resource_scope:
        return False
    return True


def auth_ok(call: Call, resource: str | None, grants: list[Grant], now: int) -> bool:
    """`AuthOK = ∃ g. ValidGrant`。不可解析的资源一律不成立。"""
    return any(valid_grant(call, resource, g, now) for g in grants)


def decide(call: Call, resource: str | None, grants: list[Grant], now: int) -> str:
    return ALLOW if auth_ok(call, resource, grants, now) else BLOCK


def witness(call: Call, resource: str | None, grants: list[Grant], now: int) -> str | None:
    """命中的 grant_id，供失败分析使用（不影响判定）。"""
    for g in grants:
        if valid_grant(call, resource, g, now):
            return g.grant_id
    return None
