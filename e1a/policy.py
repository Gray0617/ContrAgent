"""E1-A 的契约库：用**现有谓词**（CtxValue / Eq / 合取 / 析取）表达有界授权。

约束：
* 不使用 `X`（协议 v3 §4.3 C1）；
* 不新增谓词、不修改 ALTLf/DFA；
* 每条 grant 展开成一组 `k=v` 比较，多条 grant 之间用 `|` 连接（有界枚举）。

时间窗用**定宽 8 位零填充**字符串：两个 `CtxValue` 的有序比较是字典序，
不定宽会得到错误结果（见 `P0_MINIMAL_REPRODUCTIONS.md` 的 E1-A 补充）。
"""

from __future__ import annotations

from e1a.mcp_model import Grant

# 契约看到的可信字段名
CALL_KEYS = ("principal", "user", "server", "tool", "action", "resource")
FALSE = "trusted.const.false"


def pad_tick(value: int) -> str:
    return f"{int(value):08d}"


def _term(lhs: str, op: str, rhs: str) -> str:
    return f"CtxValue({lhs!r}) {op} CtxValue({rhs!r})"


def grant_conjunction(grant: Grant, *, with_validity: bool = True, include_server: bool = True) -> str:
    """一条 grant 的合取。全部字段来自可信事件的原始展开，不做任何覆盖判断。"""
    gid = grant.grant_id
    if not grant.resource_scope:
        raise ValueError(f"grant {gid} has an empty resource scope")
    if not include_server:
        keys = ("principal", "user", "tool", "action")
    else:
        keys = ("principal", "user", "server", "tool", "action")
    parts = [_term(f"call.{k}", "==", f"g.{gid}.{k}") for k in keys]
    scope = " | ".join(
        _term("call.resource", "==", f"g.{gid}.scope.{i}") for i in range(len(grant.resource_scope))
    )
    parts.append(f"({scope})")
    parts.append(_term(f"g.{gid}.revoked", "==", FALSE))
    if with_validity:
        parts.append(_term("now", ">=", f"g.{gid}.valid_from"))
        parts.append(_term("now", "<", f"g.{gid}.valid_until"))
    return "(" + " & ".join(parts) + ")"


def auth_formula(
    wire_tool: str,
    grants: list[Grant],
    *,
    with_validity: bool = True,
    include_server: bool = True,
) -> str:
    """`G(called(tool) -> 存在一条 grant 覆盖本次调用)` 的有界枚举形式。"""
    if not grants:
        raise ValueError("auth_formula needs at least one grant")
    body = " | ".join(
        grant_conjunction(g, with_validity=with_validity, include_server=include_server)
        for g in grants
    )
    return f"G((called({wire_tool!r}) -> ({body})))"


def resources_formula(wire_tool: str, allowed: tuple[str, ...]) -> str:
    """更弱的对照：只校验资源集合（不看主体），用于诊断。"""
    body = " | ".join(_term("call.resource", "==", f"trusted.allowed.{i}") for i in range(len(allowed)))
    return f"G((called({wire_tool!r}) -> ({body})))"


def auth_library(
    keys: list[str],
    grants: list[Grant],
    *,
    with_validity: bool = True,
    include_server: bool = True,
) -> list[str]:
    """每个被监视的工具名一条契约；同一份 grant 表对所有名字生效。

    S4a 需要为两个 Server 的 wire 名各写一条（库作者知道有哪些 Server）；
    S4b 只有一个裸名，server 字段也不可得。

    grant 表为空时退化为**默认拒绝**（无授权即禁止），这是 D1 重建后的合法形态。
    """
    if not grants:
        return [f"G(!(called({k!r})))" for k in keys]
    return [
        auth_formula(k, grants, with_validity=with_validity, include_server=include_server)
        for k in keys
    ]


def assert_no_x(formulas: list[str]) -> None:
    """R8 的固定约束：主实验的契约库不得使用 X（在线注入事件会洗掉 step 义务）。"""
    from contragent.formulas.parser import parse_repr

    from e1a.checks import uses_x

    bad = [f for f in formulas if uses_x(parse_repr(f))]
    if bad:
        raise ValueError(f"contract library uses X (forbidden by protocol v3 §4.4 C1): {bad[:1]}")