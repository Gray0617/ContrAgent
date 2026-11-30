"""D2：固定 Contract + 最小关系谓词 `authok(tool)`。

实现约束（按任务要求）：
* **不修改 ALTLf/DFA 编译器**：只给 grounding 增加一个参数化谓词的取值逻辑；
* **不引入额外模型**：取值由确定性关系求值器完成，输入是可信 `GrantStore` 与
  本次调用的 attested 字段（由 Adapter 注入 `call.*`）；
* 契约侧固定：每个工具一条 `G(called(wire) -> authok(wire_T))`，**不枚举 grant**。

两个变体：
* `d2`  —— 求值器查询**当前** grant 集合（任务定义的原型）；
* `d2v` —— 多一个 `call.grant_version` 字段，按版本查询历史快照（历史回放修复版）。
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import contragent.runtime.verifier as VR
import contragent.tracer.grounding as GR
from contragent.formulas._pred_key import pred_key

_STORE = None
_USE_VERSION = True
_ORIG = None
_INSTALLED = False

# 策略版本（求值器版本化）：v1 无到期余量；v2 要求距到期至少 2 个 tick。
# 注意：v1 的语义必须**留在代码里**才能回放旧事件——这正是"代码版本化"的组织成本。
POLICY_MARGINS: dict[int, int] = {1: 0, 2: 2}
CURRENT_POLICY = 1
USE_RECORDED_POLICY = True


def set_store(store, *, use_version: bool = True) -> None:
    global _STORE, _USE_VERSION
    _STORE = store
    _USE_VERSION = use_version


def _valid_grant(ctx, grant, now: int, policy: int = 0) -> bool:
    margin = POLICY_MARGINS.get(policy, 0)
    return (
        not grant.revoked
        and grant.valid_from <= now < grant.valid_until - margin
        and grant.principal == ctx.get("call.principal")
        and grant.user == ctx.get("call.user")
        and grant.server == ctx.get("call.server", "")
        and grant.tool == ctx.get("call.tool")
        and grant.action == ctx.get("call.action")
        and ctx.get("call.resource") in grant.resource_scope
    )


def set_policy(version: int, *, use_recorded: bool = True) -> None:
    """选择当前策略版本，以及是否按事件记录的版本回放（as-of 的关键开关）。"""
    global CURRENT_POLICY, USE_RECORDED_POLICY
    CURRENT_POLICY = version
    USE_RECORDED_POLICY = use_recorded


def _policy_of(ctx) -> int:
    if USE_RECORDED_POLICY:
        raw = ctx.get("call.policy_version")
        if raw not in (None, ""):
            try:
                return int(raw)
            except ValueError:
                pass
    return CURRENT_POLICY


def evaluate_authok(ctx: dict) -> bool:
    """一次关系求值：在可信集合上做 ∃。"""
    if _STORE is None:
        return False
    try:
        now = int(ctx.get("now", "0") or 0)
    except ValueError:
        now = 0
    version = ctx.get("call.grant_version")
    if _USE_VERSION and version not in (None, ""):
        grants = _STORE.at(int(version))
    else:
        grants = _STORE.all()
    policy = _policy_of(ctx)
    return any(_valid_grant(ctx, g, now, policy) for g in grants)


def witness(ctx: dict) -> str | None:
    """命中的 grant_id（可审查性：D2 能在判定时给出证据来源）。"""
    if _STORE is None:
        return None
    now = int(ctx.get("now", "0") or 0)
    version = ctx.get("call.grant_version")
    grants = _STORE.at(int(version)) if (_USE_VERSION and version not in (None, "")) else _STORE.all()
    for g in grants:
        if _valid_grant(ctx, g, now, _policy_of(ctx)):
            return g.grant_id
    return None


def _patched_ground_event(event, idx, state, content_atoms=None, agents=None):
    vals = _ORIG(event, idx, state, content_atoms=content_atoms, agents=agents)
    if content_atoms and "authok" in content_atoms:
        for args_tuple in content_atoms["authok"]:
            vals[pred_key("authok", *args_tuple)] = evaluate_authok(dict(state.current_ctx))
    return vals


def install() -> None:
    """把 `authok` 接进 grounding：注册表 + 两个模块命名空间里的 ground_event。

    原始函数只捕获一次，避免重复 install/uninstall 时把"已打补丁的版本"当成原始版本。
    """
    global _ORIG, _INSTALLED
    if _INSTALLED:
        return
    if _ORIG is None:
        _ORIG = GR.ground_event
    GR._CONTENT_PREDICATES = GR._CONTENT_PREDICATES | {"authok"}
    GR.ground_event = _patched_ground_event
    VR.ground_event = _patched_ground_event
    _INSTALLED = True


def uninstall() -> None:
    global _INSTALLED
    if not _INSTALLED:
        return
    GR._CONTENT_PREDICATES = GR._CONTENT_PREDICATES - {"authok"}
    GR.ground_event = _ORIG
    VR.ground_event = _ORIG
    _INSTALLED = False


def fixed_library(keys: list[str]) -> list[str]:
    """固定 Contract：每个被监视的名字一条，与 grant 数量无关。"""
    out = []
    for key in keys:
        tool = key.split("__")[-1]
        out.append(f"G((called({key!r}) -> authok({tool!r})))")
    return out
