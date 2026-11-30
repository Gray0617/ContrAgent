"""T4：事件顶层未知字段校验；T5：Context 同键覆盖断言。

T4 在 **加载之前** 校验原始 JSON，因为 `Trace.from_dict` 会静默丢弃未知键
（`contragent/models/trace.py:193-206`）。本轮不修改库代码，校验放在实验侧。
"""

from __future__ import annotations

import json
from pathlib import Path

KNOWN_EVENT_KEYS = {"ts", "agent", "type", "tool", "key", "contains", "to", "args", "content"}
KNOWN_TOP_KEYS = {"events", "metadata"}


def validate_trace_dict(data: object) -> list[str]:
    """返回问题列表；空列表表示可安全加载。"""
    problems: list[str] = []
    if not isinstance(data, dict):
        return ["trace root must be a JSON object"]
    unknown_top = set(data) - KNOWN_TOP_KEYS
    if unknown_top:
        problems.append(f"unknown top-level keys (dropped on load): {sorted(unknown_top)}")
    events = data.get("events")
    if not isinstance(events, list):
        return problems + ["'events' must be a list"]
    for i, ev in enumerate(events):
        if not isinstance(ev, dict):
            problems.append(f"events[{i}] is not an object")
            continue
        extra = set(ev) - KNOWN_EVENT_KEYS
        if extra:
            problems.append(f"events[{i}]: unknown keys (dropped on load): {sorted(extra)}")
    return problems


class StrictTraceError(ValueError):
    """未知字段/结构问题：拒绝加载，而不是静默丢弃。"""


def validate_trace_file(path: str | Path) -> list[str]:
    return validate_trace_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def strict_validate_trace(path: str | Path) -> None:
    """加载前强制校验；任何问题都抛出。"""
    problems = validate_trace_file(path)
    if problems:
        raise StrictTraceError(f"{path}: " + "; ".join(problems))


def ctx_values_at_end(trace) -> dict[str, str]:
    """轨迹最后一个事件处的 `ctx_value(k)` 快照（用于 T5 覆盖断言）。"""
    from contragent.tracer.grounding import ground

    vals = ground(trace)
    if not vals:
        return {}
    last = vals[-1]
    prefix = "ctx_value("
    out = {}
    for k, v in last.items():
        if k.startswith(prefix) and k.endswith(")"):
            out[k[len(prefix):-1]] = v
    return out
