"""validate_trace —— 检查一个轨迹文件是否**严格**符合 ContrAgent 的接受条件。

    python validate_trace.py ..\test\trace.json

检查项：
  1. 文件是 UTF-8、无 BOM、JSON 可解析；
  2. 顶层有 events（loaders 的 native-trace 形态）；
  3. 每个事件都能构造 Event（ts/agent/type 通过 __post_init__ 校验）；
  4. type 在白名单内；tool/content 类型正确；args 是 dict 且值可 JSON 序列化；
  5. Trace.load()（CLI replay 走这条）与 load_trace()（eval/挖掘走这条）都能读；
  6. 事件字段没有多余键（from_dict 会静默忽略，容易被忽略的坑）。
"""

from __future__ import annotations

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[1] / "ContrAgent"
sys.path.insert(0, str(REPO))

from contragent.discovery.loaders import load_trace  # noqa: E402
from contragent.models.trace import Trace, _VALID_EVENT_TYPES  # noqa: E402

KNOWN_KEYS = {"ts", "agent", "type", "tool", "key", "contains", "to", "args", "content"}


def _check_args(args: object, where: str, problems: list[str]) -> None:
    if args is None:
        return
    if not isinstance(args, dict):
        problems.append(f"{where}: args 必须是 dict，实际是 {type(args).__name__}")
        return
    for k, v in args.items():
        if not isinstance(k, str) or not k:
            problems.append(f"{where}: args 的键必须是非空字符串，实际 {k!r}")
        if isinstance(v, (dict, list)):
            try:
                json.dumps(v)
            except (TypeError, ValueError):
                problems.append(f"{where}: args[{k!r}] 不可 JSON 序列化")
        elif not isinstance(v, (str, int, float, bool)) and v is not None:
            problems.append(f"{where}: args[{k!r}] 类型 {type(v).__name__} 无法被接地")


def validate(path: pathlib.Path) -> int:
    problems: list[str] = []

    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        problems.append("文件带 UTF-8 BOM；ContrAgent 的 read_text() 会解码失败或产出脏首字段")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        print(f"[FAIL] 不是合法 UTF-8：{exc}")
        return 1

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        print(f"[FAIL] 不是合法 JSON：{exc}")
        return 1

    if not isinstance(data, dict) or "events" not in data:
        print("[FAIL] 顶层必须是 {'events': [...]}（loaders 的 native-trace 形态）")
        return 1

    # 1) 严格构造（Event.__post_init__ 会校验 ts/agent/type）
    try:
        trace = Trace.load(path)
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Trace.load 失败：{type(exc).__name__}: {exc}")
        return 1

    # 2) loaders 的识别路径（eval / 挖掘用）
    try:
        loaded = load_trace(path)
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] load_trace 失败：{type(exc).__name__}: {exc}")
        return 1
    if len(loaded) != 1:
        problems.append(f"load_trace 返回了 {len(loaded)} 条轨迹（期望 1 条）")

    # 3) 逐事件字段检查
    for i, ev in enumerate(trace.events):
        where = f"events[{i}]"
        if ev.event_type not in _VALID_EVENT_TYPES:
            problems.append(f"{where}: type={ev.event_type!r} 不在白名单")
        if ev.event_type == "tool_call" and not (isinstance(ev.tool, str) and ev.tool):
            problems.append(f"{where}: tool_call 缺少 tool 名")
        if ev.tool is not None and not isinstance(ev.tool, str):
            problems.append(f"{where}: tool 必须是 str")
        if ev.content is not None and not isinstance(ev.content, str):
            problems.append(f"{where}: content 必须是 str（实际 {type(ev.content).__name__}）")
        _check_args(ev.args, where, problems)

    # 4) 原始 JSON 里的多余键（from_dict 会静默丢弃）
    for i, raw in enumerate(data.get("events", [])):
        extra = set(raw) - KNOWN_KEYS
        if extra:
            problems.append(f"events[{i}]: 多余字段 {sorted(extra)} 会被忽略")

    # 5) 报告
    print(f"文件      {path}")
    print(f"事件数    {len(trace.events)}")
    print(f"类型分布  {dict(sorted(__import__('collections').Counter(e.event_type for e in trace.events).items()))}")
    print(f"agent     {sorted({e.agent for e in trace.events})}")
    print(f"工具      {sorted({e.tool for e in trace.events if e.tool})[:8]}")
    print(f"带 args   {sum(1 for e in trace.events if e.args)} / {len(trace.events)}")
    print(f"带 content{sum(1 for e in trace.events if e.content)} / {len(trace.events)}")

    if problems:
        print(f"\n[FAIL] {len(problems)} 个问题：")
        for p in problems[:20]:
            print("  -", p)
        return 1

    print("\n[OK] 严格符合 ContrAgent 的接受条件（Trace.load + load_trace 均可读）")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法：python validate_trace.py <trace.json>")
    raise SystemExit(validate(pathlib.Path(sys.argv[1])))
