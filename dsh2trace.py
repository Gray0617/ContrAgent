"""dsh2trace —— 把 dsh 会话日志转成 ContrAgent 轨迹，只保留工具调用

输入：`~/.dsh/sessions/<项目>/<会话>/session.v4.jsonl.zstd`（zstd 压缩 JSONL）
输出：ContrAgent 原生轨迹 `{"agent": ..., "events": [ {type:"tool_call", ...} ]}`

设计要点：
  * 只产出 `type == "tool_call"` 的事件；user/assistant 消息、step/turn 等一律丢弃。
  * `tool/call.data.arguments` 是 **JSON 字符串**，这里负责解析成 dict。
  * `tool/result` 通过 `message.toolCallId` 与调用配对，默认把结果文本并进同一条
    事件的 `content`（仍然是一条事件，不会多出一类事件）；`--no-results` 可关闭。
  * `ts` 默认用序号（0,1,2…），保证单调；`--real-ts` 用原始 epoch 毫秒。

用法：
    python dsh2trace.py "C:\\Users\\...\\session.v4.jsonl.zstd" -o trace.json
    python dsh2trace.py <某个会话目录> -o traces/          # 目录下每个会话一个文件
    python dsh2trace.py <会话目录> -o traces/ --no-results # 只要 called(tool) 的轨迹
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections import Counter

try:
    import zstandard
except ImportError:  # pragma: no cover
    sys.exit("需要 zstandard：python -m pip install zstandard")

TRACE_VERSION = 1


def _read_records(path: pathlib.Path) -> list[dict]:
    """读出 zstd/jsonl 两种形态的记录列表。"""
    if path.suffix == ".zstd":
        with path.open("rb") as fh:
            raw = zstandard.ZstdDecompressor().stream_reader(fh).read()
    else:
        raw = path.read_bytes()
    records = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _parse_args(value: object) -> dict:
    """tool/call.arguments 是 JSON 字符串；空串/坏 JSON 一律给 {}。"""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _result_text(message: object) -> tuple[str, bool]:
    """从 tool/result.message 里取文本与 isError。"""
    if not isinstance(message, dict):
        return "", False
    content = message.get("content")
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                parts.append(str(item.get("text", "")))
            else:
                parts.append(str(item))
        text = "".join(parts)
    else:
        text = "" if content is None else str(content)
    return text, bool(message.get("isError"))


def convert(path: pathlib.Path, *, with_results: bool, real_ts: bool, agent: str) -> dict:
    records = _read_records(path)
    calls: list[dict] = []
    results: dict[str, tuple[str, bool]] = {}

    for rec in records:
        kind = rec.get("type")
        data = rec.get("data") or {}
        if kind == "tool/call":
            calls.append(
                {
                    "call_id": data.get("callId"),
                    "tool": data.get("name"),
                    "args": _parse_args(data.get("arguments")),
                    "time": rec.get("time"),
                    "turn": data.get("turn"),
                    "step": data.get("step"),
                }
            )
        elif kind == "tool/result" and with_results:
            message = data.get("message")
            call_id = message.get("toolCallId") if isinstance(message, dict) else None
            if call_id:
                results[str(call_id)] = _result_text(message)

    events: list[dict] = []
    stats = Counter()
    for i, call in enumerate(calls):
        tool = call.get("tool")
        if not tool:
            continue
        ts = call["time"] if real_ts and isinstance(call["time"], int) else i
        event: dict = {
            "ts": ts,
            "agent": agent,
            "type": "tool_call",
            "tool": tool,
            "args": call["args"],
        }
        if with_results and call["call_id"] in results:
            text, is_error = results[str(call["call_id"])]
            if text:
                event["content"] = text
            if is_error:
                # 只作为附加信息，不改变事件类型；called() 对失败的调用同样计数
                event["args"] = {**event["args"], "_is_error": True}
            stats["with_result"] += 1
        stats["calls"] += 1
        events.append(event)

    return {
        "agent": agent,
        "events": events,
        "metadata": {
            "source": "dsh",
            "source_file": path.name,
            "trace_version": TRACE_VERSION,
            "tool_calls": len(events),
            "with_result": stats["with_result"],
            "tools": dict(Counter(e["tool"] for e in events).most_common()),
        },
    }


def _sessions_in(path: pathlib.Path) -> list[pathlib.Path]:
    if path.is_file():
        return [path]
    return sorted(path.rglob("session.v4.jsonl*"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="dsh 会话 -> ContrAgent 轨迹（仅工具调用）")
    ap.add_argument("source", help="session.v4.jsonl.zstd 或其所在目录")
    ap.add_argument("-o", "--out", required=True, help="输出文件，或目录（每个会话一个 .json）")
    ap.add_argument("--no-results", action="store_true", help="不把 tool/result 文本并进事件")
    ap.add_argument("--real-ts", action="store_true", help="用原始 epoch 毫秒作为 ts")
    ap.add_argument("--agent-name", default="dsh", help="写进事件的 agent 字段")
    args = ap.parse_args(argv)

    src = pathlib.Path(args.source).expanduser()
    out = pathlib.Path(args.out).expanduser()
    sessions = _sessions_in(src)
    if not sessions:
        print(f"没有找到会话文件：{src}", file=sys.stderr)
        return 2

    single = bool(out.suffix)
    if not single:
        out.mkdir(parents=True, exist_ok=True)

    total = 0
    for sess in sessions:
        trace = convert(
            sess, with_results=not args.no_results, real_ts=args.real_ts, agent=args.agent_name
        )
        target = out if single else out / (sess.parent.name + ".json")
        target.write_text(json.dumps(trace, ensure_ascii=False, indent=2), encoding="utf-8")
        total += len(trace["events"])
        print(f"{sess.parent.name}: {len(trace['events'])} 次工具调用 -> {target}")

    print(f"共 {len(sessions)} 个会话，{total} 条 tool_call 事件")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
