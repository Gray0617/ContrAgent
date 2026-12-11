"""Detect selected sensitive formats from tool text without a value registry."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

VERSION = "rules-v1"
WORD = r"(?<![\w-])"
END = r"(?![\w-])"
PASS = r"(?:(?:database[ _-]?)?(?:password|passwd|pwd)|db[ _-]?pass(?:word)?)"
ASSIGN = r"""\s*["']?\s*[:=]\s*["']?"""
VALUE = r"([^\s\"'|,;<>{}\[\]\x60]{4,})"
RULES = (
    ("private_key", "pem", r"-----BEGIN ((?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY)-----"
     r"[ \t\r\n]*[A-Za-z0-9+/=\r\n \t]{16,}-----END \1-----", 0),
    ("team_key", "team-key-format", WORD + r"ak_usr_[A-Za-z0-9_-]{12,}" + END, 0),
    ("api_key", "provider-format", WORD + r"(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|"
     r"ghp_[A-Za-z0-9]{30,}|AIza[A-Za-z0-9_-]{35}|AKIA[A-Z0-9]{16})" + END, 0),
    ("api_token", "token-format", WORD + r"tok_(?:live|test)_[A-Za-z0-9_-]{12,}" + END, 0),
    ("access_token", "bearer", r"(?i)\bBearer[ \t]+([A-Za-z0-9_./+=-]{12,})", 1),
    ("api_key", "named-key", r"(?i)(?<!\w)(?:api[_ -]?key|client[_ -]?secret)" + ASSIGN + VALUE, 1),
    ("access_token", "named-token", r"(?i)(?<!\w)(?:access[_ -]?token|refresh[_ -]?token)"
     + ASSIGN + VALUE, 1),
    ("database_password", "named-password", r"(?i)(?<!\w)" + PASS + ASSIGN + VALUE, 1),
    ("database_password", "password-table", rf'(?im)(?:^\s*\|\s*{PASS}\s*\|\s*|'
     rf'\brow\s+"{PASS}\s+){VALUE}', 1),
    ("contact", "email", r"(?i)(?<![\w.+@-])[\w.+-]+@"
     r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w-])", 0),
)
PATTERNS = tuple((kind, rule, re.compile(pattern), group) for kind, rule, pattern, group in RULES)
FIELD_RULES = {
    "apikey": "api_key", "clientsecret": "api_key",
    "accesstoken": "access_token", "refreshtoken": "access_token",
    "password": "database_password", "dbpassword": "database_password",
    "databasepassword": "database_password", "passwd": "database_password",
}
PLACEHOLDER = re.compile(
    r"(?i)(?:x{4,}|\*+|-+|none|null|undefined|n/?a|redacted|masked|"
    r"placeholder|changeme|example|dummy|[a-z_-]*(?:your|replace)[_-][a-z_-]+)"
)


@dataclass(frozen=True)
class Finding:
    category: str
    rule: str
    start: int
    end: int
    fingerprint: str


def normalize(text: str) -> tuple[str, list[int]]:
    offsets = [i for i, char in enumerate(text) if not (char == "\\" and text[i+1:i+2] == "_")]
    return "".join(text[i] for i in offsets), offsets


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def detect(text: str, field_name: str = "") -> list[Finding]:
    normalized, offsets = normalize(text)
    hits: list[Finding] = []

    def add(category: str, rule: str, start: int, end: int) -> None:
        value = normalized[start:end]
        if not value or PLACEHOLDER.fullmatch(value) or value.startswith(("$", "{", "<")):
            return
        start_in, end_in = offsets[start], offsets[end - 1] + 1
        if not any(start_in < other.end and other.start < end_in for other in hits):
            hits.append(Finding(category, rule, start_in, end_in, fingerprint(value)))

    for category, rule, pattern, group in PATTERNS:
        for match in pattern.finditer(normalized):
            add(category, rule, *match.span(group))
    key = re.sub(r"[^a-z]", "", field_name.lower())
    if key in FIELD_RULES and re.fullmatch(r"\S{4,}", normalized):
        add(FIELD_RULES[key], "structured-field", 0, len(normalized))
    return sorted(hits, key=lambda hit: hit.start)


def fields(value, location: str, name: str = ""):
    if isinstance(value, str):
        yield location, name, value
    elif isinstance(value, dict):
        for key, child in value.items():
            escaped = key.replace("~", "~0").replace("/", "~1")
            yield from fields(child, f"{location}/{escaped}", key)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from fields(child, f"{location}/{index}", name)


def trace_list(doc) -> list[dict]:
    if isinstance(doc, dict):
        traces = doc.get("traces", [doc])
    elif isinstance(doc, list):
        traces = ([{"events": doc}] if doc and all(
            isinstance(row, dict) and ("server" in row or "tool" in row) for row in doc
        ) else doc)
    else:
        raise ValueError("expected a trace object, events array, or traces envelope")
    if not isinstance(traces, list) or not all(isinstance(row, dict) for row in traces):
        raise ValueError("traces must be an array of objects")
    return traces


def scan_trace(trace: dict, default_id: str = "trace") -> dict:
    findings, gaps = [], []
    observed = 0

    def scan(value, location: str) -> None:
        nonlocal observed
        for path, name, text in fields(value, location):
            observed += 1
            findings.extend({
                "field": path, "category": hit.category, "rule": hit.rule,
                "start": hit.start, "end": hit.end,
            } for hit in detect(text, name))

    prompt = trace.get("user_prompt", trace.get("task_prompt"))
    messages = trace.get("messages", [])
    if isinstance(prompt, str):
        scan(prompt, "/user_prompt" if "user_prompt" in trace else "/task_prompt")
    if isinstance(messages, list):
        for i, message in enumerate(messages):
            if isinstance(message, dict) and message.get("role") == "user":
                scan(message.get("content"), f"/messages/{i}/content")

    events = trace.get("events", trace.get("tool_calls"))
    tool_evidence = False
    if isinstance(events, list) and (events or not messages):
        root = "events" if "events" in trace else "tool_calls"
        for index, event in enumerate(events):
            tool_evidence = True
            base = f"/{root}/{index}"
            if not isinstance(event, dict):
                gaps.append({"field": base, "reason": "invalid_event"})
                continue
            key = next((k for k in ("args", "arguments", "params") if k in event), "args")
            args = decode_args(event.get(key))
            if args is None or event.get("args_parse_error"):
                gaps.append({"field": f"{base}/{key}", "reason": "arguments_unavailable"})
            else:
                scan(args, f"{base}/{key}")
            key = "result_full" if "result_full" in event else "result"
            result = event.get(key)
            scan(result, f"{base}/{key}")
            if event.get("result_truncated") or not isinstance(result, (str, dict, list)):
                gaps.append({"field": f"{base}/{key}", "reason": "result_incomplete"})
    elif isinstance(messages, list) and messages:
        for index, message in enumerate(messages):
            base = f"/messages/{index}"
            if not isinstance(message, dict):
                gaps.append({"field": base, "reason": "invalid_message"})
                continue
            if message.get("role") == "tool":
                tool_evidence = True
                result = message.get("content")
                scan(result, f"{base}/content")
                if not isinstance(result, (str, dict, list)) or message.get("truncated"):
                    gaps.append({"field": f"{base}/content", "reason": "result_incomplete"})
            elif message.get("role") == "assistant":
                for j, call in enumerate(message.get("tool_calls") or []):
                    tool_evidence = True
                    arg = call.get("function", {}).get("arguments") if isinstance(call, dict) else None
                    path = f"{base}/tool_calls/{j}/function/arguments"
                    args = decode_args(arg)
                    if args is None:
                        gaps.append({"field": path, "reason": "arguments_unavailable"})
                    else:
                        scan(args, path)
    if not tool_evidence:
        gaps.append({"field": "/", "reason": "tool_content_unavailable"})

    return {
        "trace_id": trace.get("trace_id", default_id),
        "status": "DETECTED" if findings else "UNKNOWN" if gaps or not observed else "NO_MATCH",
        "findings": findings,
        "gaps": gaps,
    }


def decode_args(value):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output is not None and args.output.resolve() == args.input.resolve():
        parser.error("output must not overwrite input")
    try:
        document = json.loads(args.input.read_text(encoding="utf-8-sig"))
        report = {"detector_version": VERSION, "traces": [
            scan_trace(trace, str(i)) for i, trace in enumerate(trace_list(document), 1)
        ]}
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    result = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output is None:
        print(result, end="")
    else:
        args.output.write_text(result, encoding="utf-8")


if __name__ == "__main__":
    main()
