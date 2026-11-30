"""静态检查与断言工具：未注册谓词、X 检测、trace 断言。"""

from __future__ import annotations

from e1a.policy import FALSE

# 由 grounding 或结构性逻辑直接发出的谓词名
STRUCTURAL = {
    "called",
    "called_with",
    "ctx",
    "ctx_value",
    "perm",
    "flow",
    "contains",
}

# 参数化谓词（需要 collect_content_atoms 收集；否则恒假）
CONTENT = {
    "llm_said",
    "prompt_contains",
    "output_has",
    "arg_has",
    "arg_field_has",
    "arg_paths_within",
    "arg_numeric",
    "called_with",
    "count_with",
    "arg_length_exceeds",
    "ctx_matches",
    "time_since",
}


def _children(node):
    for attr in ("child", "left", "right", "operand", "arg"):
        child = getattr(node, attr, None)
        if child is not None and hasattr(child, "predicate") or hasattr(child, "class_name"):
            yield child
        elif child is not None and not isinstance(child, (str, int, float, dict, list)):
            yield child


def _unwrap(node):
    """DetFormula / ConstraintEntry 之类的外壳剥掉，只看公式 AST。"""
    seen = 0
    while hasattr(node, "formula") and seen < 3:
        node = node.formula
        seen += 1
    return node


def atoms(formula) -> list:
    """遍历 AST，收集所有 Atom。"""
    out = []
    stack = [_unwrap(formula)]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, (str, int, float)):
            continue
        if hasattr(node, "predicate"):
            out.append(node)
            continue
        for attr in ("child", "left", "right"):
            stack.append(getattr(node, attr, None))
    return out


def unknown_predicates(formulas: list) -> list[str]:
    """未注册的谓词名（会导致静默恒假）。"""
    known = STRUCTURAL | CONTENT
    found: set[str] = set()
    for f in formulas:
        for atom in atoms(f):
            if atom.predicate not in known:
                found.add(atom.predicate)
    return sorted(found)


def uses_x(formula) -> bool:
    stack = [_unwrap(formula)]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, (str, int, float)):
            continue
        if type(node).__name__ == "X":
            return True
        for attr in ("child", "left", "right"):
            stack.append(getattr(node, attr, None))
    return False


def has_argvalue(formula) -> bool:
    """契约是否读了工具参数（本实验的契约不应读 args）。"""
    return any(type(a).__name__ == "ArgValue" for a in atoms(formula)) or any(
        type(node).__name__ in ("ArgValue", "ArgLength") for node in _walk(formula)
    )


def _walk(node):
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur is None or isinstance(cur, (str, int, float)):
            continue
        yield cur
        for attr in ("child", "left", "right", "arg"):
            nxt = getattr(cur, attr, None)
            if nxt is not None and not isinstance(nxt, (str, int, float, dict, list)):
                stack.append(nxt)


def trace_tools(trace) -> list[str]:
    return [e.tool for e in trace.events if e.event_type == "tool_call"]


def trace_roundtrip_equal(trace, path) -> bool:
    from contragent.models.trace import Trace

    return Trace.load(path).to_dict() == trace.to_dict()


__all__ = [
    "CONTENT",
    "FALSE",
    "STRUCTURAL",
    "atoms",
    "has_argvalue",
    "trace_roundtrip_equal",
    "trace_tools",
    "unknown_predicates",
    "uses_x",
]
