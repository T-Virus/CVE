"""Structural matchers for the AST-class frontend rules.

The default path is a deterministic Python token/AST-equivalent matcher, the
original regex path remains available as the degraded fallback, and an
optional tree-sitter grammar path provides cross-language syntax differential
when the vendored ``tree_sitter`` dependencies are installed. An optional
Rust/pyO3 extension runs the same grammar-backed matcher natively; the Python
paths remain fully functional when it is not built.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .recover import _js_segments

_SKILL_ROOT = Path(__file__).resolve().parents[1]
_VENDOR = _SKILL_ROOT / "vendor"
_RUST_EXT_DIR = _SKILL_ROOT / "rust_ext"
for _optional_dir in (_VENDOR, _RUST_EXT_DIR):
    if _optional_dir.exists() and str(_optional_dir) not in sys.path:
        sys.path.insert(0, str(_optional_dir))

try:
    import tree_sitter_javascript as _ts_js
    from tree_sitter import Language as _TsLanguage, Parser as _TsParser

    _TS_PARSER = _TsParser(_TsLanguage(_ts_js.language()))
except Exception:  # optional dependency
    _TS_PARSER = None

TREE_SITTER_AVAILABLE = _TS_PARSER is not None

try:
    import scanner_rust_ext as _rust
except Exception:  # optional native extension
    _rust = None

RUST_AVAILABLE = _rust is not None

_TOKEN_RE = re.compile(
    r"[A-Za-z_$][\w$-]*|\d+(?:\.\d+)?|=>|===|!==|==|!=|<=|>=|\+=|-=|\*=|/=|&&|\|\||\.\.\.|\S"
)


@dataclass(frozen=True)
class Token:
    value: str
    kind: str
    start: int
    line: int


def tokenize(text: str) -> List[Token]:
    """Tokenize JS while skipping comments and keeping literal boundaries."""
    tokens: List[Token] = []
    segments = list(_js_segments(text))
    index = 0
    line = 1
    counted_to = 0

    def line_at(position: int) -> int:
        # Segments are ordered; count each newline once instead of rescanning
        # the whole prefix for every token (O(n^2) on minified bundles).
        nonlocal line, counted_to
        if position > counted_to:
            line += text.count("\n", counted_to, position)
            counted_to = position
        return line

    while index < len(segments):
        start, end, kind = segments[index]
        if kind == "code":
            span_end = end
            index += 1
            while index < len(segments) and segments[index][2] == "code":
                span_end = segments[index][1]
                index += 1
            for match in _TOKEN_RE.finditer(text[start:span_end]):
                position = start + match.start()
                tokens.append(Token(match.group(0), "code", position, line_at(position)))
            continue
        if kind in ("string", "template", "regex"):
            tokens.append(Token(text[start:end], kind, start, line_at(start)))
        index += 1
    return tokens


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] in "\"'`" and value[-1] == value[0]:
        return value[1:-1]
    return value


def structural_matches(rule_id: str, text: str) -> Iterator[Tuple[int, str]]:
    """Yield (line, evidence) for token sequences equivalent to AST rules."""
    tokens = tokenize(text)
    lines = text.splitlines()

    def evidence(index: int) -> Tuple[int, str]:
        line = tokens[index].line
        snippet = lines[line - 1].strip() if 0 < line <= len(lines) else tokens[index].value
        return line, snippet[:300]

    def value(index: int) -> str:
        return tokens[index].value if 0 <= index < len(tokens) else ""

    def kind(index: int) -> str:
        return tokens[index].kind if 0 <= index < len(tokens) else ""

    for index, token in enumerate(tokens):
        current = token.value
        following = value(index + 1)
        previous = value(index - 1)

        if rule_id == "eval-usage":
            # Both bare `eval(...)` and `window.eval(...)` reach the global sink.
            if current == "eval" and following == "(":
                yield evidence(index)
        elif rule_id == "new-function":
            if current == "new" and following == "Function" and value(index + 2) == "(":
                yield evidence(index)
        elif rule_id == "innerHTML-assign":
            if current == "innerHTML" and previous == "." and following in ("=", "+="):
                yield evidence(index)
        elif rule_id == "v-html":
            if current == "v-html" and following == "=":
                yield evidence(index)
        elif rule_id == "dangerously-set-inner-html":
            if current == "dangerouslySetInnerHTML":
                yield evidence(index)
        elif rule_id == "proto-write":
            proto_value = _unquote(token.value) if token.kind == "string" else current
            if proto_value == "__proto__":
                cursor = index + 1
                if value(cursor) == "]":
                    cursor += 1
                if value(cursor) in ("=", "+="):
                    yield evidence(index)
            elif current == "prototype" and previous == "." and value(index - 2) == "constructor":
                cursor = index + 1
                if value(cursor) == "[":
                    while cursor < len(tokens) and value(cursor) != "]":
                        cursor += 1
                    cursor += 1
                # `Constructor.prototype.prop = value` is also a prototype write.
                if value(cursor) == ".":
                    cursor += 2
                if value(cursor) in ("=", "+="):
                    yield evidence(index)
            elif (
                current == "Object"
                and following == "."
                and value(index + 2) == "assign"
                and value(index + 3) == "("
                and value(index + 4) == "{"
                and value(index + 5) == "}"
                and value(index + 6) == ","
            ):
                yield evidence(index)
        elif rule_id == "document-write":
            if current == "document" and following == "." and value(index + 2) in ("write", "writeln"):
                if value(index + 3) == "(":
                    yield evidence(index)
        elif rule_id == "postmessage-no-origin":
            if current == "addEventListener" and following == "(" and kind(index + 2) == "string":
                if _unquote(value(index + 2)) == "message":
                    yield evidence(index)
        elif rule_id == "target-origin-wildcard":
            if current == "postMessage" and following == "(":
                for cursor in range(index + 2, min(len(tokens), index + 100)):
                    candidate = value(cursor)
                    if candidate == ")":
                        break
                    if (
                        candidate == ","
                        and kind(cursor + 1) == "string"
                        and _unquote(value(cursor + 1)) == "*"
                    ):
                        yield evidence(index)
                        break


def _ts_text(code: bytes, node: Any) -> str:
    return code[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _ts_evidence(code: bytes, text: str, node: Any) -> Tuple[int, str]:
    line = node.start_point.row + 1
    lines = text.splitlines()
    snippet = lines[line - 1].strip() if 0 < line <= len(lines) else _ts_text(code, node)
    return line, snippet[:300]


def _ts_children(node: Any, kind: Optional[str] = None) -> List[Any]:
    children = list(node.children)
    return [child for child in children if child.type == kind] if kind else children


def _ts_field(node: Any, name: str) -> Optional[Any]:
    try:
        return node.child_by_field_name(name)
    except Exception:  # grammar versions may not expose all fields
        return None


def _ts_string_value(code: bytes, node: Any) -> Optional[str]:
    if node.type != "string":
        return None
    fragments = _ts_children(node, "string_fragment")
    if fragments:
        return "".join(_ts_text(code, fragment) for fragment in fragments)
    raw = _ts_text(code, node)
    return _unquote(raw)


def _ts_parts(code: bytes, node: Any) -> List[str]:
    if node is None:
        return []
    if node.type == "identifier" or node.type == "property_identifier":
        return [_ts_text(code, node)]
    if node.type == "member_expression":
        object_node = _ts_field(node, "object") or _ts_children(node)[0]
        property_node = _ts_field(node, "property") or _ts_children(node, "property_identifier")[-1]
        return _ts_parts(code, object_node) + _ts_parts(code, property_node)
    if node.type == "subscript_expression":
        object_node = _ts_field(node, "object") or _ts_children(node)[0]
        index_node = _ts_field(node, "index") or _ts_children(node, "string")
        if isinstance(index_node, list):
            index_node = index_node[0] if index_node else None
        value = _ts_string_value(code, index_node) if index_node else None
        return _ts_parts(code, object_node) + ([value] if value else [])
    return []


def _ts_last(node: Any, kind: str) -> Optional[Any]:
    found = _ts_children(node, kind)
    return found[-1] if found else None


def tree_sitter_matches(rule_id: str, text: str) -> Iterator[Tuple[int, str]]:
    """Yield (line, evidence) using the tree-sitter JavaScript grammar."""
    if _TS_PARSER is None:
        raise RuntimeError(
            "tree-sitter dependencies are unavailable; install tree_sitter and tree_sitter_javascript "
            "into the Skill vendor directory"
        )
    code = text.encode("utf-8")
    tree = _TS_PARSER.parse(code)
    found: List[Tuple[int, str]] = []

    def matches_at(node: Any) -> bool:
        kind = node.type
        if kind == "call_expression":
            function = _ts_field(node, "function") or _ts_children(node)[0]
            args_node = _ts_field(node, "arguments") or _ts_children(node, "arguments")[0]
            args = _ts_children(args_node)
            parts = _ts_parts(code, function)
            name = parts[-1] if parts else ""
            full = ".".join(parts)
            if rule_id == "eval-usage" and name == "eval":
                return True
            if rule_id == "document-write" and full in ("document.write", "document.writeln"):
                return True
            if rule_id == "postmessage-no-origin" and name == "addEventListener":
                values = [_ts_string_value(code, child) for child in args]
                return "message" in values
            if rule_id == "target-origin-wildcard" and name == "postMessage":
                return "*" in [_ts_string_value(code, child) for child in args]
            if rule_id == "proto-write" and full == "Object.assign":
                objects = [child for child in args if child.type == "object"]
                return any(_ts_text(code, child).strip("{} \n") == "" for child in objects)
        if kind == "new_expression":
            constructor = _ts_field(node, "constructor") or _ts_children(node)[0]
            return rule_id == "new-function" and _ts_text(code, constructor) == "Function"
        if kind in {"assignment_expression", "augmented_assignment_expression"}:
            left = _ts_field(node, "left") or _ts_children(node)[0]
            parts = _ts_parts(code, left)
            if rule_id == "innerHTML-assign" and parts and parts[-1] == "innerHTML":
                return True
            if rule_id == "proto-write":
                prototype_write = (
                    "constructor" in parts and "prototype" in parts
                    and parts.index("prototype") == parts.index("constructor") + 1
                )
                return bool(parts) and (parts[-1] == "__proto__" or prototype_write)
        if kind in {"jsx_attribute", "pair"}:
            property_node = _ts_last(node, "property_identifier")
            if property_node is None:
                return False
            name = _ts_text(code, property_node)
            if rule_id == "v-html" and name == "v-html":
                return True
            if rule_id == "dangerously-set-inner-html" and name == "dangerouslySetInnerHTML":
                return True
            if rule_id == "proto-write" and name == "__proto__":
                return True
        return False

    def walk(node: Any) -> None:
        if matches_at(node):
            found.append(_ts_evidence(code, text, node))
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    for item in sorted(set(found)):
        yield item


def rust_matches(rule_id: str, text: str) -> Iterator[Tuple[int, str]]:
    """Yield (line, evidence) using the Rust/pyO3 tree-sitter extension."""
    if _rust is None:
        raise RuntimeError(
            "Rust/pyO3 extension is unavailable; build it with "
            "`python rust_ext/build.py` or allow Python fallback"
        )
    for item in _rust.ast_matches(rule_id, text):
        yield int(item[0]), str(item[1])


def rust_entropy(value: str) -> float:
    """Shannon entropy from the native extension (Python fallback in callers)."""
    if _rust is None:
        raise RuntimeError("Rust/pyO3 extension is unavailable")
    return float(_rust.entropy(value))


def rust_metadata() -> Dict[str, str]:
    """Build metadata reported in scan notes and G5 evidence."""
    return dict(_rust.metadata()) if _rust is not None else {}
