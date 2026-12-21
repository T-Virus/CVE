"""Recovery layer: source maps, beautify, deobfuscation and quality scoring.

Plain source skips recovery entirely (design §6). All transformations are
heuristic and report their quality so downstream reports can warn about
possible false negatives.
"""

from __future__ import annotations

import fnmatch
import json
import math
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from .models import SourceFile

TEXT_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".html", ".htm",
    ".json", ".yml", ".yaml", ".config.js", ".config.ts", ".map",
}
DEFAULT_INCLUDE = ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx", "**/*.ts", "**/*.tsx", "**/*.vue", "**/*.html"]
DEFAULT_EXCLUDE = ["**/node_modules/**", "**/.git/**"]

# A slash starts a regular expression only where an expression can begin.
_REGEX_PREFIX_PUNCT = frozenset("([,=:!&|?{;")
_REGEX_PREFIX_WORDS = frozenset({
    "await", "case", "delete", "do", "else", "in", "instanceof", "new", "of",
    "return", "throw", "typeof", "void", "yield",
})
_HEX_ESCAPE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})")
_OBFUSCATED_NAME = re.compile(r"\b_0x[0-9a-fA-F]{3,}\b")
_DECODER_CALL = re.compile(
    r"\b(?:String\s*\.\s*fromCharCode|fromCharCode|unescape|atob|decodeURIComponent|decodeURI)\s*\(",
    re.IGNORECASE,
)
_FLATTEN_WHILE = re.compile(r"while\s*\(\s*!!\s*\[\s*\]\s*\)")
_SWITCH_HEAD = re.compile(r"\bswitch\s*\((?:[^()]|\([^()]*\))*\)\s*\{")
_SOURCE_MAPPING_URL = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"*]+)", re.IGNORECASE)
# All characters Python's str.splitlines() treats as line boundaries. Escaped
# forms must stay escaped during deobfuscation or recovered line numbers drift.
_LINE_SEPARATORS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _matches(path: str, patterns: List[str]) -> bool:
    normalized = path.replace("\\", "/")
    for pattern in patterns:
        if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(Path(normalized).name, pattern):
            return True
    return False


def _scan_quoted(text: str, start: int, quote: str) -> int:
    """Return the index just past a single/double quoted literal."""
    i = start + 1
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == quote:
            return i + 1
        i += 1
    return n


def _scan_template(text: str, start: int) -> int:
    """Return the index just past a template literal, skipping ${...} expressions."""
    i = start + 1
    n = len(text)
    depth = 0
    while i < n:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if depth:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            elif char in ('"', "'"):
                i = _scan_quoted(text, i, char)
                continue
            elif char == "`":
                i = _scan_template(text, i)
                continue
        elif char == "`":
            return i + 1
        elif char == "$" and i + 1 < n and text[i + 1] == "{":
            depth = 1
            i += 2
            continue
        i += 1
    return n


def _scan_regex(text: str, start: int) -> Optional[int]:
    """Return the index just past a regex literal, or None if it is division."""
    i = start + 1
    n = len(text)
    in_class = False
    while i < n:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char in "\n\r":
            return None
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            i += 1
            while i < n and text[i].isalpha():
                i += 1
            return i
        i += 1
    return None


def _regex_allowed(kind: Optional[str], value: str) -> bool:
    if kind is None:
        return True
    if kind == "punct":
        return value in _REGEX_PREFIX_PUNCT
    if kind == "word":
        return value in _REGEX_PREFIX_WORDS
    return False


def _js_segments(text: str) -> List[Tuple[int, int, str]]:
    """Tokenize JS into (start, end, kind) segments shared by all recovery passes.

    Kinds: code, string, template, regex, line_comment, block_comment. The
    previous significant token decides whether a slash is a regex literal.
    """
    segments: List[Tuple[int, int, str]] = []
    i = 0
    n = len(text)
    kind: Optional[str] = None
    value = ""
    while i < n:
        char = text[i]
        following = text[i + 1] if i + 1 < n else ""
        if char == "/" and following == "/":
            end = text.find("\n", i + 2)
            end = n if end < 0 else end
            segments.append((i, end, "line_comment"))
            i = end
            continue
        if char == "/" and following == "*":
            close = text.find("*/", i + 2)
            end = n if close < 0 else close + 2
            segments.append((i, end, "block_comment"))
            i = end
            continue
        if char in ('"', "'", "`"):
            end = _scan_template(text, i) if char == "`" else _scan_quoted(text, i, char)
            segments.append((i, end, "template" if char == "`" else "string"))
            kind, value = "literal", char
            i = end
            continue
        if char == "/" and _regex_allowed(kind, value):
            end = _scan_regex(text, i)
            if end is not None:
                segments.append((i, end, "regex"))
                kind, value = "literal", "/"
                i = end
                continue
        if char.isspace():
            segments.append((i, i + 1, "code"))
            i += 1
            continue
        # Keep code-area escapes whole so decoding cannot split their characters.
        if char == "\\" and i + 1 < n:
            end = None
            if text[i + 1] == "x" and i + 3 < n and all(c in _HEX_DIGITS for c in text[i + 2:i + 4]):
                end = i + 4
            elif text[i + 1] == "u" and i + 5 < n and all(c in _HEX_DIGITS for c in text[i + 2:i + 6]):
                end = i + 6
            if end is not None:
                segments.append((i, end, "code"))
                kind, value = "punct", char
                i = end
                continue
        if char.isalpha() or char in "_$":
            end = i + 1
            while end < n and (text[end].isalnum() or text[end] in "_$"):
                end += 1
            segments.append((i, end, "code"))
            kind, value = "word", text[i:end]
            i = end
            continue
        if char.isdigit():
            end = i + 1
            while end < n and (text[end].isalnum() or text[end] in "._"):
                end += 1
            segments.append((i, end, "code"))
            kind, value = "number", text[i:end]
            i = end
            continue
        segments.append((i, i + 1, "code"))
        kind, value = "punct", char
        i += 1
    return segments


def _blank_contents(value: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in value)


def strip_code(text: str) -> str:
    """Blank string/comment contents while preserving structure and newlines.

    Used by AST-class rule fallbacks so literals such as "eval(" do not fire.
    Regular expression bodies stay intact.
    """
    out: List[str] = []
    for start, end, kind in _js_segments(text):
        segment = text[start:end]
        if kind in ("string", "template") and len(segment) >= 2:
            out.extend((segment[0], _blank_contents(segment[1:-1]), segment[-1]))
        elif kind in ("line_comment", "block_comment"):
            out.append(_blank_contents(segment))
        else:
            out.append(segment)
    return "".join(out)


def strip_comments(text: str) -> str:
    """Blank comments but keep strings, templates and regex literals."""
    out: List[str] = []
    for start, end, kind in _js_segments(text):
        out.append(_blank_contents(text[start:end]) if kind in ("line_comment", "block_comment") else text[start:end])
    return "".join(out)


def beautify(text: str) -> str:
    """Insert line breaks after statement/block delimiters outside literals."""
    out: List[str] = []
    for start, end, kind in _js_segments(text):
        segment = text[start:end]
        if kind != "code":
            out.append(segment)
            continue
        for char in segment:
            out.append(char)
            if char in ";{}":
                out.append("\n")
    return "".join(out)


def _is_control_flow_flattening(text: str) -> bool:
    """Detect while(!![]) loops or switches with at least three case labels."""
    code = strip_code(text)
    if _FLATTEN_WHILE.search(code):
        return True
    for match in _SWITCH_HEAD.finditer(code):
        opening = code.rfind("{", match.start(), match.end())
        if opening < 0:
            continue
        depth = 0
        for pos in range(opening, len(code)):
            if code[pos] == "{":
                depth += 1
            elif code[pos] == "}":
                depth -= 1
                if depth == 0:
                    if len(re.findall(r"\bcase\b", code[opening + 1:pos])) >= 3:
                        return True
                    break
    return False


def deobfuscate(text: str) -> Tuple[str, bool]:
    """Decode literal escapes inside strings/templates and expand _0x tables."""
    def decode(match: re.Match) -> str:
        char = chr(int(match.group(0)[2:], 16))
        # Keep line separators escaped so source line numbers stay stable.
        return match.group(0) if char in _LINE_SEPARATORS else char

    parts: List[str] = []
    for start, end, _kind in _js_segments(text):
        # Decode in code as well as literals, but never emit a real newline.
        parts.append(_HEX_ESCAPE.sub(decode, text[start:end]))
    result = "".join(parts)

    # Typical obfuscator pattern: const _0x1234=['a','b']; ..._0x1234(0)
    arrays = dict(
        (name, re.findall(r"['\"]([^'\"]{1,120})['\"]", body[:4000]))
        for name, body in re.findall(
            r"(?:var|let|const)\s+(_0x[0-9a-fA-F]+)\s*=\s*\[([^\]]{0,4000})\]",
            result,
        )
    )
    index = r"(?:0x[0-9a-fA-F]+|\d+)"
    for name, values in arrays.items():
        lookup = re.compile(
            rf"{re.escape(name)}(?:\(\s*(?P<call>{index})\s*\)"
            rf"|\[\s*['\"]?(?P<member>{index})['\"]?\s*\])"
        )

        def replace(match: re.Match) -> str:
            raw = match.group("call") or match.group("member")
            position = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
            if 0 <= position < len(values):
                return repr(values[position])
            return match.group(0)

        result = lookup.sub(replace, result)

    return result, _is_control_flow_flattening(result)


def recover_text(path: str, text: str, config: Dict[str, Any]) -> SourceFile:
    recover_cfg = config.get("recover") or {}
    if path.endswith(".map") or path.endswith(".map:"):
        return SourceFile(path=path, text=text, quality=1.0, origin="sourcemap")
    obfuscated = bool(_OBFUSCATED_NAME.search(text) or _DECODER_CALL.search(text))
    minified = len(text) > 2000 and (text.count("\n") / max(len(text), 1)) < 0.001
    if not text.strip():
        return SourceFile(path=path, text=text, quality=1.0, origin="empty")
    if obfuscated and recover_cfg.get("deobfuscate", True):
        decoded, strong = deobfuscate(text)
        pretty = beautify(decoded)
        quality = 0.5 if strong else 0.7
        return SourceFile(path=path, text=pretty, quality=quality, origin="deobfuscated")
    if minified and recover_cfg.get("beautify", True):
        return SourceFile(path=path, text=beautify(text), quality=0.8, origin="beautified")
    return SourceFile(path=path, text=text, quality=1.0, origin="source")


def _join_source_root(root: str, source: str) -> str:
    if not root:
        return source
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", source) or source.startswith("//"):
        return source
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", root):
        return urljoin(root.rstrip("/") + "/", source.lstrip("/"))
    return root.rstrip("/") + "/" + source.lstrip("/")


def _source_map_files(path: Path, text: str, config: Dict[str, Any]) -> List[SourceFile]:
    if not (config.get("recover") or {}).get("sourcemap", True):
        return []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    scan_cfg = config.get("scan") or {}
    max_len = int(scan_cfg.get("maxFileSizeBytes", 20 * 1024 * 1024))
    files: List[SourceFile] = []

    def walk(mapping: Any, parent_root: str) -> None:
        if not isinstance(mapping, dict):
            return
        root_value = mapping.get("sourceRoot")
        root = root_value if isinstance(root_value, str) else ""
        combined_root = _join_source_root(parent_root, root)
        sections = mapping.get("sections")
        if isinstance(sections, list):  # indexed source map
            for section in sections:
                if isinstance(section, dict):
                    walk(section.get("map"), combined_root)
            return
        sources = mapping.get("sources")
        contents = mapping.get("sourcesContent")
        if not isinstance(sources, list) or not isinstance(contents, list):
            return
        for index, source in enumerate(sources):
            if not isinstance(source, str) or index >= len(contents):
                continue
            content = contents[index]
            if not isinstance(content, str) or len(content) > max_len:
                continue
            name = _join_source_root(combined_root, source).replace("\\", "/").lstrip("/")
            files.append(SourceFile(path=f"{path.name}:{name}", text=content, quality=1.0, origin="sourcemap"))

    walk(data, "")
    return files


def _fetch_url(target: str, config: Dict[str, Any], depth: int) -> List[Tuple[str, str]]:
    timeout = int((config.get("scan") or {}).get("urlTimeout", 10))
    want_maps = bool((config.get("recover") or {}).get("sourcemap", True))
    results: List[Tuple[str, str]] = []
    seen: set[str] = set()
    base = urlparse(target)
    origin = (base.scheme, base.netloc)

    def download(url: str) -> str:
        request = Request(url, headers={"User-Agent": "frontend-source-security-scanner/4.0"})
        with urlopen(request, timeout=timeout) as response:  # noqa: S310 - user supplied target
            return response.read(5_000_000).decode("utf-8", errors="replace")

    def fetch(url: str, level: int) -> None:
        if url in seen or level > depth:
            return
        seen.add(url)
        try:
            body = download(url)
        except Exception as exc:
            raise RuntimeError(f"URL fetch failed for {url}: {exc}") from exc
        results.append((url, body))
        if level < depth:
            for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.IGNORECASE):
                child = urljoin(url, src)
                if urlparse(child).netloc == base.netloc:
                    fetch(child, level + 1)
        if not want_maps or urlparse(url).path.lower().endswith(".map"):
            return
        for reference in _SOURCE_MAPPING_URL.findall(body):
            map_url = urljoin(url, reference)
            parsed = urlparse(map_url)
            if not parsed.path.lower().endswith(".map") or (parsed.scheme, parsed.netloc) != origin:
                continue
            if map_url in seen:
                continue
            seen.add(map_url)
            try:  # source maps are optional; a missing map must not fail the scan
                map_body = download(map_url)
            except Exception:
                continue
            results.append((map_url, map_body))

    fetch(target, 0)
    return results


def collect_files(
    target: str,
    config: Dict[str, Any],
    skipped: Optional[List[Dict[str, Any]]] = None,
) -> List[SourceFile]:
    """Collect and recover all in-scope files; exclude patterns win over include."""
    scan_cfg = config.get("scan") or {}
    include = list(scan_cfg.get("include") or DEFAULT_INCLUDE)
    exclude = list(scan_cfg.get("exclude") or DEFAULT_EXCLUDE)
    max_size = int(scan_cfg.get("maxFileSizeBytes", 20 * 1024 * 1024))
    file_timeout = float(scan_cfg.get("fileTimeoutSeconds", 30))
    files: List[SourceFile] = []

    def mark_skip(path: str, reason: str) -> None:
        if skipped is not None:
            skipped.append({"path": path, "reason": reason})

    if target.startswith(("http://", "https://")):
        depth = int(scan_cfg.get("urlDepth", 2))
        for url, body in _fetch_url(target, config, depth):
            parsed = urlparse(url)
            if parsed.path.lower().endswith(".map"):
                files.extend(_source_map_files(Path(parsed.path), body, config))
            else:
                files.append(recover_text(url, body, config))
        return files

    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(target)
    candidates = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    for candidate in candidates:
        rel = str(candidate.relative_to(path) if path.is_dir() else candidate.name)
        if _matches(rel, exclude):
            continue
        if candidate.suffix not in TEXT_SUFFIXES and not _matches(rel, include):
            continue
        if candidate.suffix == ".map" and not (config.get("recover") or {}).get("sourcemap", True):
            continue
        started = time.monotonic()
        try:
            if candidate.stat().st_size > max_size:
                mark_skip(rel, "resource limit")
                continue
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            mark_skip(rel, "unreadable")
            continue
        if time.monotonic() - started > file_timeout:
            mark_skip(rel, "resource limit: per-file timeout")
            continue
        if candidate.suffix == ".map":
            files.extend(_source_map_files(candidate, text, config))
            continue
        files.append(recover_text(rel.replace("\\", "/"), text, config))
    return files


def quality_summary(files: List[SourceFile]) -> Dict[str, float]:
    if not files:
        return {"average": 0.0, "minimum": 0.0}
    values = [f.quality for f in files]
    return {"average": round(sum(values) / len(values), 3), "minimum": round(min(values), 3)}
