"""Function/class-level chunk planning for oversized source files (MERO-22 阶段 1).

The agent engine's historical 100,000-byte hard cap silently excluded large
files from analysis entirely (diagnosed on reposvul: ``Jenkins.java`` 150,559 B
and ``conv_ops_test.py`` 127,833 B never reached a session). This module
replaces that exclusion with a chunk plan: the file is split on
function/class boundaries (Python AST, declaration-line heuristics for brace
languages, fixed windows as last resort) so a session can read and audit
every chunk with **global** line numbers preserved.

A chunk plan is pure metadata — no LLM calls, no I/O beyond the text the
caller already has. Coverage accounting ("which chunks were actually read")
lives in the session tool log; planned-but-unread chunks are recorded as
explicit coverage gaps in the engine ledger ("被排除≠已判安全", and equally
"未读≠已判安全").
"""

from __future__ import annotations

import ast
import re

#: Default per-chunk budget. Sized so one chunk plus its prompt scaffolding
#: fits comfortably in a ~32k-token context window.
DEFAULT_MAX_CHUNK_CHARS = 48_000

#: Hard ceiling on chunk line count (protects against minified one-liners
#: whose single "line" exceeds the char budget).
DEFAULT_MAX_CHUNK_LINES = 1_200

#: Preferred split points for brace languages (Java/C/C++/Go/JS/TS/C#/...).
#:
#: A boundary is a shallow-indented line that opens a block and is not a
#: control-flow statement — i.e. a class/interface/method/function signature
#: in normal coding styles. Nesting-aware parsing is out of scope: the
#: heuristic only needs *acceptable* boundaries, and global line numbers keep
#: every chunk addressable regardless.
_DECL_RE = re.compile(
    r"^(?:(?:public|private|protected|static|final|abstract|sealed|override|"
    r"virtual|synchronized|export|default|async|external|unsafe|inline|"
    r"explicit|constexpr)\s+)*"
    r"(?:class|interface|enum|record|struct|impl|trait|object|fn|func|"
    r"function|def|sub|package)\b"
)
#: Modifier-led member signatures without a declaration keyword
#: (``public void method(...) {``, ``private String name;`` style is NOT a
#: boundary — only brace-opening lines count).
_MEMBER_RE = re.compile(
    r"^(?:(?:public|private|protected|static|final|abstract|sealed|override|"
    r"virtual|synchronized|export|default|async|external|unsafe|inline|"
    r"explicit|constexpr)\s+)+"
    r"[\w<>\[\],\s]+\s*\w+\s*\([^;]*\)\s*(?:throws\s+[\w,\s]+)?\{?\s*$"
)
_CONTROL_FLOW = (
    "if", "for", "while", "switch", "catch", "do", "else", "try", "finally",
    "match", "with", "using", "lock", "synchronized",
)


def _is_declaration_boundary(line: str) -> bool:
    """True when a shallow-indented line opens a class/function block."""
    stripped = line.strip()
    if not stripped or not stripped.endswith("{"):
        return False
    indent = len(line) - len(line.lstrip())
    if indent > 4:
        return False
    first_word = re.split(r"[\s(]", stripped, 1)[0]
    if first_word in _CONTROL_FLOW:
        return False
    if _DECL_RE.match(stripped) or _MEMBER_RE.match(stripped):
        return True
    # Unmodified signatures: ``void method(...) {`` / ``Big() {`` / JS ``big(...) {``
    return bool(re.match(r"^[\w<>.\[\]]+\s*\w*\s*\(", stripped))


def plan_file_chunks(
    content: str,
    max_chunk_chars: int = DEFAULT_MAX_CHUNK_CHARS,
    max_chunk_lines: int = DEFAULT_MAX_CHUNK_LINES,
    is_python: bool | None = None,
) -> list[dict]:
    """Plan chunks for one file's text.

    Returns a list of chunk dicts sorted by start line::

        [{"chunk_id": "chunk-001", "start_line": 1, "end_line": 312,
          "label": "class Jenkins", "lines": 312, "chars": 21530}, ...]

    ``start_line``/``end_line`` are 1-based **global** line numbers, directly
    usable with the agent session's ``read_file`` tool. A file within budget
    yields a single full-file chunk.
    """
    lines = content.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # a trailing newline is not a line
    total_lines = len(lines)
    if total_lines == 0:
        return []

    # is_python=None (default) tries the Python AST first and falls through
    # to the heuristic/window paths when it yields nothing — safe for
    # non-Python content, which almost never parses as valid Python.

    def _finalize(spans: list[tuple[int, int, str]]) -> list[dict]:
        chunks: list[dict] = []
        for i, (start, end, label) in enumerate(spans, 1):
            body = "\n".join(lines[start - 1:end])
            chunks.append(
                {
                    "chunk_id": f"chunk-{i:03d}",
                    "start_line": start,
                    "end_line": end,
                    "label": label or f"lines {start}-{end}",
                    "lines": end - start + 1,
                    "chars": len(body),
                }
            )
        return chunks

    total_chars = len(content)
    if total_chars <= max_chunk_chars and total_lines <= max_chunk_lines:
        return _finalize([(1, total_lines, "full-file")])

    # 1. Python: real AST spans (top-level defs/classes/imports).
    if is_python is None or is_python:
        spans = _python_spans(content, lines, max_chunk_chars, max_chunk_lines)
        if spans:
            return _finalize(spans)

    # 2. Brace/heuristic languages: declaration-line boundaries.
    spans = _declaration_spans(lines, max_chunk_chars, max_chunk_lines)
    if spans:
        return _finalize(spans)

    # 3. Last resort: fixed windows.
    return _finalize(_window_spans(total_lines, max_chunk_lines))


def _python_spans(
    content: str,
    lines: list[str],
    max_chunk_chars: int,
    max_chunk_lines: int,
) -> list[tuple[int, int, str]]:
    """Top-level node spans from the Python AST; [] when parsing fails."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    nodes: list[tuple[int, int, str]] = []
    for node in tree.body:
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None)
        if start is None or end is None:
            continue
        label = type(node).__name__
        for attr in ("name",):
            name = getattr(node, attr, None)
            if name:
                label = f"{label} {name}"
                break
        nodes.append((start, end, label))
    if not nodes:
        return []
    return _pack(nodes, lines, max_chunk_chars, max_chunk_lines)


def _declaration_spans(
    lines: list[str],
    max_chunk_chars: int,
    max_chunk_lines: int,
) -> list[tuple[int, int, str]]:
    """Split on declaration boundaries; members merge into their class chunk."""
    decls: list[tuple[int, str]] = []  # (start_line, label)
    for i, line in enumerate(lines, 1):
        if _is_declaration_boundary(line):
            decls.append((i, line.strip()[:60]))
    if not decls:
        return []
    nodes = [(d[0], None, d[1]) for d in decls]
    return _pack_boundaries(nodes, lines, max_chunk_chars, max_chunk_lines)


def _pack(
    nodes: list[tuple[int, int, str]],
    lines: list[str],
    max_chunk_chars: int,
    max_chunk_lines: int,
) -> list[tuple[int, int, str]]:
    """Greedy-pack consecutive (start, end, label) spans into chunks."""
    spans: list[tuple[int, int, str]] = []
    cur_start, cur_end, cur_labels = None, None, []
    for start, end, label in nodes:
        if cur_start is None:
            cur_start, cur_end = start, end or start
            cur_labels = [label]
            continue
        cand_end = max(cur_end, end or start)
        cand_lines = cand_end - cur_start + 1
        cand_chars = sum(len(l) for l in lines[cur_start - 1:cand_end])
        if cand_lines > max_chunk_lines or cand_chars > max_chunk_chars:
            spans.append((cur_start, cur_end, "; ".join(cur_labels)[:120]))
            cur_start, cur_end, cur_labels = start, end or start, [label]
        else:
            cur_end = cand_end
            cur_labels.append(label)
    if cur_start is not None:
        spans.append((cur_start, cur_end, "; ".join(cur_labels)[:120]))
    return spans


def _pack_boundaries(
    nodes: list[tuple[int, None, str]],
    lines: list[str],
    max_chunk_chars: int,
    max_chunk_lines: int,
) -> list[tuple[int, int, str]]:
    """Pack by declaration *boundaries* (start of next decl ends previous chunk)."""
    spans: list[tuple[int, int, str]] = []
    total = len(lines)
    starts = [n[0] for n in nodes]
    labels = [n[2] for n in nodes]
    cur_start, cur_labels = starts[0], [labels[0]]
    for idx in range(1, len(starts)):
        nxt = starts[idx]
        cand_lines = nxt - 1 - cur_start + 1
        cand_chars = sum(len(l) for l in lines[cur_start - 1:nxt - 1])
        if cand_lines > max_chunk_lines or cand_chars > max_chunk_chars:
            spans.append((cur_start, nxt - 1, "; ".join(cur_labels)[:120]))
            cur_start, cur_labels = nxt, [labels[idx]]
        else:
            cur_labels.append(labels[idx])
    spans.append((cur_start, total, "; ".join(cur_labels)[:120]))
    return spans


def _window_spans(total_lines: int, max_chunk_lines: int) -> list[tuple[int, int, str]]:
    spans = []
    step = max(1, max_chunk_lines)
    for start in range(1, total_lines + 1, step):
        end = min(total_lines, start + step - 1)
        spans.append((start, end, f"window {start}-{end}"))
    return spans


def chunk_summary(chunks: list[dict]) -> str:
    """One-line-per-chunk table for a task brief (global line numbers)."""
    rows = []
    for c in chunks:
        rows.append(
            f"- {c['chunk_id']}: 全局行 {c['start_line']}-{c['end_line']}"
            f"（{c['lines']} 行）[{c['label']}]"
        )
    return "\n".join(rows)


def merge_coverage(
    chunks: list[dict],
    read_ranges: list[tuple[int, int]],
) -> tuple[list[str], list[str]]:
    """Diff planned chunks against actually-read line ranges.

    Returns (covered_chunk_ids, uncovered_chunk_ids). A chunk counts as
    covered when any read range overlaps ≥ 60% of its lines.
    """
    covered, uncovered = [], []
    for c in chunks:
        need = c["lines"]
        overlap = 0
        for s, e in read_ranges:
            lo, hi = max(s, c["start_line"]), min(e, c["end_line"])
            if hi >= lo:
                overlap += hi - lo + 1
        (covered if need and overlap / need >= 0.6 else uncovered).append(c["chunk_id"])
    return covered, uncovered
