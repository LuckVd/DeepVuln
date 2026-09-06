"""Deterministic candidate filtering and risk ranking for the agent engine.

Replaces the historical flat-path selection (size-ascending sort truncated to
``max_files``) which burned the agent's audit budget on trivial files (empty
``__init__.py`` piles, config stubs) on real-world repositories.

Selection is fully deterministic (no LLM cost):

1. **Triviality filter** — drop files with no audit surface in any language
   (empty files, pure re-export barrels like ``__init__.py`` / ``index.ts`` /
   ``mod.rs``, type-only declarations, comment-only files).
2. **Risk ranking** — score by attack-surface entry-point membership, a
   file-level import/reference graph ranked with PageRank (aider-style), and
   security-sensitive path/content signals.

The queue is returned in full — the caller decides consumption order and
termination (follow-up loop, early stop, timeout). No file-count cap lives
here.
"""

import ast
import heapq
import re
from collections import defaultdict
from pathlib import Path

from src.core.logger.logger import get_logger

# How much of each file we read for triviality/keyword/import analysis. This
# is a context budget for selection only — the audit itself re-reads the file.
_HEAD_CHARS = 128_000

_ENTRY_SCORE = 100.0
_PAGERANK_WEIGHT = 20.0
_KEYWORD_WEIGHT_CAP = 30.0

# Files that match any of these path fragments get a keyword boost. Kept
# lowercase; matched against the POSIX relative path.
_RISKY_PATH_FRAGMENTS = (
    "server", "api", "route", "controller", "handler", "endpoint", "view",
    "auth", "oauth", "session", "login", "token", "permission", "admin",
    "crypto", "secret", "cipher", "hash",
    "sandbox", "exec", "command", "shell", "eval",
    "upload", "download", "storage", "file",
    "sql", "query", "db", "database", "model", "orm",
    "deserialize", "serialize", "marshal", "pickle",
    "render", "template", "webhook", "http", "request", "client",
    "connector", "socket", "ws", "parser", "parse",
    "middleware", "cors", "redirect", "url", "fetch", "jwt", "user",
)

# Content signals, counted (capped). Ordered roughly by exploit-value.
_RISKY_CONTENT_PATTERNS = (
    "subprocess", "os.system", "popen", "eval(", "exec(",
    "pickle.", "yaml.load", "marshal.", "ObjectInputStream", "readObject(",
    "shell=True", "verify=False", "md5", "sha1",
    "requests.", "urllib", "httpx.", "fetch(", "axios",
    "cursor.execute", "raw_query", "text(", "raw(", "execute(",
    "jwt", "password", "api_key", "secret", "credential",
    "render_template", "send_file", "open(", "write(",
    "deserialization", "unserialize", "Function(", "dangerouslySetInnerHTML",
)

_COMMENT_LINE_RE = re.compile(r"^\s*(//|/\*|\*|\*/|#|--)")
_WORD_RE = re.compile(r"[A-Za-z_]")

# Line-shaped rules for "re-export only" barrels in C-family / JS syntax.
_JS_TRIVIAL_RE = re.compile(
    r"^(import\b|export\s+type\b|export\s+\{[^}]*\}\s*;?$|export\s+\*(\s+as\s+\w+)?\s*(from\b)?;?$|"
    r"export\s+(default\s+)?from\b|export\s+const\s+\w+\s*=\s*\w+;?$)"
)
_GO_TRIVIAL_RE = re.compile(r'^(package\b|import\b|\)|\("|\t|_\s|=|"|$)')
_RS_TRIVIAL_RE = re.compile(r"^(use\b|pub\s+mod\b|mod\b|pub\s+use\b|extern\s+crate\b|#!\[|//|\*|$)")


class FileSelector:
    """Builds a ranked audit queue from a candidate file list."""

    def __init__(
        self,
        source_path: Path,
        entry_files: set[str] | None = None,
        logger=None,
    ) -> None:
        self.source_path = Path(source_path)
        # Repo-relative POSIX paths of L1 attack-surface entry-point files.
        self.entry_files = {self._norm(p) for p in (entry_files or set())}
        self.logger = logger or get_logger(__name__)

    # -- public API ---------------------------------------------------------

    def build_queue(self, files: list[Path]) -> list[Path]:
        """Filter trivial files and return the rest ranked best-first.

        Never truncates: the caller consumes the queue by priority and stops
        on its own budget/patience conditions.
        """
        if not files:
            return []

        scores: dict[Path, float] = {}
        edges: dict[Path, set[Path]] = defaultdict(set)
        trivial_count = 0

        for path in files:
            rel = self._norm(path)
            try:
                head = self._read_head(path)
            except OSError:
                continue

            if self._is_trivial(path, head):
                trivial_count += 1
                continue

            scores[path] = self._base_score(rel, head)
            for target in self._extract_edge_targets(path, head):
                edges[path].add(target)

        if scores:
            ranks = self._pagerank(edges, set(scores))
            best = max(ranks.values()) or 1.0
            for path in scores:
                scores[path] += ranks.get(path, 0.0) / best * _PAGERANK_WEIGHT

        ranked = sorted(scores, key=lambda p: (-scores[p], self._norm(p)))
        # Exposed for the caller: follow-up weighting reuses static scores.
        self.last_scores: dict[Path, float] = scores
        self.logger.info(
            f"FileSelector: {len(ranked)} candidate(s) queued "
            f"({trivial_count} trivial file(s) filtered, "
            f"{len(self.entry_files)} entry-point file(s) known)"
        )
        return ranked

    def score_of(self, path: Path, head: str | None = None) -> float:
        """Public score for a single file (used for follow-up weighting)."""
        try:
            head = head if head is not None else self._read_head(path)
        except OSError:
            return 0.0
        return self._base_score(self._norm(path), head)

    # -- triviality ----------------------------------------------------------

    def _is_trivial(self, path: Path, head: str) -> bool:
        """True when the file carries no logic an auditor needs to read."""
        name = path.name.lower()
        suffix = path.suffix.lower()

        if not head.strip():
            return True

        if name == "package-info.java":
            return True

        lines = [
            ln.strip()
            for ln in head.splitlines()
            if ln.strip() and not _COMMENT_LINE_RE.match(ln)
        ]
        if not lines:
            return True  # comment-only file

        if suffix == ".py":
            return self._py_is_trivial(head)

        if suffix in {".ts", ".tsx"} and name.endswith(".d.ts"):
            return True  # type-only declaration file

        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            return all(
                _JS_TRIVIAL_RE.match(ln) or ln.startswith(("import ", "export "))
                for ln in lines
            )

        if suffix == ".go":
            if any(ln.startswith(("func ", "type ", "var ", "const ")) for ln in lines):
                return False
            return all(_GO_TRIVIAL_RE.match(ln) for ln in lines)

        if suffix == ".rs":
            return all(_RS_TRIVIAL_RE.match(ln) for ln in lines)

        if suffix in {".c", ".h", ".cpp", ".cc", ".hpp", ".cxx"}:
            return all(
                ln.startswith(("#include", "#pragma", "#define", "#ifndef", "#endif", "#if", "#else"))
                for ln in lines
            )

        return False

    def _py_is_trivial(self, head: str) -> bool:
        """AST-based: only imports, docstrings, pass and dunder constants."""
        try:
            tree = ast.parse(head)
        except (SyntaxError, ValueError):
            return False  # unparseable → let the auditor look at it

        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.Pass)):
                continue
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue  # docstring / constant expression
            if isinstance(node, ast.Assign) and all(
                isinstance(t, ast.Name) and t.id.startswith("__") and t.id.endswith("__")
                for t in node.targets
            ):
                continue  # __all__ / __version__ style dunders
            if isinstance(node, ast.AnnAssign) and isinstance(
                node.target, ast.Name
            ) and node.target.id.startswith("__") and node.target.id.endswith("__"):
                continue  # annotated dunder, e.g. __all__: list = []
            return False
        return True

    # -- ranking signals -----------------------------------------------------

    def _base_score(self, rel: str, head: str) -> float:
        score = 0.0
        if rel in self.entry_files:
            score += _ENTRY_SCORE

        rel_lower = rel.lower()
        path_hits = sum(1 for frag in _RISKY_PATH_FRAGMENTS if frag in rel_lower)
        score += min(path_hits * 3.0, _KEYWORD_WEIGHT_CAP)

        content_hits = sum(head.lower().count(p) for p in _RISKY_CONTENT_PATTERNS)
        score += min(float(content_hits), 15.0)
        return score

    def _extract_edge_targets(self, path: Path, head: str) -> set[Path]:
        """Intra-repo files this file references (for the reference graph)."""
        suffix = path.suffix.lower()
        try:
            if suffix == ".py":
                return self._py_edges(path, head)
            if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                return self._js_edges(path, head)
            if suffix == ".rs":
                return self._rs_edges(path, head)
        except Exception:  # noqa: BLE001 — ranking must never break selection
            return set()
        return set()

    def _py_edges(self, path: Path, head: str) -> set[Path]:
        targets: set[Path] = set()
        try:
            tree = ast.parse(head)
        except (SyntaxError, ValueError):
            return targets

        base_dir = path.parent
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    targets |= self._py_module_paths(base_dir, alias.name)
            elif isinstance(node, ast.ImportFrom):
                level = node.level or 0
                module = node.module or ""
                if level and not module:
                    # `from . import sibling` — names are direct submodules
                    for alias in node.names:
                        targets |= self._py_module_paths(
                            base_dir.parents[level - 1], alias.name
                        )
                else:
                    start = base_dir
                    for _ in range(max(0, level - 1)):
                        start = start.parent
                    targets |= self._py_module_paths(start, module)
        return targets

    def _py_module_paths(self, base: Path, dotted: str) -> set[Path]:
        """Resolve `a.b.c` from directory `base` to candidate file paths."""
        if not dotted:
            return set()
        parts = dotted.split(".")
        # A dotted name may resolve to a module or to a symbol inside one —
        # try every package prefix depth and keep only existing files.
        results: set[Path] = set()
        for i in range(len(parts), 0, -1):
            candidate_dir = base.joinpath(*parts[:i])
            results.add(candidate_dir.with_suffix(".py"))
            results.add(candidate_dir / "__init__.py")
        return {r for r in results if r.is_file()}

    def _js_edges(self, path: Path, head: str) -> set[Path]:
        targets: set[Path] = set()
        for match in re.finditer(
            r"""(?:import\s[^'"]*?|export\s[^'"]*?|require\()\s*['"](\.{1,2}/[^'"]+)['"]""",
            head,
        ):
            spec = match.group(1)
            base = (path.parent / spec).resolve()
            for cand in (
                base,
                *(
                    base.with_suffix(ext)
                    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
                ),
                base / "index.ts",
                base / "index.js",
            ):
                if cand.is_file():
                    targets.add(cand)
                    break
        return targets

    def _rs_edges(self, path: Path, head: str) -> set[Path]:
        targets: set[Path] = set()
        for match in re.finditer(r"^\s*(?:pub\s+)?mod\s+(\w+)\s*;", head, re.M):
            base = path.parent / match.group(1)
            for cand in (base.with_suffix(".rs"), base / "mod.rs"):
                if cand.is_file():
                    targets.add(cand)
                    break
        return targets

    # -- pagerank ------------------------------------------------------------

    def _pagerank(
        self, edges: dict[Path, set[Path]], nodes: set[Path], iterations: int = 20
    ) -> dict[Path, float]:
        """Personalized-PageRank-style importance on the reference graph.

        Edge direction: referencing file → referenced file (aider semantics:
        importance flows toward files that define things others use).
        """
        if not nodes:
            return {}
        rank = {n: 1.0 / len(nodes) for n in nodes}
        out: dict[Path, set[Path]] = defaultdict(set)
        for src, dsts in edges.items():
            if src in nodes:
                out[src] = {d for d in dsts if d in nodes}

        for _ in range(iterations):
            nxt = {n: (1.0 - 0.85) / len(nodes) for n in nodes}
            for src, dsts in out.items():
                if not dsts:
                    continue
                share = 0.85 * rank[src] / len(dsts)
                for dst in dsts:
                    nxt[dst] += share
            rank = nxt
        return rank

    # -- helpers ---------------------------------------------------------------

    def _read_head(self, path: Path) -> str:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(_HEAD_CHARS)

    def _norm(self, path: Path | str) -> str:
        try:
            rel = Path(path).resolve().relative_to(self.source_path.resolve())
        except (ValueError, OSError):
            return str(path).replace("\\", "/")
        return rel.as_posix()


class FollowUpQueue:
    """Priority queue with dedup for the iterative audit loop.

    Scores are "higher = audit sooner". Static candidates keep their
    FileSelector score; follow-ups enter at a decayed copy of their parent's
    score so chains lose priority as they deepen.
    """

    def __init__(self) -> None:
        self._heap: list[tuple[float, int, Path]] = []
        self._seq = 0
        self._queued: set[Path] = set()

    def push_batch(self, items: list[tuple[Path, float]]) -> None:
        for path, score in items:
            if path in self._queued:
                continue
            self._queued.add(path)
            heapq.heappush(self._heap, (-score, self._seq, path))
            self._seq += 1

    def seen(self, path: Path) -> bool:
        return path in self._queued

    def pop_batch(self, size: int) -> list[tuple[Path, float]]:
        popped: list[tuple[Path, float]] = []
        while self._heap and len(popped) < size:
            neg, _, path = heapq.heappop(self._heap)
            popped.append((path, -neg))
        return popped

    def __len__(self) -> int:
        return len(self._heap)
