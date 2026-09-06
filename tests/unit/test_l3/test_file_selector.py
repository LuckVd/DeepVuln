"""Unit tests for the agent engine's FileSelector and FollowUpQueue.

Covers multi-language trivial-file filtering, deterministic risk ranking
(entry points, reference-graph PageRank, keyword signals) and the dedup /
priority semantics of the follow-up queue used by the iterative audit loop.
"""

from pathlib import Path

import pytest

from src.layers.l3_analysis.engines.file_selector import FileSelector, FollowUpQueue

PY_REAL = "import os\n\ndef handler(request):\n    cmd = request.GET.get('cmd')\n    return os.system(cmd)\n"
PY_REEXPORT = "from .service import Service\nfrom .helpers import build\n\n__all__ = ['Service', 'build']\n"
PY_EMPTY = ""

TS_BARREL = "export { Service } from './service';\nexport * from './helpers';\n"
TS_DTS = "export interface Config {\n  name: string;\n  retries: number;\n}\n"
JS_REAL = (
    "import express from 'express';\n"
    "const app = express();\n"
    "app.get('/exec', (req, res) => {\n"
    "  const { spawn } = require('child_process');\n"
    "  spawn(req.query.cmd);\n"
    "});\n"
)
GO_STUB = "package handlers\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n)\n"
RS_MODSTUB = "pub mod engine;\npub mod storage;\n"
C_HEADER = "#include <stdio.h>\n#include <stdlib.h>\n\n#ifndef GUARD_H\n#define GUARD_H\n#endif\n"


@pytest.fixture
def project(tmp_path):
    return tmp_path


class TestTrivialityFilter:
    def test_empty_py_filtered(self, project):
        p = project / "__init__.py"
        p.write_text(PY_EMPTY)
        assert FileSelector(project).build_queue([p]) == []

    def test_py_reexport_filtered(self, project):
        p = project / "__init__.py"
        p.write_text(PY_REEXPORT)
        assert FileSelector(project).build_queue([p]) == []

    def test_py_with_logic_kept(self, project):
        p = project / "handler.py"
        p.write_text(PY_REAL)
        assert FileSelector(project).build_queue([p]) == [p]

    def test_py_version_dunder_only_filtered(self, project):
        p = project / "__init__.py"
        p.write_text('__version__ = "1.0.0"\n__all__: list = []\n')
        assert FileSelector(project).build_queue([p]) == []

    def test_py_unparseable_kept(self, project):
        p = project / "broken.py"
        p.write_text("def broken(:\n    pass\n" + "x" * 30)
        assert FileSelector(project).build_queue([p]) == [p]

    def test_comment_only_py_filtered(self, project):
        p = project / "notes.py"
        p.write_text("# nothing here\n# just comments\n")
        assert FileSelector(project).build_queue([p]) == []

    def test_ts_barrel_filtered(self, project):
        p = project / "index.ts"
        p.write_text(TS_BARREL)
        assert FileSelector(project).build_queue([p]) == []

    def test_dts_filtered(self, project):
        p = project / "config.d.ts"
        p.write_text(TS_DTS)
        assert FileSelector(project).build_queue([p]) == []

    def test_js_with_logic_kept(self, project):
        p = project / "server.js"
        p.write_text(JS_REAL)
        assert FileSelector(project).build_queue([p]) == [p]

    def test_go_stub_filtered(self, project):
        p = project / "handlers.go"
        p.write_text(GO_STUB)
        assert FileSelector(project).build_queue([p]) == []

    def test_go_with_func_kept(self, project):
        p = project / "handlers.go"
        p.write_text(GO_STUB + "\nfunc Handle(w http.ResponseWriter, r *http.Request) {\n\tfmt.Fprint(w, \"hi\")\n}\n")
        assert FileSelector(project).build_queue([p]) == [p]

    def test_rust_mod_stub_filtered(self, project):
        p = project / "mod.rs"
        p.write_text(RS_MODSTUB)
        assert FileSelector(project).build_queue([p]) == []

    def test_rust_with_logic_kept(self, project):
        p = project / "engine.rs"
        p.write_text(
            "pub fn run(cmd: &str) {\n"
            "    let out = std::process::Command::new(cmd).output();\n"
            "}\n"
        )
        assert FileSelector(project).build_queue([p]) == [p]

    def test_c_header_only_includes_filtered(self, project):
        p = project / "util.h"
        p.write_text(C_HEADER)
        assert FileSelector(project).build_queue([p]) == []


class TestRanking:
    def test_entry_file_ranks_first(self, project):
        plain = project / "plain.py"
        plain.write_text("def compute(a, b):\n    return a + b\n" + "# pad\n" * 5)
        entry = project / "server.py"
        entry.write_text(PY_REAL)

        queue = FileSelector(project, entry_files={"server.py"}).build_queue([plain, entry])
        assert queue[0] == entry

    def test_pagerank_boosts_referenced_file(self, project):
        # lib.py is imported by three siblings — its rank should beat a
        # same-keyword file nobody references.
        lib = project / "lib.py"
        lib.write_text("def run():\n    return 1\n")
        hot = project / "auth_core.py"
        hot.write_text("def check(token):\n    return token\n")
        for i in range(3):
            (project / f"user{i}.py").write_text(
                "import auth_core\nimport lib\n"
                f"def call{i}(t):\n    return check(t) and run()\n"
            )

        # user*.py reference auth_core via a nonexistent module path — build a
        # resolvable edge instead: they import `auth_core` won't resolve (no
        # such file), so import lib instead and rely on relative resolution.
        for i in range(3):
            (project / f"user{i}.py").write_text(
                "from lib import run\n"
                f"def call{i}(t):\n    return run()\n"
            )
        queue = FileSelector(project).build_queue(
            [lib, hot] + sorted(project.glob("user*.py"))
        )
        assert queue.index(lib) < queue.index(hot)

    def test_risky_path_and_content_signals(self, project):
        boring = project / "alpha_math.py"
        boring.write_text("def add(a, b):\n    return a + b\n" * 3)
        risky = project / "admin_upload.py"
        risky.write_text(
            "import subprocess\n"
            "def handle(req):\n"
            "    password = req.POST['password']\n"
            "    return subprocess.run(req.POST['cmd'], shell=True)\n"
        )
        queue = FileSelector(project).build_queue([boring, risky])
        assert queue[0] == risky

    def test_queue_not_truncated(self, project):
        paths = []
        for i in range(30):
            p = project / f"mod_{i}.py"
            p.write_text(f"def fn_{i}(x):\n    return x + {i}\n" + "y = x\n" * 0)
            paths.append(p)
        queue = FileSelector(project).build_queue(paths)
        assert len(queue) == 30


class TestFollowUpQueue:
    def test_pop_ordered_by_score_desc(self):
        q = FollowUpQueue()
        q.push_batch([(Path("a.py"), 10.0), (Path("b.py"), 50.0), (Path("c.py"), 30.0)])
        popped = q.pop_batch(3)
        assert [p.name for p, _ in popped] == ["b.py", "c.py", "a.py"]

    def test_dedup_within_and_across_pushes(self):
        q = FollowUpQueue()
        q.push_batch([(Path("a.py"), 10.0)])
        q.push_batch([(Path("a.py"), 99.0)])
        assert len(q) == 1
        popped = q.pop_batch(5)
        assert [p.name for p, _ in popped] == ["a.py"]
        q.push_batch([(Path("a.py"), 99.0)])
        assert len(q) == 0  # still deduped after being popped

    def test_seen_after_pop(self):
        q = FollowUpQueue()
        q.push_batch([(Path("a.py"), 10.0)])
        q.pop_batch(1)
        assert q.seen(Path("a.py"))
