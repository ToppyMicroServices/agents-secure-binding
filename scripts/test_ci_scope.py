"""Check event admission and exercise the workflow selector against synthetic Git history."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SELECTOR = ROOT / "scripts/ci_scope.py"


class WorkflowScope(unittest.TestCase):
    def test_events_reach_the_complete_diff(self):
        for name in ("asb-formal", "discovery-linux"):
            with self.subTest(workflow=name):
                workflow = (ROOT / ".github/workflows" / (name + ".yaml")).read_text()
                events = workflow.split("permissions:", 1)[0]
                self.assertIn("pull_request:", events)
                self.assertIn("push:", events)
                self.assertIn("workflow_dispatch:", events)
                self.assertNotRegex(events, r"\bpaths(?:-ignore)?:")
                self.assertIn("github.event_name == 'pull_request'", workflow)
                self.assertIn("fetch-depth: 0", workflow)
                self.assertIn("steps.plan.outcome", workflow)
                kind = "formal" if name == "asb-formal" else "discovery"
                self.assertIn(f"run: python3 -I scripts/ci_scope.py {kind}", workflow)

    def test_complete_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.root = Path(tmp)
            self.env = {"PATH": os.environ["PATH"], "HOME": tmp, "GIT_CONFIG_NOSYSTEM": "1"}
            self.git("init", "-q")
            self.git("config", "user.name", "Fixture")
            self.git("config", "user.email", "fixture@example.invalid")
            base = self.record(["formal/quint/base.qnt"])
            model = self.record(["formal/quint/space and\nnewline.qnt"])
            self.check(base, model, {"proverif", "tamarin", "tla"}, True)

            self.git("mv", "formal/quint/base.qnt", "README.md")
            moved = self.record([])
            self.check(model, moved, set(), True)
            self.check(moved, moved, set(), False)
            docs = self.record(["docs/SSOT.md"])
            self.check(moved, docs, set(), True)
            self.check(base, model, set(), False, "workflow_dispatch")
            mixed = self.record([f"formal/tla/{i}.cfg" for i in range(301)] + ["new/file.go"])
            self.check(docs, mixed, set(), False)
            self.git("rm", "-q", "new/file.go")
            self.check(mixed, self.record([]), set(), False)

            self.git("checkout", "-q", "--detach", base)
            other = self.record(["go.mod"])
            self.check(base, other, set(), False)
            self.git("mv", "go.mod", "formal/quint/moved.qnt")
            self.check(other, self.record([]), set(), False)
            # Main moved independently. The PR only added a model file.
            self.check(other, model, {"proverif", "tamarin", "tla"}, True, "pull_request")
            self.check(other, model, set(), False, "push")
            self.check("f" * 40, model, set(), False, missing=True)

            # The pair below has two best bases, so do not choose one.
            def merge(left, right, tree):
                return self.git("commit-tree", tree + "^{tree}", "-p", left,
                                "-p", right, "-m", "merge")

            left, right = merge(other, model, model), merge(model, other, base)
            self.assertEqual(len(self.git("merge-base", "--all", left, right).splitlines()), 2)
            self.check(left, right, set(), False, "pull_request")

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.root, env=self.env, text=True
        ).strip()

    def record(self, paths):
        for path in paths:
            f = self.root / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("test\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def check(self, base, head, models, light, event=None, missing=False):
        for kind, skip in (("formal", models), ("discovery", {"heavy"} if light else set())):
            for name in ([event] if event else ["push", "pull_request"]):
                with self.subTest(base=base, head=head, selector=kind, event=name):
                    output = self.root / ".git/result"
                    output.write_text("")
                    result = subprocess.run(
                        [sys.executable, "-I", SELECTOR, kind], cwd=self.root,
                        env=dict(self.env, GITHUB_EVENT_NAME=name, GITHUB_OUTPUT=str(output),
                                 BASE=base, HEAD_SHA=head),
                        capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode != 0, missing, result.stderr)
                    self.assertEqual(output.read_text().splitlines(),
                                     sorted(f"{key}=skip" for key in skip))


if __name__ == "__main__":
    unittest.main()
