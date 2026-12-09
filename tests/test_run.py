import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import run


class RunnerTests(unittest.TestCase):
    def test_target_contract_policy_errors_and_continuation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "checks/example"
            folder.mkdir(parents=True)
            collector = folder / "collect"
            collector.write_text("""#!/usr/bin/env python3
import json, os, sys, time
name = sys.argv[1]
assert "RSC_DATE" not in os.environ
if name == "unreadable":
    for i in range(30): print("error line", i, file=sys.stderr)
    sys.exit(1)
if name == "slow": time.sleep(5)
if name == "missing": sys.exit(0)
with open(os.environ["RSC_OUT"], "w") as f:
    if name == "invalid": f.write("["); sys.exit(0)
    target = "wrong" if name == "mismatch" else name
    collected_at = "2026-01-02T02:00:00Z"
    value = "invalid" if name == "bad-schema" else 1
    json.dump(dict(check=os.environ["RSC_CHECK"], target=target, collected_at=collected_at, value=value), f)
""")
            collector.chmod(0o755)
            (folder / "schema.cue").write_text("check: string\ntarget: string\ncollected_at: string\nvalue: int\n")
            (folder / "policy.rego").write_text("""package checks.example
import rego.v1
deny contains "bad [rule: problem]" if input.target == "bad"
deny contains "bad [rule: problem]" if input.target == "mixed"
deny contains "unknown [rule: missing]" if input.target == "unknown"
deny contains "unknown [rule: missing]" if input.target == "mixed"
deny contains "bad [rule: new]" if input.target == "undeclared"
""")
            check = dict(id="example", kind="state", targets="repos", rules={
                "problem": {"kind": "violation"}, "missing": {"kind": "incomplete"}},
                **{"timeout-minutes": 0.025})
            selected = {"example": check, "empty": {**check, "id": "empty", "targets": "clusters"}}
            names = ["unreadable", "invalid", "slow", "missing", "mismatch", "bad-schema",
                     "bad", "unknown", "mixed", "undeclared", "org/example"]
            output = io.StringIO()
            with patch.dict(os.environ, RSC_DATE="inherited"), contextlib.redirect_stdout(output):
                dest = run.run(root, {"name": "fixture", "repos": names}, selected, "2026-01-01")
            record = json.loads((dest / "results.json").read_text())
            example = record["checks"]["example"]
            fields = ("result", "verdict", "evidence_coverage")
            statuses = {
                "error": ("error", "undetermined", "incomplete"),
                "fail": ("fail", "fail", "complete"),
                "incomplete": ("incomplete", "undetermined", "incomplete"),
                "mixed": ("fail", "fail", "incomplete"),
                "pass": ("pass", "pass", "complete"),
            }
            self.assertEqual(tuple(example[f] for f in fields), statuses["mixed"])
            self.assertEqual(tuple(record["checks"]["empty"][f] for f in fields), statuses["error"])
            self.assertEqual(
                [tuple(example["targets"][name][f] for f in fields) for name in names],
                [statuses["error"]] * 6 + [statuses[s] for s in ("fail", "incomplete", "mixed", "fail", "pass")],
            )
            self.assertRegex(output.getvalue(), r"example\s+state\s+verdict=fail\s+evidence=incomplete")
            self.assertEqual(len((dest / "logs/example/unreadable.log").read_text().splitlines()), 20)
            self.assertIn("timed out", example["targets"]["slow"]["error"])
            self.assertEqual(
                {str(path.relative_to(dest / "evidence")) for path in (dest / "evidence").rglob("*.json")},
                {f"repos/{slug}/example.json" for slug in ("org%2Fexample", "bad", "unknown", "mixed", "undeclared")},
            )
            self.assertTrue((dest / "logs/example/bad-schema.json").is_file())
            self.assertFalse(list((root / "runs").glob(".tmp-*")))
            findings = (dest / "findings.md").read_text()
            self.assertIn("Verdict: **fail** · Evidence coverage: **incomplete**", findings)
            self.assertIn("bad [rule: problem]", findings)
