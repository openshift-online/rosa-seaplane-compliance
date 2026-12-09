"""Current register writes are audited as repository changes."""

import base64
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from register_history import PROW, TIDE, GhError, audit
from tool.checks import load
from tool.run import evaluate, validate_evidence

REPO = "example/private-records"
DIRECTORY = "compliance/registers"
ENTRY = f"{DIRECTORY}/entry-points.yaml"
HEAD, WRITE, MERGE, PREVIOUS = [letter * 40 for letter in "abcd"]
MERGED_AT = "2026-03-03T00:00:00Z"


def label(name, *, actor=PROW, event="labeled", at="2026-03-02T00:00:00Z"):
    return {"label": {"name": name}, "actor": {"login": actor}, "event": event, "created_at": at}


def approval(login, body="/approve", at="2026-03-02T00:00:00Z"):
    return {"body": body, "user": {"login": login, "type": "User"}, "created_at": at, "updated_at": at}


class FakeGh:
    def __init__(self):
        self.base = {"ref": "main", "repo": {"full_name": REPO}}
        self.prs = [{"number": 7, "merged_at": MERGED_AT, "base": self.base}]
        self.labels = [label("approved"), label("lgtm")]
        self.comments = [approval("owner")]
        self.merger = TIDE
        self.history_readable = True
        self.bootstrap = False

    def api(self, endpoint, *args):
        path = endpoint.removeprefix(f"repos/{REPO}").lstrip("/")
        if path.startswith("commits?"):
            return [{"sha": WRITE}] if path == "commits?" + urlencode({
                "sha": HEAD, "path": ENTRY, "per_page": 1,
            }) else []
        if path == "issues/7/timeline?per_page=100" and not self.history_readable:
            raise GhError("timeline access denied")
        if self.bootstrap and path == f"contents/{DIRECTORY}/OWNERS?ref={PREVIOUS}":
            raise GhError("HTTP 404")
        files = [{"filename": ENTRY}]
        if self.bootstrap:
            files.append({"filename": f"{DIRECTORY}/OWNERS", "status": "added"})
        owners = {"content": base64.b64encode(b"approvers: [author, owner]").decode()}
        return {
            "": {"default_branch": "main"},
            "git/ref/heads/main": {"ref": "refs/heads/main", "object": {"sha": HEAD, "type": "commit"}},
            f"commits/{WRITE}/pulls?per_page=100": [self.prs],
            "pulls/7": {"merged": True, "merge_commit_sha": MERGE, "changed_files": len(files),
                        "number": 7, "head": {"sha": WRITE}, "user": {"login": "author"},
                        "merged_by": {"login": self.merger}, "merged_at": MERGED_AT},
            f"commits/{MERGE}": {"parents": [{"sha": PREVIOUS}, {"sha": WRITE}]},
            f"compare/{MERGE}...{HEAD}": {"status": "ahead"},
            "pulls/7/files?per_page=100": [files],
            f"contents/{DIRECTORY}/OWNERS?ref={PREVIOUS}": owners,
            f"contents/OWNERS?ref={PREVIOUS}": owners,
            "issues/7/timeline?per_page=100": [self.labels],
            "issues/7/comments?per_page=100": [self.comments],
        }[path]


class RegisterHistory(unittest.TestCase):
    def setUp(self):
        self.gh = FakeGh()

    def denials(self):
        check = load()["merge-gate-enforced"]
        record = json.loads((HERE / "fixtures/pass.json").read_text())
        record.update(repository=REPO, target=REPO,
                      register_history=audit(self.gh, REPO, "main", DIRECTORY))
        with TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence.json"
            evidence.write_text(json.dumps(record))
            validate_evidence(HERE / "schema.cue", evidence, check, REPO, None)
            return evaluate(HERE, evidence, check)

    def test_tide_merge_with_prow_labels_passes(self):
        self.gh.labels.append(label("approved", event="unlabeled", at="2026-03-04T00:00:00Z"))
        self.assertEqual(self.denials(), [])

    def test_initial_register_merge_uses_the_preceding_root_owners(self):
        self.gh.bootstrap = True
        self.assertEqual(self.denials(), [])

    def test_direct_write_fails_the_repository_check(self):
        self.gh.prs.clear()
        [finding] = self.denials()
        self.assertEqual(finding["rule"], "merge-gate.register-change-bypassed")
        self.assertIn("no merged PR", finding["message"])

    def test_manual_label_or_manual_merge_fails_the_repository_check(self):
        for merger, actor in [(TIDE, "example-user"), ("example-user", PROW)]:
            with self.subTest(merger=merger, actor=actor):
                self.gh.merger = merger
                self.gh.labels = [label("lgtm"), label("approved", actor=actor)]
                [finding] = self.denials()
                self.assertEqual(finding["rule"], "merge-gate.register-change-bypassed")

    def test_unavailable_label_history_is_incomplete(self):
        self.gh.history_readable = False
        [finding] = self.denials()
        self.assertEqual(finding["kind"], "incomplete")
        self.assertEqual(finding["rule"], "merge-gate.register-history-unverified")

    def test_self_approval_and_retracted_owner_approval_are_insufficient(self):
        self.gh.comments.append(approval("author"))
        self.gh.comments.append(approval("owner", "/approve cancel", at="2026-03-02T03:00:00Z"))
        [finding] = self.denials()
        self.assertIn("independent OWNERS approval", finding["message"])
