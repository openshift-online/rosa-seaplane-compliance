import io
import runpy
import sys
import tarfile
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github import dependency_updates as updates
from collectors.github.source_tree import unpack
from collectors.runtime import CollectionError

COLLECT = Path(__file__).with_name("collect")
STAMP = "2026-01-15T12:00:00Z"


def pr(number, login="dependabot[bot]", actor_type="Bot", created_at=STAMP, merged_at=None):
    return {"number": number, "created_at": created_at, "updated_at": merged_at or created_at,
            "merged_at": merged_at, "state": "closed" if merged_at else "open",
            "author": {"login": login, "type": actor_type}}


class FakeGitHub:
    def api(self, path, *args):
        if "/pulls?" in path:
            if "state=open" in path:
                return [pr(17, created_at="2026-01-09T12:00:00Z")]
            return [pr(18, created_at="2025-12-29T12:00:00Z", merged_at="2026-01-14T12:00:00Z"),
                    pr(19, login="stranger[bot]"),
                    pr(20, actor_type="User")]
        if path.endswith("/git/ref/heads/main"):
            return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "a" * 40}}
        return {"b": "main"}


class DependencyUpdatesTest(unittest.TestCase):
    def test_collection_pins_source_and_reads_older_open_prs(self):
        collect = runpy.run_path(str(COLLECT))["collect"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.invalid/test")
            (root / "renovate.json").write_text('{"enabled":true}')
            (root / "charts").mkdir()
            (root / "charts" / "Chart.yaml").write_text("name: source")
            (root / "charts" / "charts").mkdir()
            (root / "charts" / "charts" / "Chart.yaml").write_text("name: vendored")
            with patch.dict(collect.__globals__, {"checkout": lambda *args: nullcontext(root)}):
                result = collect("example/repo", FakeGitHub(), datetime(2026, 1, 16, 12, tzinfo=timezone.utc),
                                 {"repos": ["example/repo"]})
        self.assertEqual(["charts/Chart.yaml", "go.mod"], [row["path"] for row in result["manifests"]])
        self.assertEqual([], result["activity"]["proposed"])
        self.assertEqual([18], [row["number"] for row in result["activity"]["merged"]])
        self.assertEqual(17, result["queue"]["oldest"])
        self.assertEqual(5, result["queue"]["open"][0]["open_weekdays"])
        self.assertEqual([], result["problems"])

    def test_full_page_requires_another_read(self):
        class Endless:
            def api(self, *args):
                return [pr(17)]
        with patch.object(updates, "PAGE_SIZE", 1), patch.object(updates, "MAX_PAGES", 1):
            _, problems = updates.read_updates(Endless(), "example/repo", "main", open_only=True)
        self.assertTrue(problems)

    def test_weekend_does_not_spend_review_deadline(self):
        friday = datetime(2026, 1, 9, 12, tzinfo=timezone.utc)
        monday = datetime(2026, 1, 12, 12, tzinfo=timezone.utc)
        self.assertEqual(1, updates.open_weekdays(friday, monday))

    def test_source_links_cannot_escape_repository(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            member = tarfile.TarInfo("repository/link")
            member.type = tarfile.SYMTYPE
            member.linkname = "../../outside"
            tar.addfile(member)
        archive.seek(0)
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(CollectionError):
            unpack(archive, Path(directory))
