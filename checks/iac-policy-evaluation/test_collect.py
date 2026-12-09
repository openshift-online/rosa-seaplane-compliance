import runpy
import sys
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github.iac_gate import statuses
from collectors.github.registers import validate
from collectors.iac_configuration import (INFRA_ROOT, ManifestLoader, chart_references, document_rows, parse_hcl,
                                           provider_rows, terragrunt_roots, transport_rows)
from lib.day_window import parse_time

COLLECT = Path(__file__).with_name("collect")


class IaCPolicyCollectorTest(unittest.TestCase):
    def test_collection_evaluates_pinned_terraform_and_required_gate(self):
        collect = runpy.run_path(str(COLLECT))["collect"]
        env = {"name": "integration", "deployment": None, "regions": [], "repos": ["example/repo"]}
        gh = type("Fake", (), {
            "api": lambda _, path, *args: {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "a" * 40}}
            if "/git/ref" in path else {"b": "main"},
        })()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.tf").write_text('resource "example_storage" "bucket" {}')
            gate = {"configuration_read": True, "required": [], "expected": ["policy"], "changes": []}
            sources = {"checkout": lambda *args: nullcontext(root),
                       "collect_gate": lambda *args, **kwargs: (gate, [])}
            with patch.dict(collect.__globals__, sources):
                result = collect("example/repo", gh, datetime(2026, 1, 15, tzinfo=timezone.utc), env)
        self.assertEqual(1, result["terraform_files"])
        self.assertEqual(1, len(result["providers"]))
        self.assertFalse(result["providers"][0]["hashes_verified"])
        self.assertEqual(gate, result["gate"])
        self.assertEqual([], result["problems"])

    def test_provider_lock_uses_requirement_from_local_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            module = root / "child"
            module.mkdir()
            main, child, lock = root / "main.tf", module / "main.tf", root / ".terraform.lock.hcl"
            main.write_text('module "sample" { source = "./child" }')
            child.write_text('resource "example_storage" "bucket" {}')
            lock.write_text('provider "registry.terraform.io/hashicorp/example" {\n'
                            ' version = "1.2.3"\n hashes = ["zh:' + "a" * 64 + '"]\n}')
            records = parse_hcl([main, child, lock])
            rows = provider_rows(root, {path: records[path] for path in (main, child)}, {lock: records[lock]})
        self.assertEqual(1, len(rows))
        self.assertTrue(rows[0]["version_pinned"])
        self.assertTrue(rows[0]["hashes_verified"])

    def test_account_lock_scope_uses_selected_terragrunt_application_root(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            infra = root / "infra"
            target = infra / "environments" / "sample" / "account"
            common = infra / "_envcommon"
            module = infra / "modules" / "account"
            for path in (target, common, module):
                path.mkdir(parents=True)
            (infra / "root.hcl").touch()
            (target / "terragrunt.hcl").write_text(f'include "envcommon" {{ path = "{INFRA_ROOT}/_envcommon/account.hcl" }}')
            (common / "account.hcl").write_text(f'terraform {{ source = "{INFRA_ROOT}//modules/account" }}')
            roots, problems = terragrunt_roots(root, "sample")
        self.assertEqual({target: module}, roots)
        self.assertFalse(problems)

    def test_container_initialization_and_remote_transport(self):
        document = {"kind": "Pod", "metadata": {"name": "sample"}, "spec": {
            "hostPID": True,
            "initContainers": [{"name": "init", "securityContext": {"privileged": True}}],
            "containers": [{"name": "app", "env": [{"name": "URL", "value": "http://app.default.svc"}]}],
        }}
        workloads, roles, transports = document_rows("test", [document])
        self.assertTrue(workloads[0]["containers"][1]["privileged"])
        self.assertTrue(workloads[0]["host_pid"])
        self.assertFalse(roles)
        self.assertTrue(transports[0]["plaintext_service"])
        self.assertEqual(["require"], transport_rows("test", "postgres://example.invalid/db?sslmode=require")["database_tls_modes"])

    def test_success_after_merge_does_not_count(self):
        class Fake:
            def api(self, path, *args):
                if "/statuses?" in path:
                    return [{"context": "policy", "state": "success", "created_at": "2026-01-15T12:01:00Z"}]
                return {"check_runs": []}
        result = statuses(Fake(), "repos/example/repo", "a" * 40, ["policy"], parse_time("2026-01-15T12:00:00Z"))
        self.assertEqual([{"name": "policy", "successful": False}], result)

    def test_metric_relabel_equals_scalar_is_valid_yaml(self):
        self.assertEqual({"value": ["="]}, yaml.load("value:\n  - =\n", Loader=ManifestLoader))

    def test_application_chart_preserves_pinned_revision_and_values(self):
        revision = "a" * 40
        source = {"repoURL": "https://github.com/example/platform", "targetRevision": revision[:8],
                  "path": "app/charts", "helm": {"values": "service:\n  port: 443\n"}}
        application = {"kind": "Application", "metadata": {"name": "sample"},
                       "spec": {"source": source, "destination": {"namespace": "service"}}}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            chart = root / "app" / "charts"
            chart.mkdir(parents=True)
            (chart / "Chart.yaml").write_text("name: sample")
            def render(path, values, *, name, namespace):
                self.assertEqual(chart, path)
                self.assertEqual("sample", name)
                self.assertEqual("service", namespace)
                self.assertEqual({"service": {"port": 443}}, yaml.safe_load(values[0].read_text()))
                return [{"kind": "Deployment"}]
            class GitHub:
                def api(self, path, *args):
                    if path != f"repos/example/platform/commits/{revision[:8]}":
                        raise AssertionError("incorrect source revision request")
                    return {"sha": revision}
            with patch("collectors.iac_configuration.helm_documents", render):
                renders, sources, problems = chart_references(GitHub(), root, revision, "example/platform",
                                                                [("scope", [application])], root, ["example/platform"])
        self.assertEqual("scope/sample", renders[0][0])
        self.assertEqual(revision, sources[0]["revision"])
        self.assertEqual([], problems)

    def test_private_exceptions_allows_exact_scope(self):
        text = """version: 1
scopes:
  - environment: integration
    account: all
    region: global
    entries:
      - id: sample
        repository: example/repo
        name: test role
        rule: iac.wildcard-permission
        expires: 2026-02-01
        rationale: Required temporarily
        source-reference: change/1
"""
        self.assertEqual("sample", validate("iac-exceptions", text)["scopes"][0]["entries"][0]["id"])
