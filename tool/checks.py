"""Load check folders and validate their contracts against the current dataset."""
import json
import os
import re
from collections import defaultdict

import yaml
from jsonschema import Draft202012Validator

from .fedramp import ROOT, dataset, ksis, rules


def by_requirement(catalog):
    linked = defaultdict(dict)
    for key, check in catalog.items():
        for item in check["requirements"]:
            linked[item["id"]][key] = item["why"]
    return linked


def load(root=ROOT):
    data = dataset(root)
    requirements = ksis(data).keys() | rules(data).keys()
    checks = {}
    for folder in sorted((root / "checks").glob("*")):
        if not folder.is_dir() or folder.name.startswith((".", "__")):
            continue
        path = folder / "check.yaml"
        check = yaml.safe_load(path.read_text())
        key = folder.name
        def require(condition, message):
            if not condition:
                raise ValueError(f"{path}: {message}")
        require(check.get("id") == key and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", key), "invalid id")
        for field in ("title", "description", "frequency"):
            require(isinstance(check.get(field), str) and check[field].strip(), f"missing {field}")
        require(not re.search(r"\b(?:FedRAMP|KSI|NIST)\b", check["title"], re.I), "use a certification-neutral title")
        require(check.get("kind") in {"state", "event"}, "invalid kind")
        require(check.get("targets") in {"accounts", "repos", "pipelines", "clusters"}, "invalid targets")
        if "account" in check:
            account = check["account"]
            require(check["targets"] == "accounts" and isinstance(account, str)
                    and re.fullmatch(r"[a-z0-9-]+", account), "invalid logical account scope")
        require(isinstance(check.get("limits"), list), "limits must be a list")
        require(isinstance(check.get("timeout-minutes", 30), int) and check.get("timeout-minutes", 30) > 0,
                "invalid timeout")
        require(check.get("requirements"), "no requirements")
        for item in check["requirements"]:
            require(item.get("id") in requirements and item.get("why"), f"invalid requirement {item}")
        require((folder / "collect").is_file() and os.access(folder / "collect", os.X_OK), "collector must be executable")
        policy = (folder / "policy.rego").read_text()
        require(f"package checks.{key.replace('-', '_')}" in policy.splitlines(), "invalid Rego package")
        require(f'applies if input.check == "{key}"' in policy.splitlines(), "missing applies guard")
        declared = check["rules"]
        used = set(re.findall(r'with_rule\(\s*"([\w.-]+)"', policy))
        used.update(re.findall(r'\[rule: ([\w.-]+)\]', policy))
        require(used == set(declared), f"rule declaration mismatch: {used ^ set(declared)}")
        for rule in declared.values():
            require(rule.get("kind") in {"violation", "incomplete"} and rule.get("title") and rule.get("fix"),
                    "invalid rule")
        checks[key] = check
    if not checks:
        raise ValueError("no check folders found")
    return checks


def sources(root=ROOT):
    data = dataset(root)
    entries = {}
    exclusions = {}
    for group, records, schema in [("ksi", ksis(data), "ksi.json"), ("rules", rules(data), "rule.json")]:
        validator = Draft202012Validator(json.loads((ROOT / "sdr/schema" / schema).read_text()))
        for path in sorted((root / "sdr" / group).glob("*.yaml")):
            try:
                entry = yaml.safe_load(path.read_text())
            except yaml.YAMLError as error:
                raise ValueError(f"{path}: {error}") from error
            if path.name == "not-applicable.yaml" and group == "rules":
                if entry is None:
                    entry = {}
                if not isinstance(entry, dict):
                    raise ValueError(f"{path}: expected a mapping of rule IDs to reasons")
                for key, reason in entry.items():
                    if key not in records:
                        raise ValueError(f"{path}: unknown rule ID {key!r}")
                    if not isinstance(reason, str) or not reason.strip():
                        raise ValueError(f"{path}: {key} needs a reason for exclusion")
                exclusions = entry
                continue
            for error in validator.iter_errors(entry):
                raise ValueError(f"{path}: {error.json_path}: {error.message}")
            if entry["id"] != path.stem:
                raise ValueError(f"{path}: id must match filename ({path.stem})")
            if path.stem not in records:
                raise ValueError(f"{path}: unknown {group} ID in the synced catalog")
            entries[path.stem] = entry
    return entries, exclusions
