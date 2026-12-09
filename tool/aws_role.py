#!/usr/bin/env python3
"""Create, inspect or delete the compliance read-only role in one AWS account.

The role and every permission it needs are defined in
environments/aws-readonly-role.yaml. This script applies that file to the
accounts of an environment. It is a stopgap until the role lives in the platform's
Terraform.

    python -m tool aws-role plan   --env integration [--account A|all]
    python -m tool aws-role apply  --env integration [--account A|all] --yes
    python -m tool aws-role verify --env integration [--account A|all]
    python -m tool aws-role delete --env integration [--account A|all] --yes

Access is set up as the platform's own dev scripts do (see tool/aws_access.py):
a temporary AWS config built from the account snapshot, never ~/.aws/config.
`apply` and `delete` use each account's ADMIN profile (the role has to be created
by someone who can create roles); `verify` uses the read-only profile the collectors
will use. `plan` never writes. Output never includes account IDs.
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from uuid import UUID

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tool"))

import aws_access  # noqa: E402
import environment  # noqa: E402
from collectors.aws import dynamodb, logs_insights, zoa  # noqa: E402
from collectors.aws.client import Aws, AwsError  # noqa: E402
from collectors.runtime import CollectionError  # noqa: E402

DEFINITION = ROOT / "environments/aws-readonly-role.yaml"
ID_RE = re.compile(r"[0-9]{12}")
TAG_RE = re.compile(r"[\w\s.:/=+\-@]{1,256}")
WRITE_PROBES = ["iam:CreateUser", "iam:AttachRolePolicy", "s3:PutObject", "ec2:TerminateInstances"]
LOG_QUERY_ACTIONS = {"logs:StartQuery", "logs:GetQueryResults"}
ZOA_EXECUTION_READ = "dynamodb:GetItem"


class DefinitionError(ValueError):
    pass


def mask(text: str) -> str:
    return ID_RE.sub("<ID>", text)


def load_definition(path: Path = DEFINITION) -> dict:
    d = yaml.safe_load(Path(path).read_text()) or {}
    if ID_RE.search(Path(path).read_text()) or "arn:aws:iam::" in "".join(
            line for line in Path(path).read_text().splitlines() if not line.lstrip().startswith("#")
            and "arn:aws:iam::aws:policy" not in line):
        raise DefinitionError("the role definition must not contain account IDs or account-scoped ARNs")
    for key in ("role-name", "trust", "managed-policies", "actions"):
        if key not in d:
            raise DefinitionError(f"missing {key}")
    if d["trust"] != "same-account":
        raise DefinitionError("only trust: same-account is supported")
    for k, v in (d.get("tags") or {}).items():
        # IAM rejects anything else, and only after the call is made.
        if not TAG_RE.fullmatch(str(k)) or not TAG_RE.fullmatch(str(v)):
            raise DefinitionError(f"tag {k!r}={v!r} has characters IAM does not allow")
    for p in d["managed-policies"]:
        if not p.get("arn", "").startswith("arn:aws:iam::aws:policy/") or not p.get("needed-by"):
            raise DefinitionError(f"managed policy needs an AWS-managed arn and needed-by: {p}")
    for a in d["actions"]:
        if not re.fullmatch(r"[a-z0-9-]+:[A-Za-z*]+", a.get("action", "")) or not a.get("needed-by"):
            raise DefinitionError(f"action needs service:Action and needed-by: {a}")
        if any(fnmatchcase(action.lower(), a["action"].lower()) for action in LOG_QUERY_ACTIONS):
            raise DefinitionError(f"{a['action']} can only be granted on configured log groups")
        if fnmatchcase(ZOA_EXECUTION_READ.lower(), a["action"].lower()):
            raise DefinitionError(f"{a['action']} can only be granted on configured execution tables")
        if not re.match(r"(?:[a-z0-9-]+:)(Get|List|Describe|Lookup|Generate|View|Batch)", a["action"].replace("*", "")):
            raise DefinitionError(f"{a['action']} does not look read-only")
    queries = d.get("log-query-actions", [])
    if not isinstance(queries, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("action"), str)
            or item["action"] not in LOG_QUERY_ACTIONS or not item.get("needed-by")
            for item in queries):
        raise DefinitionError("log-query-actions needs a supported query action and needed-by for each entry")
    if queries and (len(queries) != len(LOG_QUERY_ACTIONS) or {a["action"] for a in queries} != LOG_QUERY_ACTIONS):
        raise DefinitionError("log-query-actions must declare StartQuery and GetQueryResults once each")
    archive = d.get("audit-archive-assume-role")
    if archive is not None and (not isinstance(archive, dict) or archive.get("action") != "sts:AssumeRole"
                                or not archive.get("needed-by")):
        raise DefinitionError("audit-archive-assume-role must declare sts:AssumeRole with needed-by")
    execution_read = d.get("zoa-execution-read")
    if execution_read is not None and (not isinstance(execution_read, dict)
                                       or execution_read.get("action") != ZOA_EXECUTION_READ
                                       or execution_read.get("kms-action") != "kms:Decrypt"
                                       or not execution_read.get("needed-by")):
        raise DefinitionError("zoa-execution-read must declare dynamodb:GetItem and kms:Decrypt with needed-by")
    return d


def trust_policy(account_id: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"}, "Action": "sts:AssumeRole"}]}


def log_group_arns(account, region, group):
    arn = f"arn:aws:logs:{region}:{account}:log-group:{group}"
    # CloudWatch Logs has two ARN forms for the same group. The colon separates the
    # suffix from the exact group name, so similarly named groups are excluded.
    return [arn, f"{arn}:*"]


def inline_policy(d: dict, account=None, log_query_groups=None, archive_role_arn=None, *,
                  execution_tables=None, execution_keys=None) -> dict:
    statements = [{"Sid": "ExplicitReadOnly", "Effect": "Allow",
                   "Action": sorted({a["action"] for a in d["actions"]}), "Resource": "*"}]
    if log_query_groups and d.get("log-query-actions"):
        resources = [arn for region, groups in sorted(log_query_groups.items()) for group in sorted(groups)
                     for arn in log_group_arns(account, region, group)]
        statements.append({"Sid": "QueryComplianceLogGroups", "Effect": "Allow",
                           "Action": sorted(a["action"] for a in d["log-query-actions"]), "Resource": resources})
    if archive_role_arn and d.get("audit-archive-assume-role"):
        if not aws_access.ROLE_ARN.fullmatch(archive_role_arn):
            raise DefinitionError("audit archive access requires one IAM role ARN")
        statements.append({"Sid": "AssumeAuditArchiveReader", "Effect": "Allow",
                           "Action": "sts:AssumeRole", "Resource": archive_role_arn})
    if execution_tables and d.get("zoa-execution-read"):
        resources = [f"arn:aws:dynamodb:{region}:{account}:table/{name}"
                     for region, name in sorted(execution_tables.items())]
        statements.append({"Sid": "ReadZoaExecutionMetadata", "Effect": "Allow", "Action": ZOA_EXECUTION_READ,
                           "Resource": resources, "Condition": {
                               "ForAllValues:StringEquals": {"dynamodb:Attributes": list(zoa.EXECUTION_FIELDS)},
                               "StringEquals": {"dynamodb:Select": "SPECIFIC_ATTRIBUTES"},
                           }})
        for region, key in sorted((execution_keys or {}).items()):
            statements.append({
                "Sid": "DecryptZoaExecutionTable" + region.replace("-", ""),
                "Effect": "Allow", "Action": d["zoa-execution-read"]["kms-action"], "Resource": key,
                "Condition": {"StringEquals": {
                    "kms:ViaService": f"dynamodb.{region}.amazonaws.com",
                    "kms:EncryptionContext:aws:dynamodb:tableName": execution_tables[region],
                    "kms:EncryptionContext:aws:dynamodb:subscriberId": account,
                }},
            })
    return {"Version": "2012-10-17", "Statement": statements}


def aws(profile: str, *args: str, check: bool = True) -> str:
    cmd = ["aws", "--profile", profile, "--output", "json", *args]
    res = subprocess.run(cmd, capture_output=True, text=True, env={**__import__("os").environ, "AWS_PAGER": ""})
    if res.returncode != 0:
        if check:
            raise SystemExit("ERROR: " + mask(res.stderr.strip() or res.stdout.strip()))
        return ""
    return res.stdout


def account_id(profile: str) -> str:
    return json.loads(aws(profile, "sts", "get-caller-identity"))["Account"]


def existing(profile: str, name: str):
    out = aws(profile, "iam", "get-role", "--role-name", name, check=False)
    return json.loads(out)["Role"] if out else None


def zoa_execution_keys(reader, account, tables):
    keys = {}
    for region, table in sorted(tables.items()):
        encryption = dynamodb.describe_table(reader, region, table).get("SSEDescription")
        if encryption is None:  # DynamoDB uses an AWS-owned key in this case.
            continue
        key = encryption.get("KMSMasterKeyArn", "") if isinstance(encryption, dict) else ""
        if not isinstance(key, str) or not re.fullmatch(rf"arn:aws:kms:{re.escape(region)}:{account}:key/[a-zA-Z0-9-]+", key):
            raise DefinitionError("ZOA execution table encryption does not reference a KMS key in the table account and region")
        keys[region] = key
    return keys


def cmd_plan(args, d) -> None:
    acct = account_id(args.profile)
    role = existing(args.profile, d["role-name"])
    print(f"profile {args.profile}: account <ID>")
    print(f"role {d['role-name']}: {'EXISTS' if role else 'does not exist'}")
    print("would apply:")
    print("  trust policy: same-account root principal (account filled in at apply time)")
    for p in d["managed-policies"]:
        print(f"  attach {p['arn']}")
    print(f"  inline policy ExplicitReadOnly: {', '.join(sorted(a['action'] for a in d['actions']))}")
    if args.log_query_groups and d.get("log-query-actions"):
        print(f"  scoped log queries: {', '.join(sorted(LOG_QUERY_ACTIONS))}")
        for region, groups in sorted(args.log_query_groups.items()):
            print(f"    {region}: {', '.join(groups)}")
    if args.archive and d.get("audit-archive-assume-role"):
        print("  sts:AssumeRole on the configured audit archive reader")
    if args.execution_tables and d.get("zoa-execution-read"):
        print(f"  scoped ZOA execution metadata: {ZOA_EXECUTION_READ}")
        for region, table in sorted(args.execution_tables.items()):
            print(f"    {region}: {table}")
        if zoa_execution_keys(Aws(args.profile), acct, args.execution_tables):
            print("  kms:Decrypt through DynamoDB for the configured execution tables' encryption keys")
    print(f"  tags: {d.get('tags', {})}")
    print("No changes made (plan only).")
    del acct


def cmd_apply(args, d) -> None:
    if not args.yes:
        raise SystemExit("ERROR: refusing to write without --yes (run `plan` first)")
    acct = account_id(args.profile)
    keys = zoa_execution_keys(Aws(args.profile), acct, args.execution_tables) if d.get("zoa-execution-read") else {}
    policy = inline_policy(d, acct, args.log_query_groups, args.archive["role_arn"] if args.archive else None,
                           execution_tables=args.execution_tables, execution_keys=keys)
    name = d["role-name"]
    tags = [f"Key={k},Value={v}" for k, v in d.get("tags", {}).items()]
    if existing(args.profile, name):
        aws(args.profile, "iam", "update-assume-role-policy", "--role-name", name,
            "--policy-document", json.dumps(trust_policy(acct)))
        aws(args.profile, "iam", "update-role", "--role-name", name, "--max-session-duration", str(d["max-session-seconds"]))
        print(f"updated role {name} in <ID>")
    else:
        aws(args.profile, "iam", "create-role", "--role-name", name, "--description", d["description"],
            "--max-session-duration", str(d["max-session-seconds"]),
            "--assume-role-policy-document", json.dumps(trust_policy(acct)), "--tags", *tags)
        print(f"created role {name} in <ID>")
    for p in d["managed-policies"]:
        aws(args.profile, "iam", "attach-role-policy", "--role-name", name, "--policy-arn", p["arn"])
    aws(args.profile, "iam", "put-role-policy", "--role-name", name, "--policy-name", "ExplicitReadOnly",
        "--policy-document", json.dumps(policy))
    print("attached managed policies and the inline policy. Run `verify` next.")


def cmd_verify(args, d) -> None:
    acct = account_id(args.profile)
    arn = f"arn:aws:iam::{acct}:role/{d['role-name']}"
    if not existing(args.profile, d["role-name"]):
        raise SystemExit("ERROR: the role does not exist; run apply first")
    # Write probes use the policy simulator from the admin session: nothing is executed.
    sim = json.loads(aws(args.profile, "iam", "simulate-principal-policy", "--policy-source-arn", arn,
                         "--action-names", *WRITE_PROBES))
    allowed = [r["EvalActionName"] for r in sim["EvaluationResults"] if r["EvalDecision"] == "allowed"]
    print("  write probes the role would be allowed (must be none):", allowed or "none")
    if allowed:
        raise SystemExit("ERROR: the role can write; refusing to call it read-only")
    # Reads run through the real read-only profile, exactly as the collectors will.
    ro = args.ro_profile
    who = json.loads(aws(ro, "sts", "get-caller-identity"))["Arn"]
    if f"assumed-role/{d['role-name']}/" not in who:
        raise SystemExit(f"ERROR: the read-only profile is not using the read-only role ({mask(who)})")
    bad = False
    for label, a in [("iam generate-credential-report", ["iam", "generate-credential-report"]),
                     ("cloudtrail lookup-events", ["cloudtrail", "lookup-events", "--max-results", "1", "--region", "us-east-1"]),
                     ("iam list-users", ["iam", "list-users", "--max-items", "1"])]:
        ok = bool(aws(ro, *a, check=False))
        bad = bad or not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if bad:
        raise SystemExit("ERROR: the role cannot do something it needs")
    if args.log_query_groups and d.get("log-query-actions"):
        verify_log_queries(args, acct, arn)
    if args.archive and d.get("audit-archive-assume-role"):
        assumed = json.loads(aws(aws_access.AUDIT_ARCHIVE_PROFILE, "sts", "get-caller-identity"))
        if assumed["Account"] != args.archive["owner"]:
            raise SystemExit("ERROR: the audit archive profile is not in the configured bucket owner account")
        print("  ok   audit archive reader role assumption")
    if args.execution_tables and d.get("zoa-execution-read"):
        verify_zoa_read(Aws(ro), args.execution_tables)
    print("  verified: reads work, writes are not allowed.")


def verify_zoa_read(reader, tables):
    probe_id = str(UUID(int=0))
    key = json.dumps({"executionId": {"S": probe_id}})
    for region, table in sorted(tables.items()):
        zoa.read_execution(reader, region, table, probe_id)
        args = ("dynamodb", "get-item", "--region", region, "--table-name", table, "--key", key)
        for projection in ((), ("--projection-expression", "params")):
            try:
                reader.call(*args, *projection, region=region)
            except AwsError as error:
                if "AccessDenied" in str(error):
                    continue
                raise
            raise DefinitionError("the role can read ZOA execution data outside the allowed attributes")
        print(f"  ok   ZOA execution metadata in {region}: {table}")


def verify_log_queries(args, account, role_arn):
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(minutes=5)
    reader = Aws(args.ro_profile)
    for region, groups in sorted(args.log_query_groups.items()):
        unlisted = "rsc-unlisted-query-probe"
        while unlisted in groups:
            unlisted += "-x"
        outside = log_group_arns(account, region, unlisted)
        simulation = json.loads(aws(
            args.profile, "iam", "simulate-principal-policy", "--policy-source-arn", role_arn,
            "--action-names", *sorted(LOG_QUERY_ACTIONS), "--resource-arns", *outside))
        decisions = [(item.get("EvalActionName"), result.get("EvalResourceName"),
                      result.get("EvalResourceDecision", result.get("EvalDecision")))
                     for item in simulation.get("EvaluationResults", [])
                     for result in item.get("ResourceSpecificResults") or [item]]
        denied = {(action, resource) for action, resource, decision in decisions
                  if decision in ("implicitDeny", "explicitDeny")}
        expected = {(action, resource) for action in LOG_QUERY_ACTIONS for resource in outside}
        if len(decisions) != len(expected) or denied != expected:
            raise DefinitionError(f"cannot verify that queries outside the allowed log groups are denied in {region}")
        for group in groups:
            logs_insights.query(reader, region=region, log_group=group, start=start, end=end,
                              expression="stats count(*) as events", aggregate=True)
            print(f"  ok   Logs Insights query in {region}: {group}")


def cmd_delete(args, d) -> None:
    if not args.yes:
        raise SystemExit("ERROR: refusing to write without --yes")
    name = d["role-name"]
    if not existing(args.profile, name):
        print("role does not exist; nothing to do")
        return
    for p in json.loads(aws(args.profile, "iam", "list-attached-role-policies", "--role-name", name))["AttachedPolicies"]:
        aws(args.profile, "iam", "detach-role-policy", "--role-name", name, "--policy-arn", p["PolicyArn"])
    for n in json.loads(aws(args.profile, "iam", "list-role-policies", "--role-name", name))["PolicyNames"]:
        aws(args.profile, "iam", "delete-role-policy", "--role-name", name, "--policy-name", n)
    aws(args.profile, "iam", "delete-role", "--role-name", name)
    print(f"deleted role {name}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["plan", "apply", "verify", "delete"])
    ap.add_argument("--env", default=None, help="environment (default: $RSC_ENV or integration)")
    ap.add_argument("--account", default="all", help="logical account name, or all")
    ap.add_argument("--yes", action="store_true", help="required for apply and delete")
    args = ap.parse_args()
    try:
        d = load_definition()
        env = environment.load(args.env)
        archive = aws_access.audit_archive()
        accounts = {a["name"]: a for a in env["accounts"]}
        names = list(accounts)
        chosen = names if args.account == "all" else [args.account]
        unknown = [n for n in chosen if n not in names]
        if unknown:
            raise SystemExit(f"ERROR: unknown account {unknown}; this environment has: {', '.join(names)}")
        if args.command in ("apply", "delete") and not args.yes:
            raise SystemExit("ERROR: refusing to write without --yes (run `plan` first)")
        with aws_access.aws_environment(env):
            for name in chosen:
                print(f"== {env['name']} / {name}")
                args.profile = aws_access.admin_profile(name)
                args.ro_profile = aws_access.readonly_profile(name)
                args.log_query_groups = accounts[name]["log_query_groups"]
                args.execution_tables = accounts[name]["zoa_execution_tables"]
                args.archive = archive if name == "central" else None
                {"plan": cmd_plan, "apply": cmd_apply, "verify": cmd_verify, "delete": cmd_delete}[args.command](args, d)
    except (DefinitionError, environment.EnvironmentError_, aws_access.AccessError, AwsError, CollectionError) as e:
        sys.exit(f"ERROR: {mask(str(e))}")


if __name__ == "__main__":
    main()
