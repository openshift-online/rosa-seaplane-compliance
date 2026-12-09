"""Read the execution metadata used to correlate ZOA and Kubernetes audit events."""

import json
import re
from collections import defaultdict

from collectors.aws import cluster_activity, logs_insights, namespace_cleanup
from collectors.runtime import CollectionError
from lib.day_window import parse_time

EXECUTION_FIELDS = (
    "executionId", "targetCluster", "action", "scope", "executionMode", "operator", "approvedBy",
    "status", "dispatchedAt", "completedAt", "revision",
)
EXECUTION_USERNAME = r"^system:serviceaccount:zoa-jobs:zoa-exec-([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$"
WRITE_IDENTITY = f"(username like /{EXECUTION_USERNAME}/ or impersonated_user like /{EXECUTION_USERNAME}/)"
ROLE_EVENTS = r'''
| filter successful = 1 and dry_run = 0 and api_group = "rbac.authorization.k8s.io"
    and resource like /^(roles|clusterroles)$/ and subresource = "" and object_name like /^zoa-exec-/
    and verb like /^(create|update|patch|delete|deletecollection)$/
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at, e.stageTimestamp as completed_at,
         coalesce(e.responseObject.metadata.uid, e.responseObject.details.uid, e.objectRef.uid, "") as uid,
         jsonStringify(e.responseObject.rules) as rules
| display audit_id, received_at, completed_at, uid, actor_id, impersonated_user, resource, object_namespace,
          object_name, verb, rules
'''


def read_execution(aws, region, table, execution_id):
    aliases = {f"#a{index}": field for index, field in enumerate(EXECUTION_FIELDS)}
    response = aws.call(
        "dynamodb", "get-item", "--region", region, "--table-name", table,
        "--key", json.dumps({"executionId": {"S": execution_id}}), "--consistent-read",
        "--projection-expression", ", ".join(aliases), "--expression-attribute-names", json.dumps(aliases),
        region=region,
    )
    if not isinstance(response, dict):
        raise CollectionError("ZOA GetItem returned an invalid response")
    if "Item" not in response:
        return None
    item = response["Item"]
    if not isinstance(item, dict) or set(item) - set(EXECUTION_FIELDS):
        raise CollectionError("ZOA GetItem returned unexpected attributes")
    execution = {}
    for field, attr in item.items():
        if not isinstance(attr, dict) or set(attr) != {"S"} or not isinstance(attr["S"], str):
            raise CollectionError("ZOA execution metadata has an invalid attribute type")
        execution[field] = attr["S"]
    if execution.get("executionId") != execution_id:
        raise CollectionError("ZOA execution ID does not match the requested ID")
    return execution


def execution_source(config, region):
    sources = [(account["name"], account["zoa_execution_tables"][region]) for account in config["accounts"]
               if region in account["zoa_execution_tables"]]
    if len(sources) != 1:
        raise CollectionError("expected one ZOA execution table for the region")
    return sources[0]


def correlate_writes(aws, reader, region, cluster, table, window, expression, count):
    """Resolve execution IDs for writes made with ZOA's per-execution identities."""
    group = f"/aws/eks/{cluster}/cluster"
    result = logs_insights.query(
        aws, region=region, log_group=group, start=window["start"], end=window["end"],
        expression=expression + f"\n| filter write = 1 and {WRITE_IDENTITY}" + r'''
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at,
         coalesce(e.user.extra.`authentication.kubernetes.io/pod-name`[0], "") as pod_name
| display audit_id, received_at, actor_id, username, impersonated_user, pod_name,
          verb, api_group, resource, subresource, object_namespace, object_name''',
        timeout_seconds=240,
    )
    rows = result["rows"]
    audit_ids = {row.get("audit_id") for row in rows}
    if len(rows) != count or len(audit_ids) != count or None in audit_ids or "" in audit_ids:
        raise CollectionError("ZOA write details disagree with the count or have unusable audit IDs")
    identity = aws.call("sts", "get-caller-identity")
    account = identity.get("Account") if isinstance(identity, dict) else None
    if not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account):
        raise CollectionError("could not identify the EKS account for the ZOA write review")
    lambda_actor = f"iam:arn:aws:iam::{account}:role/{cluster}-zoa-lambda"
    executions = {}
    writes = []
    for row in rows:
        event = {
            "audit_id": row["audit_id"], "received_at": row.get("received_at", ""),
            "actor": row.get("actor_id", ""), "impersonated_user": row.get("impersonated_user", ""),
            "pod_name": row.get("pod_name", ""), "verb": row.get("verb", ""),
            "api_group": row.get("api_group", ""), "resource": row.get("resource", ""),
            "subresource": row.get("subresource", ""), "namespace": row.get("object_namespace", ""),
            "name": row.get("object_name", ""), "execution_id": None, "execution": None, "problem": None,
        }
        writes.append(event)
        execution_id, mode = _execution_identity(row, lambda_actor)
        if execution_id is None:
            event["problem"] = "audit identity does not establish a ZOA execution"
            continue
        event["execution_id"] = execution_id
        if execution_id not in executions:
            executions[execution_id] = read_execution(reader, region, table, execution_id)
        record = executions[execution_id]
        if record is None:
            event["problem"] = "execution ID was not found"
        elif not _execution_matches(record, cluster, mode, event["received_at"]):
            event["problem"] = "execution target, mode, operator or time did not match the audit event"
        else:
            event["execution"] = {
                "action": record["action"], "mode": record["executionMode"], "status": record["status"],
                "dispatched_at": record["dispatchedAt"], "completed_at": record["completedAt"],
                "approver_recorded": bool(record.get("approvedBy")),
                "revision": record.get("revision") or None,
            }
    return writes


def _execution_identity(row, lambda_actor):
    impersonated = row.get("impersonated_user", "")
    username = row.get("username", "")
    match = re.fullmatch(EXECUTION_USERNAME, impersonated or username)
    if not match:
        return None, None
    execution_id = match[1]
    actor = row.get("actor_id")
    if impersonated and actor == lambda_actor:
        return execution_id, "sync"
    if (not impersonated and actor == f"kubernetes:{username}"
            and row.get("pod_name", "").startswith(f"zoa-{execution_id}-")):
        return execution_id, "async"
    return None, None


def _execution_matches(record, cluster, mode, received_at):
    if (record.get("targetCluster") != cluster or record.get("executionMode") != mode
            or record.get("scope") not in {"kube", "kube-api"} or not record.get("operator")
            or not record.get("action") or not record.get("status")):
        return False
    try:
        return parse_time(record["dispatchedAt"]) <= parse_time(received_at) <= parse_time(record["completedAt"])
    except (KeyError, ValueError):
        return False


def _binding_execution_id(change):
    match = re.fullmatch(EXECUTION_USERNAME, f"system:serviceaccount:zoa-jobs:{change['name']}")
    expected_role = "Role" if change["resource"] == "rolebindings" else "ClusterRole"
    if (match and change["verb"] == "create" and not change["impersonated_user"]
            and change["role_ref"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": expected_role,
                                      "name": change["name"]}
            and change["subjects"] == [{"kind": "ServiceAccount", "name": change["name"], "apiGroup": "",
                                        "namespace": "zoa-jobs"}]):
        return match[1]
    return None


def _ruleset(rules):
    fields = {"apiGroups", "resources", "verbs"}
    if not isinstance(rules, list) or not rules:
        raise ValueError("invalid role rules")
    normalized = []
    for rule in rules:
        if (not isinstance(rule, dict) or set(rule) != fields
                or any(not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values)
                       for values in rule.values())):
            raise ValueError("invalid role rules")
        normalized.append(tuple(tuple(sorted(rule[key])) for key in sorted(fields)))
    return sorted(normalized)


def _role_lifecycle(role_events, change, execution):
    if len(role_events) != 2 or {row.get("verb") for row in role_events} != {"create", "delete"}:
        return None
    created = next(row for row in role_events if row["verb"] == "create")
    deleted = next(row for row in role_events if row["verb"] == "delete")
    if (any(row.get("actor_id") != change["actor"] or row.get("impersonated_user") or not row.get("audit_id")
            for row in role_events) or not created.get("uid") or deleted.get("uid", "") not in {"", created["uid"]}):
        return None
    try:
        if not (parse_time(execution["dispatchedAt"]) <= parse_time(created["received_at"])
                <= parse_time(created["completed_at"]) <= parse_time(change["received_at"])
                <= parse_time(deleted["received_at"])):
            return None
        rules = _ruleset(json.loads(created["rules"]))
    except (KeyError, TypeError, ValueError):
        return None
    return created["audit_id"], deleted["audit_id"], rules


def classify_bindings(aws, reader, region, cluster, table, window, events, changes, scopes):
    """Verify temporary ZOA grants against the execution and the reviewed release's role rules."""
    candidates = []
    for change in changes:
        if change["approved_by"] is not None or not change.get("received_at"):
            continue
        execution_id = _binding_execution_id(change)
        applicable = [entry for entry in scopes if entry["actor"] == change["actor"]
                      and entry["starts"] <= change["time"] < entry["expires"]
                      and all(entry["target"][key] == change[key] for key in ("resource", "namespace"))]
        if execution_id and applicable:
            candidates.append((change, execution_id, applicable))
    if not candidates:
        return {}
    result = logs_insights.query(aws, region=region, log_group=f"/aws/eks/{cluster}/cluster",
                                 start=window["start"], end=window["end"],
                                 expression=events + cluster_activity.IDENTITY + ROLE_EVENTS, timeout_seconds=240)
    role_events = defaultdict(list)
    seen = set()
    for row in result["rows"]:
        audit_id = row.get("audit_id")
        if not audit_id or audit_id in seen:
            raise CollectionError("ZOA role evidence contains an invalid or repeated audit ID")
        seen.add(audit_id)
        role_events[(row["resource"], row["object_namespace"], row["object_name"])].append(row)
    verified_executions = {}
    for change, execution_id, applicable in candidates:
        execution = read_execution(reader, region, table, execution_id)
        if (execution is None or execution.get("executionMode") not in {"sync", "async"}
                or not _execution_matches(execution, cluster, execution["executionMode"], change["received_at"])):
            continue
        revision = execution.get("revision", "")
        if re.fullmatch(r"[a-f0-9]{7,40}", revision) is None:
            continue
        matches = [entry for entry in applicable if entry["zoa-action"]["name"] == execution["action"]
                   and entry["zoa-action"]["revision"].startswith(revision)]
        if len({entry["zoa-action"]["revision"] for entry in matches}) != 1:
            continue
        resource = "roles" if change["resource"] == "rolebindings" else "clusterroles"
        lifecycle = _role_lifecycle(role_events[(resource, change["namespace"], change["name"])], change, execution)
        if lifecycle is None:
            continue
        create_id, delete_id, rules = lifecycle
        for entry in matches:
            if rules == _ruleset(entry["zoa-action"]["role-rules"]):
                change["approved_by"] = entry["id"]
                change["zoa"] = {"execution_id": execution_id, "action": execution["action"], "revision": revision,
                                 "role_create_id": create_id, "role_delete_id": delete_id}
                verified_executions[execution_id] = execution
                break
    return verified_executions


def _temporary_pair(rows, actor, granted, revoked, *, binding=False, after_grant=False, require_uid=True):
    if len(rows) != 2 or {row["verb"] for row in rows} != {"create", "delete"}:
        return []
    created = next(row for row in rows if row["verb"] == "create")
    deleted = next(row for row in rows if row["verb"] == "delete")
    created_uid, deleted_uid = created["uid"], deleted["uid"]
    if (any(row["actor_id"] != actor or row["impersonated_user"] for row in rows)
            or require_uid and not created_uid or created_uid and deleted_uid and created_uid != deleted_uid):
        return []
    try:
        created_at = parse_time(created["received_at"] if binding else created["completed_at"])
        deleted_at = parse_time(deleted["received_at"])
    except (KeyError, ValueError):
        return []
    ordered = granted <= created_at <= deleted_at if after_grant else created_at <= granted <= deleted_at
    return rows if ordered and deleted_at <= revoked else []


def _async_job_resources(by_target, pods_by_owner, actor, execution_id, service_account, granted, revoked, end):
    job_name = f"zoa-{execution_id}"
    jobs = _temporary_pair(by_target["jobs", "zoa-jobs", job_name], actor, granted, end, after_grant=True)
    if not jobs:
        return []
    job = next(row for row in jobs if row["verb"] == "create")
    deletion = next(row for row in jobs if row["verb"] == "delete")
    if job.get("service_account") != service_account or parse_time(job["completed_at"]) > revoked:
        return []
    deleted_at = parse_time(deletion["received_at"])
    cleanup = [pod for pod in pods_by_owner[job["uid"]]
               if pod["owner_name"] == job_name and pod["uid"] and parse_time(pod["received_at"]) >= deleted_at]
    secret_name = f"zoa-creds-{execution_id}"
    if job.get("credential_secret") != secret_name:
        return jobs + cleanup
    credentials = _temporary_pair(by_target["secrets", "zoa-jobs", secret_name], actor, granted, revoked,
                                  after_grant=True, require_uid=False)
    # Secret audit records may only carry metadata. The Job must reference the
    # exact Secret that the executor created before starting the Job.
    for row in credentials:
        if row["verb"] == "create" and parse_time(row["completed_at"]) > parse_time(job["received_at"]):
            return jobs + cleanup
        if row["verb"] == "delete" and parse_time(row["received_at"]) < parse_time(job["completed_at"]):
            return jobs + cleanup
    return jobs + cleanup + credentials


def collect_role_lifecycles(aws, reader, region, cluster, table, window, events, writes, scopes):
    """Verify writes surrounding a temporary execution grant whose role rules were reviewed."""
    group = f"/aws/eks/{cluster}/cluster"
    actors = json.dumps(sorted({entry["actor"] for entry in scopes}))
    temporary = f'actor_id in {actors} and impersonated_user = "" and object_name like /^zoa-exec-/'
    changes = cluster_activity.binding_changes(
        aws, region, group, window, events, None, [], selection=temporary + ' and verb = "create"')
    executions = classify_bindings(aws, reader, region, cluster, table, window, events, changes, scopes)
    grants = [change for change in changes if change.get("zoa")]
    if not grants:
        return [], []

    query = events + writes + r'''
| filter write = 1 and subresource = "" and verb like /^(create|delete)$/ and impersonated_user = "" and
    ((actor_id in ZOA_ACTORS and
        ((object_name like /^zoa-exec-/ and
            ((api_group = "rbac.authorization.k8s.io" and resource like /^(roles|clusterroles|rolebindings|clusterrolebindings)$/)
              or (api_group = "" and resource = "serviceaccounts" and object_namespace = "zoa-jobs")))
          or (api_group = "batch" and resource = "jobs" and object_namespace = "zoa-jobs" and object_name like /^zoa-/)
          or (api_group = "" and resource = "secrets" and object_namespace = "zoa-jobs" and object_name like /^zoa-creds-/)))
      or (actor_id = "GARBAGE_COLLECTOR" and verb = "delete" and api_group = "" and resource = "pods"
          and object_namespace = "zoa-jobs" and e.responseObject.metadata.ownerReferences[0].kind = "Job"))
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at, e.stageTimestamp as completed_at,
         toMillis(@timestamp) as timestamp_ms,
         coalesce(e.responseObject.spec.template.spec.serviceAccountName, "") as service_account,
         coalesce(e.responseObject.spec.template.spec.containers[0].envFrom[0].secretRef.name, "") as credential_secret,
         coalesce(e.responseObject.metadata.uid, e.responseObject.details.uid, e.objectRef.uid, "") as uid,
         coalesce(e.responseObject.metadata.ownerReferences[0].name, "") as owner_name,
         coalesce(e.responseObject.metadata.ownerReferences[0].uid, "") as owner_uid
| display audit_id, received_at, completed_at, timestamp_ms, uid, actor_id, impersonated_user, api_group,
          resource, subresource, verb, object_namespace, object_name, interactive, node_authenticated,
          service_account, credential_secret, owner_name, owner_uid'''.replace(
              "ZOA_ACTORS", actors).replace("GARBAGE_COLLECTOR", namespace_cleanup.GARBAGE_COLLECTOR)
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=query, timeout_seconds=240)["rows"]
    by_id, by_target, pods_by_owner = {}, defaultdict(list), defaultdict(list)
    for row in rows:
        audit_id = row.get("audit_id")
        if not audit_id or audit_id in by_id:
            raise CollectionError("ZOA temporary role writes have missing or repeated audit IDs")
        by_id[audit_id] = row
        by_target[row["resource"], row["object_namespace"], row["object_name"]].append(row)
        if row["resource"] == "pods":
            pods_by_owner[row["owner_uid"]].append(row)

    verified, summaries = {}, []
    for grant in grants:
        ids = [grant["audit_id"], grant["zoa"]["role_create_id"], grant["zoa"]["role_delete_id"]]
        if any(audit_id not in by_id for audit_id in ids):
            raise CollectionError("a verified ZOA grant is missing a role lifecycle write")
        try:
            granted = parse_time(by_id[ids[0]]["received_at"])
            revoked = parse_time(by_id[ids[2]]["received_at"])
        except (KeyError, ValueError):
            raise CollectionError("ZOA temporary role writes lack usable timestamps") from None
        binding = by_target[grant["resource"], grant["namespace"], grant["name"]]
        service_account = by_target["serviceaccounts", "zoa-jobs", grant["name"]]
        for pair in (_temporary_pair(binding, grant["actor"], granted, revoked, binding=True),
                     _temporary_pair(service_account, grant["actor"], granted, revoked)):
            ids.extend(row["audit_id"] for row in pair if row["audit_id"] not in ids)
        execution_id = grant["zoa"]["execution_id"]
        execution = executions[execution_id]
        if execution["executionMode"] == "async":
            try:
                resources = _async_job_resources(by_target, pods_by_owner, grant["actor"], execution_id,
                                                 grant["name"], granted, revoked, parse_time(window["end"]))
            except (KeyError, ValueError):
                raise CollectionError("ZOA Job cleanup lacks usable audit metadata") from None
            ids.extend(row["audit_id"] for row in resources if row["audit_id"] not in ids)
        lifecycle = {"kind": "temporary-access", "audit_id": grant["audit_id"]}
        verified.update((audit_id, dict(by_id[audit_id], lifecycle=lifecycle)) for audit_id in ids)
        summaries.append({"execution_id": execution_id, "grant_audit_id": grant["audit_id"],
                          "write_audit_ids": ids})
    return list(verified.values()), summaries
