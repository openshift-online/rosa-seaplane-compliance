"""Collect Kubernetes write groups and binding changes for activity review."""

import json
from bisect import bisect_right
from collections import defaultdict
from datetime import timedelta
from itertools import chain, pairwise

from collectors.aws import logs_insights
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

IDENTITY = r'''
| fields coalesce(e.user.extra.arn[0], "") as provider_arn,
         coalesce(e.user.extra.canonicalArn[0], "") as canonical_arn,
         coalesce(e.impersonatedUser.username, "") as impersonated_user,
         coalesce(e.objectRef.namespace, "") as object_namespace,
         coalesce(e.responseObject.metadata.name, e.objectRef.name, "") as object_name
| fields if(provider_arn like /^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:[^ ]+$/,
           if(canonical_arn like /^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)\/.+$/, canonical_arn, provider_arn),
           "") as iam_principal
| fields if(iam_principal != "", concat("iam:", iam_principal),
           if(username != "", concat("kubernetes:", username), "")) as actor_id'''

BINDING_CHANGE = r'''successful = 1 and dry_run = 0 and verb like /^(create|update|patch)$/
    and api_group = "rbac.authorization.k8s.io" and resource like /^(rolebindings|clusterrolebindings)$/
    and subresource = ""'''

_WRITE_TARGET = {"api-group": "api_group", "resource": "resource", "subresource": "subresource",
                 "namespace": "object_namespace", "name": "object_name"}
_WRITE_FIELDS = ("actor_id", "impersonated_user", "verb", "interactive", "node_authenticated", *_WRITE_TARGET.values())
_NON_ANONYMOUS_WRITES = '\n| filter write = 1 and actor != "anonymous"'


def _write_key(row):
    try:
        key = tuple(row[field] for field in _WRITE_FIELDS)
    except KeyError:
        raise CollectionError("write evidence lacks identity or target fields") from None
    if row["interactive"] not in ("0", "1") or row["node_authenticated"] not in ("0", "1"):
        raise CollectionError("write evidence lacks usable identity or operation flags")
    return key


def _write_group(row, start, end, count):
    return {"start": start, "end": end, "count": count, "actor": row["actor_id"],
            "impersonated_user": row["impersonated_user"], "verb": row["verb"],
            "interactive": row["interactive"] == "1", "node_authenticated": row["node_authenticated"] == "1",
            "target": {field: row[column] for field, column in _WRITE_TARGET.items()}}


def _review_scope(entry):
    return {"id": entry["id"], "actor": entry["actor"], "verbs": entry["verbs"],
            "start": entry["starts"], "end": entry["expires"], "target": entry["target"],
            "impersonated_user": entry.get("impersonated-user", ""),
            "node_authenticated": entry.get("node-authenticated", False)}


def _operator_rows(read, expression, window, operators):
    operator_ids = list(operators)
    # Keep the query below the length limit with UUIDs and the audit expression.
    for offset in range(0, len(operator_ids), 100):
        audit_ids = operator_ids[offset:offset + 100]
        query = (expression + f"\n| filter e.auditID in {json.dumps(audit_ids)}"
                 + "\n| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms"
                 + "\n| display audit_id, timestamp_ms, " + ", ".join(_WRITE_FIELDS))
        seen = set()
        for row in read(query, window["start"], window["end"])["rows"]:
            audit_id = row.get("audit_id")
            if audit_id not in audit_ids or audit_id in seen:
                raise CollectionError("operator write evidence contains an unexpected or repeated audit ID")
            seen.add(audit_id)
            yield row


def _exact_writes(read, expression, window, operators, verified):
    exact = {}
    for row in chain(verified, _operator_rows(read, expression, window, operators)):
        audit_id = row.get("audit_id")
        if not audit_id:
            raise CollectionError("individual write is missing an audit ID")
        prior = exact.setdefault(audit_id, row)
        if prior is not row and (
                _write_key(prior) != _write_key(row) or prior.get("timestamp_ms") != row.get("timestamp_ms")):
            raise CollectionError("write queries disagree about an audit ID")
    return exact.values()


def _write_counts(read, query, start, end):
    result = read(query, start, end, aggregate=True)
    counts = {}
    for row in result["rows"]:
        key = _write_key(row)
        try:
            count = int(row["count"])
        except (KeyError, ValueError):
            raise CollectionError("grouped write evidence lacks a usable count") from None
        if count <= 0 or key in counts:
            raise CollectionError("grouped write evidence contains an invalid or repeated group")
        counts[key] = count
    if sum(counts.values()) != result["statistics"]["recordsMatched"]:
        raise CollectionError("grouped write counts disagree with the query result")
    return counts


def collect_writes(aws, region, group, window, expression, total, entries, *, verified=()):
    """Keep write counts disjoint and send the observations and reviewed scopes to policy."""
    controllers = defaultdict(lambda: defaultdict(list))
    operators = defaultdict(list)
    start, end = window["start"], window["end"]
    boundaries = {start, end}
    for entry in entries:
        if entry["kind"] == "controller-write":
            controllers[entry["actor"]][entry["target"]["resource"]].append(_review_scope(entry))
            boundaries.update(entry[key] for key in ("starts", "expires") if start < entry[key] < end)
        elif entry["kind"] == "operator-write":
            operators[entry["audit-id"]].append(_review_scope(entry))
    review = {"controller_scopes": controllers, "operator_scopes": operators, "groups": []}
    if total == 0 and not verified:
        return review

    def read(query, start, end, *, aggregate=False):
        return logs_insights.query(aws, region=region, log_group=group, start=start, end=end,
                                   expression=query, aggregate=aggregate, timeout_seconds=240)

    # Keep the actual object name, including for groups without a reviewed scope.
    # No group spans the start or end of a controller scope.
    expression += _NON_ANONYMOUS_WRITES
    query = expression + "\n| stats count(*) as count by " + ", ".join(_WRITE_FIELDS)
    bounds = sorted(boundaries)
    counts = [_write_counts(read, query, first, last) for first, last in pairwise(bounds)]
    if sum(sum(part.values()) for part in counts) != total:
        raise CollectionError("grouped write counts disagree with the non-anonymous write total")

    # Pull each exact event out of its aggregate so policy can evaluate it independently.
    groups = review["groups"]
    for row in _exact_writes(read, expression, window, operators, verified):
        try:
            timestamp = parse_time(int(row["timestamp_ms"]) // 1000)
            at = fmt(timestamp)
        except (KeyError, ValueError, OverflowError, OSError):
            raise CollectionError("individual write evidence lacks a usable timestamp") from None
        if not start <= at < end:
            raise CollectionError("individual write occurred outside the audit window")
        part = counts[bisect_right(bounds, at) - 1]
        key = _write_key(row)
        if part.get(key, 0) <= 0:
            raise CollectionError("individual write could not be reconciled with its group")
        part[key] -= 1
        event = _write_group(row, at, fmt(timestamp + timedelta(seconds=1)), 1)
        event["audit_id"] = row["audit_id"]
        if "lifecycle" in row:
            event["lifecycle"] = row["lifecycle"]
        groups.append(event)
    for (first, last), part in zip(pairwise(bounds), counts, strict=True):
        groups.extend(_write_group(dict(zip(_WRITE_FIELDS, key, strict=True)), first, last, count)
                      for key, count in part.items() if count)
    return review


def binding_changes(aws, region, group, window, events, count, entries, *, selection=None):
    if count == 0:
        return []
    query = events + IDENTITY + "\n| filter " + BINDING_CHANGE
    if selection:
        query += "\n| filter " + selection
    query += r'''
| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms,
         e.requestReceivedTimestamp as received_at,
         e.responseObject.roleRef.apiGroup as role_group, e.responseObject.roleRef.kind as role_kind,
         e.responseObject.roleRef.name as role_name, jsonStringify(e.responseObject.subjects) as subjects
| display audit_id, timestamp_ms, received_at, actor_id, impersonated_user, verb, resource, object_namespace, object_name,
          role_group, role_kind, role_name, subjects'''
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=query, timeout_seconds=240)["rows"]
    if count is not None and len(rows) != count:
        raise CollectionError("binding details disagree with the binding count")
    changes = []
    seen = set()
    approvals = [entry for entry in entries if entry["kind"] == "binding"]
    for row in rows:
        change = binding_change(row)
        if change["audit_id"] in seen:
            raise CollectionError("binding details contain a duplicate audit ID")
        seen.add(change["audit_id"])
        change["approved_by"] = next((entry["id"] for entry in approvals if binding_matches(entry, change)), None)
        changes.append(change)
    return changes


def _subjects(subjects):
    """Keep Kubernetes Subject fields and compare lists independently of order."""
    if not isinstance(subjects, list):
        raise ValueError("invalid subjects")
    selected = []
    for subject in subjects:
        if (not isinstance(subject, dict) or set(subject) - {"kind", "name", "apiGroup", "namespace"}
                or not all(isinstance(value, str) for value in subject.values())
                or subject.get("kind") not in {"User", "Group", "ServiceAccount"} or not subject.get("name")):
            raise ValueError("invalid subject")
        selected.append({**subject, "apiGroup": subject.get("apiGroup", ""), "namespace": subject.get("namespace", "")})
    return sorted(selected, key=lambda subject: (subject["kind"], subject["name"], subject["apiGroup"], subject["namespace"]))


def binding_change(row):
    try:
        timestamp = int(row["timestamp_ms"])
        audit_id = row["audit_id"]
        if not audit_id:
            raise ValueError("empty audit ID")
        time = fmt(parse_time(timestamp // 1000))
    except (KeyError, ValueError, OverflowError, OSError):
        raise CollectionError("binding detail lacks a usable audit ID or timestamp") from None
    try:
        subjects = _subjects(json.loads(row["subjects"]))
    except (KeyError, ValueError):
        subjects = None
    role_ref = {"apiGroup": row.get("role_group", ""), "kind": row.get("role_kind", ""),
                "name": row.get("role_name", "")}
    return {"audit_id": audit_id, "time": time, "received_at": row.get("received_at") or None, "actor": row.get("actor_id", ""),
            "impersonated_user": row.get("impersonated_user", ""), "verb": row.get("verb", ""),
            "resource": row.get("resource", ""), "namespace": row.get("object_namespace", ""),
            "name": row.get("object_name", ""), "role_ref": role_ref if all(role_ref.values()) else None,
            "subjects": subjects}


def binding_matches(entry, change):
    target = entry["target"]
    return (entry["starts"] <= change["time"] < entry["expires"]
            and entry.get("audit-id", change["audit_id"]) == change["audit_id"]
            and entry["actor"] == change["actor"]
            and entry.get("impersonated-user", "") == change["impersonated_user"]
            and change["verb"] in entry["verbs"]
            and all(target[key] == change[key] for key in ("resource", "namespace", "name"))
            and entry["role-ref"] == change["role_ref"]
            and _subjects(entry["subjects"]) == change["subjects"])
