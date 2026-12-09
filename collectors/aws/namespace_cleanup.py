"""Verify cleanup writes against the Kubernetes namespace teardown that authorized them."""

from collections import defaultdict

from collectors.aws import cluster_activity, logs_insights
from collectors.runtime import CollectionError
from lib.day_window import parse_time

POLICY_DELETE = r'''successful = 1 and dry_run = 0 and api_group = "networking.k8s.io"
    and resource = "networkpolicies" and verb like /^(delete|deletecollection)$/'''
NAMESPACE_CONTROLLER = "kubernetes:system:serviceaccount:kube-system:namespace-controller"
GARBAGE_COLLECTOR = "kubernetes:system:serviceaccount:kube-system:generic-garbage-collector"

LIFECYCLE = r'''successful = 1 and dry_run = 0 and api_group = "" and resource = "namespaces"
    and (verb = "create" or verb = "delete" or subresource = "finalize")'''
DIRECT_CLEANUP = r'''write = 1 and impersonated_user = ""
    and ((actor_id = "NAMESPACE_CONTROLLER" and
        ((verb = "deletecollection" and subresource = "" and object_namespace != "")
            or (api_group = "" and resource = "namespaces" and verb = "update"
                and subresource like /^(status|finalize)$/)))
        or (actor_id = "GARBAGE_COLLECTOR" and verb = "delete" and subresource = "" and object_namespace != ""))'''.replace(
            "NAMESPACE_CONTROLLER", NAMESPACE_CONTROLLER).replace("GARBAGE_COLLECTOR", GARBAGE_COLLECTOR)

DETAILS = r'''
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at, e.stageTimestamp as completed_at,
         e.responseObject.metadata.uid as uid, e.responseObject.metadata.deletionTimestamp as deletion_at,
         e.responseObject.status.phase as phase,
         if(ispresent(e.responseObject.spec), if(ispresent(e.responseObject.spec.finalizers[0]), 1, 0), -1) as has_finalizers
| display audit_id, received_at, completed_at, uid, deletion_at, phase, has_finalizers,
          actor_id, impersonated_user, resource, subresource, verb, object_name, object_namespace
'''.rstrip()


def _read(aws, region, group, window, expression):
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=expression,
                               timeout_seconds=240)["rows"]
    ids = {row.get("audit_id") for row in rows}
    if None in ids or "" in ids or len(ids) != len(rows):
        raise CollectionError("namespace cleanup contains missing or duplicate audit IDs")
    return rows


def collect(aws, region, group, window, events, count):
    expression = events + cluster_activity.IDENTITY + f"\n| filter ({POLICY_DELETE}) or ({LIFECYCLE})" + DETAILS
    rows = _read(aws, region, group, window, expression)
    if sum(row.get("resource") == "networkpolicies" for row in rows) != count:
        raise CollectionError("namespace cleanup details disagree with the policy deletion count")
    return matched_deletions(rows)


def collect_writes(aws, region, group, window, events, count):
    expression = (events + f"\n| fields if({DIRECT_CLEANUP}, 1, 0) as cleanup, toMillis(@timestamp) as timestamp_ms"
                  + f"\n| filter cleanup = 1 or ({LIFECYCLE})" + DETAILS
                  + ", cleanup, timestamp_ms, api_group, interactive, node_authenticated")
    rows = _read(aws, region, group, window, expression)
    candidates = {row["audit_id"]: row for row in rows if row.get("cleanup") == "1"}
    if len(candidates) != count:
        raise CollectionError("namespace cleanup details disagree with the write count")
    matches = matched_deletions(rows, include_lifecycle=True)
    summaries = defaultdict(int)
    verified = []
    for match in matches:
        row = candidates.get(match["audit_id"])
        if row is not None:
            verified.append(dict(row, lifecycle={"kind": "namespace-teardown",
                                                 "audit_id": match["namespace_delete_id"]}))
            summaries[match["namespace"], match["namespace_delete_id"], match["namespace_finalize_id"]] += 1
    return verified, [dict(namespace=namespace, namespace_delete_id=deleted, namespace_finalize_id=finalized, writes=count)
                      for (namespace, deleted, finalized), count in sorted(summaries.items())]


def matched_deletions(rows, *, include_lifecycle=False):
    by_namespace = defaultdict(list)
    for row in rows:
        namespace = row.get("object_namespace") if row["resource"] != "namespaces" else row.get("object_name")
        if not namespace:
            raise CollectionError("namespace cleanup evidence could not identify the namespace")
        try:
            start, end = (parse_time(row[key]) for key in ("received_at", "completed_at"))
        except (KeyError, ValueError):
            raise CollectionError("namespace cleanup evidence has an invalid timestamp") from None
        if end < start:
            raise CollectionError("namespace cleanup evidence has reversed request timestamps")
        by_namespace[namespace].append((start, end, row))

    matches = []
    for namespace, timeline in by_namespace.items():
        deletion = None
        cleanup = []
        for start, end, row in sorted(timeline, key=lambda event: event[0]):
            trustworthy_controller = row.get("actor_id") == NAMESPACE_CONTROLLER and not row.get("impersonated_user")
            fingerprint = (row.get("uid"), row.get("deletion_at"))
            if row["resource"] != "namespaces":
                namespace_cleanup = trustworthy_controller and row["verb"] == "deletecollection"
                garbage_cleanup = (include_lifecycle and row.get("actor_id") == GARBAGE_COLLECTOR
                                   and not row.get("impersonated_user") and row["verb"] == "delete"
                                   and row.get("subresource") == "")
                if namespace_cleanup or garbage_cleanup:
                    cleanup.append((start, end, row["audit_id"]))
                continue
            if include_lifecycle and row.get("subresource") == "status":
                if trustworthy_controller and deletion and row.get("phase") == "Terminating" and fingerprint == deletion[1]:
                    cleanup.append((start, end, row["audit_id"]))
                continue
            if row["verb"] == "delete":
                deletion = (end, fingerprint, row["audit_id"]) if all(fingerprint) and row.get("phase") == "Terminating" else None
                cleanup = []
                continue
            if (deletion is not None and row["verb"] == "update" and row.get("subresource") == "finalize" and trustworthy_controller
                    and row.get("has_finalizers") == "0" and row.get("phase") == "Terminating"
                    and fingerprint == deletion[1]):
                approved = [audit_id for first, last, audit_id in cleanup if deletion[0] <= first <= last <= start]
                if include_lifecycle and deletion[0] <= start:
                    approved.append(row["audit_id"])
                matches.extend({"namespace": namespace, "audit_id": audit_id, "namespace_delete_id": deletion[2],
                                "namespace_finalize_id": row["audit_id"]} for audit_id in approved)
            # A create or finalize ends the previous lifecycle, even if it cannot prove cleanup.
            deletion = None
            cleanup = []
    return matches
