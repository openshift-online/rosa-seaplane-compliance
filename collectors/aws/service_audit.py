"""Verify reviewed HyperShift routers against the admitted Kubernetes Service."""

import json

from collectors.aws import cluster_activity, logs_insights
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

EXTERNAL_WRITE = r'''successful = 1 and dry_run = 0 and verb like /^(create|update|patch)$/
    and api_group = "" and resource = "services" and subresource = ""
    and (coalesce(e.responseObject.spec.type, "") like /^(LoadBalancer|NodePort)$/
         or ispresent(e.responseObject.spec.externalIPs[0]))'''

DETAILS = r'''
| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms,
         e.responseObject.spec.type as service_type, jsonStringify(e.responseObject.spec.ports) as ports,
         coalesce(e.responseObject.metadata.annotations.`service.beta.kubernetes.io/aws-load-balancer-scheme`, "") as scheme,
         coalesce(e.responseObject.metadata.annotations.`service.beta.kubernetes.io/aws-load-balancer-internal`, "") as internal,
         jsonStringify(e.responseObject.metadata.ownerReferences) as owners,
         if(ispresent(e.responseObject.spec.externalIPs[0]), 1, 0) as external_ips
| display audit_id, timestamp_ms, actor_id, impersonated_user, verb, object_name, object_namespace,
          service_type, ports, scheme, internal, owners, external_ips
'''


def _context(row):
    try:
        seen_at = fmt(parse_time(int(row["timestamp_ms"]) // 1000))
    except (KeyError, ValueError, OverflowError, OSError):
        raise CollectionError("external Service evidence lacks a usable timestamp") from None
    try:
        ports = json.loads(row.get("ports") or "null")
        owners = json.loads(row.get("owners") or "null")
    except ValueError:
        ports, owners = None, None
    valid_ports = isinstance(ports, list) and all(isinstance(port, dict) for port in ports)
    owner = owners[0] if isinstance(owners, list) and len(owners) == 1 and isinstance(owners[0], dict) else {}
    return {
        "audit_id": row["audit_id"], "time": seen_at, "actor": row.get("actor_id", ""),
        "impersonated_user": row.get("impersonated_user", ""), "verb": row.get("verb", ""),
        "namespace": row.get("object_namespace", ""), "name": row.get("object_name", ""),
        "type": row.get("service_type", ""), "scheme": row.get("scheme", ""), "internal": row.get("internal", ""),
        "external_ips": row.get("external_ips") != "0",
        "ports": [{key: value for key, value in port.items() if key in {"name", "port", "protocol", "targetPort"}}
                  for port in ports] if valid_ports else None,
        "owner": {key: value for key, value in owner.items() if key in {"apiVersion", "kind", "name", "uid", "controller"}},
    }


def _matches(change, scope):
    target, expected = scope["target"], scope["router-service"]
    observed_scheme = {"router": ("internet-facing", ""), "private-router": ("", "true")}
    scheme = expected["scheme"]
    return (scope["starts"] <= change["time"] < scope["expires"]
            and change["actor"] == scope["actor"] and not change["impersonated_user"]
            and change["verb"] in scope["verbs"]
            and all(change[key] == target[key] for key in ("namespace", "name"))
            and change["type"] == "LoadBalancer" and not change["external_ips"]
            and change["ports"] == [{"name": "https", "port": 443, "protocol": "TCP", "targetPort": "https"}]
            and observed_scheme.get(change["name"]) == (change["scheme"], change["internal"])
            and scheme == ("internal" if change["name"] == "private-router" else "internet-facing")
            and change["owner"] == {"apiVersion": "hypershift.openshift.io/v1beta1", "kind": "HostedControlPlane",
                                    "name": expected["owner-name"], "uid": expected["owner-uid"], "controller": True})


def collect(aws, region, group, window, events, count, entries):
    query = events + cluster_activity.IDENTITY + "\n| filter " + EXTERNAL_WRITE + DETAILS
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=query, timeout_seconds=240)["rows"]
    ids = {row.get("audit_id") for row in rows}
    if len(rows) != count or len(ids) != count or None in ids or "" in ids:
        raise CollectionError("external Service details disagree with the write count or audit IDs")
    scopes = [entry for entry in entries if entry["kind"] == "router-service"]
    changes = [_context(row) for row in rows]
    for change in changes:
        change["approved_by"] = next((scope["id"] for scope in scopes if _matches(change, scope)), None)
    return changes
