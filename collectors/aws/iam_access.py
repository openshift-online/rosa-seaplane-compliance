"""Read IAM identities and their service-level activity reports."""

import json
import re
import time
from datetime import timedelta

from collectors.aws.iam_policy import READ_ERRORS, records
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

TRACKING_LAG = timedelta(hours=4)
REVIEW_WINDOW = timedelta(days=90)
SERVICE_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
PRINCIPAL_ID = re.compile(r"(?:AROA|AIDA)[A-Z0-9]+")


def principals(aws):
    """Keep independent role and user observations if either listing is unreadable."""
    inventory, problems = [], []
    for kind in ("Role", "User"):
        try:
            data = aws.call("iam", f"list-{kind.lower()}s")
            if not isinstance(data, dict) or any(data.get(field) for field in ("IsTruncated", "Marker", "NextToken")):
                raise CollectionError("identity listing was truncated")
            rows = records(data, kind + "s")
        except READ_ERRORS:
            problems.append(f"{kind.lower()} inventory could not be read completely")
            continue
        seen = set()
        for row in rows:
            if kind == "Role" and str(row.get("Path", "")).startswith("/aws-service-role/"):
                continue
            try:
                principal_id, name, arn = row[kind + "Id"], row[kind + "Name"], row["Arn"]
                arn_prefix = r"arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:" + kind.lower() + "/"
                if (not PRINCIPAL_ID.fullmatch(principal_id) or principal_id in seen
                        or not name or not re.fullmatch(arn_prefix + r"[^\s]+", arn)
                        or arn.rsplit("/", 1)[-1] != name):
                    raise CollectionError("invalid or duplicate identity")
                created = parse_time(row["CreateDate"])
                seen.add(principal_id)
            except (*READ_ERRORS, KeyError):
                problems.append(f"a {kind.lower()} record had incomplete identity or age")
                continue
            inventory.append({"id": principal_id, "name": name, "kind": kind.lower(),
                              "arn": arn, "created_at": fmt(created)})
    return inventory, sorted(set(problems))


def report(aws, arn, *, timeout=60, clock=time.monotonic, sleep=time.sleep):
    """Poll a new report and traverse all service pages under the same caller session."""
    description = aws.call("iam", "generate-service-last-accessed-details", "--arn", arn,
                           "--granularity", "SERVICE_LEVEL")
    job = description.get("JobId") if isinstance(description, dict) else None
    if not isinstance(job, str) or not job:
        raise CollectionError("activity report job could not be started")
    deadline = clock() + timeout
    args = ("iam", "get-service-last-accessed-details", "--job-id", job, "--no-paginate")
    marker = None
    visited = set()
    completed = None
    services = {}
    while True:
        if clock() >= deadline:
            raise CollectionError("activity report did not complete before the collection deadline")
        page = aws.call(*args, *(("--marker", marker) if marker else ()))
        status = page.get("JobStatus") if isinstance(page, dict) else None
        if status == "IN_PROGRESS" and marker is None:
            sleep(1)
            continue
        if status != "COMPLETED" or page.get("JobType") != "SERVICE_LEVEL":
            raise CollectionError("service-level activity report was unsuccessful or had an unexpected report type")
        timestamp = parse_time(page.get("JobCompletionDate"))
        started = parse_time(page.get("JobCreationDate"))
        if timestamp < started or (completed is not None and timestamp != completed):
            raise CollectionError("activity report had inconsistent job timestamps")
        completed = timestamp
        for service in records(page, "ServicesLastAccessed"):
            namespace = service.get("ServiceNamespace")
            if not isinstance(namespace, str) or not SERVICE_NAME.fullmatch(namespace) or namespace in services:
                raise CollectionError("activity report had a missing or duplicate service")
            last_authenticated = service.get("LastAuthenticated")
            if last_authenticated is None and service.get("TotalAuthenticatedEntities", 0):
                raise CollectionError("activity report indicated access without its last-access timestamp")
            last = parse_time(last_authenticated) if last_authenticated is not None else None
            if last is not None and last > completed:
                raise CollectionError("service activity was newer than its report")
            services[namespace] = fmt(last) if last else None
        if page.get("IsTruncated") is False and not page.get("Marker"):
            return {"completed_at": fmt(completed),
                    "services": [{"name": name, "last_access": services[name]} for name in sorted(services)]}
        marker = page.get("Marker")
        if (page.get("IsTruncated") is not True or not isinstance(marker, str)
                or not marker or marker in visited):
            raise CollectionError("activity report had incomplete pagination")
        visited.add(marker)


def analyzer_findings(aws, arn, account):
    """Read active unused-access summaries for the audited account as corroboration."""
    _, _, _, region, _, resource = arn.split(":", 5)
    name = resource.removeprefix("analyzer/")
    info = aws.call("accessanalyzer", "get-analyzer", "--analyzer-name", name,
                    "--region", region, region=region).get("analyzer", {})
    if (info.get("arn") != arn or info.get("status") != "ACTIVE"
            or info.get("type") not in {"ACCOUNT_UNUSED_ACCESS", "ORGANIZATION_UNUSED_ACCESS"}):
        raise CollectionError("declared unused-access analyzer was not active")
    selector = json.dumps({"status": {"eq": ["ACTIVE"]}, "resourceOwnerAccount": {"eq": [account]}})
    response = aws.call("accessanalyzer", "list-findings-v2", "--analyzer-arn", arn,
                        "--region", region, "--filter", selector, region=region)
    if response.get("nextToken") or response.get("NextToken"):
        raise CollectionError("unused-access finding inventory was truncated")
    findings = []
    seen = set()
    for finding in records(response, "findings"):
        key, kind = finding.get("id"), finding.get("findingType")
        if (not isinstance(key, str) or not key or key in seen or finding.get("status") != "ACTIVE"
                or finding.get("resourceOwnerAccount") != account or not isinstance(kind, str)
                or not kind.startswith("Unused")):
            raise CollectionError("unused-access finding did not match the declared scope")
        seen.add(key)
        findings.append({"id": key, "kind": kind})
    return findings
