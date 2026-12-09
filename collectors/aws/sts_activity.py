"""Read successful role sessions from complete regional CloudTrail lookups."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from collectors.aws import boundary, cloudtrail
from collectors.aws.iam_policy import READ_ERRORS, records
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

GLOBAL_REGION = "us-east-1"
SESSION_EVENTS = ("AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity")
MAX_SESSION = timedelta(hours=12)
MAX_PAGES = 1000
ROLE_ID = re.compile(r"AROA[A-Z0-9]+")


def enabled_regions(aws, configured):
    """Include the STS global endpoint even when workload regions differ."""
    fallback = sorted(set(configured) | {GLOBAL_REGION})
    try:
        rows = boundary.region_status(aws, configured[0] if configured else GLOBAL_REGION)
        regions = {row["name"] for row in rows if row["opt_in"] != "not-opted-in"}
        if not regions or not set(fallback) <= regions:
            raise CollectionError("region availability did not cover configured and global endpoints")
    except READ_ERRORS:
        return fallback, ["enabled regional identity endpoints could not be inventoried"]
    return sorted(regions), []


def pages(aws, region, event_name, start, end):
    token = None
    tokens = set()
    for _ in range(MAX_PAGES):
        args = cloudtrail.lookup_args("EventName", event_name, region, start, end, token)
        page = aws.call(*args, "--no-paginate", region=region)
        rows = records(page, "Events")
        yield from rows
        token = page.get("NextToken")
        if token is None:
            return
        if not isinstance(token, str) or not token or token in tokens:
            raise CollectionError("role session lookup did not advance")
        tokens.add(token)
    raise CollectionError("role session lookup exceeded its page limit")


def actor_id(identity):
    """Use immutable caller IDs. Caller-chosen session names never authorize a path."""
    if not isinstance(identity, dict):
        return None
    principal = identity.get("principalId")
    kind = identity.get("type")
    if kind in {"AssumedRole", "AWSAccount"} and isinstance(principal, str):
        role = principal.split(":", 1)[0]
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        if ROLE_ID.fullmatch(role) and issuer.get("principalId", role) == role:
            return f"role:{role}"
    if kind == "IAMUser" and isinstance(principal, str) and re.fullmatch(r"AIDA[A-Z0-9]+", principal):
        return f"user:{principal}"
    if (kind in {"SAMLUser", "WebIdentityUser", "FederatedUser"} and isinstance(principal, str)
            and re.fullmatch(r"[^\s]+", principal)):
        return f"federated:{principal}"
    if kind == "AWSService":
        service = identity.get("invokedBy")
        if isinstance(service, str) and re.fullmatch(r"[a-z0-9.-]+", service):
            return f"service:{service}"
    account = identity.get("accountId")
    if kind == "Root" and isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account):
        return f"root:{account}"
    return None


def _expiration(value):
    try:
        return parse_time(value)
    except ValueError:
        # CloudTrail also stores STS response dates in this UTC display format.
        return datetime.strptime(value, "%b %d, %Y, %I:%M:%S %p").replace(tzinfo=timezone.utc)


def session_timing(event, response, when):
    credentials = response.get("credentials") or {}
    if credentials.get("expiration") is not None:
        expiry = _expiration(credentials["expiration"])
        length = int((expiry - when).total_seconds())
        if length <= 0:
            raise CollectionError("session expiration did not follow issuance")
        return length, fmt(expiry), "expiration"
    parameters = event["requestParameters"]
    duration = parameters.get("durationSeconds")
    if event["eventName"] == "AssumeRole" and duration is None:
        # STS specifies the exact one-hour default for a successful direct assumption.
        duration, source = 3600, "default"
    else:
        source = "request"
    if type(duration) is int and 900 <= duration <= int(MAX_SESSION.total_seconds()):
        # A federation assertion may shorten the issued session. The requested duration
        # provides a corroboration horizon only, rather than an observed long session.
        if event["eventName"] != "AssumeRole":
            source = "upper-bound"
        return duration, fmt(when + timedelta(seconds=duration)), source
    return None, None, None


def _read_event(row, event_name, start, end):
    recorded_at = parse_time(row["EventTime"])
    if not start <= recorded_at < end:
        return None
    if row["EventName"] != event_name or row["EventSource"] != "sts.amazonaws.com":
        raise CollectionError("lookup contained an unexpected session event")
    event = json.loads(row["CloudTrailEvent"])
    if (event["eventName"] != event_name or event["eventSource"] != row["EventSource"]
            or event["eventID"] != row["EventId"] or parse_time(event["eventTime"]) != recorded_at):
        raise CollectionError("session event identifiers did not match the lookup")
    return event, recorded_at


def _normalize(event, when, roles, region):
    if event.get("errorCode") or event.get("errorMessage"):
        return None
    destination = event.get("requestParameters") or {}
    arn = destination.get("roleArn")
    if not isinstance(arn, str) or not arn:
        raise CollectionError("successful role session had no target identity")
    if arn not in roles:
        return None
    role_id = roles[arn]
    response = event.get("responseElements") or {}
    issued = (response.get("assumedRoleUser") or {}).get("assumedRoleId")
    problems = []
    if not isinstance(issued, str) or issued.split(":", 1)[0] != role_id:
        problems.append("issued session identity did not match the current role")
    identity = event.get("userIdentity") or {}
    actor = actor_id(identity)
    try:
        duration, expires_at, timing = session_timing(event, response, when)
    except READ_ERRORS:
        duration, expires_at, timing = None, None, None
    if duration is None or timing == "upper-bound" and duration > 3600:
        problems.append("issued session duration could not be verified")
    return {
        "id": event["eventID"], "role_id": role_id, "actor_id": actor, "region": region,
        "issued_at": fmt(when), "expires_at": expires_at, "duration_seconds": duration,
        "duration_evidence": timing, "role_verified": not any(
            problem.startswith("issued session identity") for problem in problems),
        "problems": problems,
        "_shared_id": event.get("sharedEventID"), "_caller_account": identity.get("accountId"),
        "_event_name": event["eventName"],
    }


def _source_actor(session, cross_account):
    """Recover a cross-account identity from the caller's copy of the exact event."""
    aws = cross_account.get(session["_caller_account"])
    shared = session["_shared_id"]
    if aws is None or not isinstance(shared, str) or not shared:
        return None
    when = parse_time(session["issued_at"])
    region, name = session["region"], session["_event_name"]
    start, end = when - timedelta(seconds=1), when + timedelta(seconds=2)
    matches = set()
    try:
        for row in pages(aws, region, name, start, end):
            parsed = _read_event(row, name, start, end)
            if parsed is None:
                continue
            event, timestamp = parsed
            if event.get("sharedEventID") == shared and timestamp == when and not event.get("errorCode"):
                identity = actor_id(event.get("userIdentity"))
                if identity is not None:
                    matches.add(identity)
    except (*READ_ERRORS, KeyError, AttributeError):
        return None
    return next(iter(matches)) if len(matches) == 1 else None


def collect(aws, regions, roles, start, end, cross_account):
    """Read each session action in every enabled region, keeping proven partial observations."""
    def scan(region):
        result = {"region": region, "problems": []}
        sessions = []
        for name in SESSION_EVENTS:
            malformed = 0
            try:
                for row in pages(aws, region, name, start, end):
                    try:
                        event = _read_event(row, name, start, end)
                        if event is not None:
                            session = _normalize(*event, roles, region)
                            if session is not None:
                                sessions.append(session)
                    except (*READ_ERRORS, KeyError, AttributeError):
                        malformed += 1
            except (*READ_ERRORS, AttributeError):
                result["problems"].append(f"{name} events could not be read completely")
            if malformed:
                result["problems"].append(f"{malformed} {name} events could not be attributed to a scoped role")
        return result, sessions

    scans, sessions = [], {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for scan_result, found in pool.map(scan, regions):
            scans.append(scan_result)
            for session in found:
                previous = sessions.setdefault(session["id"], session)
                if previous != session:
                    scan_result["problems"].append("an event ID had conflicting session observations")
    for session in sessions.values():
        if session["actor_id"] is None:
            session["actor_id"] = _source_actor(session, cross_account)
        if session["actor_id"] is None:
            session["problems"].append("stable session caller identity could not be verified")
        for field in ("_shared_id", "_caller_account", "_event_name"):
            del session[field]
    return scans, sorted(sessions.values(), key=lambda row: (row["issued_at"], row["id"]))
