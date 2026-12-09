"""Read complete CloudWatch Logs Insights QL results from one log group."""
import json
import time

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

MAX_RESULTS = 100_000
PAGE_SIZE = 10_000
MAX_QUERY_LENGTH = 10_000


class LogsInsightsError(CollectionError):
    pass


def _call(aws, region, operation, *args):
    try:
        response = aws.call("logs", operation, *args, "--region", region, "--no-paginate", region=region)
    except (AwsError, json.JSONDecodeError) as error:
        raise LogsInsightsError(f"CloudWatch Logs {operation}: {error}") from None
    if not isinstance(response, dict):
        raise LogsInsightsError(f"CloudWatch Logs {operation} returned an invalid response")
    return response


def _rows(page):
    results = page.get("results")
    if not isinstance(results, list):
        raise LogsInsightsError("Logs Insights did not return result rows")
    for fields in results:
        if not isinstance(fields, list) or not fields:
            raise LogsInsightsError("Logs Insights returned an invalid row")
        row = {}
        for field in fields:
            if not isinstance(field, dict) or not isinstance(field.get("field"), str) or not isinstance(field.get("value"), str):
                raise LogsInsightsError("Logs Insights returned an invalid field")
            name, value = field["field"], field["value"]
            if name == "@ptr":
                continue
            if name in row and row[name] != value:
                raise LogsInsightsError("Logs Insights returned conflicting values for one field")
            row[name] = value
        yield row


def query(aws, *, region, log_group, start, end, expression, aggregate=False, timeout_seconds=120):
    """Read one same-account log group over [start, end), using whole UTC seconds.

    Callers supply a query that selects evidence fields or computes aggregates.
    With aggregate=False, there must be one row for each matched log event. Use
    aggregate=True for stats queries. A complete query can return no rows. The
    calling check must separately prove log delivery and coverage of its window.
    """
    start, end = parse_time(start), parse_time(end)
    if start.microsecond or end.microsecond or start.timestamp() < 0 or start >= end:
        raise ValueError("a Logs Insights window needs ordered, nonnegative whole-second bounds")
    if not log_group or not expression.strip() or timeout_seconds <= 0:
        raise ValueError("a Logs Insights query needs a log group, expression and positive timeout")
    first, last = int(start.timestamp()), int(end.timestamp())
    # StartQuery includes the end timestamp. Filter it before any caller aggregation.
    query_string = f"filter toMillis(@timestamp) < {last * 1000}\n| {expression}"
    if len(query_string) > MAX_QUERY_LENGTH:
        raise LogsInsightsError("Logs Insights query exceeds the maximum query length")
    deadline = time.monotonic() + timeout_seconds
    started = _call(aws, region, "start-query", "--log-group-name", log_group,
                    "--start-time", str(first), "--end-time", str(last), "--query-string", query_string,
                    "--limit", str(MAX_RESULTS))
    query_id = started.get("queryId")
    if not isinstance(query_id, str) or not query_id:
        raise LogsInsightsError("Logs Insights did not return a query ID")
    args = ("--query-id", query_id, "--max-items", str(PAGE_SIZE))
    rows, seen_tokens = [], set()
    token = None
    statistics = None
    while time.monotonic() < deadline:
        next_page = ("--next-token", token) if token is not None else ()
        page = _call(aws, region, "get-query-results", *args, *next_page)
        status = page.get("status")
        if status in ("Scheduled", "Running") and token is None:
            time.sleep(max(0, min(2, deadline - time.monotonic())))
            continue
        if status != "Complete":
            raise LogsInsightsError(f"Logs Insights query returned {status or 'no status'}")
        if statistics is None:
            statistics = page.get("statistics") or {}
            if not isinstance(statistics, dict):
                raise LogsInsightsError("Logs Insights returned invalid query statistics")
        rows.extend(_rows(page))
        if len(rows) >= MAX_RESULTS:
            raise LogsInsightsError("Logs Insights query reached the result cap; narrow the window")
        token = page.get("nextToken")
        if token is None:
            break
        if not isinstance(token, str) or not token or token in seen_tokens:
            raise LogsInsightsError("Logs Insights returned an invalid pagination token")
        seen_tokens.add(token)
    else:
        raise LogsInsightsError("Logs Insights query did not finish before the collection timeout")

    matched, count = statistics.get("recordsMatched"), statistics.get("resultCount")
    if type(matched) not in (int, float) or not matched >= 0:
        raise LogsInsightsError("Logs Insights did not report how many events matched")
    if count is not None and (type(count) not in (int, float) or count != len(rows)):
        raise LogsInsightsError("Logs Insights returned fewer or more rows than its query statistics report")
    if not aggregate and matched != len(rows):
        raise LogsInsightsError("Logs Insights returned fewer or more rows than its query statistics report")
    return {"start": fmt(start), "end": fmt(end), "log_group": log_group, "rows": rows, "statistics": statistics}
