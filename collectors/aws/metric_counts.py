"""Read a daily UTC count without treating missing datapoints as zero."""

from collectors.runtime import CollectionError
from lib.day_window import parse_time


def read_gateway_counts(aws, region, window, api, period):
    response = aws.call("cloudwatch", "get-metric-statistics", "--region", region,
                        "--namespace", "AWS/ApiGateway", "--metric-name", "Count",
                        "--dimensions", f"Name=ApiName,Value={api}", "Name=Stage,Value=prod",
                        "--start-time", window["start"], "--end-time", window["end"], "--period", str(period),
                        "--statistics", "SampleCount", region=region)
    points = response.get("Datapoints")
    if not isinstance(points, list):
        raise CollectionError("API Gateway Count returned invalid interval datapoints")
    start, end = (parse_time(window[key]) for key in ("start", "end"))
    counts = {}
    for point in points:
        try:
            time = parse_time(point["Timestamp"])
            count = point["SampleCount"]
            if (not start <= time < end or (time - start).total_seconds() % period or time in counts
                    or type(count) not in (int, float) or not count >= 0 or not float(count).is_integer()):
                raise ValueError
        except (KeyError, TypeError, ValueError, OverflowError):
            raise CollectionError("API Gateway Count returned an invalid UTC interval datapoint") from None
        counts[time] = int(count)
    return counts


def read_daily_count(aws, region, window, namespace, metric, statistic, dimensions):
    result = aws.call("cloudwatch", "get-metric-statistics", "--region", region,
                      "--namespace", namespace, "--metric-name", metric, "--dimensions", *dimensions,
                      "--start-time", window["start"], "--end-time", window["end"], "--period", "86400",
                      "--statistics", statistic, region=region)
    points = result.get("Datapoints")
    if points == []:
        return None
    if not isinstance(points, list) or len(points) != 1 or not isinstance(points[0], dict):
        raise CollectionError(f"{metric} returned an invalid UTC daily datapoint")
    try:
        if parse_time(points[0].get("Timestamp")) != parse_time(window["start"]):
            raise ValueError
        value = points[0].get(statistic)
        if type(value) not in (int, float) or not value >= 0 or not float(value).is_integer():
            raise ValueError
    except (ValueError, OverflowError):
        raise CollectionError(f"{metric} returned an invalid UTC daily datapoint") from None
    return int(value)


def read_gateway_count(aws, region, window, api, metric="Count"):
    statistic = "SampleCount" if metric == "Count" else "Sum"
    return read_daily_count(aws, region, window, "AWS/ApiGateway", metric, statistic,
                            (f"Name=ApiName,Value={api}", "Name=Stage,Value=prod"))
