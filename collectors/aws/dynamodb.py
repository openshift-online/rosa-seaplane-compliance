"""Read DynamoDB inventory and table metadata in one region."""

from collectors.runtime import CollectionError


def list_tables(aws, region):
    response = aws.call("dynamodb", "list-tables", "--region", region, region=region)
    names = response.get("TableNames")
    if (not isinstance(names, list) or not all(isinstance(name, str) and name for name in names)
            or len(set(names)) != len(names) or response.get("LastEvaluatedTableName")
            or response.get("NextToken")):
        raise CollectionError("invalid or partial DynamoDB table inventory")
    return names


def describe_table(aws, region, name):
    response = aws.call("dynamodb", "describe-table", "--region", region, "--table-name", name, region=region)
    table = response.get("Table")
    if not isinstance(table, dict) or table.get("TableName") != name:
        raise CollectionError("DynamoDB table response does not match the requested name")
    return table
