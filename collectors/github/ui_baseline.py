"""Select reviewed authentication records at the private register revision."""

from collectors.github.registers import RegisterError, RegisterReader


def load(gh, config, account):
    source = config.get("records")
    if not source:
        return None
    try:
        record = RegisterReader(gh, source).read("identity-providers", environment=config["name"])
    except RegisterError:
        return None
    return {**record, "entries": [item for item in record["entries"] if item["account"] == account],
            "scope": [item for item in record["scope"] if item["account"] == account]}


def select(record, key_fields, kind):
    """Return uniquely identified policy entries. Duplicates are unresolved."""
    entries = {}
    for entry in (record or {}).get("entries", []):
        if entry["kind"] != kind:
            continue
        key = tuple(entry[field] for field in key_fields)
        entries[key] = None if key in entries else entry
    return entries
