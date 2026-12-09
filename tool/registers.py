"""Validate local proposals or verify the pinned baseline and scope."""

import argparse
import json
from pathlib import Path

from collectors.github.commits import Gh
from collectors.github.registers import REGISTERS, RegisterError, RegisterReader, validate
from tool import environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    local = commands.add_parser("validate", help="validate a local YAML proposal")
    local.add_argument("file", type=Path)
    remote = commands.add_parser("verify", help="verify the baseline schema and scope on its configured branch")
    remote.add_argument("register", choices=REGISTERS)
    remote.add_argument("--env")
    args = parser.parse_args()
    try:
        if args.command == "validate":
            register = validate(args.file.stem, args.file.read_text())
            scopes = register["scopes"]
            result = {"status": "valid", "entries": sum(len(scope["entries"]) for scope in scopes),
                      "scopes": len(scopes)}
        else:
            config = environment.load(args.env)
            register = RegisterReader(Gh(), config["records"]).read(args.register, environment=config["name"])
            result = {"status": "verified", "entries": len(register["entries"]), "scopes": len(register["scope"]),
                      "expired_entries": len(register["expired_ids"]), "provenance": register["provenance"]}
    except RegisterError as error:
        print(json.dumps({"status": "incomplete", "reason": str(error)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0
