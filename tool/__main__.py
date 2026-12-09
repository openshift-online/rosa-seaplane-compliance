"""Command line for repository jobs."""
import argparse
import sys
from importlib import import_module


def main():
    parser = argparse.ArgumentParser(prog="python -m tool")
    commands = {"sync", "test", "run", "sdr", "push", "aws-role", "check-consistency", "registers"}
    parser.add_argument("command", choices=sorted(commands))
    command = parser.parse_args(sys.argv[1:2]).command
    del sys.argv[1]
    if command == "check-consistency":
        from .checks import load, sources
        load()
        sources()
        return
    module = {"aws-role": "tool.aws_role", "push": "trustcenter.stub"}.get(command, "tool." + command)
    return import_module(module).main()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f"Error: {error}")
