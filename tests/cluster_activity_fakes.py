"""Private register fixture for collector subprocess tests."""

import sys


def install_register(directory):
    executable = directory / "gh"
    executable.write_text(f"#!{sys.executable}\n" + r'''
import base64
import json
import sys
from urllib.parse import unquote

assert sys.argv[1] == "api"
endpoint = sys.argv[2]
revision = "a" * 40
if "/git/ref/heads/" in endpoint:
    branch = unquote(endpoint.split("/git/ref/heads/", 1)[1])
    response = {"ref": "refs/heads/" + branch, "object": {"type": "commit", "sha": revision}}
elif "/contents/" in endpoint:
    path, ref = endpoint.split("/contents/", 1)[1].split("?ref=")
    assert ref == revision and path.endswith("/cluster-activity.yaml")
    record = {"version": 1, "scopes": [{"environment": "integration", "account": "regional",
                                        "region": "us-east-1", "cluster": "regional", "entries": []}]}
    response = {"type": "file", "path": path, "sha": "b" * 40, "encoding": "base64",
                "content": base64.b64encode(json.dumps(record).encode()).decode()}
else:
    response = {"visibility": "private"}
print(json.dumps(response))
''')
    executable.chmod(0o700)
