"""Start OpenCode and negotiate the editor protocol over standard I/O."""

import json
import os
import subprocess
import sys

os.environ.update(HOME="/root", SHELL="/bin/sh", OPENCODE_DISABLE_AUTOUPDATE="1",
                  OPENCODE_DISABLE_MODELS_FETCH="1", OPENCODE_DISABLE_DEFAULT_PLUGINS="1")
os.makedirs("/workspace", exist_ok=True)
request = dict(jsonrpc="2.0", id=1, method="initialize", params=dict(protocolVersion=1, clientCapabilities={}))
with subprocess.Popen(["/tools/opencode", "acp", "--cwd", "/workspace"],
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as agent:
    try:
        agent.stdin.write(json.dumps(request) + "\n")
        agent.stdin.flush()
        response = json.loads(agent.stdout.readline())["result"]
    finally:
        agent.kill()

info = response["agentInfo"]
print(f"{info['name']} {info['version']}   ·   ACP {response['protocolVersion']}\n")
if sys.argv[1] == "Sign-in methods":
    print(json.dumps(response["authMethods"], indent=2))
else:
    print(json.dumps(response["agentCapabilities"][sys.argv[1]], indent=2))
