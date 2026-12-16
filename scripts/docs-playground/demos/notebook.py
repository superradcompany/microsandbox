"""Execute a cell through Jupyter's messaging protocol in the VM."""

import sys
from jupyter_client import KernelManager

kernel = KernelManager(kernel_name="python3")
kernel.start_kernel()
client = kernel.blocking_client()
client.start_channels()
try:
    client.wait_for_ready(timeout=18)
    request = client.execute(sys.argv[1], allow_stdin=False)
    while True:
        message = client.get_iopub_msg(timeout=15)
        if message["parent_header"].get("msg_id") != request:
            continue
        kind, data = message["msg_type"], message["content"]
        if kind == "status" and data["execution_state"] == "idle":
            break
        if kind == "stream":
            print(data["text"], end="")
        elif kind in ("execute_result", "display_data"):
            print(data["data"].get("text/plain", "This demo displays text output."))
        elif kind == "error":
            sys.exit(f"{data['ename']}: {data['evalue']}")
finally:
    client.stop_channels()
    kernel.shutdown_kernel(now=True)
