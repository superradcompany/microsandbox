"""Send an OTLP gauge from this guest over loopback. No host daemon is needed."""
import gzip
import json
import os
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.request import Request, urlopen

tool, field = sys.argv[1:]
name = "microsandbox.memory." + field
log = Path("/tmp/receiver.log")
port = 9090 if tool == "prometheus" else 4318
base = f"http://127.0.0.1:{port}"
path = "/api/v1/otlp/v1/metrics" if tool == "prometheus" else "/v1/metrics"

# The Alloy exporter targets a local HTTP receiver. Inspect what actually
# arrives at the other end without using a cloud token or external service.
class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        self.server.payload = body
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.end_headers()

    def log_message(self, *args):
        pass


if tool == "alloy":
    sink = HTTPServer(("127.0.0.1", 0), Sink)
    sink.payload = b""
    Thread(target=sink.serve_forever, daemon=True).start()
    Path("/tmp/demo.alloy").write_text("""
otelcol.receiver.otlp "demo" {
  http { endpoint = "127.0.0.1:4318" }
  output { metrics = [otelcol.exporter.otlphttp.local.input] }
}
otelcol.exporter.otlphttp "local" {
  client { endpoint = "http://127.0.0.1:%d" }
}
""" % sink.server_port)
    launch = ["alloy", "run", "--disable-reporting", "--storage.path=/tmp/data", "/tmp/demo.alloy"]
elif tool == "otelcol":
    Path("/tmp/demo.yaml").write_text("""
receivers:
  otlp:
    protocols:
      http: {endpoint: "127.0.0.1:4318"}
exporters:
  debug: {verbosity: detailed}
service:
  pipelines:
    metrics: {receivers: [otlp], exporters: [debug]}
""")
    launch = ["otelcol", "--config=/tmp/demo.yaml"]
else:
    Path("/tmp/prometheus.yml").write_text("scrape_configs: []\n")
    launch = ["prometheus", "--config.file=/tmp/prometheus.yml", "--storage.tsdb.path=/tmp/db",
              "--web.listen-address=127.0.0.1:9090", "--web.enable-otlp-receiver"]


def measure():
    fields = {"total": "MemTotal:", "available": "MemAvailable:"}
    rows = Path("/proc/meminfo").read_text().splitlines()
    size = next(int(row.split()[1]) * 1024 for row in rows if row.startswith(fields[field]))
    point = {"asInt": str(size), "timeUnixNano": str(time.time_ns())}
    metric = {"name": name, "unit": "By", "gauge": {"dataPoints": [point]}}
    data = {"resourceMetrics": [{"scopeMetrics": [{"metrics": [metric]}]}]}
    req = Request(base + path, json.dumps(data).encode(), {"Content-Type": "application/json"})
    with urlopen(req, timeout=5) as response:
        print(f"POST {path}  →  {response.status}")
    print(f"{name}  {size:,} bytes\n")

    if tool == "prometheus":
        query = name.replace(".", "_") + "_bytes"
        with urlopen(base + "/api/v1/query?query=" + query, timeout=5) as response:
            result = json.load(response)["data"]["result"][0]
        print(f'PromQL   {result["metric"]["__name__"]}\nResult   {int(result["value"][1]):,} bytes')
        return
    for _ in range(100):
        if tool == "alloy":
            if name.encode() in sink.payload:
                print(f"Alloy forwarded {len(sink.payload)} bytes of OTLP protobuf to the local receiver.")
                return
        else:
            lines = log.read_text().splitlines()
            if any("Value:" in line for line in lines):
                print("Collector debug output")
                print("\n".join(line.strip() for line in lines if any(k in line for k in ("Name:", "Unit:", "Value:"))))
                return
        time.sleep(.05)
    raise RuntimeError("The exporter did not emit a sample.")


# Wait for readiness before reading memory so the measurement includes the tool.
with log.open("w") as output:
    proc = subprocess.Popen(launch, stdout=output, stderr=output, env={**os.environ, "GOMAXPROCS": "1"})
try:
    for _ in range(300):
        if proc.poll() is not None:
            raise RuntimeError(log.read_text()[-1400:])
        try:
            # Prometheus listens while its database is still opening.
            if tool == "prometheus":
                urlopen(base + "/-/ready", timeout=1).close()
            else:
                socket.create_connection(("127.0.0.1", port), timeout=.2).close()
            break
        except OSError:
            time.sleep(.05)
    else:
        raise RuntimeError("The local receiver did not start.")
    measure()
finally:
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
