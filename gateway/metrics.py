import os
import stat
import threading
import time

from prometheus_client import CollectorRegistry, Counter, Histogram, start_http_server
from prometheus_client.core import GaugeMetricFamily

import files


class Inventory:
    def __init__(self):
        self.snapshot = None

    def refresh(self):
        counts = {"note": [0, 0], "attachment": [0, 0]}
        with files.directory([]) as root:
            for path, parent, name in files.vault_files(root, None):
                try:
                    entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(entry.st_mode):
                    totals = counts["note" if path.lower().endswith(".md") else "attachment"]
                    totals[0] += 1
                    totals[1] += entry.st_size
        self.snapshot = counts, time.time()

    def collect(self):
        snapshot = self.snapshot
        if snapshot is None:
            return
        counts, completed = snapshot
        for index, name, description in (
            (0, "vault_mcp_files", "Visible regular files in the latest completed inventory."),
            (1, "vault_mcp_file_bytes", "Logical bytes of visible regular files in the latest completed inventory."),
        ):
            metric = GaugeMetricFamily(name, description, labels=["kind"])
            for kind, totals in counts.items():
                metric.add_metric([kind], totals[index])
            yield metric
        yield GaugeMetricFamily("vault_mcp_inventory_last_success_timestamp_seconds",
                                "Unix timestamp of the last successful inventory.", value=completed)


class Metrics:
    def __init__(self):
        self.registry = CollectorRegistry()
        self.inventory = Inventory()
        self.registry.register(self.inventory)
        self.calls = Counter("vault_mcp_tool_calls", "Completed MCP tool calls.", ["tool", "outcome"],
                             registry=self.registry)
        self.duration = Histogram("vault_mcp_tool_duration_seconds", "Wall time of an MCP tool call.",
                                  ["tool"], buckets=(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60),
                                  registry=self.registry)
        self.scan_failures = Counter("vault_mcp_inventory_errors", "Failed vault inventory scans.",
                                     registry=self.registry)

    def scan_once(self):
        try:
            self.inventory.refresh()
        except OSError:
            self.scan_failures.inc()

    def scan(self):
        while True:
            self.scan_once()
            time.sleep(60)

    def record(self, name, outcome, elapsed):
        tool = name if name in tool_names else "unknown"
        self.calls.labels(tool, outcome).inc()
        self.duration.labels(tool).observe(elapsed)


tool_names = set()
active = None


def start():
    global active
    port = os.environ.get("MCP_METRICS_PORT")
    if port:
        metrics = Metrics()
        start_http_server(int(port), addr="0.0.0.0", registry=metrics.registry)
        threading.Thread(target=metrics.scan, daemon=True, name="vault-inventory").start()
        active = metrics
