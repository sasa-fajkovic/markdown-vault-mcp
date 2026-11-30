from prometheus_client import generate_latest

import metrics


def test_inventory_uses_visible_files_and_keeps_last_snapshot(tmp_path, monkeypatch):
    root = tmp_path / "vault"
    folder = root / "Project"
    folder.mkdir(parents=True)
    (folder / "Document.MD").write_bytes(b"abc")
    (folder / "diagram.png").write_bytes(b"12345")
    (root / ".hidden").mkdir()
    (root / ".hidden" / "secret.md").write_bytes(b"hidden")
    (folder / "link.md").symlink_to(folder / "Document.MD")
    monkeypatch.setattr(metrics.files.vaults, "root", lambda: root)
    exporter = metrics.Metrics()
    sample = exporter.registry.get_sample_value
    assert sample("vault_mcp_files", {"kind": "note"}) is None
    exporter.scan_once()
    assert sample("vault_mcp_files", {"kind": "note"}) == 1
    assert sample("vault_mcp_files", {"kind": "attachment"}) == 1
    assert sample("vault_mcp_file_bytes", {"kind": "note"}) == 3
    assert sample("vault_mcp_file_bytes", {"kind": "attachment"}) == 5
    completed = sample("vault_mcp_inventory_last_success_timestamp_seconds")
    assert completed > 0
    root.rename(tmp_path / "offline")
    exporter.scan_once()
    assert sample("vault_mcp_inventory_errors_total") == 1
    assert sample("vault_mcp_files", {"kind": "note"}) == 1
    assert sample("vault_mcp_inventory_last_success_timestamp_seconds") == completed
    assert b"Project" not in generate_latest(exporter.registry)


def test_calls_and_latency_bound_client_supplied_tool_names(monkeypatch):
    monkeypatch.setattr(metrics, "tool_names", {"read_file"})
    exporter = metrics.Metrics()
    exporter.record("read_file", "ok", 0.02)
    exporter.record("private-document", "not_found", 0.5)
    sample = exporter.registry.get_sample_value
    assert sample("vault_mcp_tool_calls_total", {"tool": "read_file", "outcome": "ok"}) == 1
    assert sample("vault_mcp_tool_duration_seconds_sum", {"tool": "read_file"}) == 0.02
    assert sample("vault_mcp_tool_duration_seconds_count", {"tool": "unknown"}) == 1
    assert b"private-document" not in generate_latest(exporter.registry)
