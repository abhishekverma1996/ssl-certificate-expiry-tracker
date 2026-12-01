import json

import pytest

from certwatch.cli import _load_config, cmd_scan


def test_load_missing_config(tmp_path):
    with pytest.raises(SystemExit) as exc_info:
        _load_config(str(tmp_path / "nope.json"))
    assert exc_info.value.code == 2


def test_scan_empty_targets(tmp_path, capsys):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"targets": []}), encoding="utf-8")
    code = cmd_scan(json.loads(path.read_text()), as_json=False)
    assert code == 0


def test_scan_unreachable_fails(tmp_path, capsys):
    cfg = {
        "targets": [
            {"name": "dead", "host": "127.0.0.1", "port": 1, "warn_days": 30, "crit_days": 7}
        ]
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    code = cmd_scan(json.loads(path.read_text()), as_json=False)
    assert code == 1
    out = capsys.readouterr().out
    assert "ERROR" in out


def test_scan_json_output(tmp_path, capsys):
    cfg = {"targets": []}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    code = cmd_scan(json.loads(path.read_text()), as_json=True)
    assert code == 0
    parsed = json.loads(capsys.readouterr().out)
    assert isinstance(parsed, list)
