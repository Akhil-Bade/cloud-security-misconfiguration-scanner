"""Tests for config loading and scanning in src/scanner.py."""

import json
import os

import pytest

from src.scanner import ConfigError, load_config, scan_config, scan_file

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")


def test_load_json_config():
    cfg = load_config(os.path.join(DATA, "clean_environment.json"))
    assert cfg["name"] == "clean-environment"
    assert len(cfg["buckets"]) == 3


def test_load_yaml_config():
    cfg = load_config(os.path.join(DATA, "mixed_environment.yaml"))
    assert cfg["name"] == "mixed-environment"
    assert len(cfg["security_groups"]) == 2


def test_missing_file_raises_config_error():
    with pytest.raises(ConfigError):
        load_config(os.path.join(DATA, "does_not_exist.json"))


def test_unsupported_extension_raises_config_error(tmp_path):
    path = tmp_path / "config.txt"
    path.write_text("hello")
    with pytest.raises(ConfigError):
        load_config(str(path))


def test_invalid_json_raises_config_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not valid json")
    with pytest.raises(ConfigError):
        load_config(str(path))


def test_top_level_list_raises_config_error(tmp_path):
    path = tmp_path / "list.json"
    path.write_text(json.dumps([1, 2, 3]))
    with pytest.raises(ConfigError):
        load_config(str(path))


def test_clean_environment_has_one_low_finding():
    result = scan_file(os.path.join(DATA, "clean_environment.json"))
    assert result.summary["total"] == 1
    assert result.summary["Low"] == 1
    assert result.summary["Critical"] == 0
    assert result.summary["High"] == 0
    assert result.passed is True


def test_misconfigured_environment_finding_counts():
    result = scan_file(os.path.join(DATA, "misconfigured_environment.json"))
    assert result.summary["Critical"] == 3
    assert result.summary["High"] == 8
    assert result.summary["Medium"] == 4
    assert result.summary["Low"] == 1
    assert result.summary["total"] == 16
    assert result.passed is False


def test_mixed_environment_finding_counts():
    result = scan_file(os.path.join(DATA, "mixed_environment.yaml"))
    assert result.summary["Critical"] == 1
    assert result.summary["High"] == 4
    assert result.summary["Medium"] == 1
    assert result.summary["Low"] == 1
    assert result.summary["total"] == 7
    assert result.passed is False


def test_scan_empty_config_finds_nothing():
    result = scan_config({"name": "empty"})
    assert result.summary["total"] == 0
    assert result.passed is True
    assert result.resource_counts["total"] == 0


def test_scan_result_to_dict_round_trips():
    result = scan_file(os.path.join(DATA, "mixed_environment.yaml"))
    d = result.to_dict()
    assert d["environment"] == "mixed-environment"
    assert d["summary"]["total"] == 7
    assert len(d["findings"]) == 7
    assert d["by_check"]["S3_PUBLIC"] == 1
    # Every finding dict carries a remediation.
    assert all(f["remediation"] for f in d["findings"])
