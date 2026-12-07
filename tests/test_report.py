"""Tests for report generation in src/report.py and the CLI."""

import json
import os
import subprocess
import sys

from src.report import render_console, render_json, render_markdown, write_report
from src.scanner import scan_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
DATA = os.path.join(ROOT, "data")


def test_console_report_contains_counts_and_remediation():
    result = scan_file(os.path.join(DATA, "misconfigured_environment.json"))
    text = render_console(result)
    assert "Critical 3" in text
    assert "High 8" in text
    assert "S3_PUBLIC" in text
    assert "Fix:" in text
    assert "FAIL" in text


def test_console_report_clean_environment_passes():
    result = scan_file(os.path.join(DATA, "clean_environment.json"))
    text = render_console(result)
    assert "PASS" in text


def test_json_report_is_valid_json_with_all_findings():
    result = scan_file(os.path.join(DATA, "mixed_environment.yaml"))
    data = json.loads(render_json(result))
    assert data["summary"]["total"] == 7
    assert len(data["findings"]) == 7
    severities = {f["severity"] for f in data["findings"]}
    assert severities == {"Critical", "High", "Medium", "Low"}


def test_markdown_report_has_tables_and_findings():
    result = scan_file(os.path.join(DATA, "misconfigured_environment.json"))
    text = render_markdown(result)
    assert "# Cloud Security Misconfiguration Scan" in text
    assert "| Critical | 3 |" in text
    assert "## Findings" in text
    assert "S3_PUBLIC" in text
    assert "synthetic laboratory data only" in text.lower()


def test_markdown_report_empty_findings():
    result = scan_file(os.path.join(DATA, "clean_environment.json"))
    # Clean env has 1 Low finding; build a truly empty result instead.
    from src.scanner import scan_config
    result = scan_config({"name": "empty"})
    text = render_markdown(result)
    assert "No misconfigurations found" in text


def test_write_report_creates_files(tmp_path):
    result = scan_file(os.path.join(DATA, "mixed_environment.yaml"))
    json_path = write_report(result, str(tmp_path / "out.json"), "json")
    md_path = write_report(result, str(tmp_path / "out.md"), "md")
    assert os.path.exists(json_path)
    assert os.path.exists(md_path)
    assert json.load(open(json_path))["summary"]["total"] == 7


def test_cli_exit_code_fail_on_misconfigured(tmp_path):
    proc = subprocess.run(
        [sys.executable, "scanner.py", "data/misconfigured_environment.json", "--quiet"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 1
    assert "16 findings" in proc.stdout


def test_cli_exit_code_pass_on_clean():
    proc = subprocess.run(
        [sys.executable, "scanner.py", "data/clean_environment.json", "--quiet"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 0
    assert "1 findings" in proc.stdout


def test_cli_missing_file_exit_code_2():
    proc = subprocess.run(
        [sys.executable, "scanner.py", "data/nope.json"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 2
    assert "Error" in proc.stderr
