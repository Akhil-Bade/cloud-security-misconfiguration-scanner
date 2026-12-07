"""Scanner: load a synthetic cloud config file and run all checks on it.

Supported formats: JSON (.json) and YAML (.yaml / .yml).
Nothing here connects to a real cloud account — the input is always a local
file that the user (or the sample data in data/) provides.
"""

import json
import os
from collections import Counter

import yaml

from .checks import SEVERITIES, run_all_checks


class ConfigError(Exception):
    """Raised when a config file cannot be read or parsed."""


def load_config(path):
    """Load a JSON or YAML config file into a dict.

    Raises ConfigError for a missing file, an unsupported extension, or a
    file that does not parse into a mapping.
    """
    if not os.path.exists(path):
        raise ConfigError(f"Config file not found: {path}")
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            if ext == ".json":
                data = json.load(fh)
            elif ext in (".yaml", ".yml"):
                data = yaml.safe_load(fh)
            else:
                raise ConfigError(
                    f"Unsupported config format {ext!r}: use .json, .yaml or .yml"
                )
    except ConfigError:
        raise
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"Could not parse {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Config file {path} must contain a mapping at the top level")
    return data


def count_resources(config):
    """Count the resources in a config, by section."""
    counts = {}
    for section in (
        "buckets",
        "security_groups",
        "databases",
        "iam_users",
        "iam_policies",
    ):
        value = config.get(section)
        counts[section] = len(value) if isinstance(value, list) else 0
    # Security group rules are worth counting separately.
    counts["security_group_rules"] = sum(
        len(g.get("rules", []) or [])
        for g in config.get("security_groups", []) or []
    )
    counts["total"] = sum(counts.values()) - counts["security_group_rules"]
    return counts


def scan_config(config):
    """Run all checks on a loaded config dict. Returns a ScanResult."""
    findings = run_all_checks(config)
    by_severity = Counter(f.severity for f in findings)
    summary = {sev: by_severity.get(sev, 0) for sev in SEVERITIES}
    summary["total"] = len(findings)
    by_check = Counter(f.check_id for f in findings)
    return ScanResult(
        environment=config.get("name", "unnamed"),
        description=config.get("description", ""),
        resource_counts=count_resources(config),
        findings=findings,
        summary=summary,
        by_check=dict(sorted(by_check.items())),
    )


def scan_file(path):
    """Load a config file and scan it. Returns a ScanResult."""
    return scan_config(load_config(path))


class ScanResult:
    """The outcome of one scan: findings plus summary counts."""

    def __init__(self, environment, description, resource_counts, findings, summary, by_check):
        self.environment = environment
        self.description = description
        self.resource_counts = resource_counts
        self.findings = findings
        self.summary = summary
        self.by_check = by_check

    @property
    def passed(self):
        """True when no finding is High or Critical (Medium/Low may remain)."""
        return self.summary["Critical"] == 0 and self.summary["High"] == 0

    def to_dict(self):
        return {
            "environment": self.environment,
            "description": self.description,
            "resource_counts": self.resource_counts,
            "summary": self.summary,
            "by_check": self.by_check,
            "findings": [f.to_dict() for f in self.findings],
        }
