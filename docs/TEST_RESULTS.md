# Test results

All results below are real, from running the commands on this machine. Nothing here is estimated or copied from another project.

## Environment

- Python 3.12.3
- pytest 8.3.4, PyYAML 6.0.2, matplotlib 3.9.2
- Command: `python -m pytest -v` from the project root
- Date run: 7 December 2026

## Test run

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.7.0 -- /home/hatch/workspace/cloud-security-misconfiguration-scanner/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/hatch/workspace/cloud-security-misconfiguration-scanner
collecting ... collected 46 items

tests/test_checks.py::test_public_bucket_is_critical PASSED              [  2%]
tests/test_checks.py::test_private_bucket_passes PASSED                  [  4%]
tests/test_checks.py::test_unencrypted_bucket_is_high PASSED             [  6%]
tests/test_checks.py::test_encrypted_bucket_passes PASSED                [  8%]
tests/test_checks.py::test_versioning_disabled_is_low PASSED             [ 10%]
tests/test_checks.py::test_versioning_enabled_passes PASSED              [ 13%]
tests/test_checks.py::test_open_all_traffic_is_critical PASSED           [ 15%]
tests/test_checks.py::test_open_ssh_to_world_is_high PASSED              [ 17%]
tests/test_checks.py::test_open_database_port_to_world_is_high PASSED    [ 19%]
tests/test_checks.py::test_open_web_port_to_world_is_allowed PASSED      [ 21%]
tests/test_checks.py::test_ssh_open_only_to_private_network_passes PASSED [ 23%]
tests/test_checks.py::test_port_range_covering_ssh_is_flagged PASSED     [ 26%]
tests/test_checks.py::test_public_database_is_critical PASSED            [ 28%]
tests/test_checks.py::test_private_database_passes PASSED                [ 30%]
tests/test_checks.py::test_unencrypted_database_is_high PASSED           [ 32%]
tests/test_checks.py::test_user_without_mfa_is_high PASSED               [ 34%]
tests/test_checks.py::test_user_with_mfa_passes PASSED                   [ 36%]
tests/test_checks.py::test_old_access_key_is_medium PASSED               [ 39%]
tests/test_checks.py::test_recent_access_key_passes PASSED               [ 41%]
tests/test_checks.py::test_wildcard_policy_is_high PASSED                [ 43%]
tests/test_checks.py::test_scoped_policy_passes PASSED                   [ 45%]
tests/test_checks.py::test_logging_disabled_is_medium PASSED             [ 47%]
tests/test_checks.py::test_logging_enabled_passes PASSED                 [ 50%]
tests/test_checks.py::test_weak_password_policy_is_medium PASSED         [ 52%]
tests/test_checks.py::test_strong_password_policy_passes PASSED          [ 54%]
tests/test_checks.py::test_findings_sorted_by_severity PASSED            [ 56%]
tests/test_report.py::test_console_report_contains_counts_and_remediation PASSED [ 58%]
tests/test_report.py::test_console_report_clean_environment_passes PASSED [ 60%]
tests/test_report.py::test_json_report_is_valid_json_with_all_findings PASSED [ 63%]
tests/test_report.py::test_markdown_report_has_tables_and_findings PASSED [ 65%]
tests/test_report.py::test_markdown_report_empty_findings PASSED         [ 67%]
tests/test_report.py::test_write_report_creates_files PASSED             [ 69%]
tests/test_report.py::test_cli_exit_code_fail_on_misconfigured PASSED    [ 71%]
tests/test_report.py::test_cli_exit_code_pass_on_clean PASSED            [ 73%]
tests/test_report.py::test_cli_missing_file_exit_code_2 PASSED           [ 76%]
tests/test_scanner.py::test_load_json_config PASSED                      [ 78%]
tests/test_scanner.py::test_load_yaml_config PASSED                      [ 80%]
tests/test_scanner.py::test_missing_file_raises_config_error PASSED      [ 82%]
tests/test_scanner.py::test_unsupported_extension_raises_config_error PASSED [ 84%]
tests/test_scanner.py::test_invalid_json_raises_config_error PASSED      [ 86%]
tests/test_scanner.py::test_top_level_list_raises_config_error PASSED    [ 89%]
tests/test_scanner.py::test_clean_environment_has_one_low_finding PASSED [ 91%]
tests/test_scanner.py::test_misconfigured_environment_finding_counts PASSED [ 93%]
tests/test_scanner.py::test_mixed_environment_finding_counts PASSED      [ 95%]
tests/test_scanner.py::test_scan_empty_config_finds_nothing PASSED       [ 97%]
tests/test_scanner.py::test_scan_result_to_dict_round_trips PASSED       [100%]

============================== 46 passed in 0.36s ==============================
```

**Result: 46 passed, 0 failed.**

## Real scan results (from the actual CLI, not from the tests)

Command: `python scanner.py <file> --quiet` for each sample.

| Sample file | Resources scanned | Critical | High | Medium | Low | Total | Exit code | Verdict |
|---|---|---|---|---|---|---|---|---|
| `data/clean_environment.json` | 11 | 0 | 0 | 0 | 1 | 1 | 0 | PASS |
| `data/misconfigured_environment.json` | 12 | 3 | 8 | 4 | 1 | 16 | 1 | FAIL |
| `data/mixed_environment.yaml` | 10 | 1 | 4 | 1 | 1 | 7 | 1 | FAIL |

### Misconfigured environment — findings by check (real output)

| Check | Count | Severity |
|---|---|---|
| `DB_PUBLIC` | 1 | Critical |
| `S3_PUBLIC` | 1 | Critical |
| `SG_OPEN_ALL` | 1 | Critical |
| `DB_UNENCRYPTED` | 2 | High |
| `IAM_NO_MFA` | 1 | High |
| `IAM_WILDCARD_POLICY` | 1 | High |
| `S3_UNENCRYPTED` | 2 | High |
| `SG_OPEN_SENSITIVE_PORT` | 2 | High |
| `IAM_OLD_ACCESS_KEY` | 2 | Medium |
| `LOGGING_DISABLED` | 1 | Medium |
| `PASSWORD_POLICY_WEAK` | 1 | Medium |
| `S3_NO_VERSIONING` | 1 | Low |

### Mixed environment — findings by check (real output)

| Check | Count | Severity |
|---|---|---|
| `S3_PUBLIC` | 1 | Critical |
| `DB_UNENCRYPTED` | 1 | High |
| `IAM_NO_MFA` | 1 | High |
| `S3_UNENCRYPTED` | 1 | High |
| `SG_OPEN_SENSITIVE_PORT` | 1 | High |
| `PASSWORD_POLICY_WEAK` | 1 | Medium |
| `S3_NO_VERSIONING` | 1 | Low |

### Clean environment — findings by check (real output)

| Check | Count | Severity |
|---|---|---|
| `S3_NO_VERSIONING` | 1 | Low |

## CLI smoke test

```
$ python scanner.py data/clean_environment.json --quiet
clean-environment: 1 findings (Critical 0, High 0, Medium 0, Low 1)
$ echo $?   # 0

$ python scanner.py data/misconfigured_environment.json --quiet
misconfigured-environment: 16 findings (Critical 3, High 8, Medium 4, Low 1)
$ echo $?   # 1

$ python scanner.py data/mixed_environment.yaml --json reports/mixed_environment.json --md reports/mixed_environment.md
# full console report printed; both report files written
$ echo $?   # 1

$ python scanner.py data/nope.json
Error: Config file not found: data/nope.json
$ echo $?   # 2
```

## Diagrams verified

- `docs/architecture.png` — generated by `python scripts/make_diagrams.py`, opened and checked visually.
- `docs/screenshots/findings-by-severity.png` — generated from the real misconfigured-environment scan (Critical 3, High 8, Medium 4, Low 1), opened and checked visually.

## What these results do and do not prove

- They prove the checks, the severity mapping, the report generation and the CLI exit codes work on the three synthetic sample files.
- They do **not** prove the scanner would catch misconfigurations in a real cloud account — it has never been run against one, and the samples were written by the same person who wrote the checks, so the counts are a self-consistency check, not an independent evaluation.
