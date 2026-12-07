# Test cases

46 tests, in three files. Run them with `python -m pytest -v`.

## tests/test_checks.py — 26 tests, one check at a time

Each check is tested with a resource that should trigger it and a resource that should not.

| Test | What it proves |
|---|---|
| `test_public_bucket_is_critical` | A public bucket raises `S3_PUBLIC`, severity Critical, CIS 2.1.1, with a remediation |
| `test_private_bucket_passes` | A private bucket raises nothing |
| `test_unencrypted_bucket_is_high` | An unencrypted bucket raises `S3_UNENCRYPTED`, High |
| `test_encrypted_bucket_passes` | An encrypted bucket raises nothing |
| `test_versioning_disabled_is_low` | Versioning off raises `S3_NO_VERSIONING`, Low |
| `test_versioning_enabled_passes` | Versioning on raises nothing |
| `test_open_all_traffic_is_critical` | An `all` / `0.0.0.0/0` rule raises `SG_OPEN_ALL`, Critical |
| `test_open_ssh_to_world_is_high` | SSH (22) open to the world raises `SG_OPEN_SENSITIVE_PORT`, High |
| `test_open_database_port_to_world_is_high` | PostgreSQL (5432) open to the world raises the same check, High |
| `test_open_web_port_to_world_is_allowed` | Ports 80 and 443 open to the world are **not** flagged |
| `test_ssh_open_only_to_private_network_passes` | SSH open only to `10.0.0.0/16` raises nothing |
| `test_port_range_covering_ssh_is_flagged` | A range like `20-25` that includes port 22 is still flagged |
| `test_public_database_is_critical` | A public database raises `DB_PUBLIC`, Critical |
| `test_private_database_passes` | A private database raises nothing |
| `test_unencrypted_database_is_high` | An unencrypted database raises `DB_UNENCRYPTED`, High |
| `test_user_without_mfa_is_high` | A user without MFA raises `IAM_NO_MFA`, High, CIS 1.2 |
| `test_user_with_mfa_passes` | A user with MFA raises nothing |
| `test_old_access_key_is_medium` | A 120-day-old key raises `IAM_OLD_ACCESS_KEY`, Medium |
| `test_recent_access_key_passes` | A 30-day-old key raises nothing; a user with no key age recorded raises nothing |
| `test_wildcard_policy_is_high` | An `* : *` policy raises `IAM_WILDCARD_POLICY`, High |
| `test_scoped_policy_passes` | A scoped read-only policy raises nothing |
| `test_logging_disabled_is_medium` | CloudTrail off raises `LOGGING_DISABLED`, Medium |
| `test_logging_enabled_passes` | CloudTrail on raises nothing |
| `test_weak_password_policy_is_medium` | A short, symbol-free policy with 180-day expiry raises `PASSWORD_POLICY_WEAK`, Medium |
| `test_strong_password_policy_passes` | A 14-character policy with all complexity rules raises nothing |
| `test_findings_sorted_by_severity` | `run_all_checks` returns findings ordered Critical → High → Medium → Low |

## tests/test_scanner.py — 11 tests, loading and end-to-end scans

| Test | What it proves |
|---|---|
| `test_load_json_config` | A JSON sample loads, with the expected name and 3 buckets |
| `test_load_yaml_config` | A YAML sample loads, with the expected name and 2 security groups |
| `test_missing_file_raises_config_error` | A missing file raises `ConfigError` |
| `test_unsupported_extension_raises_config_error` | A `.txt` file raises `ConfigError` |
| `test_invalid_json_raises_config_error` | Malformed JSON raises `ConfigError` |
| `test_top_level_list_raises_config_error` | A JSON file whose top level is a list raises `ConfigError` |
| `test_clean_environment_has_one_low_finding` | The clean sample: 1 finding, Low only, verdict PASS |
| `test_misconfigured_environment_finding_counts` | The misconfigured sample: Critical 3, High 8, Medium 4, Low 1, total 16, verdict FAIL |
| `test_mixed_environment_finding_counts` | The mixed sample: Critical 1, High 4, Medium 1, Low 1, total 7, verdict FAIL |
| `test_scan_empty_config_finds_nothing` | An empty config `{}` scans cleanly with 0 findings |
| `test_scan_result_to_dict_round_trips` | `to_dict()` keeps all 7 mixed-environment findings, the per-check counts, and a remediation on every finding |

## tests/test_report.py — 9 tests, reports and the CLI

| Test | What it proves |
|---|---|
| `test_console_report_contains_counts_and_remediation` | The console report shows the real counts (Critical 3, High 8), a check id, a `Fix:` line, and FAIL |
| `test_console_report_clean_environment_passes` | The clean console report says PASS |
| `test_json_report_is_valid_json_with_all_findings` | The JSON report parses, has 7 findings, and covers all four severities |
| `test_markdown_report_has_tables_and_findings` | The Markdown report has the severity table, the findings section, check ids, and the synthetic-data note |
| `test_markdown_report_empty_findings` | A scan with no findings says "No misconfigurations found" |
| `test_write_report_creates_files` | `write_report` creates both the JSON and Markdown files with the right content |
| `test_cli_exit_code_fail_on_misconfigured` | The CLI exits 1 on the misconfigured sample and prints "16 findings" |
| `test_cli_exit_code_pass_on_clean` | The CLI exits 0 on the clean sample and prints "1 findings" |
| `test_cli_missing_file_exit_code_2` | The CLI exits 2 and prints an error for a missing file |

## What is not tested

- No test contacts a real cloud account (there is no cloud code to test).
- No test checks the matplotlib diagrams pixel-for-pixel; the diagram script is verified by running it and opening the images.
- The exact wording of remediations is asserted only loosely (non-empty), so wording can improve without breaking tests.
