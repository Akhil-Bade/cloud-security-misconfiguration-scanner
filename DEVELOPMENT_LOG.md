# Development log

A record of how this project was built, in order. Dates: 7 December 2026.

## 1. Planning

- Read Project 1 (`ai-powered-threat-detection`) for structure and tone: README, docs set, git workflow, and the rule that every number in the docs must come from a real run.
- Decided the scope: a Python CLI that scans synthetic cloud config files (JSON/YAML) — no real cloud accounts, no credentials, no SDK. That keeps the project safe to demo and easy to test.
- Chose the check list from the CIS AWS Foundations Benchmark areas I had studied: S3 public access and encryption, security groups, RDS public access and encryption, IAM MFA and key rotation, wildcard policies, CloudTrail logging, password policy, S3 versioning.

## 2. Core code

- Wrote `src/checks.py` first: a `Finding` dataclass and one pure function per check, each returning a Finding or None, each carrying its CIS/NIST mapping and a remediation. The `CHECKS` registry drives them.
- Wrote `src/scanner.py`: config loading (JSON via stdlib, YAML via PyYAML), resource counting, `scan_file` / `scan_config`, and a `ScanResult` with severity counts and per-check counts.
- Wrote `src/report.py`: console, JSON, and Markdown renderers, all from the same `ScanResult`.
- Wrote `scanner.py`: argparse CLI with `--json`, `--md`, and `--quiet`, and exit codes 0/1/2 (pass / findings / config error).

## 3. Sample data

- Wrote three synthetic environments by hand:
  - `data/clean_environment.json` — mostly clean, one Low finding (versioning off on one bucket), so a passing run still demonstrates reporting.
  - `data/misconfigured_environment.json` — deliberately full of misconfigurations.
  - `data/mixed_environment.yaml` — mostly hardened with a few gaps, in YAML to prove both formats work.
- All names, IPs, and accounts are invented; every file says so in its description.

## 4. Design decisions along the way

- **Port 80/443 are not flagged.** My first instinct was to flag any port open to `0.0.0.0/0`, but a public web server needs those ports. The check now flags only sensitive ports (SSH, RDP, database ports) and all-traffic rules.
- **Port ranges are parsed, not string-matched.** A rule with `20-25` must be caught because it contains port 22. Added a `_port_range_covers` helper and a test for it.
- **Wildcard policy needs both `*` actions and `*` resources.** An early version flagged any `Action: "*"`; that over-flags policies scoped to one resource. Changed it to require both.
- **Missing encryption/MFA fields are treated as insecure.** If a config omits `encryption_enabled`, the check flags it — assuming encryption would hide a real gap. The exception is `access_key_age_days`: no recorded age means nothing to rotate.
- **The password policy check reports all problems in one finding** instead of one finding per problem.

## 5. Tests

- Wrote 46 pytest tests across three files: `test_checks.py` (26 — every check, trigger and no-trigger), `test_scanner.py` (11 — loading, error handling, exact sample counts), `test_report.py` (9 — all three report formats and CLI exit codes).
- First run: 46 passed, 0 failed. The sample-count assertions were written from the design of the samples and matched the real scan output exactly.

## 6. Diagrams

- Wrote `scripts/make_diagrams.py` (matplotlib): an architecture diagram mirroring the real modules, and a findings-by-severity chart built from a real scan of the misconfigured sample.
- First architecture diagram had text overflowing the Tests box. Fixed the label, re-rendered, and opened the image to check it visually.

## 7. Documentation

- Wrote README, ARCHITECTURE, INSTALLATION, TECHNICAL, TEST_CASES, LIMITATIONS, FUTURE, OWNERSHIP, INTERVIEW_PREP (25 Q&A), RESUME, LINKEDIN.
- TEST_RESULTS: transcribed the pytest output from memory first and got two percentage values wrong. Caught it by comparing with the saved output and spliced the real output in programmatically. Lesson recorded: never transcribe test output by hand.
- Verified every number in the docs against a real run: 46 tests passed; scan counts 1 / 16 / 7.

## 8. Verification (real runs)

- `python -m pytest -v` — 46 passed in 0.36s.
- `python scanner.py data/clean_environment.json --quiet` — 1 finding (Low 1), exit 0.
- `python scanner.py data/misconfigured_environment.json --quiet` — 16 findings (Critical 3, High 8, Medium 4, Low 1), exit 1.
- `python scanner.py data/mixed_environment.yaml --quiet` — 7 findings (Critical 1, High 4, Medium 1, Low 1), exit 1.
- `python scanner.py data/nope.json` — error message, exit 2.
- `python scripts/make_diagrams.py` — both images generated and opened for a visual check.

## What is not done

- No GitHub remote (deliberately — local repo only, ready to push when the user creates the repo).
- No live-cloud scanning, no Terraform/CloudFormation parsing, no HTML report — all listed in `docs/FUTURE.md`.
