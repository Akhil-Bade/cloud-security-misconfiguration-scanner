# Resume — Cloud Security Misconfiguration Scanner

Use these bullets for a resume or portfolio. Every claim is backed by the code, the tests, or a real scan run in this repo. All results are from synthetic laboratory data — label them that way if you reuse them.

## Resume bullets (pick 5–7)

- Built a cloud security misconfiguration scanner in Python that reads synthetic AWS-style configuration files (JSON/YAML) and runs 11 checks mapped to CIS Benchmark controls, reporting each finding with severity (Critical/High/Medium/Low), the mapped control, and a concrete remediation step.
- Designed a check registry so each check is a small, pure function returning a Finding or None — adding a check means one function, one registry line, and two tests, with no changes to the scanner or reports.
- Implemented security-group analysis that flags `0.0.0.0/0` exposure of sensitive ports (SSH 22, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, SQL Server 1433, Elasticsearch 9200), including port ranges that contain a sensitive port, while deliberately not flagging public web ports 80/443.
- Built three report formats — console, JSON, and Markdown — with severity counts, per-check results, and remediation guidance, plus CLI exit codes (0 = no Critical/High findings, 1 = findings present, 2 = config error) so the scanner can run in a script or CI step.
- Created three synthetic sample environments (clean, misconfigured, mixed — the mixed one in YAML) and verified the scanner against them: the clean sample produced 1 Low finding, the misconfigured sample 16 findings (Critical 3, High 8, Medium 4, Low 1), and the mixed sample 7 findings (Critical 1, High 4, Medium 1, Low 1).
- Wrote 46 pytest tests covering every check type (trigger and no-trigger cases), severity ordering, config loading and error handling, report generation, and CLI exit codes — 46 passed, 0 failed.
- Generated an architecture diagram and a findings-by-severity chart with matplotlib from the real code structure and a real scan run, and documented architecture, installation, test cases, limitations, and future work.

## Technologies

Python 3.12, PyYAML, pytest, matplotlib, JSON/YAML, argparse, dataclasses, CIS Benchmark (AWS Foundations), AWS Well-Architected Framework, NIST controls (IA-2, IA-5, AC-6, SC-7, SC-28, AU-2).

## Security concepts demonstrated

- CIS Benchmark mapping and compliance checking
- Severity triage: Critical / High / Medium / Low by exploitability and impact
- Least privilege (IAM wildcard policy check, CIS 1.16 / NIST AC-6)
- Multi-factor authentication (CIS 1.2 / NIST IA-2) and access-key rotation (CIS 1.4 / NIST IA-5)
- Network exposure: security groups, `0.0.0.0/0`, sensitive ports (CIS 5.2/5.3 / NIST SC-7)
- Encryption at rest (CIS 2.1.1/2.3.1 / NIST SC-28) and public-access controls (CIS 2.1.1/2.3.3)
- Audit logging (CloudTrail, CIS 3.1 / NIST AU-2) and password policy (CIS 1.5–1.11 / NIST IA-5)
- Defence in depth and remediation guidance (every finding ships with a fix)

## Architecture (one paragraph for a resume or portfolio)

The scanner is a Python CLI: `scanner.py` parses arguments and sets exit codes; `src/scanner.py` loads JSON/YAML configs and runs all checks; `src/checks.py` holds 11 check functions driven by a registry, each returning a `Finding` dataclass (check id, severity, framework mapping, description, remediation); `src/report.py` renders console, JSON, and Markdown reports. Findings are sorted Critical first. No cloud account is ever contacted — the tool reads local files only.

## Testing (what was actually run)

- `python -m pytest -v` — 46 passed, 0 failed (Python 3.12.3, pytest 8.3.4).
- `python scanner.py data/clean_environment.json` — 1 finding (Low 1), exit 0.
- `python scanner.py data/misconfigured_environment.json` — 16 findings (Critical 3, High 8, Medium 4, Low 1), exit 1.
- `python scanner.py data/mixed_environment.yaml` — 7 findings (Critical 1, High 4, Medium 1, Low 1), exit 1.
- Full details: `docs/TEST_RESULTS.md`.

## Challenges (honest, defensible)

- Deciding what counts as a finding: public web ports 80/443 are not flagged, because a public web server needs them — the scanner flags sensitive ports and all-traffic rules instead.
- Port-range handling: a rule like `20-25` must be checked by whether a sensitive port falls inside the range, not by string equality.
- Severity judgement per check, based on exploitability and impact rather than how "bad" something feels.
- Keeping the samples honest: the clean environment deliberately keeps one Low finding (versioning off) so a passing run still demonstrates reporting.

## What this project does not claim

- No real cloud account was scanned; all results are synthetic lab data.
- No detection accuracy, false-positive rate, or performance improvement is claimed — there is no labelled real-world data to measure against.
- No real security incident was prevented and no real infrastructure was hardened.
