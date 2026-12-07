# Cloud Security Misconfiguration Scanner

A Python CLI that scans **synthetic cloud configuration files** (JSON/YAML) for common misconfigurations — public storage buckets, security groups open to the internet, unencrypted storage and databases, missing MFA, overly broad IAM policies, public databases, and disabled audit logging.

Every finding is mapped to a **CIS Benchmark** control (with AWS Well-Architected / NIST references where they apply), given a severity (**Critical / High / Medium / Low**), and paired with a concrete remediation step.

No real cloud account is ever contacted. The scanner only reads a local file you give it, so it is safe to run, demo, and hand to a recruiter.

## Why I built this

I am transitioning into cybersecurity. In my December 2026 job search, cloud security kept coming up — AWS, CIS Benchmarks, IAM, least privilege — and I wanted hands-on practice with the checks a cloud security engineer actually runs, not just the theory.

So I built a small scanner myself, the way tools like Prowler and ScoutSuite work at a basic level: read a configuration, run a set of checks against it, and report what is wrong, how bad it is, and how to fix it. I used AI as a tutor / pair-programmer to help me write and debug the code, and I ran it, tested it, and can walk through every file live. I am still a beginner, and this project is how I am learning the workflow: read the config → check it against a benchmark → prioritise by severity → explain the fix.

I do not claim any prior security job, degree, or experience I do not have. This project is the evidence of what I *can* do now.

## What it does

- Reads synthetic cloud configs in JSON or YAML — buckets, security groups, databases, IAM users and policies, logging, password policy
- Runs **11 checks** covering the misconfigurations recruiters and auditors ask about most:
  - Public storage buckets (Critical, CIS 2.1.1)
  - Security groups open to `0.0.0.0/0` — all traffic (Critical) and sensitive ports like SSH, RDP, PostgreSQL (High, CIS 5.2/5.3)
  - Unencrypted storage and databases (High, CIS 2.1.1/2.3.1)
  - Publicly accessible databases (Critical, CIS 2.3.3)
  - IAM users without MFA (High, CIS 1.2) and access keys older than 90 days (Medium, CIS 1.4)
  - IAM policies granting full admin access `* : *` (High, CIS 1.16)
  - Audit logging disabled (Medium, CIS 3.1)
  - Weak password policy (Medium, CIS 1.5–1.11)
  - Storage versioning disabled (Low, CIS 2.1.3)
- Produces a **console report, a JSON report, and a Markdown report** — counts by severity, per-check results, and remediation guidance for every finding
- Exits with code `0` when there are no Critical or High findings, `1` when there are, and `2` for a config/usage error — so it can be used in a script or CI step

## Architecture

```
Synthetic config file (JSON/YAML)
      |
      v
  CLI (scanner.py) — argparse, exit codes
      |
      v
  Loader + scanner (src/scanner.py) — load_config, scan_file
      |
      v
  Checks (src/checks.py) — 11 checks, CIS / NIST mapped
      |
      v
  Findings — severity, framework, remediation
      |
      v
  Reports (src/report.py) — console / JSON / Markdown
```

See `docs/ARCHITECTURE.md` and `docs/architecture.png` for the full diagram.

## Quick start

```bash
git clone <your-repo-url>
cd cloud-security-misconfiguration-scanner

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python scanner.py data/misconfigured_environment.json
# Findings: 16 total — Critical 3, High 8, Medium 4, Low 1
python scanner.py data/clean_environment.json --quiet
# clean-environment: 1 findings (Critical 0, High 0, Medium 0, Low 1)
```

Full steps: see `docs/INSTALLATION.md`.

## Example output

```
====================================================================
Cloud Security Misconfiguration Scan — misconfigured-environment
====================================================================
Resources scanned: 12 (3 buckets, 3 security groups [5 rules],
2 databases, 2 IAM users, 2 IAM policies)
Findings: 16 total — Critical 3, High 8, Medium 4, Low 1

1. [CRITICAL] Database is publicly accessible
   Check: DB_PUBLIC  |  Resource: database 'prod-db'
   Framework: CIS 2.3.3 (AWS RDS) / AWS Well-Architected SEC02 / NIST SC-7
   Database 'prod-db' is publicly accessible, so its endpoint can be
   reached from the internet.
   Fix: Set the database to not publicly accessible, place it in a
   private subnet, and allow connections only from the application
   security group.
```

JSON and Markdown reports:

```bash
python scanner.py data/mixed_environment.yaml \
    --json reports/mixed_environment.json \
    --md reports/mixed_environment.md
```

## Sample environments

| File | What it is | Findings |
|---|---|---|
| `data/clean_environment.json` | Mostly clean — one Low finding (versioning off on one bucket) | 1 (Low 1) |
| `data/misconfigured_environment.json` | Deliberately full of common misconfigurations | 16 (Critical 3, High 8, Medium 4, Low 1) |
| `data/mixed_environment.yaml` | Mostly hardened, a few real gaps; also shows YAML input works | 7 (Critical 1, High 4, Medium 1, Low 1) |

All three are synthetic lab data. All names, IPs and accounts are invented.

## Run the tests

```bash
python -m pytest -v
# 46 passed
```

Tests cover every check type (trigger and no-trigger cases), severity mapping, config loading and error handling, report generation, and the CLI exit codes. See `docs/TEST_CASES.md` and `docs/TEST_RESULTS.md`.

## Project layout

```
scanner.py                      CLI entry point
src/checks.py                   11 checks + Finding dataclass + CIS/NIST mapping
src/scanner.py                  Config loading (JSON/YAML), scan orchestration
src/report.py                   Console / JSON / Markdown reports
scripts/make_diagrams.py        Architecture diagram + findings chart (matplotlib)
tests/                          pytest tests (46)
docs/                           Architecture, install, technical, tests,
                                limitations, future work, interview prep
data/                           3 synthetic sample environments
reports/                        Generated reports (git-ignored, regenerate anytime)
```

## Push to GitHub

This repo is ready to push. Create an **empty** repo on GitHub first (do not add a README there), then:

```bash
git remote add origin https://github.com/<your-username>/cloud-security-misconfiguration-scanner.git
git branch -M main
git push -u origin main
```

Change the git user name/email to your own GitHub email first if needed:
```bash
git config user.name "Your Name"
git config user.email "you@example.com"
```

See `docs/OWNERSHIP.md` for how to make this project yours and prove it.

## Known limitations

- Synthetic config files only — it has never been run against a real cloud account, so the counts say nothing about how it would perform on real infrastructure.
- It reads static config files, not live cloud state; drift between a file and the real account would not be caught.
- Checks are simple rule matches (for example, "port 22 open to 0.0.0.0/0"), not a full policy engine; a check can flag something that is intentional in context.
- Only AWS-style resources are modelled; Azure and GCP equivalents are not covered.

Full list: `docs/LIMITATIONS.md`. Future ideas: `docs/FUTURE.md`.

## Safety

All data is synthetic. No real cloud accounts, credentials, or systems were used or scanned. Do not point this at real cloud credentials or a real account without permission and a proper review — and this tool cannot do that anyway: it only reads local files.
