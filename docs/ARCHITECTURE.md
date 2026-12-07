# Architecture

![Architecture diagram](architecture.png)

## Components

| Component | File | What it does |
|---|---|---|
| CLI entry point | `scanner.py` | Parses arguments, calls the scanner, prints the console report, writes optional JSON/Markdown reports, sets the exit code |
| Config loader + scanner | `src/scanner.py` | Loads JSON/YAML config files (`load_config`), counts resources, runs all checks (`scan_file` / `scan_config`), builds a `ScanResult` with severity counts |
| Checks | `src/checks.py` | 11 check functions, each returning a `Finding` or `None`; the `CHECKS` registry drives them; `run_all_checks` sorts findings by severity |
| Finding | `src/checks.py` | Dataclass: check id, title, severity, resource type/name, framework mapping, description, remediation |
| Reports | `src/report.py` | `render_console`, `render_json`, `render_markdown`, `write_report` |
| Sample environments | `data/` | 3 synthetic configs: clean (JSON), misconfigured (JSON), mixed (YAML) |
| Diagram generator | `scripts/make_diagrams.py` | matplotlib: architecture diagram + findings-by-severity chart from a real scan run |

## Data flow

```mermaid
flowchart LR
    A[Synthetic config file<br/>JSON / YAML] --> B[CLI<br/>scanner.py]
    B --> C[Loader + scanner<br/>src/scanner.py]
    C --> D[Checks<br/>src/checks.py]
    D --> E[Findings<br/>severity + framework<br/>+ remediation]
    E --> F[Reports<br/>src/report.py]
    F --> G[Console]
    F --> H[JSON report]
    F --> I[Markdown report]
```

## How a check works

Each check is a small, pure function: it takes one resource (a dict from the config file) and returns either a `Finding` or `None`. Example — the public-bucket check:

```python
def check_bucket_public(bucket):
    if bucket.get("public_access"):
        return Finding(
            check_id="S3_PUBLIC",
            title="Storage bucket allows public access",
            severity="Critical",
            resource_type="bucket",
            resource_name=bucket.get("name", "unknown"),
            framework="CIS 2.1.1 (AWS S3) / AWS Well-Architected SEC02",
            description=...,
            remediation=...,   # the concrete fix, always included
        )
    return None
```

The scanner iterates the `CHECKS` registry: for list sections (buckets, databases, IAM users, IAM policies) it calls the check once per item; for security groups it calls `check_security_group_rule` once per rule; for single sections (logging, password policy) it calls the check once. Findings are sorted Critical → High → Medium → Low, then by check id and resource name, so the most urgent items always come first.

## Severity rules

| Severity | Meaning | Examples in this project |
|---|---|---|
| Critical | Directly exploitable from the internet, or total loss of control | Public bucket (S3_PUBLIC), database publicly accessible (DB_PUBLIC), security group open to all traffic (SG_OPEN_ALL) |
| High | Serious exposure or loss of a core control | Unencrypted storage/database, SSH/RDP/database port open to 0.0.0.0/0, no MFA, wildcard IAM policy |
| Medium | Weakens security or investigation ability, but not directly exploitable on its own | Access key older than 90 days, audit logging off, weak password policy |
| Low | Resilience / hygiene gap | Bucket versioning off |

The CLI's exit code follows the same logic: `0` when there are no Critical or High findings, `1` when there are, `2` for a config or usage error. That makes the scanner usable in a script or a CI pipeline step.

## Framework mapping

Every finding names the CIS Benchmark control it maps to, plus the AWS Well-Architected pillar or NIST control where one clearly applies (for example, IAM least privilege → NIST AC-6, audit logging → NIST AU-2, encryption at rest → NIST SC-28). The mapping is a guide for learning and prioritisation, not a certification claim — the CIS Benchmark has many controls this small scanner does not cover.

## Technologies

- Python 3.12 — all logic
- PyYAML 6.0.2 — YAML config files (JSON uses the standard library)
- matplotlib 3.9.2 — architecture diagram and findings chart
- pytest 8.3.4 — tests
- Standard library only for the scanner itself (`json`, `argparse`, `collections`, `dataclasses`)

## Design choices (and why)

- **Local files only, no cloud SDK.** A beginner project that asked for real cloud credentials would be unsafe to demo and hard to test. Reading a local JSON/YAML file keeps everything reproducible and makes the checks easy to unit-test.
- **One function per check.** Adding a check means writing one function and one registry line — no changes to the scanner or the reports.
- **Every finding carries its own remediation.** A scanner that only says "this is bad" is half a tool; the fix is what a cloud engineer actually needs.
- **Pure checks, no state.** Check functions take a dict and return a Finding or None, so tests can call them directly with a two-line dict instead of building a whole environment.
