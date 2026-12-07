# LinkedIn — Cloud Security Misconfiguration Scanner

## Project description (for the portfolio / project section)

A Python CLI that scans synthetic cloud configuration files (JSON/YAML) for common misconfigurations — public storage buckets, security groups open to the internet, unencrypted storage and databases, missing MFA, overly broad IAM policies, public databases, and disabled audit logging. Each finding is mapped to a CIS Benchmark control, ranked Critical/High/Medium/Low, and paired with a concrete remediation. Reports come in console, JSON, and Markdown formats, with exit codes so the scanner can run in a script or CI step. 11 checks, 46 pytest tests, three synthetic sample environments. No real cloud account is used — all data is synthetic lab data.

## LinkedIn experience / project entry

**Title:** Cloud Security Misconfiguration Scanner (personal project)
**What I did:** Built a Python CLI that checks synthetic AWS-style cloud configs against CIS Benchmark controls — public buckets, open security groups, unencrypted storage, missing MFA, wildcard IAM policies, disabled audit logging — and reports findings by severity with a remediation for each. 46 pytest tests, console/JSON/Markdown reports, and three sample environments (clean, misconfigured, mixed).

## GitHub description (1–2 sentences)

> Cloud security misconfiguration scanner — synthetic AWS-style configs, 11 CIS-mapped checks (public buckets, open security groups, unencrypted storage, missing MFA, wildcard IAM policies), severity-ranked findings with remediations, and console/JSON/Markdown reports. Python, PyYAML, pytest.

## Skills to list

Python, Cloud Security, AWS, CIS Benchmark, IAM, Security Groups, Vulnerability Assessment, pytest, YAML, JSON, matplotlib, CLI Development, Technical Writing, Documentation.

## Announcement post

> Project 2 in my cybersecurity portfolio: a Cloud Security Misconfiguration Scanner. 🔍
>
> I keep seeing cloud security in job postings — AWS, IAM, CIS Benchmarks — so I built a tool that checks a cloud config file the way a cloud security engineer would: public storage buckets, security groups open to the internet, unencrypted databases, users without MFA, IAM policies with full admin access, audit logging off.
>
> Each finding gets a severity (Critical / High / Medium / Low), the CIS Benchmark control it maps to, and a concrete fix — because a list of problems without fixes is only half a tool.
>
> Built in Python with 11 checks, 46 pytest tests, and console / JSON / Markdown reports. Everything runs on synthetic lab data — no real cloud account — so it is safe to demo and easy to test.
>
> The misconfigured sample environment comes back with 16 findings (3 Critical, 8 High); the clean one passes with a single Low finding.
>
> Next up in the portfolio: a SIEM log analysis and incident response lab.
>
> #CyberSecurity #CloudSecurity #AWS #Python #CISBenchmark #CareerChange #Portfolio

## What to say if someone asks about it

- "It reads a config file, runs 11 checks mapped to CIS Benchmark controls, and reports what is wrong, how bad it is, and how to fix it."
- "All the data is synthetic — I wrote three sample environments: clean, misconfigured, and mixed."
- "The part I am proudest of is the severity thinking: a public database is Critical because it is directly reachable; an old access key is Medium because it needs a leak first."
- "I can add a new check live — one function, one registry line, two tests."
