# Interview preparation

## Resume bullet (2–3 lines)

> Built a cloud security misconfiguration scanner in Python that reads synthetic AWS-style configuration files (JSON/YAML), runs 11 checks mapped to CIS Benchmark controls, and reports findings by severity (Critical/High/Medium/Low) with a concrete remediation for each — console, JSON, and Markdown reports, 46 pytest tests, and three sample environments (clean, misconfigured, mixed). All data is synthetic lab data; no real cloud account was used.

## GitHub description (1–2 sentences)

> Cloud security misconfiguration scanner — synthetic AWS-style configs, 11 CIS-mapped checks (public buckets, open security groups, unencrypted storage, missing MFA, wildcard IAM policies), severity-ranked findings with remediations, and console/JSON/Markdown reports. Python, PyYAML, pytest.

## 2-minute recruiter explanation

> "I am transitioning into cybersecurity, and in my job search I kept seeing cloud security — AWS, IAM, CIS Benchmarks — so I wanted hands-on practice with the checks a cloud security engineer actually runs. I built a scanner in Python. You give it a cloud configuration file, in JSON or YAML, and it checks it against the CIS Benchmark: is a storage bucket public, is SSH open to the whole internet, is the database encrypted, does the user have MFA, does an IAM policy give full admin access, is audit logging on. Every finding gets a severity — Critical, High, Medium, Low — and a concrete fix, so you know what to do first. It prints a console report and can also write JSON and Markdown reports, and it exits with a different code depending on whether it found anything serious, so it could run in a pipeline. Everything is synthetic lab data — no real cloud account — and I have 46 tests and documentation so I can explain every part."

## 5-minute technical explanation

> "The pipeline is: synthetic config file → CLI → loader and scanner → checks → findings → reports.
>
> First, the input. I wrote three sample environments by hand: a clean one, a deliberately misconfigured one, and a mixed one in YAML to show both formats work. They contain buckets, security groups, databases, IAM users and policies, logging settings, and a password policy. All names and IPs are invented.
>
> The CLI is scanner.py — argparse, with --json and --md flags for the report files and --quiet for a one-line summary. The exit code is part of the design: 0 means no Critical or High findings, 1 means there are some, 2 means the config file was missing or invalid.
>
> The scanner, src/scanner.py, loads the file — json for .json, PyYAML for .yaml — validates that it is a mapping, and then runs every check through a registry. The checks live in src/checks.py, and each one is a small pure function: it takes one resource dict and returns either a Finding or None. For example, the public-bucket check returns a Critical finding with check id S3_PUBLIC, the CIS 2.1.1 control, a description, and the fix — enable Block Public Access. The security-group check is the most interesting one: it looks at each rule, checks whether the source is 0.0.0.0/0, and then whether the port range covers a sensitive port like SSH 22 or PostgreSQL 5432 — including ranges like 20-25, not just single ports. Ports 80 and 443 are deliberately not flagged, because a public web server needs them.
>
> Findings are a dataclass with check id, title, severity, resource, framework mapping, description, and remediation, and they are sorted Critical first so the most urgent items are on top. The report module renders them three ways: console, JSON, and Markdown.
>
> On the real runs: the clean environment has 1 finding — a Low, versioning off on one bucket — and exits 0. The misconfigured one has 16 findings — 3 Critical, 8 High, 4 Medium, 1 Low — including a public bucket, a public database, and a security group open to all traffic. The mixed one has 7.
>
> I tested it with pytest — 46 tests — every check with a triggering and a non-triggering case, the severity ordering, config error handling, report generation, and the CLI exit codes. The limits are honest: it reads static files, not live cloud state, it has only 12 check types, and the counts are a self-consistency check because I wrote the samples myself."

## Challenges

1. **Deciding what counts as a finding.** My first instinct was to flag any port open to `0.0.0.0/0`. Then I realised a public web server needs ports 80 and 443 open — flagging those would make the tool useless for real websites. I had to learn which ports are actually sensitive (SSH, RDP, database ports) and build a list, and treat "all ports open" as a separate, Critical check.
2. **Port ranges.** A rule that says `20-25` does not contain the number 22 as a string, so a simple equality check misses it. I wrote a helper that parses a range and checks whether a sensitive port falls inside it — and then had to handle the special values `all` and `0-65535`.
3. **Severity judgement.** I had to decide, for each check, whether it was Critical, High, Medium or Low — and defend the choice. A public database is Critical because it is directly reachable; an old access key is only Medium because it needs a leak first. That forced me to think about exploitability, not just "is this bad".
4. **Keeping the samples honest.** It was tempting to make the "clean" environment find zero issues, but a completely clean sample would not show that the scanner can still report a Low finding. I left versioning off on one bucket so the clean run still demonstrates a finding and a PASS verdict.
5. **The architecture diagram.** My first version had text overflowing its box. I fixed it by shortening the label, then re-rendered and checked the image visually — a reminder that generated artefacts need to be looked at, not just generated.

## Failures and what I learned

- **The first diagram was wrong in a small way, and I almost shipped it.** The Tests box text ran outside its border. Lesson: always open generated images and look at them.
- **I first wrote the test counts from memory into the docs, and two of the percentages were wrong.** I caught it by comparing against the saved pytest output and spliced the real output in programmatically. Lesson: never transcribe test output by hand — copy the real output.
- **An early version of the wildcard-policy check flagged any policy with `Action: "*"`**, even when it applied to a single bucket. That is broad, but it is not full admin access. I changed the check to require both `*` actions and `*` resources. Lesson: a check that over-flags teaches people to ignore the tool.

## Learnings

- CIS Benchmark controls are a practical checklist, not just theory — each one maps to a concrete setting you can check.
- Severity is about exploitability and impact, not about how "bad" something feels.
- A scanner is only useful if every finding comes with a fix; otherwise it is just a list of problems.
- Tests that assert exact counts on the sample files catch regressions in the checks immediately — if I change a check, the sample counts change and a test fails.
- Synthetic data has a limit: because I wrote the samples, the results prove the code works as designed, not that it would work on real infrastructure. Saying that out loud is part of the work.

## Q&A — 25 questions and answers

**1. What does this project do?**
It scans a synthetic cloud configuration file (JSON or YAML) for common misconfigurations — public buckets, open security groups, unencrypted storage, missing MFA, wildcard IAM policies, disabled logging — and reports each finding with a severity, the CIS Benchmark control it maps to, and a remediation step, in console, JSON, or Markdown form.

**2. Why did you build it?**
I am transitioning into cybersecurity and kept seeing cloud security, AWS, IAM, and CIS Benchmarks in job postings. I wanted hands-on practice with the checks a cloud security engineer runs, not just reading about them.

**3. How does the scanner work, end to end?**
A config file goes into the CLI, the loader parses it (JSON or YAML), the scanner runs every check in the registry over the resources, each check returns a Finding or nothing, findings are sorted by severity, and the report module renders them as console, JSON, or Markdown output.

**4. What is a Finding?**
A dataclass with the check id, title, severity, resource type and name, framework mapping, a description of the problem, and a remediation — the concrete fix. Every finding carries all of these; a finding without a fix would be half a result.

**5. How are severities decided?**
By exploitability and impact. Critical means directly reachable from the internet or total loss of control — a public bucket, a public database, a security group open to all traffic. High is serious exposure or a missing core control — no encryption, no MFA, SSH open to the world. Medium weakens security or investigation — old keys, logging off, weak passwords. Low is a resilience gap, like versioning off.

**6. Why is a public S3 bucket Critical?**
Because anyone on the internet can read — and sometimes write — its contents, with no authentication. Public buckets have caused real data breaches, and CIS 2.1.1 calls for blocking public access.

**7. Why isn't port 80 open to the world flagged?**
Because a public web server needs ports 80 and 443 open to serve traffic. Flagging them would make the scanner cry wolf on every website. Only administrative and database ports (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB, SQL Server, Elasticsearch) are treated as sensitive.

**8. How does the security-group check handle port ranges?**
It parses the range — for example `20-25` — and checks whether any sensitive port falls inside it, so a wide range that happens to include port 22 is still caught. The special values `all` and `0-65535` are treated as "all traffic" and flagged Critical by a separate check.

**9. What is the CIS Benchmark, and why map checks to it?**
The CIS Benchmarks are community consensus checklists for securing systems — in this case, the CIS AWS Foundations Benchmark. Mapping each check to a control (for example, MFA → CIS 1.2) gives the finding a recognised reference, so a reviewer can look it up and a team can prioritise against a standard instead of my opinion.

**10. What is least privilege, and where does it appear in the project?**
Least privilege means giving an identity only the permissions it actually needs. It appears in the wildcard-policy check: a policy with `Action: "*"` on `Resource: "*"` is full admin access, which violates least privilege, so it is flagged High with a fix to list only the needed actions and resources.

**11. Why is MFA a High finding and not Critical?**
A user without MFA is still protected by their password — an attacker needs to steal or guess it first. That is a serious gap, but not the same as a resource that is already open to the internet with no authentication at all. Severity is about how directly exploitable the issue is.

**12. Why does the CLI have exit codes?**
So the scanner can be used in a script or a CI pipeline: exit 0 means no Critical or High findings, exit 1 means there are some, exit 2 means the config file was missing or invalid. A pipeline can fail a build on exit 1 without parsing the report text.

**13. Why does the scanner only read local files instead of calling the AWS API?**
Three reasons: safety — it needs no credentials, so there is nothing to leak and nothing to accidentally change; reproducibility — the same file always gives the same result; and testability — the checks are pure functions over a dict, so they are easy to unit-test. Real tools like Prowler do call the API, and that is a future step, but only against a lab account I own, read-only, with permission.

**14. What is in the three sample environments, and why three?**
A clean one (1 Low finding) to show what a good config looks like and that the scanner can pass; a misconfigured one (16 findings) to show the full range of checks; and a mixed one in YAML (7 findings) to show a realistic middle ground and that YAML input works. All names and IPs are invented.

**15. How did you test it?**
46 pytest tests: every check with a triggering and a non-triggering case, severity ordering, config loading and error handling (missing file, bad JSON, wrong format, top-level list), report generation in all three formats, and the CLI exit codes. The tests also assert the exact finding counts for each sample file, so changing a check breaks a test immediately.

**16. What did the tests actually prove?**
That the checks, severity mapping, reports, and exit codes work as designed on the three synthetic samples. They do not prove the scanner would work on real cloud infrastructure — I wrote the samples myself, so the counts are a self-consistency check, not an independent evaluation.

**17. What is the difference between a false positive and a finding that is intentional?**
A false positive is when the check is wrong — for example, flagging something that is not actually misconfigured. An intentional finding is when the check is right but the exposure is deliberate — for example, a bucket that is public on purpose to host a website. The scanner cannot tell those apart; a human has to review the finding and decide. That is why the remediation and the context matter.

**18. How would you add a new check?**
Write one function in `src/checks.py` that takes a resource dict and returns a Finding or None, add one line to the `CHECKS` registry, and add two tests — one that triggers it and one that does not. Nothing else needs to change, because the scanner and the reports work from the registry.

**19. What would you do differently if this scanned a real account?**
Read live state through the AWS API in read-only mode, handle pagination and throttling, map findings to real resource ARNs, add suppression for known-intentional exposures with a reason and an expiry, and never auto-remediate without human review.

**20. How does this relate to tools like Prowler or ScoutSuite?**
It is the same idea at a much smaller scale: read a configuration, run checks against a benchmark, report findings by severity. Prowler runs hundreds of checks against a live AWS account; mine runs 11 checks against a local file. The architecture — checks, findings, severity, reports — is deliberately similar so I learn the shape of the real tools.

**21. What is CloudTrail, and why does it matter that it is off?**
CloudTrail records API activity in an AWS account — who did what, when, from where. If it is off, there is no audit trail, so after an incident you cannot reconstruct what happened. That is why CIS 3.1 requires it, and why the check is Medium: it does not cause a breach, but it makes every breach harder to investigate.

**22. Why is encryption at rest a High finding?**
Without it, data is stored in plain form, so anyone who gains access to the underlying storage — or to a snapshot or backup — can read it. Encryption does not stop an attacker who already has valid credentials, but it is a basic defence-in-depth control, and CIS requires it for both S3 and RDS.

**23. What did you learn about IAM from this project?**
That IAM is where most cloud breaches start: identities, not networks. Missing MFA, old keys, and wildcard policies are all identity problems, and they are cheap to fix compared with rebuilding a network. Least privilege is the principle behind all of it.

**24. What are the project's limitations?**
It only reads static files, not live state; it has 12 check types where the CIS Benchmark has many more; it only models AWS-style resources; it cannot tell an intentional exposure from a mistake; and its results are synthetic — the samples were written by me, so the counts prove the code works as designed, not that it would catch real misconfigurations.

**25. What would you build next?**
More checks (EBS encryption, KMS rotation, VPC flow logs, GuardDuty), parsing real Terraform and CloudFormation files instead of my own schema, a severity-override and suppression file, and eventually read-only live scanning against a lab account I own — plus Azure and GCP equivalents.
