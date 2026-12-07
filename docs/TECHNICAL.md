# Technical notes

## The check catalogue

| Check ID | Resource | Trigger | Severity | Framework mapping |
|---|---|---|---|---|
| `S3_PUBLIC` | bucket | `public_access: true` | Critical | CIS 2.1.1 / Well-Architected SEC02 |
| `S3_UNENCRYPTED` | bucket | `encryption_enabled: false` | High | CIS 2.1.1 / 2.1.2 / NIST SC-28 |
| `S3_NO_VERSIONING` | bucket | `versioning_enabled: false` | Low | CIS 2.1.3 / Well-Architected REL10 |
| `SG_OPEN_ALL` | security group rule | protocol `all` (or ports `all`/`0-65535`) from `0.0.0.0/0` or `::/0` | Critical | CIS 5.2 / Well-Architected SEC02 / NIST SC-7 |
| `SG_OPEN_SENSITIVE_PORT` | security group rule | a sensitive port (SSH 22, RDP 3389, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, SQL Server 1433, Elasticsearch 9200) open to `0.0.0.0/0` or `::/0` | High | CIS 5.2 / 5.3 / Well-Architected SEC02 / NIST SC-7 |
| `DB_PUBLIC` | database | `publicly_accessible: true` | Critical | CIS 2.3.3 / Well-Architected SEC02 / NIST SC-7 |
| `DB_UNENCRYPTED` | database | `encryption_enabled: false` | High | CIS 2.3.1 / NIST SC-28 |
| `IAM_NO_MFA` | IAM user | `mfa_enabled: false` | High | CIS 1.2 / NIST IA-2 |
| `IAM_OLD_ACCESS_KEY` | IAM user | `access_key_age_days > 90` | Medium | CIS 1.4 / NIST IA-5 |
| `IAM_WILDCARD_POLICY` | IAM policy | `actions` contains `*` **and** `resources` contains `*` | High | CIS 1.16 / Well-Architected SEC03 / NIST AC-6 |
| `LOGGING_DISABLED` | logging | `cloudtrail_enabled: false` | Medium | CIS 3.1 / NIST AU-2 |
| `PASSWORD_POLICY_WEAK` | password policy | minimum length < 14, or uppercase/numbers/symbols not required, or max age > 90 days | Medium | CIS 1.5–1.11 / NIST IA-5 |

That is 12 check IDs produced by 11 check functions (`check_security_group_rule` produces both `SG_OPEN_ALL` and `SG_OPEN_SENSITIVE_PORT`).

## Deliberate decisions in the checks

- **Port 80 and 443 open to the world are not flagged.** A public web server needs them. Only administrative and database ports are treated as sensitive, and a rule that opens *all* ports is always Critical.
- **Port ranges are handled, not just single ports.** A rule with `port_range: "20-25"` is checked by seeing whether any sensitive port falls inside the range, so a wide range that happens to include SSH is still caught.
- **The wildcard-policy check needs both `*` actions *and* `*` resources.** A policy with `Action: "*"` on one specific bucket is broad but not full admin; the check targets the genuinely dangerous combination.
- **Missing fields are treated as the insecure default for encryption/MFA.** If a config omits `encryption_enabled`, the check flags it — silently assuming a resource is encrypted would hide a real gap. The one exception is `access_key_age_days`: if no key age is recorded, there is nothing to rotate, so no finding is raised.
- **The password policy check reports all the problems it finds** in one finding (for example, "minimum length is 8; does not require symbols; passwords expire only after 180 days") instead of one finding per problem.

## Config format

A config is a mapping with these optional sections:

```yaml
name: my-environment
description: What this environment is for.
buckets:
  - name: app-data
    public_access: false
    encryption_enabled: true
    versioning_enabled: true
security_groups:
  - name: web-sg
    rules:
      - protocol: tcp
        port_range: "80"
        source: 0.0.0.0/0
databases:
  - name: app-db
    engine: postgres
    publicly_accessible: false
    encryption_enabled: true
iam_users:
  - name: alice
    mfa_enabled: true
    access_key_age_days: 30
iam_policies:
  - name: AppReadOnly
    actions: [s3:GetObject]
    resources: ["arn:aws:s3:::app-data/*"]
logging:
  cloudtrail_enabled: true
  log_retention_days: 90
password_policy:
  minimum_length: 14
  require_uppercase: true
  require_lowercase: true
  require_numbers: true
  require_symbols: true
  max_age_days: 90
```

Any section may be omitted; missing sections are simply not checked. A file that is not a mapping, or that cannot be parsed, raises `ConfigError` and the CLI exits with code 2.

## Report formats

- **Console** (`render_console`): a human-readable report — resource counts, severity totals, every finding with its check id, framework, description and remediation, and a PASS/FAIL verdict.
- **JSON** (`render_json`): the full `ScanResult` as JSON — environment, resource counts, severity summary, per-check counts, and every finding. Sorted keys and indent 2, so reports diff cleanly.
- **Markdown** (`render_markdown`): a shareable report with a severity table, a findings section, a per-check table, and the verdict.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed, no Critical or High findings |
| 1 | Scan completed, at least one Critical or High finding |
| 2 | Config file missing, unreadable, wrong format, or not a mapping |

## What the scanner does not do

- It never connects to AWS or any cloud provider. There is no boto3, no credentials, no API call anywhere in the code.
- It does not check live state, network reachability, or whether a rule is actually in use — it reads what the file says.
- It does not score or rank environments against each other; the severity counts are the whole "score".
