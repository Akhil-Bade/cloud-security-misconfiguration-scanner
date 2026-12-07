"""Check definitions for the Cloud Security Misconfiguration Scanner.

Each check is a small, pure function that takes one resource (a dict from a
synthetic cloud configuration file) and returns either a Finding or None.

Every check carries:
- id: stable check identifier (used in reports and tests)
- title: what the check looks for
- severity: Critical / High / Medium / Low
- framework: the CIS Benchmark control (and AWS Well-Architected / NIST
  concept where relevant) the check maps to
- remediation: the concrete fix a cloud engineer would apply

Checks never touch a real cloud account. They only read the JSON/YAML
configuration file passed on the command line.
"""

from dataclasses import dataclass, field


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEVERITIES = ["Critical", "High", "Medium", "Low"]

# Ports that should never be reachable from the whole internet (0.0.0.0/0).
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    1433: "SQL Server",
    9200: "Elasticsearch",
}


@dataclass
class Finding:
    """One misconfiguration found by one check on one resource."""

    check_id: str
    title: str
    severity: str
    resource_type: str
    resource_name: str
    framework: str
    description: str
    remediation: str

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    def to_dict(self):
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "framework": self.framework,
            "description": self.description,
            "remediation": self.remediation,
        }


def check_bucket_public(bucket):
    """CIS 2.1.1 — S3 bucket must not allow public access."""
    if bucket.get("public_access"):
        return Finding(
            check_id="S3_PUBLIC",
            title="Storage bucket allows public access",
            severity="Critical",
            resource_type="bucket",
            resource_name=bucket.get("name", "unknown"),
            framework="CIS 2.1.1 (AWS S3) / AWS Well-Architected SEC02",
            description=(
                f"Bucket '{bucket.get('name')}' has public access enabled. "
                "Anyone on the internet can read (and possibly write) its contents."
            ),
            remediation=(
                "Enable 'Block Public Access' on the bucket, remove any public "
                "bucket policy or public ACL, and re-check with the bucket's "
                "public-access status. Share objects only through signed URLs "
                "or a private distribution."
            ),
        )
    return None


def check_bucket_encryption(bucket):
    """CIS 2.1.1 / 2.1.2 — S3 bucket must encrypt data at rest."""
    if not bucket.get("encryption_enabled", False):
        return Finding(
            check_id="S3_UNENCRYPTED",
            title="Storage bucket is not encrypted at rest",
            severity="High",
            resource_type="bucket",
            resource_name=bucket.get("name", "unknown"),
            framework="CIS 2.1.1 / 2.1.2 (AWS S3) / NIST SC-28",
            description=(
                f"Bucket '{bucket.get('name')}' has server-side encryption "
                "disabled, so stored objects are readable in plain form if the "
                "underlying storage is accessed."
            ),
            remediation=(
                "Turn on default server-side encryption (SSE-S3 or SSE-KMS) for "
                "the bucket and require encrypted uploads in the bucket policy."
            ),
        )
    return None


def check_bucket_versioning(bucket):
    """CIS 2.1.3 — versioning protects against accidental deletion."""
    if not bucket.get("versioning_enabled", False):
        return Finding(
            check_id="S3_NO_VERSIONING",
            title="Storage bucket versioning is disabled",
            severity="Low",
            resource_type="bucket",
            resource_name=bucket.get("name", "unknown"),
            framework="CIS 2.1.3 (AWS S3) / AWS Well-Architected REL10",
            description=(
                f"Bucket '{bucket.get('name')}' has versioning disabled, so an "
                "overwritten or deleted object cannot be recovered."
            ),
            remediation="Enable versioning on the bucket and add a lifecycle rule "
            "to expire old versions you no longer need.",
        )
    return None


def _port_range_covers(port_range, port):
    """True if a 'from-to' (or single-port) range string includes port."""
    try:
        text = str(port_range).strip().lower()
        if text in ("all", "0-65535", "*"):
            return True
        if "-" in text:
            low, high = text.split("-", 1)
            return int(low) <= port <= int(high)
        return int(text) == port
    except (ValueError, TypeError):
        return False


def _is_open_to_world(source):
    return str(source).strip() in ("0.0.0.0/0", "::/0")


def check_security_group_rule(group, rule):
    """CIS 5.2 / 5.3 — no security group rule may expose sensitive ports
    (or all traffic) to the whole internet."""
    source = rule.get("source", "")
    if not _is_open_to_world(source):
        return None
    port_range = rule.get("port_range", "")
    protocol = str(rule.get("protocol", "tcp")).lower()
    name = group.get("name", "unknown")

    if protocol == "all" or str(port_range).strip().lower() in ("all", "0-65535", "*"):
        return Finding(
            check_id="SG_OPEN_ALL",
            title="Security group allows all traffic from the internet",
            severity="Critical",
            resource_type="security_group",
            resource_name=name,
            framework="CIS 5.2 (AWS EC2) / AWS Well-Architected SEC02 / NIST SC-7",
            description=(
                f"Security group '{name}' allows all protocols and ports from "
                "0.0.0.0/0. Every service behind it is reachable from the internet."
            ),
            remediation=(
                "Remove the 0.0.0.0/0 rule. Allow only the specific ports and "
                "source ranges the workload needs, and prefer private subnets "
                "with a load balancer in front."
            ),
        )

    for port, service in SENSITIVE_PORTS.items():
        if _port_range_covers(port_range, port):
            severity = "High" if port in (22, 3389) else "High"
            return Finding(
                check_id="SG_OPEN_SENSITIVE_PORT",
                title=f"Security group exposes {service} (port {port}) to the internet",
                severity=severity,
                resource_type="security_group",
                resource_name=name,
                framework="CIS 5.2 / 5.3 (AWS EC2) / AWS Well-Architected SEC02 / NIST SC-7",
                description=(
                    f"Security group '{name}' allows {service} on port {port} "
                    "from 0.0.0.0/0. Attackers routinely scan the internet for "
                    f"open administrative and database ports."
                ),
                remediation=(
                    f"Remove the 0.0.0.0/0 rule for port {port}. Reach {service} "
                    "only through a bastion host or VPN, or restrict the source "
                    "to your office / trusted IP ranges."
                ),
            )
    return None


def check_database_public(database):
    """CIS 2.3.3 — databases must not be publicly accessible."""
    if database.get("publicly_accessible"):
        return Finding(
            check_id="DB_PUBLIC",
            title="Database is publicly accessible",
            severity="Critical",
            resource_type="database",
            resource_name=database.get("name", "unknown"),
            framework="CIS 2.3.3 (AWS RDS) / AWS Well-Architected SEC02 / NIST SC-7",
            description=(
                f"Database '{database.get('name')}' is publicly accessible, so "
                "its endpoint can be reached from the internet."
            ),
            remediation=(
                "Set the database to not publicly accessible, place it in a "
                "private subnet, and allow connections only from the application "
                "security group."
            ),
        )
    return None


def check_database_encryption(database):
    """CIS 2.3.1 — databases must encrypt data at rest."""
    if not database.get("encryption_enabled", False):
        return Finding(
            check_id="DB_UNENCRYPTED",
            title="Database is not encrypted at rest",
            severity="High",
            resource_type="database",
            resource_name=database.get("name", "unknown"),
            framework="CIS 2.3.1 (AWS RDS) / NIST SC-28",
            description=(
                f"Database '{database.get('name')}' has storage encryption "
                "disabled, so its data is stored in plain form."
            ),
            remediation="Enable storage encryption (KMS) for the database. For an "
            "existing unencrypted database, take a snapshot, copy it with "
            "encryption enabled, and restore from the encrypted copy.",
        )
    return None


def check_iam_user_mfa(user):
    """CIS 1.2 — IAM users must have MFA enabled (console access)."""
    if not user.get("mfa_enabled", False):
        return Finding(
            check_id="IAM_NO_MFA",
            title="IAM user has no MFA enabled",
            severity="High",
            resource_type="iam_user",
            resource_name=user.get("name", "unknown"),
            framework="CIS 1.2 (AWS IAM) / NIST IA-2",
            description=(
                f"IAM user '{user.get('name')}' has no multi-factor authentication. "
                "A stolen password alone is enough to sign in as this user."
            ),
            remediation=(
                "Enable MFA for the user (virtual MFA device or hardware token) "
                "and enforce it with an IAM policy that denies console access "
                "without MFA."
            ),
        )
    return None


def check_iam_user_old_key(user):
    """CIS 1.4 — access keys should be rotated at least every 90 days."""
    age = user.get("access_key_age_days")
    if age is not None and age > 90:
        return Finding(
            check_id="IAM_OLD_ACCESS_KEY",
            title="IAM access key is older than 90 days",
            severity="Medium",
            resource_type="iam_user",
            resource_name=user.get("name", "unknown"),
            framework="CIS 1.4 (AWS IAM) / NIST IA-5",
            description=(
                f"IAM user '{user.get('name')}' has an access key that is "
                f"{age} days old. Old keys that leak stay usable for longer."
            ),
            remediation="Rotate the access key: create a new key, update the "
            "application that uses it, then deactivate and delete the old key.",
        )
    return None


def check_iam_policy_wildcard(policy):
    """CIS 1.16 — IAM policies must not grant full admin ('*') access."""
    actions = policy.get("actions", []) or []
    resources = policy.get("resources", []) or []
    if "*" in actions and "*" in resources:
        return Finding(
            check_id="IAM_WILDCARD_POLICY",
            title="IAM policy grants full administrative access ('* : *')",
            severity="High",
            resource_type="iam_policy",
            resource_name=policy.get("name", "unknown"),
            framework="CIS 1.16 (AWS IAM) / AWS Well-Architected SEC03 (least privilege) / NIST AC-6",
            description=(
                f"IAM policy '{policy.get('name')}' allows Action '*' on "
                "Resource '*'. Anything using this policy can do anything in "
                "the account."
            ),
            remediation=(
                "Apply least privilege: list only the actions and resources the "
                "workload actually needs, and use AWS Access Analyzer to review "
                "the policy before attaching it."
            ),
        )
    return None


def check_logging(logging_cfg):
    """CIS 3.1 — CloudTrail / audit logging must be enabled."""
    if not logging_cfg.get("cloudtrail_enabled", False):
        return Finding(
            check_id="LOGGING_DISABLED",
            title="Audit logging (CloudTrail) is disabled",
            severity="Medium",
            resource_type="logging",
            resource_name="cloudtrail",
            framework="CIS 3.1 (AWS CloudTrail) / NIST AU-2",
            description=(
                "CloudTrail audit logging is disabled, so API activity in the "
                "account is not recorded. An incident could not be investigated "
                "after the fact."
            ),
            remediation=(
                "Enable CloudTrail in all regions, send logs to a dedicated, "
                "encrypted S3 bucket with log-file validation, and keep logs "
                "for at least 90 days."
            ),
        )
    return None


def check_password_policy(policy):
    """CIS 1.5–1.11 — password policy must require length and complexity."""
    problems = []
    if policy.get("minimum_length", 0) < 14:
        problems.append(f"minimum length is {policy.get('minimum_length')} (should be 14+)")
    for key, label in (
        ("require_uppercase", "uppercase letters"),
        ("require_numbers", "numbers"),
        ("require_symbols", "symbols"),
    ):
        if not policy.get(key, False):
            problems.append(f"does not require {label}")
    if policy.get("max_age_days", 0) > 90:
        problems.append(f"passwords expire only after {policy.get('max_age_days')} days")
    if not problems:
        return None
    return Finding(
        check_id="PASSWORD_POLICY_WEAK",
        title="Password policy is weak",
        severity="Medium",
        resource_type="password_policy",
        resource_name="account-password-policy",
        framework="CIS 1.5–1.11 (AWS IAM) / NIST IA-5",
        description=(
            "The account password policy is weak: " + "; ".join(problems) + "."
        ),
        remediation=(
            "Set a password policy with minimum length 14, requiring uppercase, "
            "lowercase, numbers and symbols, and a maximum age of 90 days. "
            "Prefer MFA and SSO over password-only sign-in."
        ),
    )


# Registry: (config section, check function) — scanner iterates this.
CHECKS = [
    ("buckets", check_bucket_public),
    ("buckets", check_bucket_encryption),
    ("buckets", check_bucket_versioning),
    ("security_groups", None),  # handled specially: one check per rule
    ("databases", check_database_public),
    ("databases", check_database_encryption),
    ("iam_users", check_iam_user_mfa),
    ("iam_users", check_iam_user_old_key),
    ("iam_policies", check_iam_policy_wildcard),
    ("logging", check_logging),
    ("password_policy", check_password_policy),
]


def run_all_checks(config):
    """Run every check over a loaded config dict. Returns a list of Findings."""
    findings = []
    for section, fn in CHECKS:
        if section == "security_groups":
            for group in config.get("security_groups", []) or []:
                for rule in group.get("rules", []) or []:
                    finding = check_security_group_rule(group, rule)
                    if finding:
                        findings.append(finding)
            continue
        value = config.get(section)
        if value is None:
            continue
        if isinstance(value, list):
            for item in value:
                finding = fn(item)
                if finding:
                    findings.append(finding)
        else:
            finding = fn(value)
            if finding:
                findings.append(finding)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id, f.resource_name))
    return findings
