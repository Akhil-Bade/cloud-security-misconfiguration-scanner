"""Tests for the individual checks in src/checks.py.

Every check is tested twice where it matters: once with a resource that
should trigger it, and once with a resource that should not.
"""

from src.checks import (
    check_bucket_encryption,
    check_bucket_public,
    check_bucket_versioning,
    check_database_encryption,
    check_database_public,
    check_iam_policy_wildcard,
    check_iam_user_mfa,
    check_iam_user_old_key,
    check_logging,
    check_password_policy,
    check_security_group_rule,
    run_all_checks,
)


# --- Storage buckets -------------------------------------------------------

def test_public_bucket_is_critical():
    f = check_bucket_public({"name": "open", "public_access": True})
    assert f is not None
    assert f.check_id == "S3_PUBLIC"
    assert f.severity == "Critical"
    assert "CIS 2.1.1" in f.framework
    assert f.remediation  # every finding must carry a fix


def test_private_bucket_passes():
    assert check_bucket_public({"name": "safe", "public_access": False}) is None


def test_unencrypted_bucket_is_high():
    f = check_bucket_encryption({"name": "plain", "encryption_enabled": False})
    assert f is not None
    assert f.check_id == "S3_UNENCRYPTED"
    assert f.severity == "High"


def test_encrypted_bucket_passes():
    assert check_bucket_encryption({"name": "safe", "encryption_enabled": True}) is None


def test_versioning_disabled_is_low():
    f = check_bucket_versioning({"name": "nov", "versioning_enabled": False})
    assert f is not None
    assert f.check_id == "S3_NO_VERSIONING"
    assert f.severity == "Low"


def test_versioning_enabled_passes():
    assert check_bucket_versioning({"name": "safe", "versioning_enabled": True}) is None


# --- Security groups -------------------------------------------------------

def test_open_all_traffic_is_critical():
    f = check_security_group_rule(
        {"name": "bad"}, {"protocol": "all", "port_range": "all", "source": "0.0.0.0/0"}
    )
    assert f is not None
    assert f.check_id == "SG_OPEN_ALL"
    assert f.severity == "Critical"


def test_open_ssh_to_world_is_high():
    f = check_security_group_rule(
        {"name": "web"}, {"protocol": "tcp", "port_range": "22", "source": "0.0.0.0/0"}
    )
    assert f is not None
    assert f.check_id == "SG_OPEN_SENSITIVE_PORT"
    assert f.severity == "High"
    assert "SSH" in f.title


def test_open_database_port_to_world_is_high():
    f = check_security_group_rule(
        {"name": "db"}, {"protocol": "tcp", "port_range": "5432", "source": "0.0.0.0/0"}
    )
    assert f is not None
    assert f.severity == "High"
    assert "PostgreSQL" in f.title


def test_open_web_port_to_world_is_allowed():
    # Port 80/443 from anywhere is normal for a public web server.
    assert check_security_group_rule(
        {"name": "web"}, {"protocol": "tcp", "port_range": "80", "source": "0.0.0.0/0"}
    ) is None
    assert check_security_group_rule(
        {"name": "web"}, {"protocol": "tcp", "port_range": "443", "source": "0.0.0.0/0"}
    ) is None


def test_ssh_open_only_to_private_network_passes():
    assert check_security_group_rule(
        {"name": "app"}, {"protocol": "tcp", "port_range": "22", "source": "10.0.0.0/16"}
    ) is None


def test_port_range_covering_ssh_is_flagged():
    f = check_security_group_rule(
        {"name": "wide"}, {"protocol": "tcp", "port_range": "20-25", "source": "0.0.0.0/0"}
    )
    assert f is not None
    assert f.severity == "High"


# --- Databases -------------------------------------------------------------

def test_public_database_is_critical():
    f = check_database_public({"name": "prod", "publicly_accessible": True})
    assert f is not None
    assert f.check_id == "DB_PUBLIC"
    assert f.severity == "Critical"


def test_private_database_passes():
    assert check_database_public({"name": "prod", "publicly_accessible": False}) is None


def test_unencrypted_database_is_high():
    f = check_database_encryption({"name": "db", "encryption_enabled": False})
    assert f is not None
    assert f.check_id == "DB_UNENCRYPTED"
    assert f.severity == "High"


# --- IAM -------------------------------------------------------------------

def test_user_without_mfa_is_high():
    f = check_iam_user_mfa({"name": "alice", "mfa_enabled": False})
    assert f is not None
    assert f.check_id == "IAM_NO_MFA"
    assert f.severity == "High"
    assert "CIS 1.2" in f.framework


def test_user_with_mfa_passes():
    assert check_iam_user_mfa({"name": "alice", "mfa_enabled": True}) is None


def test_old_access_key_is_medium():
    f = check_iam_user_old_key({"name": "bob", "access_key_age_days": 120})
    assert f is not None
    assert f.check_id == "IAM_OLD_ACCESS_KEY"
    assert f.severity == "Medium"


def test_recent_access_key_passes():
    assert check_iam_user_old_key({"name": "bob", "access_key_age_days": 30}) is None
    # No key age recorded at all: nothing to flag.
    assert check_iam_user_old_key({"name": "bob"}) is None


def test_wildcard_policy_is_high():
    f = check_iam_policy_wildcard(
        {"name": "Admin", "actions": ["*"], "resources": ["*"]}
    )
    assert f is not None
    assert f.check_id == "IAM_WILDCARD_POLICY"
    assert f.severity == "High"


def test_scoped_policy_passes():
    assert check_iam_policy_wildcard(
        {"name": "ReadOnly", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::x/*"]}
    ) is None


# --- Logging & password policy ----------------------------------------------

def test_logging_disabled_is_medium():
    f = check_logging({"cloudtrail_enabled": False})
    assert f is not None
    assert f.check_id == "LOGGING_DISABLED"
    assert f.severity == "Medium"


def test_logging_enabled_passes():
    assert check_logging({"cloudtrail_enabled": True}) is None


def test_weak_password_policy_is_medium():
    f = check_password_policy(
        {"minimum_length": 8, "require_uppercase": True,
         "require_numbers": True, "require_symbols": False, "max_age_days": 180}
    )
    assert f is not None
    assert f.check_id == "PASSWORD_POLICY_WEAK"
    assert f.severity == "Medium"


def test_strong_password_policy_passes():
    assert check_password_policy(
        {"minimum_length": 14, "require_uppercase": True, "require_lowercase": True,
         "require_numbers": True, "require_symbols": True, "max_age_days": 90}
    ) is None


# --- Registry / ordering ----------------------------------------------------

def test_findings_sorted_by_severity():
    config = {
        "name": "t",
        "buckets": [{"name": "b", "public_access": False,
                     "encryption_enabled": True, "versioning_enabled": False}],
        "iam_users": [{"name": "u", "mfa_enabled": False, "access_key_age_days": 10}],
        "logging": {"cloudtrail_enabled": False},
    }
    findings = run_all_checks(config)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, key=lambda s: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}[s])
    assert findings[0].severity == "High"  # IAM_NO_MFA before Medium/Low
