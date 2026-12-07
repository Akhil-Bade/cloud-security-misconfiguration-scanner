# Limitations

Honest limits of this project. I would rather list them here than have a recruiter find them.

## Synthetic data only

- The scanner has only ever run on three config files I wrote myself. It has never scanned a real cloud account, a real Terraform file, or a real CloudFormation template.
- Because I wrote both the checks and the sample data, the finding counts (1, 7, 16) are a self-consistency check, not an independent evaluation. They prove the code does what I designed it to do, not that it would catch real misconfigurations in the wild.
- No accuracy, precision, recall, or false-positive rate is claimed — I have no labelled real-world data to measure those against, and I will not invent numbers.

## Static files, not live state

- The scanner reads a file. It cannot see drift: if the real account changed after the file was exported, the report is stale.
- It cannot check whether a resource is actually in use, whether a rule is attached to anything, or whether traffic really flows through a port. A finding means "the config says this", not "this is being exploited".
- There is no integration with AWS Config, Security Hub, CloudTrail history, or any cloud API — deliberately, so the project needs no credentials.

## Simple rule matching

- Checks are simple if-statements over the config. A real misconfiguration scanner (Prowler, ScoutSuite, Checkov) evaluates far more conditions and understands resource relationships.
- The sensitive-port list is fixed (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB, SQL Server, Elasticsearch). Other risky ports are not checked.
- The scanner does not understand context: a bucket that is public *on purpose* (for example, a public website) is still flagged Critical. In a real review, that finding would need a human to confirm whether the exposure is intended.
- IAM analysis is shallow: it checks for `* : *` policies and missing MFA, but does not analyse policy conditions, permission boundaries, role trust relationships, or privilege escalation paths.

## Coverage

- Only AWS-style resources are modelled (S3-style buckets, security groups, RDS-style databases, IAM, CloudTrail). Azure and GCP equivalents are not covered.
- Only 12 check types. The CIS AWS Foundations Benchmark has many more controls — encryption of EBS volumes, KMS key rotation, VPC flow logs, GuardDuty, and others are not checked.
- The CIS control numbers cited are from the CIS AWS Foundations Benchmark v1.5-style numbering I studied while building this; control numbers shift between benchmark versions, so treat the mapping as a learning guide, not an audit reference.

## No remediation automation

- The scanner suggests fixes in plain English. It does not apply them, and it should not — automatically changing cloud security settings without review would be dangerous.
