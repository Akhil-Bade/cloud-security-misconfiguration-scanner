# Future work

Ideas I would build next, in the order I would try them. None of these are done yet.

## Near term

1. **More checks.** EBS volume encryption, KMS key rotation, VPC flow logs enabled, GuardDuty enabled, S3 bucket policy checks, root account MFA and root access keys. Each one is one more function in `src/checks.py` plus tests.
2. **Terraform / CloudFormation parsing.** Read `.tf` and CloudFormation templates directly instead of my own JSON/YAML schema, so the scanner works on files a real team actually has.
3. **Severity configuration.** Let the user override a check's severity in a small config file (for example, treat a public bucket as High instead of Critical in a lab account), and let them suppress a known-intentional finding with a reason.
4. **A `--fail-on` flag.** Let the CLI fail only on Critical findings, or on a chosen severity threshold, so a CI pipeline can set its own bar.

## Medium term

5. **HTML report.** A single self-contained HTML report with the severity chart embedded, so the output can be shared without installing anything.
6. **Multi-file scans.** Scan a whole directory of config files and produce one combined report with per-file and per-environment totals.
7. **Azure and GCP resources.** Model the equivalents — Azure storage accounts and NSGs, GCP buckets and firewall rules — with the same check structure and CIS mappings.
8. **Check the scanner against a real benchmark.** Run it against the CIS Benchmark's own example scenarios (or a public benchmark dataset) and record where it agrees and where it misses, so the limitations are measured instead of guessed.

## Longer term

9. **Read-only live scanning (with permission).** Use the AWS SDK in read-only mode against a lab account I own, so the scanner checks live state instead of files — with explicit, documented permission and no write access.
10. **Remediation dry-run.** Generate the exact console steps or Terraform change for each finding, so the fix is one copy-paste away — still never applied automatically.
