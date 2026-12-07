# Ownership — how to make this project yours

This project was built with AI as a tutor and pair-programmer. The code is mine to explain, change, and defend — but only if I actually understand it. This file is the plan for proving that, to a recruiter and to myself.

## What I did

- I chose the project, the scope, and the checks, based on what I kept seeing in cybersecurity job postings (AWS, CIS Benchmarks, IAM, least privilege).
- I wrote the sample environments by hand, deciding which misconfigurations each one should contain.
- I read every file the AI helped write, ran the scanner and the tests myself, and fixed the diagram when the text overflowed.
- I wrote the interview answers in `docs/INTERVIEW_PREP.md` in my own words.

## What I can do live (and should practise)

1. **Run the scanner** on each sample file and explain the output as it appears — why the misconfigured environment fails with 16 findings and the clean one passes with 1 Low finding.
2. **Add a new check live.** For example: "flag any database without automated backups" — one function in `src/checks.py`, one line in the registry, one test. If I can do that in front of someone, the project is clearly mine.
3. **Break it on purpose.** Change a sample config (make a bucket public, open SSH to the world), re-run the scan, and show the finding count change.
4. **Walk through one check line by line** — for example `check_security_group_rule` — and explain the port-range logic and why port 80 is not flagged.
5. **Explain a design decision** — why the scanner reads local files instead of calling the AWS API (no credentials, safe to demo, easy to test).

## What I will not claim

- I will not claim this scanned a real cloud account, prevented a real incident, or improved any real security posture. All results are from synthetic lab data.
- I will not claim a detection accuracy, a false-positive rate, or any performance number. I have no data to support one.
- I will not claim I know AWS deeply. I know the concepts this project covers — S3 public access, security groups, IAM, MFA, least privilege, CIS Benchmarks — and I am learning the rest.

## If someone asks "did you really build this?"

- Show the git history: the project was built in logical commits, not pasted in one go.
- Open `src/checks.py` and explain any check they point at.
- Add a check live, as in step 2 above.
- Show `docs/DEVELOPMENT_LOG.md` — the decisions and mistakes along the way.

## Pushing to GitHub

The local repo has no remote. To publish it under your own account:

```bash
git remote add origin https://github.com/<your-username>/cloud-security-misconfiguration-scanner.git
git branch -M main
git push -u origin main
```

Make sure the git author is your own name and email first:

```bash
git config user.name "Your Name"
git config user.email "you@example.com"
```
