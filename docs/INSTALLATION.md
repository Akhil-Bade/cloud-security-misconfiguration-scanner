# Installation

## Requirements

- Python 3.10 or newer (developed and tested on Python 3.12.3)
- pip
- No cloud account, no credentials, no internet access needed after install

## Steps

```bash
# 1. Clone the repository (or copy the project folder)
git clone <your-repo-url>
cd cloud-security-misconfiguration-scanner

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

Dependencies: PyYAML (YAML configs), matplotlib (diagrams), pytest (tests). The scanner itself only needs PyYAML; matplotlib and pytest are only for the diagrams and the tests.

## Verify the install

```bash
# Run the tests — expect 46 passed
python -m pytest -q

# Scan the misconfigured sample — expect 16 findings
python scanner.py data/misconfigured_environment.json --quiet

# Scan the clean sample — expect 1 finding, exit code 0
python scanner.py data/clean_environment.json --quiet
echo $?    # 0
```

## Usage

```bash
# Console report (default)
python scanner.py data/mixed_environment.yaml

# Console report + JSON and Markdown reports
python scanner.py data/mixed_environment.yaml \
    --json reports/mixed_environment.json \
    --md reports/mixed_environment.md

# One-line summary only
python scanner.py data/clean_environment.json --quiet
```

Exit codes: `0` = no Critical or High findings, `1` = Critical or High findings present, `2` = config file missing, unreadable, or the wrong format.

## Regenerating the diagrams

```bash
python scripts/make_diagrams.py
# Writes docs/architecture.png and docs/screenshots/findings-by-severity.png
```

The findings chart is built from a real scan of `data/misconfigured_environment.json`, not from hand-typed numbers.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'yaml'`** — the virtual environment is not activated, or `pip install -r requirements.txt` was run in a different environment. Activate `.venv` and reinstall.
- **`Error: Config file not found`** — check the path; the sample files live in `data/`.
- **`Error: Unsupported config format`** — only `.json`, `.yaml` and `.yml` are supported.
- **Exit code 1 after a scan** — that is the scanner working as designed: it found Critical or High findings. Read the report, fix the config, scan again.
