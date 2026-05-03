# Project 40 — DLP Scanner

![Language](https://img.shields.io/badge/language-Python-blue)
![Tests](https://img.shields.io/badge/tests-126%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

In 2019 the Capital One breach exposed over 100 million customer records after a misconfigured WAF allowed an attacker to read AWS metadata — but the root cause that amplified the damage was that sensitive PII had proliferated across dozens of S3 buckets and configuration files, far beyond the systems that actually needed it. Data Loss Prevention scanning exists precisely to catch that sprawl: before a breach, developers accidentally commit API keys to GitHub; database exports land in world-readable storage; log files accumulate full credit-card numbers. A DLP scanner continuously scans source trees, CI pipelines, and data directories for PII, PHI, financial account data, and credentials, giving security teams the visibility needed to contain sensitive data before it escapes its intended boundary.

## Features

- **15 detection rules** spanning six data categories: PII, PHI, Financial, Credentials, Government ID, Contact
- **Regulation tagging** — every match is annotated with applicable frameworks: GDPR, HIPAA, PCI-DSS, CCPA, GENERAL
- **Luhn algorithm** validation eliminates credit-card false positives
- **SSN area-code validation** rejects 000, 666, 900–999, all-same, and sequential patterns
- **Smart redaction** — matched values are partially masked in output; raw data never leaves the report
- **Context snippets** — a 30-character window around each match for quick triage without over-exposure
- **Recursive directory scanner** with skip lists for `.git`, `node_modules`, `__pycache__`, `venv`, etc.
- **Binary-file detection** — 30+ binary extensions skipped automatically
- **CLI filters** — `--min-severity`, `--regulation`, `--no-recursive`, `--json`
- **stdin support** — pipe any text directly into the scanner

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.10+ |
| Regex engine | `re` (stdlib) |
| Validation | Luhn algorithm, SSN area-code rules |
| Output formats | Plain text, JSON |
| CLI | `argparse` (stdlib) |
| Tests | pytest 8 |

## Project Structure

```
40-dlp-scanner/
├── src/
│   ├── __init__.py
│   ├── models.py       # Severity, Regulation, DataCategory, Match, ScanReport
│   ├── rules.py        # 15 DLP rules + Luhn + SSN validators
│   ├── scanner.py      # scan_text, scan_file, scan_directory
│   ├── report.py       # render_text, render_json
│   └── cli.py          # argparse entry point
├── tests/
│   └── test_dlp_scanner.py   # 126 tests
├── requirements.txt
├── pytest.ini
└── LICENSE
```

## Usage

```bash
# Scan a single file
python -m src.cli path/to/file.py

# Scan a directory recursively
python -m src.cli /path/to/project/

# Scan stdin
cat dump.sql | python -m src.cli

# JSON output, CRITICAL only, PCI-DSS findings
python -m src.cli /data/ --json --min-severity CRITICAL --regulation PCI-DSS

# Flat scan (no subdirectories)
python -m src.cli /logs/ --no-recursive
```

### Example Output

```
====================================================================
  DATA LOSS PREVENTION SCAN REPORT
====================================================================
  Files scanned   : 12
  Affected files  : 3
  Total matches   : 7
  Severity        : 2 CRITICAL  3 HIGH  2 MEDIUM  0 LOW
  Regulations     : GDPR:5  PCI-DSS:2  HIPAA:1

  FILE: src/config.py
!![CRITICAL ] [CREDENTIALS] AWS Access Key  line 14
       Value   : AK****LE
       Context : os.environ['KEY'] = [MATCH] # prod
       Regs    : GENERAL

  FILE: data/users.csv
  [MEDIUM   ] [CONTACT] Email Address  line 1
       Value   : ad****om
       Context : name,email,[MATCH],phone
       Regs    : GDPR,CCPA,HIPAA
```

## Running Tests

```bash
pip install -r requirements.txt
pytest
```

## References

- [NIST SP 800-122 — Guide to Protecting PII](https://csrc.nist.gov/publications/detail/sp/800-122/final)
- [HIPAA Safe Harbor De-identification](https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html)
- [PCI DSS v4.0 — Requirement 3: Protect Stored Account Data](https://www.pcisecuritystandards.org/)
- [Luhn Algorithm](https://en.wikipedia.org/wiki/Luhn_algorithm)
- [IRS SSN Area Code Restrictions](https://www.ssa.gov/employer/stateweb.htm)

## License

MIT License — Responsible Use Guidelines apply. See [LICENSE](LICENSE) for full terms.
