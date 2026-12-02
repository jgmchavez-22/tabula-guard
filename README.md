# tabula-guard

[![CI](https://github.com/jgmchavez-22/tabula-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/jgmchavez-22/tabula-guard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

> Zero-config pre-commit hook and CLI auditor that stops unmasked PII, schema drift, and null pollution before tabular data is committed to Git.

---

## Why tabula-guard?

Accidentally committing production customer CSVs, CRM exports, or analytics dumps containing unmasked Personally Identifiable Information (emails, phone numbers, credit cards, tax IDs) triggers immediate data compliance breaches (GDPR, CCPA, Philippine Data Privacy Act).

Furthermore, silent schema drift (e.g. an upstream API changing column names or dumping empty columns) corrupts downstream data pipelines before it is detected in production.

`tabula-guard` provides a fast, zero-dependency auditor designed to run as a **Git pre-commit hook** or in **CI/CD pipelines**. It blocks contaminated commits with clear terminal diagnostics and masked violation snippets.

---

## Key Features

- **High-Precision PII Detection:**
  - **Emails:** RFC-compliant regex scanning.
  - **Credit Cards:** Digits pattern with **Luhn algorithm checksum validation** (eliminating false positives on arbitrary numeric IDs).
  - **Social Security / Tax Identification Numbers (SSN/TIN).**
  - **Phone Numbers:** Domestic and international formats.
- **Schema Drift Enforcement:**
  - Compares staged CSV headers against a simple JSON schema contract. Flags missing or unexpected columns.
- **Null Pollution Thresholds:**
  - Flags columns exceeding configurable null/empty rate thresholds (default: 50%).
- **Pre-Commit Integration:**
  - Native `.pre-commit-hooks.yaml` support for one-line configuration.

---

## Pre-Commit Setup (Recommended)

Add `tabula-guard` to your repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/jgmchavez-22/tabula-guard
    rev: v0.1.0
    hooks:
      - id: tabula-guard
        args: ["--max-null-rate", "0.40"]
```

Run against all files:
```bash
pre-commit run tabula-guard --all-files
```

---

## Standalone CLI Usage

```bash
# Install from GitHub
pip install git+https://github.com/jgmchavez-22/tabula-guard.git

# Audit single or multiple CSV files
tabula-guard data/users.csv data/transactions.csv

# Audit with a strict schema contract
tabula-guard data/*.csv --schema schemas/users_contract.json

# Audit with a custom null rate threshold (fail if >25% empty)
tabula-guard data/leads.csv --max-null-rate 0.25
```

---

## Architecture, Stack & Test Coverage

- **Language & Packaging:** Python (3.10–3.13), Hatchling (zero runtime dependencies)
- **Validation Engines:** RFC-compliant email regex, Luhn checksum validator for credit cards, SSN/TIN & phone regex, JSON schema drift contract checks, configurable null-rate thresholds
- **Quality & CI:** 15 automated unit and integration tests (~90% coverage), GitHub Actions matrix CI (Python 3.10–3.13), `ruff`, and `mypy`

## Development & Testing

```bash
git clone https://github.com/jgmchavez-22/tabula-guard.git
cd tabula-guard

pip install -e .[test,dev]

# Run pytest suite with coverage
pytest --cov=tabula_guard --cov-report=term-missing

# Run linting and type checks
ruff check .
ruff format --check .
mypy src
```

---

## License

Distributed under the **MIT License**. See `LICENSE` for details.

Authored by **Jan Gabriel Chavez** ([@jgmchavez-22](https://github.com/jgmchavez-22)).  
Database Management & Workflow Automation Specialist | Certified in Cybersecurity (ISC2 CC).
