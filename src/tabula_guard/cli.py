"""
CLI entrypoint for tabula-guard pre-commit hook and pipeline auditor.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tabula_guard import __version__
from tabula_guard.audit import audit_csv, load_schema_contract


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tabula-guard",
        description=(
            "Zero-config tabular schema drift and PII leakage auditor for Git hooks."
        ),
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=str,
        help="CSV or tabular files to audit (passed automatically by pre-commit)",
    )
    parser.add_argument(
        "--schema",
        type=str,
        default=None,
        help="Path to JSON schema contract containing expected columns list",
    )
    parser.add_argument(
        "--max-null-rate",
        type=float,
        default=0.50,
        help="Maximum allowed null rate per column before flagging (default: 0.50)",
    )
    parser.add_argument(
        "--no-pii",
        action="store_true",
        help="Disable PII scanning",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(args: list[str] | None = None) -> int:
    parser = build_parser()
    parsed = parser.parse_args(args)

    if not parsed.files:
        return 0

    expected_cols = None
    if parsed.schema:
        try:
            expected_cols = load_schema_contract(Path(parsed.schema))
        except Exception as err:
            sys.stderr.write(f"Error loading schema file: {err}\n")
            return 1

    total_failures = 0

    for file_path_str in parsed.files:
        path = Path(file_path_str)
        if not path.is_file() or path.suffix.lower() not in [".csv", ".tsv"]:
            continue

        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                report = audit_csv(
                    f,
                    file_name=path.name,
                    expected_columns=expected_cols,
                    max_null_rate=parsed.max_null_rate,
                    scan_pii=not parsed.no_pii,
                )
        except Exception as err:
            sys.stderr.write(f"[{path.name}] Failed to audit: {err}\n")
            total_failures += 1
            continue

        if report.has_failures:
            total_failures += 1
            sys.stderr.write(f"\n❌ [tabula-guard] Violations detected in: {path}\n")
            if report.missing_columns:
                sys.stderr.write(f"   Missing columns: {report.missing_columns}\n")
            if report.unexpected_columns:
                sys.stderr.write(f"   Unexpected: {report.unexpected_columns}\n")
            if report.high_null_columns:
                sys.stderr.write(f"   High null rate: {report.high_null_columns}\n")
            if report.pii_violations:
                sys.stderr.write(
                    f"   PII violations ({len(report.pii_violations)} found):\n"
                )
                for v in report.pii_violations[:5]:
                    sys.stderr.write(
                        f"     - Row {v.row}, Col '{v.column}': "
                        f"[{v.pii_type}] {v.masked_value}\n"
                    )
                if len(report.pii_violations) > 5:
                    rem = len(report.pii_violations) - 5
                    sys.stderr.write(f"     ... and {rem} more\n")

    if total_failures > 0:
        sys.stderr.write(
            f"\n⛔ Audit failed with {total_failures} contaminated file(s).\n"
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
