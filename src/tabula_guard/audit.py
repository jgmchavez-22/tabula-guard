"""
Tabular file audit engine for schema drift, null contamination, and PII leakage.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from tabula_guard.pii import PIIScanner, PIIViolation


@dataclass
class AuditReport:
    file_path: str
    total_rows: int = 0
    columns: list[str] = field(default_factory=list)
    missing_columns: list[str] = field(default_factory=list)
    unexpected_columns: list[str] = field(default_factory=list)
    high_null_columns: dict[str, float] = field(default_factory=dict)
    pii_violations: list[PIIViolation] = field(default_factory=list)

    @property
    def has_failures(self) -> bool:
        return bool(
            self.missing_columns
            or self.unexpected_columns
            or self.high_null_columns
            or self.pii_violations
        )


def audit_csv(
    file_stream: TextIO,
    file_name: str,
    expected_columns: list[str] | None = None,
    max_null_rate: float = 0.50,
    scan_pii: bool = True,
) -> AuditReport:
    report = AuditReport(file_path=file_name)
    reader = csv.DictReader(file_stream)

    if not reader.fieldnames:
        return report

    report.columns = list(reader.fieldnames)

    # 1. Schema drift checks
    if expected_columns:
        report.missing_columns = [
            c for c in expected_columns if c not in report.columns
        ]
        report.unexpected_columns = [
            c for c in report.columns if c not in expected_columns
        ]

    null_counts: dict[str, int] = {c: 0 for c in report.columns}

    # 2. Row by row streaming audit
    for row_idx, row in enumerate(reader, start=2):
        report.total_rows += 1
        for col in report.columns:
            val = (row.get(col) or "").strip()
            if not val:
                null_counts[col] += 1
            elif scan_pii:
                violations = PIIScanner.scan_value(val, row_idx, col)
                if violations:
                    report.pii_violations.extend(violations)

    # 3. Null rate calculation
    if report.total_rows > 0:
        for col, count in null_counts.items():
            rate = count / report.total_rows
            if rate > max_null_rate:
                report.high_null_columns[col] = round(rate, 3)

    return report


def load_schema_contract(schema_path: Path) -> list[str]:
    with open(schema_path, encoding="utf-8") as f:
        data = json.load(f)
        if isinstance(data, list):
            return [str(c) for c in data]
        if isinstance(data, dict) and "columns" in data:
            return [str(c) for c in data["columns"]]
        raise ValueError("Invalid schema format. Expected list or {'columns': [...]}")
