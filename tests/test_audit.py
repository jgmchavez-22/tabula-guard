"""
Unit tests for audit_csv and schema contract enforcement.
"""

from __future__ import annotations

import io
from pathlib import Path

from tabula_guard.audit import audit_csv, load_schema_contract


def test_audit_clean_file() -> None:
    csv_text = (
        "user_id,account_tier,signup_date\n"
        "U101,Standard,2026-01-15\n"
        "U102,Enterprise,2026-02-20\n"
    )
    report = audit_csv(io.StringIO(csv_text), "clean.csv")
    assert not report.has_failures
    assert report.total_rows == 2


def test_audit_schema_drift() -> None:
    csv_text = "id,name,unknown_extra_col\n1,Acme,foo\n"
    expected = ["id", "name", "email"]
    report = audit_csv(io.StringIO(csv_text), "drift.csv", expected_columns=expected)
    assert report.has_failures
    assert "email" in report.missing_columns
    assert "unknown_extra_col" in report.unexpected_columns


def test_audit_null_pollution() -> None:
    csv_text = (
        "id,status,description\n1,active,\n2,active,\n3,active,\n4,active,has_text\n"
    )
    # description has 3/4 (75%) empty values
    report = audit_csv(io.StringIO(csv_text), "nulls.csv", max_null_rate=0.50)
    assert report.has_failures
    assert "description" in report.high_null_columns
    assert report.high_null_columns["description"] == 0.75


def test_audit_pii_leakage() -> None:
    csv_text = "id,customer_name,email\n10,John Doe,john@confidential.com\n"
    report = audit_csv(io.StringIO(csv_text), "leaks.csv")
    assert report.has_failures
    assert len(report.pii_violations) == 1
    assert report.pii_violations[0].pii_type == "EMAIL"


def test_load_schema_contract(tmp_path: Path) -> None:
    schema_file = tmp_path / "schema.json"
    schema_file.write_text('["id", "name", "country"]', encoding="utf-8")

    cols = load_schema_contract(schema_file)
    assert cols == ["id", "name", "country"]
