"""
Integration tests for tabula-guard CLI.
"""

from __future__ import annotations

from pathlib import Path

from tabula_guard.cli import main


def test_cli_clean_file(tmp_path: Path) -> None:
    csv_file = tmp_path / "valid.csv"
    csv_file.write_text("id,department\n1,Finance\n2,Engineering\n", encoding="utf-8")

    exit_code = main([str(csv_file)])
    assert exit_code == 0


def test_cli_blocks_pii_file(tmp_path: Path) -> None:
    csv_file = tmp_path / "bad.csv"
    csv_file.write_text("id,email\n1,leaked@secret.org\n", encoding="utf-8")

    exit_code = main([str(csv_file)])
    assert exit_code == 1


def test_cli_schema_contract(tmp_path: Path) -> None:
    csv_file = tmp_path / "data.csv"
    csv_file.write_text("id,wrong_col\n1,val\n", encoding="utf-8")

    schema_file = tmp_path / "contract.json"
    schema_file.write_text('["id", "expected_col"]', encoding="utf-8")

    exit_code = main([str(csv_file), "--schema", str(schema_file)])
    assert exit_code == 1


def test_cli_empty_args() -> None:
    assert main([]) == 0
