"""
Unit tests for PIIScanner and Luhn validation.
"""

from __future__ import annotations

from tabula_guard.pii import PIIScanner


def test_email_detection() -> None:
    violations = PIIScanner.scan_value("alice.smith@corporate.com", 2, "email")
    assert len(violations) == 1
    assert violations[0].pii_type == "EMAIL"
    assert "a***@corporate.com" == violations[0].masked_value


def test_phone_detection() -> None:
    violations = PIIScanner.scan_value("+1-555-867-5309", 5, "phone")
    assert len(violations) == 1
    assert violations[0].pii_type == "PHONE_NUMBER"
    assert "***-***-5309" in violations[0].masked_value


def test_credit_card_luhn_valid() -> None:
    # 4532015112830366 is a valid Visa test number passing Luhn
    violations = PIIScanner.scan_value("4532015112830366", 10, "payment_ref")
    assert len(violations) == 1
    assert violations[0].pii_type == "CREDIT_CARD"
    assert violations[0].masked_value == "****-****-****-0366"


def test_credit_card_luhn_invalid() -> None:
    # Arbitrary 16-digit sequence failing Luhn checksum
    violations = PIIScanner.scan_value("1234567890123456", 10, "transaction_id")
    # Should NOT be flagged as credit card because Luhn fails
    card_violations = [v for v in violations if v.pii_type == "CREDIT_CARD"]
    assert len(card_violations) == 0


def test_ssn_detection() -> None:
    violations = PIIScanner.scan_value("123-45-6789", 4, "tax_id")
    assert len(violations) == 1
    assert violations[0].pii_type == "SSN_OR_TAX_ID"


def test_clean_values() -> None:
    assert PIIScanner.scan_value("ORD-98234-XYZ", 1, "order_id") == []
    assert PIIScanner.scan_value("General Merchandise", 1, "category") == []
    assert PIIScanner.scan_value("", 1, "empty") == []
