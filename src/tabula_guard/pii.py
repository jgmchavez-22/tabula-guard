"""
High-precision PII detection engine with Luhn validation for credit cards.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class PIIViolation:
    row: int
    column: str
    pii_type: str
    masked_value: str


class PIIScanner:
    EMAIL_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )
    PHONE_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
    )
    SSN_TIN_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:\d{3}-\d{2}-\d{4}|\d{3}-\d{3}-\d{3})\b"
    )
    CARD_CANDIDATE_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:\d[ -]*?){13,19}\b"
    )

    @classmethod
    def scan_value(cls, val: str, row_idx: int, col_name: str) -> list[PIIViolation]:
        violations: list[PIIViolation] = []
        if not val or not isinstance(val, str):
            return violations

        # 1. Email check
        if cls.EMAIL_PATTERN.search(val):
            violations.append(
                PIIViolation(
                    row=row_idx,
                    column=col_name,
                    pii_type="EMAIL",
                    masked_value=cls._mask_email(val),
                )
            )

        # 2. Credit Card check with Luhn validation
        card_matches = cls.CARD_CANDIDATE_PATTERN.findall(val)
        for match in card_matches:
            digits = re.sub(r"\D", "", match)
            if 13 <= len(digits) <= 19 and cls._luhn_check(digits):
                violations.append(
                    PIIViolation(
                        row=row_idx,
                        column=col_name,
                        pii_type="CREDIT_CARD",
                        masked_value=f"****-****-****-{digits[-4:]}",
                    )
                )
                break

        # 3. SSN / Tax ID check
        if cls.SSN_TIN_PATTERN.search(val):
            violations.append(
                PIIViolation(
                    row=row_idx,
                    column=col_name,
                    pii_type="SSN_OR_TAX_ID",
                    masked_value="***-**-****",
                )
            )

        # 4. Phone check (only if not already flagged as credit card or tax id)
        if not violations and cls.PHONE_PATTERN.search(val):
            violations.append(
                PIIViolation(
                    row=row_idx,
                    column=col_name,
                    pii_type="PHONE_NUMBER",
                    masked_value=cls._mask_phone(val),
                )
            )

        return violations

    @staticmethod
    def _luhn_check(digits: str) -> bool:
        """Luhn algorithm verification to eliminate false positive number sequences."""
        total = 0
        reverse_digits = digits[::-1]
        for idx, char in enumerate(reverse_digits):
            n = int(char)
            if idx % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        return total % 10 == 0

    @staticmethod
    def _mask_email(email: str) -> str:
        parts = email.split("@")
        if len(parts) != 2:
            return "***@***"
        user, domain = parts
        masked_user = user[0] + "***" if len(user) > 1 else "***"
        return f"{masked_user}@{domain}"

    @staticmethod
    def _mask_phone(phone: str) -> str:
        digits = re.sub(r"\D", "", phone)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}"
        return "***-***-****"
