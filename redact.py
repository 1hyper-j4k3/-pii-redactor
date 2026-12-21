#!/usr/bin/env python3
"""Redact personal data from text before it is shared or logged.

Built as a portfolio project: it shows Python, regular expressions,
input validation, and why data protection matters when handling
personal data -- all things a junior developer role asks about.

Usage:
    python redact.py notes.txt            # print redacted text
    python redact.py notes.txt -o out.txt # write to a file
    python redact.py notes.txt --mask     # mask instead of blanking
    echo "mail me at a@b.co.uk" | python redact.py -

There is also a simple window version:  python gui.py
"""

import argparse
import re
import sys
from collections import Counter

# Each pattern is (label, compiled regex). Order matters: longer, more
# specific things (card numbers) run before shorter ones (phone numbers),
# so a card number is never half-eaten by the phone pattern.
PATTERNS = [
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    # NHS number: 10 digits, often written 3-3-4, e.g. 943 476 5919.
    # Candidates are only redacted if the Modulus 11 check passes.
    ("NHS", re.compile(r"\b\d{3}\s?\d{3}\s?\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # UK National Insurance number, e.g. AB 12 34 56 C
    ("NI_NUMBER", re.compile(r"\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b", re.I)),
    # UK sort code, e.g. 12-34-56
    ("SORT_CODE", re.compile(r"\b\d{2}-\d{2}-\d{2}\b")),
    # IPv4 address, e.g. 192.168.1.45. Runs before PHONE: the pattern
    # is the more specific one (four dot-separated groups), so a dotted
    # quad is claimed as an IP candidate before the looser phone
    # digit-run gets a chance to nibble at its digits. Candidates are
    # only redacted if every octet is in range (see ip_ok).
    ("IP_ADDRESS", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    # UK phone: +44 or 0, then 10 digits, spaces allowed
    ("PHONE", re.compile(r"(?:\+44\s?|(?<!\d)0)(?:\d\s?){9}\d\b")),
    # UK postcode, e.g. ME15 0BJ
    ("POSTCODE", re.compile(r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b", re.I)),
]


def luhn_ok(digits: str) -> bool:
    """Check a card number with the Luhn algorithm.

    This stops us redacting every long number (order IDs, references)
    and only catching numbers that could really be payment cards.
    """
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def nhs_ok(digits: str) -> bool:
    """Check an NHS number with the Modulus 11 algorithm.

    The first nine digits are multiplied by weights 10 down to 2 and
    summed. The check digit is 11 minus (sum mod 11); a result of 11
    means the check digit is 0, and a result of 10 means the number
    can never be valid. Only numbers that pass are real NHS numbers,
    so random 10-digit references are left alone -- the same idea as
    the Luhn check for bank cards.
    """
    if len(digits) != 10 or not digits.isdigit():
        return False
    total = sum(int(d) * (10 - i) for i, d in enumerate(digits[:9]))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(digits[9])


def ip_ok(value: str) -> bool:
    """Check an IPv4 address candidate by octet range.

    An IPv4 address is four numbers (octets), each between 0 and 255.
    Anything outside that -- 999.168.1.45, 10.0.0.256 -- is shaped
    like an IP address but cannot be one (it is usually a version
    number), so it is left alone. Same idea as the Luhn and Modulus
    11 checks: only redact what could genuinely be real.
    """
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _mask_card(value: str) -> str:
    """Mask a card number, keeping the last 4 digits: **** **** **** 4242."""
    digits = re.sub(r"\D", "", value)
    return f"**** **** **** {digits[-4:]}"


def _mask_email(value: str) -> str:
    """Mask an email, keeping the first letter and the domain: j***@example.com."""
    local, _, domain = value.partition("@")
    return f"{local[0]}***@{domain}"


def _replacement(label: str, value: str, mask: bool):
    """What to swap a match for, or None to leave the match untouched."""
    if label == "CARD":
        digits = re.sub(r"\D", "", value)
        if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
            return None  # not a real card number; leave it
        return _mask_card(value) if mask else "[CARD_REDACTED]"
    if label == "NHS":
        digits = re.sub(r"\D", "", value)
        if not nhs_ok(digits):
            return None  # fails the Modulus 11 check; leave it
        return "[NHS_REDACTED]"
    if label == "IP_ADDRESS":
        if not ip_ok(value):
            return None  # an octet is out of range; not a real IP, leave it
        # Fully redacted even in mask mode, like every non-card/email type.
        return "[IP_ADDRESS_REDACTED]"
    if label == "EMAIL" and mask:
        return _mask_email(value)
    return f"[{label}_REDACTED]"


def redact_detailed(text: str, mask: bool = False):
    """Return (redacted_text, counts_by_label, line_numbers_by_label).

    Text is processed a line at a time so the report can say which
    lines each redaction was on. Line numbers are 1-based and each
    line is listed once per label, however many matches it held.
    """
    counts: Counter = Counter()
    lines: dict[str, list[int]] = {}

    def replace(label, lineno):
        def _sub(match):
            swapped = _replacement(label, match.group(0), mask)
            if swapped is None:
                return match.group(0)
            counts[label] += 1
            seen = lines.setdefault(label, [])
            if lineno not in seen:
                seen.append(lineno)
            return swapped
        return _sub

    cleaned_lines = []
    for lineno, line in enumerate(text.split("\n"), start=1):
        for label, pattern in PATTERNS:
            line = pattern.sub(replace(label, lineno), line)
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines), counts, lines


def redact(text: str, mask: bool = False) -> tuple[str, Counter]:
    """Return (redacted_text, counts_by_label)."""
    cleaned, counts, _lines = redact_detailed(text, mask=mask)
    return cleaned, counts


def format_summary(counts: Counter, lines: dict) -> str:
    """e.g. 'email: 2 (lines 3, 7), card: 1 (line 5)'."""
    parts = []
    for label, n in sorted(counts.items()):
        where_lines = sorted(set(lines.get(label, [])))
        if len(where_lines) == 1:
            where = f"line {where_lines[0]}"
        else:
            where = "lines " + ", ".join(str(n) for n in where_lines)
        parts.append(f"{label.lower()}: {n} ({where})")
    return ", ".join(parts)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Redact personal data from a text file.")
    parser.add_argument("input", help="file to redact, or - for stdin")
    parser.add_argument("-o", "--output", help="write here instead of printing")
    parser.add_argument("--mask", action="store_true",
                        help="mask cards and emails (keep last 4 / first letter) "
                             "instead of blanking them completely")
    args = parser.parse_args(argv)

    if args.input == "-":
        text = sys.stdin.read()
    else:
        with open(args.input, encoding="utf-8") as f:
            text = f.read()

    cleaned, counts, lines = redact_detailed(text, mask=args.mask)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(cleaned)
    else:
        print(cleaned, end="" if cleaned.endswith("\n") else "\n")

    # Summary goes to stderr so it never pollutes the redacted output.
    if counts:
        print(f"Redacted: {format_summary(counts, lines)}", file=sys.stderr)
    else:
        print("Nothing to redact.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
