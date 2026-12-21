# PII Redactor

A small Python tool that finds personal data in text — emails, UK
phone numbers, postcodes, National Insurance numbers, NHS numbers,
sort codes, payment-card numbers and IP addresses — and replaces
each one with a label like `[EMAIL_REDACTED]`, so notes and logs can
be shared safely. It runs from the command line, or in a simple window.

## Why I built it

I'm studying Cyber Security part-time with the Open University, and
data protection is a recurring theme: personal data ends up in support
notes, screenshots and log files all the time. This is a hands-on way
to practise Python while building something that solves a real
data-protection problem.

## What it catches

- Email addresses
- Payment-card numbers (validated with the Luhn check, see below)
- NHS numbers (validated with the Modulus 11 check, see below)
- UK National Insurance numbers
- UK sort codes
- UK phone numbers (+44 or 0…)
- UK postcodes
- IP addresses (validated by octet range, see below)

## Run it

```bash
python redact.py sample.txt
python redact.py notes.txt -o notes-clean.txt
python redact.py notes.txt --mask
echo "mail me at a@b.co.uk" | python redact.py -
python gui.py
```

It prints the cleaned text and a short summary of what was redacted —
including the line each redaction was on — to stderr, so the output
itself stays clean and pipeable:

```
Redacted: email: 2 (lines 3, 7), card: 1 (line 5)
```

### Mask mode

`--mask` softens two of the types instead of blanking them, the way
real support tools do, so a record stays recognisable without showing
the actual data:

- Cards keep their last 4 digits: `**** **** **** 4242`
- Emails keep the first letter and the domain: `j***@example.com`

Everything else is still fully redacted.

### The window (gui.py)

`python gui.py` opens a small Tkinter window: paste text in, tick
"Mask mode" if you want it, click Redact, then Copy Output. Tkinter
ships with Python, so there's nothing extra to install. The window
imports all its redaction logic from `redact.py` — there's one copy
of the patterns, not two.

## How it works

- Each data type has a regular-expression pattern, applied in order —
  card numbers first, so shorter patterns can't half-match them.
- Card candidates are checked with the **Luhn algorithm**, so long
  order/reference numbers are left alone and only numbers that could
  really be payment cards are redacted.
- NHS candidates are checked with the **Modulus 11 algorithm**: the
  first nine digits are multiplied by weights 10 down to 2 and added
  up; the check digit is 11 minus (that sum mod 11) — 11 means the
  check digit is 0, and 10 means the number can never be valid. So a
  random 10-digit reference that merely *looks* like an NHS number is
  left alone, exactly like the Luhn check does for cards.
- IP address candidates are checked by **octet range**: a real IPv4
  address is four numbers, each between 0 and 255. So `192.168.1.45`
  is redacted, but `999.168.1.45` — shaped like an IP address, really
  a version number — is left alone. Three data types, three
  validation stories, one principle: only redact what could
  genuinely be real.
- Text is processed a line at a time, which is what makes the
  line-number report possible.
- No dependencies: Python 3 standard library only.

## Tests

```bash
python test_redact.py     # or: python -m pytest -q
```

Seventeen checks: the original patterns, the Luhn and Modulus 11
validators (including numbers that fail them on purpose), IP address
octet-range validation (valid addresses redacted, out-of-range ones
left alone), mask mode, the line-number report, and a check that
importing the GUI opens no window.

## Limitations (honest ones)

Regex catches formatted data, not names or free-text addresses.
A production version would add name detection and an audit log of
what was removed, and would be reviewed against the organisation's
data-retention policy before use on real customer data.
