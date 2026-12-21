"""Tests for redact.py -- run with:  python -m pytest -q
(No pytest?  python test_redact.py  runs the same checks.)"""

from redact import redact, redact_detailed, luhn_ok, nhs_ok, ip_ok


def test_email():
    out, counts = redact("Contact jake.example@mail.co.uk please")
    assert out == "Contact [EMAIL_REDACTED] please"
    assert counts["EMAIL"] == 1


def test_uk_phone_and_postcode():
    out, _ = redact("Ring 07767 460 769, based in ME15 0BJ")
    assert "[PHONE_REDACTED]" in out
    assert "[POSTCODE_REDACTED]" in out
    assert "07767" not in out and "ME15" not in out


def test_card_needs_luhn():
    # 4242... is a well-known test card number and passes Luhn.
    out, _ = redact("Card 4242 4242 4242 4242")
    assert "[CARD_REDACTED]" in out
    # A random 16-digit order reference should be left alone.
    out, _ = redact("Order 1234 5678 9012 3456")
    assert "1234" in out


def test_luhn():
    assert luhn_ok("4242424242424242")
    assert not luhn_ok("1234567890123456")


def test_sort_code_and_ni():
    out, _ = redact("Sort code 12-34-56, NI AB 12 34 56 C")
    assert "[SORT_CODE_REDACTED]" in out
    assert "[NI_NUMBER_REDACTED]" in out


def test_clean_text_unchanged():
    text = "The meeting is at 3pm on Tuesday, room 12."
    out, counts = redact(text)
    assert out == text
    assert not counts


# --- v2 additions: NHS numbers, mask mode, line numbers, GUI import ---


def test_nhs_valid_number_redacted():
    # 943 476 5919 passes the Modulus 11 check.
    out, counts = redact("Patient NHS number is 943 476 5919.")
    assert out == "Patient NHS number is [NHS_REDACTED]."
    assert counts["NHS"] == 1
    # The unspaced form works too, as does the synthetic 999 test number.
    out, _ = redact("NHS: 9434765919 / 999 999 9999")
    assert out.count("[NHS_REDACTED]") == 2


def test_nhs_bad_checksum_left_alone():
    # Same first nine digits, wrong check digit -- not a real NHS number.
    out, counts = redact("Reference 943 476 5910 here")
    assert "943 476 5910" in out
    assert counts["NHS"] == 0


def test_nhs_check():
    assert nhs_ok("9434765919")
    assert not nhs_ok("9434765910")
    assert not nhs_ok("12345")


def test_mask_card_keeps_last_four():
    out, _ = redact("Card 4242 4242 4242 4242", mask=True)
    assert out == "Card **** **** **** 4242"
    # Without the flag, the whole number is still blanked as in v1.
    out, _ = redact("Card 4242 4242 4242 4242")
    assert out == "Card [CARD_REDACTED]"


def test_mask_email_keeps_first_letter_and_domain():
    out, _ = redact("Email jake@example.com today", mask=True)
    assert out == "Email j***@example.com today"
    out, _ = redact("Email jake@example.com today")
    assert out == "Email [EMAIL_REDACTED] today"


def test_mask_leaves_other_types_fully_redacted():
    out, _ = redact("NHS 943 476 5919, postcode ME15 0BJ", mask=True)
    assert "[NHS_REDACTED]" in out
    assert "[POSTCODE_REDACTED]" in out


def test_line_numbers_in_report():
    text = ("Nothing here\n"
            "Email a@example.com\n"
            "Call 07767 460 769 or b@example.co.uk")
    _out, counts, lines = redact_detailed(text)
    assert counts["EMAIL"] == 2
    assert lines["EMAIL"] == [2, 3]
    assert lines["PHONE"] == [3]


# --- v3 additions: IP addresses with octet-range validation ---


def test_ip_address_redacted_only_when_valid():
    out, counts = redact("Server at 192.168.1.45 went down")
    assert out == "Server at [IP_ADDRESS_REDACTED] went down"
    assert counts["IP_ADDRESS"] == 1
    # 999 is not a valid octet -- a version number, not an IP address.
    out, counts = redact("Version 999.168.1.45 released")
    assert "999.168.1.45" in out
    assert counts["IP_ADDRESS"] == 0
    # 256 is one too many as well.
    out, counts = redact("Ping 10.0.0.256 failed")
    assert "10.0.0.256" in out
    assert counts["IP_ADDRESS"] == 0


def test_ip_check():
    assert ip_ok("192.168.1.45")
    assert ip_ok("0.0.0.0")
    assert ip_ok("255.255.255.255")
    assert not ip_ok("999.168.1.45")
    assert not ip_ok("10.0.0.256")
    assert not ip_ok("1.2.3")
    assert not ip_ok("1.2.3.4.5")


def test_ip_in_report_with_line_number():
    text = ("Nothing here\n"
            "Request from 192.168.1.45 logged\n"
            "Version 999.168.1.45 is fine")
    _out, counts, lines = redact_detailed(text)
    assert counts["IP_ADDRESS"] == 1
    assert lines["IP_ADDRESS"] == [2]
    # Mask mode still fully redacts IPs (no partial reveal).
    out, _ = redact("Server at 192.168.1.45 went down", mask=True)
    assert out == "Server at [IP_ADDRESS_REDACTED] went down"


def test_gui_import_opens_no_window():
    # Importing gui must be safe: no window, no mainloop. The window
    # is only built under the __main__ guard at the bottom of gui.py.
    import gui
    assert callable(gui.main)
    assert callable(gui.build_window)


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("All tests passed.")
