"""Tests for the SDK copy of the PII detector (derived from security/pii_detector.py)."""

from __future__ import annotations

import unittest

from artzain.pii_detector import redact_text, scan_text


class SsnSeparatorTests(unittest.TestCase):
    """Separated SSN forms (space, dot) and the non-alphanumeric boundary.

    Ported from the Agent Governance Toolkit credential redactor fix
    (microsoft/agent-governance-toolkit#3531): the dash-only pattern missed
    the space and dot separated forms, and ``\\b`` let an SSN glued to an
    underscore (``employee_536-22-1948``) through. A separator stays
    mandatory — bare nine digits are tracking numbers, routing numbers and
    ZIP+4 far more often than SSNs.
    """

    def test_space_separated_detected(self):
        self.assertEqual(scan_text("SSN 536 22 1948 on file").get("ssn"), 1)

    def test_dot_separated_detected(self):
        self.assertEqual(scan_text("SSN 536.22.1948 on file").get("ssn"), 1)

    def test_glued_to_underscore_detected(self):
        self.assertEqual(scan_text("key employee_536-22-1948").get("ssn"), 1)

    def test_never_issued_ranges_still_rejected_in_new_forms(self):
        self.assertEqual(scan_text("000 12 3456 and 666.12.3456 and 900 12 3456"), {})
        self.assertEqual(scan_text("536 00 1948 and 536.22.0000"), {})

    def test_bare_nine_digits_rejected(self):
        for sample in (
            "tracking 536221948",       # contiguous nine digits
            "ABA routing 021000021",    # routing number
            "ZIP 98101-1234",           # ZIP+4
            "ref 1536-22-1948",         # digit glued before
            "ref 536-22-19485",         # digit glued after
            "ref A536-22-1948",         # letter glued before
        ):
            with self.subTest(sample=sample):
                self.assertNotIn("ssn", scan_text(sample))

    def test_redact_text_covers_new_forms(self):
        out, counts = redact_text("a 536 22 1948 b 536.22.1948 c employee_536-22-1948")
        self.assertEqual(counts.get("ssn"), 3)
        self.assertNotIn("536", out)
        self.assertEqual(out.count("[REDACTED-SSN]"), 3)
        # The underscore prefix survives; only the identifier is replaced.
        self.assertIn("employee_[REDACTED-SSN]", out)


class PassportIdentifierTests(unittest.TestCase):
    """A passport number after its label carries a digit; a word is not one."""

    def test_identifier_with_a_digit_counts(self):
        for sample in (
            "passport no: X1234567", "passport: 123456789", "Passport number AB1234567",
            "My passport number is X1234567", "Passport number - 123456789",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(scan_text(sample).get("passport"), 1)

    def test_a_word_after_the_label_is_not_a_passport_number(self):
        for sample in ("passport: pending", "passport country: France", "passportNumber"):
            with self.subTest(sample=sample):
                self.assertNotIn("passport", scan_text(sample))


class OtherScriptDigitTests(unittest.TestCase):
    """Digits of another script are checked by their value, as ASCII digits are."""

    def test_checks_read_the_digit_values(self):
        from artzain.pii_detector import luhn_ok

        def fullwidth(text):
            return "".join(chr(0xFF10 + int(char)) if char.isdigit() else char for char in text)

        self.assertFalse(luhn_ok(fullwidth("1234567890123456")))
        self.assertTrue(luhn_ok(fullwidth("4111111111111111")))
        self.assertNotIn("ssn", scan_text("ref " + fullwidth("900-00-0000")))


class GoPseudoVersionTests(unittest.TestCase):
    """A Go pseudo-version's 14-digit timestamp is not a card number.

    The same detector the Decision API's privacy vote uses. A real card, with
    or without separators and inside a sentence, still counts.
    """

    def test_timestamp_is_not_a_card_and_a_real_card_still_is(self):
        version = "golang.org/x/sys@v0.0.0-20200101033456-abcdef123456"
        self.assertNotIn("credit_card", scan_text(version))
        out, counts = redact_text(f"`{version}` in `go.mod`")
        self.assertEqual(out, f"`{version}` in `go.mod`")
        self.assertNotIn("credit_card", counts)
        dotted = "v1.2.4-0.20200101033456-abcdef123456"
        self.assertNotIn("credit_card", scan_text(dotted))

        for sample in (
            "The PAN is 4111111111111111.",
            "Please charge 4111 1111 1111 1111 today.",
            "charge 4111-1111-1111-1111 today",
            "Diners 30569309025904 on the invoice",
            "ref-30569309025904-abcdef123456",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(scan_text(sample).get("credit_card"), 1)

        beside = f"{version}\nCharge the sandbox card 4111 1111 1111 1111."
        self.assertEqual(scan_text(beside).get("credit_card"), 1)
        redacted, found = redact_text(beside)
        self.assertEqual(found.get("credit_card"), 1)
        self.assertIn("20200101033456", redacted)
        self.assertIn("[REDACTED-CARD]", redacted)


class SocialPostUrlTests(unittest.TestCase):
    """A digit run inside an http(s) URL is not a card number.

    The same rule the Decision API's privacy vote uses. A real card, with or
    without separators and beside a URL, still counts. A bare id that fails
    Luhn, or that passes Luhn without an issuer prefix, does not.
    """

    def test_social_urls_are_not_cards_and_a_real_card_still_is(self):
        status = "2130556031143190618"
        activity = "7536698352776957952"
        visa_id = "4130556031143190613"
        for sample in (
            f"https://x.com/BillGates/status/{status}",
            f"https://x.com/quantumskipper/status/{status}",
            f"https://twitter.com/BillGates/status/{status}",
            "https://www.linkedin.com/posts/talastron_aigovernance-azure-"
            f"sovereignai-activity-{activity}-3ILR",
            f"https://www.linkedin.com/feed/update/urn:li:activity:{activity}/",
            f"https://www.linkedin.com/feed/update/urn:li:ugcPost:{activity}/",
            f"https://www.linkedin.com/feed/update/urn:li:share:{activity}/",
            f"https://x.com/BillGates/status/{visa_id}",
            f"https://lnkd.in/{visa_id}",
            "https://example.com/checkout?card=4111111111111111",
            status,
            activity,
            "2130556031143190615",
            "7536698352776957951",
        ):
            with self.subTest(sample=sample):
                self.assertNotIn("credit_card", scan_text(sample))
                out, counts = redact_text(sample)
                self.assertNotIn("credit_card", counts)
                self.assertEqual(out, sample)

        for sample in (
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "5555555555554444",
            "378282246310005",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(scan_text(sample).get("credit_card"), 1)

        beside = (
            f"See https://x.com/BillGates/status/{visa_id} "
            "and charge 4111 1111 1111 1111 today."
        )
        self.assertEqual(scan_text(beside).get("credit_card"), 1)
        redacted, found = redact_text(beside)
        self.assertEqual(found.get("credit_card"), 1)
        self.assertIn(visa_id, redacted)
        self.assertIn("[REDACTED-CARD]", redacted)
        self.assertNotIn("4111", redacted)


class ToolCallMemberTests(unittest.TestCase):
    """The SDK copy of the tool-call member reading counts labelled arguments."""

    def test_argument_names_label_their_values(self):
        import json

        from artzain.tool_call_contract import member_text, scan_tool_call_pii

        payload = json.dumps({"tool": "create_user", "arguments": {
            "password": "hunter2", "date_of_birth": "1990-01-01", "passport_number": "X1234567",
        }})
        self.assertEqual(scan_text(payload), {})
        self.assertEqual(
            member_text(payload),
            "tool: create_user\n;\npassword: hunter2\n;\ndate of birth: 1990-01-01"
            "\n;\npassport number: X1234567",
        )
        self.assertEqual(scan_tool_call_pii(payload), {"passport": 1, "dob": 1, "secrets": 1})


if __name__ == "__main__":
    unittest.main()
