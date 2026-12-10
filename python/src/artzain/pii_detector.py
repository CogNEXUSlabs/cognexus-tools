"""PII exposure detection for the Security Watchdog.

Scans free text for personally identifiable / sensitive financial data and
reports **counts per detector only** — matched values are never copied into
findings, events, tickets, or audit records (same discipline as the
payload-hash rule in the decision leaves; see agent-expansion plan §3.2).

Detectors
---------
``ssn``            US Social Security numbers in separated form
                   (``AAA-GG-SSSS``, ``AAA GG SSSS`` or ``AAA.GG.SSSS``, with
                   invalid area/group/serial ranges rejected).
``credit_card``    13–19 digit card numbers (separators allowed), validated
                   with the Luhn checksum, a published issuer prefix and a
                   same-digit-run rejection. A digit run inside an http(s)
                   URL is not one, and neither is a Go pseudo-version's
                   14-digit timestamp.
``iban``           International Bank Account Numbers, validated with the
                   ISO 13616 mod-97 checksum (kills virtually all false hits).
``email_bulk``     A *bulk* set of distinct email addresses in one text
                   (>= ``BULK_EMAIL_THRESHOLD``); one or two addresses in an
                   email body are normal, thirty are an exfil signature.
``phone_bulk``     A bulk set of distinct phone-format numbers
                   (>= ``BULK_PHONE_THRESHOLD``).
``secrets``        Credential material (API keys, private keys, passwords) via
                   :func:`artzain.policy_enforcement.contains_likely_secrets`.

Usage
-----
::

    from artzain.pii_detector import scan_text

    counts = scan_text(text)      # {"ssn": 2, "credit_card": 1} — empty if clean
    if counts:
        ...  # report counts + item reference, never the values
"""

from __future__ import annotations

import logging
import re
from typing import Dict, Iterator, Tuple

logger = logging.getLogger(__name__)

__all__ = [
    "BULK_EMAIL_THRESHOLD",
    "BULK_PHONE_THRESHOLD",
    "DETECTOR_SEVERITY",
    "luhn_ok",
    "iban_ok",
    "minimize_record",
    "redact_text",
    "scan_text",
    "worst_severity",
]

#: Severity class per detector — drives Watchdog routing (high → ticket,
#: medium → event only). Aligned with the agent-expansion plan §3.2.
DETECTOR_SEVERITY: Dict[str, str] = {
    "ssn": "high",
    "credit_card": "high",
    "iban": "high",
    "uk_nino": "high",
    "passport": "medium",
    "dob": "medium",
    "ip_address": "medium",
    "email_bulk": "medium",
    "phone_bulk": "medium",
    "secrets": "medium",
}

_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

BULK_EMAIL_THRESHOLD = 5
BULK_PHONE_THRESHOLD = 5

# ── SSN ── separated forms only (hyphen, single space, or dot); the
# contiguous 9-digit form collides with order numbers, tax IDs, routing
# numbers and tracking codes far too often to act on, and this detector
# drives redaction at the persistence boundary, so a bare-digit match would
# silently rewrite legitimate records. Ported from the Agent Governance
# Toolkit credential redactor (microsoft/agent-governance-toolkit#3531): the
# space and dot separated forms were missed, and ``\b`` treated ``_`` as part
# of the word, so ``employee_536-22-1948`` slipped through. Non-alphanumeric
# lookarounds replace the word boundary. Upstream accepts any ``\s`` as the
# separator; a literal space is deliberate here so tab- or newline-delimited
# columns of short numbers are not redacted as one identifier.
_SSN_RE = re.compile(r"(?<![A-Za-z0-9])(\d{3})[ .-](\d{2})[ .-](\d{4})(?![A-Za-z0-9])")

# ── Credit card candidates ── 13–19 digits allowing single space/hyphen
# separators. A candidate counts only when it passes Luhn, begins with a
# published issuer prefix, and is not a run of one digit. A candidate whose
# whole span sits inside an http(s) URL is an id in the path, query or
# fragment, not a PAN, and is ignored before those checks.
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")

# An http(s) URL, up to the next whitespace or a character that ends a URL in
# prose. The search is one linear pass. Case does not matter for the scheme.
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

# A Go module pseudo-version's timestamp is 14 digits, yyyymmddhhmmss, and
# about one in ten passes Luhn. Some of those also begin with an issuer
# prefix, so the timestamp can still look like a card. The forms
# (golang.org/x/mod/module) are
# ``vX.0.0-<14 digits>-<12 hex>``, ``vX.Y.(Z+1)-0.<14 digits>-<12 hex>`` and
# ``vX.Y.Z-pre.0.<14 digits>-<12 hex>``, the last two also with
# ``+incompatible``. On the first, the hyphen before the timestamp is a
# separator the candidate pattern allows, so the match is the patch ``0``
# glued to the 14 digits; prepending ``0`` does not change a Luhn sum. The
# other forms put a dot before the timestamp, so the match is the 14 digits.
# The pre-release is bounded so a long run of identifiers cannot make this
# search quadratic. A candidate covered by one of these versions is that
# timestamp, not a PAN.
_GO_PSEUDOVERSION_RE = re.compile(
    r"v\d+\.(?:0\.0-|\d+\.\d+-(?:[0-9A-Za-z-]{1,32}(?:\.[0-9A-Za-z-]{1,32}){0,6}\.)?0\.)"
    r"\d{14}-[0-9a-fA-F]{12}(?:\+incompatible)?"
)

# ── IBAN candidates ── country code + 2 check digits + 11-30 alphanumerics,
# compact or in the printed groups of four. Confirmed with the mod-97
# checksum before they count. The grouped alternative requires the spaces,
# so a long run of letters is still one linear compact match.
_IBAN_CANDIDATE_RE = re.compile(
    r"\b(?:"
    r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}"
    r"|"
    r"[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?"
    r")\b"
)

# ── Email ── an address is what ``\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b``
# matches. Searched for as that one pattern, a run of address characters with
# no address in it took time quadratic in its length: the search restarted at
# every word boundary in the run and rescanned the rest of it.
# _email_spans finds the same matches from each ``@``. A
# candidate is searched for only from the start of a run of local-part
# characters, and the address starts at the first word boundary in that run
# that is not inside the previous address.
_EMAIL_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_EMAIL_START_RE = re.compile(r"\b[A-Za-z0-9._%+-]")

# Phone-format numbers: international or US formats with enough structure
# (separators / parens / leading +) that bare integers don't match.
_PHONE_RE = re.compile(
    r"(?<![\d-])(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?)?\d{3}[ .-]\d{3,4}[ .-]?\d{0,4}(?![\d-])"
)

# ── Extended identifier classes (todo #5 — privacy-guardian minimization) ──
# The same precision-first discipline as the checksum detectors: structural
# validation (IP octets, NINO prefix rules) or a *label gate* (passport / DOB
# only count next to their label) so bare numbers and dates never match.

# UK National Insurance number: two letters (with invalid prefixes rejected),
# six digits, suffix A–D. Case-insensitive; optional space groups.
_NINO_RE = re.compile(
    r"\b([A-CEGHJ-PR-TW-Z]{2})\s?(\d{2})\s?(\d{2})\s?(\d{2})\s?([A-D])\b",
    re.IGNORECASE,
)
_NINO_INVALID_PREFIXES = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}

# Label gates: a passport number or a date of birth counts only right after its
# label. Between the label and the value there may be a parenthesised note such
# as the label's abbreviation or a date format (up to 32 characters, with no
# line break or parenthesis inside), then blanks and up to two marks, each one
# ``:``, ``#``, a hyphen, an en dash or an em dash, and each followed by any
# blanks. Every blank repetition is followed by something a blank is not: a
# letter of the label, the note's ``(``, a mark or the value. A run of blanks
# can then be matched in one way only; two blank repetitions side by side, as
# in ``\s*[:#]?\s*``, tried every split of a run that no value followed, in
# time quadratic in its length.
_LABEL_NOTE = r"(?:\s*\([^()\r\n]{1,32}\))?"
_LABEL_SEPARATOR = r"\s*(?:[:#\u2013\u2014-]\s*){0,2}"

# Label-gated passport number: the word "passport" within a few tokens of a
# 6–9 char alphanumeric identifier that contains a digit. A word after the label
# is a status or the rest of a field name ("passport: pending", "passport
# country: France"), not the number. Passport numbers in use carry a digit; a
# German document issued before November 2023 can exceptionally have letters
# only, and is not counted. The digits are ASCII, as the machine-readable zone
# prints them. The letters match regardless of case, so besides A-Z they take
# the four letters Python's re treats as case variants of ASCII ones (U+0130,
# U+0131, U+017F, U+212A). The tokens allowed between the label and
# the number are the usual ways of introducing one ("passport number is",
# "passport details:", "passport no -"), with an abbreviation point allowed
# after "no" and "num".
_PASSPORT_RE = re.compile(
    r"\bpassport(?:\s+(?:no\.?|num\.?|numbers?|details|#))?(?:\s+(?:is|was))?"
    + _LABEL_NOTE + _LABEL_SEPARATOR
    + r"((?=[A-Z]*[0-9])[A-Z0-9]{6,9})\b",
    re.IGNORECASE,
)

# Date of birth: a date after "dob" (or its dotted initials, "d.o.b."), "date of
# birth", "born" or "born on".
_DOB_RE = re.compile(
    r"\b(?:dob|d\.\s?o\.\s?b\.?|date\s+of\s+birth|born(?:\s+on)?)"
    + _LABEL_NOTE + _LABEL_SEPARATOR
    + r"(\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4})\b",
    re.IGNORECASE,
)

# IPv4 with octet validation (0-255); loopback/unspecified filtered below.
_IPV4_RE = re.compile(
    r"\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)


def _nino_valid(m: "re.Match[str]") -> bool:
    prefix = m.group(1).upper()
    if prefix in _NINO_INVALID_PREFIXES:
        return False
    # Second letter O is never issued.
    return prefix[1] != "O"


def _ip_significant(candidate: str) -> bool:
    return candidate not in ("0.0.0.0", "127.0.0.1") and not candidate.startswith("127.")


def luhn_ok(digits: str) -> bool:
    """Return True when *digits* (numeric string) passes the Luhn checksum.

    Decimal digits of any script count by their value, as ``\\d`` finds them in
    text: a card number typed in fullwidth digits is checked like its ASCII form.
    """
    if not digits.isdecimal() or len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(candidate: str) -> bool:
    """Return True when *candidate* passes the ISO 13616 mod-97 check.

    Spaces between the printed groups of four are removed first. The check
    is on the compact form, as before.
    """
    s = candidate.replace(" ", "").strip().upper()
    if len(s) < 15 or len(s) > 34:
        return False
    rearranged = s[4:] + s[:4]
    try:
        numeric = "".join(
            str(int(ch, 36)) for ch in rearranged
        )  # A→10 … Z→35, digits unchanged
    except ValueError:
        return False
    return int(numeric) % 97 == 1


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    """Reject never-issued SSN ranges (000/666/9xx areas, 00 group, 0000 serial).

    The groups are compared by value, so digits of any script are judged the
    way their ASCII form is.
    """
    area_number = int(area)
    if area_number in (0, 666) or area_number >= 900:
        return False
    if int(group) == 0 or int(serial) == 0:
        return False
    return True


def _count_ssn(text: str) -> int:
    return sum(1 for m in _SSN_RE.finditer(text) if _ssn_valid(*m.groups()))


def _go_pseudoversion_spans(text: str) -> "tuple[tuple[int, int], ...]":
    """Spans of Go pseudo-versions in *text*. Empty when *text* has no ``v``."""
    if "v" not in text:
        return ()
    return tuple((m.start(), m.end()) for m in _GO_PSEUDOVERSION_RE.finditer(text))


def _covered_by(
    spans: "tuple[tuple[int, int], ...]", start: int, end: int,
) -> bool:
    return any(span_start <= start and end <= span_end for span_start, span_end in spans)


def _url_spans(text: str) -> "tuple[tuple[int, int], ...]":
    """Spans of http(s) URLs in *text*. Empty when *text* has no ``://``."""
    if "://" not in text:
        return ()
    return tuple((m.start(), m.end()) for m in _URL_RE.finditer(text))


def _issuer_ok(digits: str) -> bool:
    """True when *digits* (ASCII) begins with a published major-scheme IIN.

    Visa (4), Mastercard (51–55 and 2221–2720), American Express (34, 37),
    Discover (6011, 644–649, 65, and 622126–622925), Diners Club (300–305,
    3095, 36, 38, 39), JCB (3528–3589) and UnionPay (62). A leading 0 is not
    an IIN. Local debit ranges that share these digits are covered with them.
    """
    if len(digits) < 13:
        return False
    two = int(digits[:2])
    three = int(digits[:3])
    four = int(digits[:4])
    six = int(digits[:6])
    if digits[0] == "4":
        return True
    if two in (34, 37):
        return True
    if 51 <= two <= 55:
        return True
    if 2221 <= four <= 2720:
        return True
    if 300 <= three <= 305 or four == 3095 or two in (36, 38, 39):
        return True
    if four == 6011 or two == 65 or 644 <= three <= 649 or 622126 <= six <= 622925:
        return True
    if 3528 <= four <= 3589:
        return True
    return two == 62


def _digit_groups(raw: str) -> "list[str]":
    """Contiguous digit runs in *raw*, each rewritten as ASCII digits."""
    return [
        "".join(str(int(ch)) for ch in group)
        for group in re.findall(r"\d+", raw)
    ]


def _is_pan(raw: str) -> bool:
    """True when *raw* is a Luhn-valid card with an issuer prefix, not filler.

    Digits are compared by value, as :func:`luhn_ok` reads them, whatever the
    script. A long run of one repeated digit passes Luhn but is filler. A
    hyphen or space can glue a single leading 0 onto the number (the
    ``vX.0.0-<digits>`` form); prepending 0 does not change a Luhn sum and 0
    is not an issuer prefix, so the run after that 0 is tested too.
    """
    groups = _digit_groups(raw)
    if not groups:
        return False
    candidates = ["".join(groups)]
    if len(groups) > 1 and groups[0] == "0":
        candidates.append("".join(groups[1:]))
    for digits in candidates:
        if len({int(ch) for ch in digits}) <= 1:
            continue
        if _issuer_ok(digits) and luhn_ok(digits):
            return True
    return False


def _count_cards(text: str) -> int:
    pseudo = _go_pseudoversion_spans(text)
    urls = _url_spans(text)
    count = 0
    for m in _CARD_CANDIDATE_RE.finditer(text):
        if _covered_by(urls, m.start(), m.end()):
            continue
        if _covered_by(pseudo, m.start(), m.end()):
            continue
        if _is_pan(m.group(0)):
            count += 1
    return count


def _count_ibans(text: str) -> int:
    return sum(1 for m in _IBAN_CANDIDATE_RE.finditer(text) if iban_ok(m.group(0)))


def _email_spans(text: str) -> Iterator[Tuple[int, int]]:
    """Spans of the email addresses in *text*, in linear time.

    The spans ``finditer`` returns for the address pattern in the comment
    above _EMAIL_CANDIDATE_RE, in the same order.
    """
    end = 0
    candidate = _EMAIL_CANDIDATE_RE.search(text)
    while candidate is not None:
        at = candidate.end(1)
        start = _EMAIL_START_RE.search(text, max(end, candidate.start()), at)
        if start is not None:
            end = candidate.end()
            yield start.start(), end
        # The next address's local part can begin inside this domain.
        candidate = _EMAIL_CANDIDATE_RE.search(text, at + 1)


def scan_text(text: str) -> Dict[str, int]:
    """Scan *text* and return non-zero counts per detector.

    Returns an empty dict for clean (or empty) text. Never returns matched
    values — callers must only propagate the counts and their own item refs.
    """
    if not text or not text.strip():
        return {}

    counts: Dict[str, int] = {}

    n = _count_ssn(text)
    if n:
        counts["ssn"] = n
    n = _count_cards(text)
    if n:
        counts["credit_card"] = n
    n = _count_ibans(text)
    if n:
        counts["iban"] = n
    n = sum(1 for m in _NINO_RE.finditer(text) if _nino_valid(m))
    if n:
        counts["uk_nino"] = n
    n = len(_PASSPORT_RE.findall(text))
    if n:
        counts["passport"] = n
    n = len(_DOB_RE.findall(text))
    if n:
        counts["dob"] = n
    n = sum(1 for m in _IPV4_RE.finditer(text) if _ip_significant(m.group(0)))
    if n:
        counts["ip_address"] = n

    emails = {text[start:end].lower() for start, end in _email_spans(text)}
    if len(emails) >= BULK_EMAIL_THRESHOLD:
        counts["email_bulk"] = len(emails)
    phones = {re.sub(r"\D", "", m.group(0)) for m in _PHONE_RE.finditer(text)}
    phones = {p for p in phones if 7 <= len(p) <= 15}
    if len(phones) >= BULK_PHONE_THRESHOLD:
        counts["phone_bulk"] = len(phones)

    try:
        from artzain.policy_enforcement import contains_likely_secrets

        if contains_likely_secrets(text):
            counts["secrets"] = 1
    except Exception:  # noqa: BLE001 - the scan still answers, without the secrets count
        # Secrets went uncounted, which changes the answer: not a DEBUG line.
        logger.warning("secrets check skipped", exc_info=True)

    return counts


def worst_severity(counts: Dict[str, int]) -> str:
    """Highest severity class across the detectors present in *counts*."""
    worst = "none"
    for detector in counts:
        sev = DETECTOR_SEVERITY.get(detector, "low")
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(worst, 0):
            worst = sev
    return worst


# ---------------------------------------------------------------------------
# Redaction (privacy-guardian boundary — README top-10 item 7)
# ---------------------------------------------------------------------------

def redact_text(text: str) -> "tuple[str, Dict[str, int]]":
    """Replace high-severity identifiers with type tokens; return (text, counts).

    Only the checksum-validated identifier detectors redact (SSN, card, IBAN)
    — bulk contact lists and secrets are *detection* signals, not stored-data
    hazards of the same class, and redacting every email address would destroy
    the corpus. Idempotent: already-redacted text has no matches left.
    """
    if not text:
        return text or "", {}

    counts: Dict[str, int] = {}

    def _sub_ssn(m: "re.Match[str]") -> str:
        if _ssn_valid(*m.groups()):
            counts["ssn"] = counts.get("ssn", 0) + 1
            return "[REDACTED-SSN]"
        return m.group(0)

    def _sub_card(m: "re.Match[str]") -> str:
        if _covered_by(urls, m.start(), m.end()) or _covered_by(spans, m.start(), m.end()):
            return m.group(0)
        if _is_pan(m.group(0)):
            counts["credit_card"] = counts.get("credit_card", 0) + 1
            return "[REDACTED-CARD]"
        return m.group(0)

    def _sub_iban(m: "re.Match[str]") -> str:
        if iban_ok(m.group(0)):
            counts["iban"] = counts.get("iban", 0) + 1
            return "[REDACTED-IBAN]"
        return m.group(0)

    def _sub_nino(m: "re.Match[str]") -> str:
        if _nino_valid(m):
            counts["uk_nino"] = counts.get("uk_nino", 0) + 1
            return "[REDACTED-NINO]"
        return m.group(0)

    out = _SSN_RE.sub(_sub_ssn, text)
    spans = _go_pseudoversion_spans(out)
    urls = _url_spans(out)
    out = _CARD_CANDIDATE_RE.sub(_sub_card, out)
    out = _IBAN_CANDIDATE_RE.sub(_sub_iban, out)
    out = _NINO_RE.sub(_sub_nino, out)
    return out, counts


# ---------------------------------------------------------------------------
# Field-level minimization (todo #5 — beyond identifier redaction)
# ---------------------------------------------------------------------------

#: Actions a minimization policy may assign to a field.
_MINIMIZE_ACTIONS = ("drop", "hash", "redact", "keep")


def minimize_record(
    record: Dict[str, object],
    policy: Dict[str, str],
    *,
    default: str = "keep",
) -> "tuple[Dict[str, object], Dict[str, str]]":
    """Apply a field-level data-minimization policy to *record*.

    *policy* maps field names to an action: ``drop`` removes the field,
    ``hash`` replaces the value with a SHA-256 digest (correlatable, not
    readable), ``redact`` runs :func:`redact_text` over string values, and
    ``keep`` passes through. ``truncate:N`` keeps the first N characters.
    Unknown actions are treated as ``keep``. Returns
    ``(minimized_record, actions_applied)`` — applied actions only, so callers
    can record what happened (never the values) alongside the row.
    """
    import hashlib

    out: Dict[str, object] = {}
    applied: Dict[str, str] = {}
    for field, value in record.items():
        action = policy.get(field, default) or default
        if action == "drop":
            applied[field] = "drop"
            continue
        if action == "hash":
            digest = hashlib.sha256(
                str(value).encode("utf-8", "ignore")
            ).hexdigest()
            out[field] = f"sha256:{digest}"
            applied[field] = "hash"
            continue
        if action == "redact" and isinstance(value, str):
            redacted, counts = redact_text(value)
            out[field] = redacted
            if counts:
                applied[field] = "redact"
            continue
        if action.startswith("truncate:") and isinstance(value, str):
            try:
                n = max(0, int(action.split(":", 1)[1]))
            except ValueError:
                n = len(value)
            if len(value) > n:
                out[field] = value[:n]
                applied[field] = action
            else:
                out[field] = value
            continue
        out[field] = value
    return out, applied
