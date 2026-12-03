"""Client-specific policy enforcement from organizational documents.

Complements :mod:`artzain.prompt_defense` (OWASP-aligned *generic* system-prompt
checks) with *tenant-specific* rules derived from HR, legal, and business policy
documents indexed by ArtzAIn Compliance Monitor / Legal Watch.

Rules are structured for deterministic regex screening at inference time — same
privacy posture as prompt defense (no raw document bodies in audit rows).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import re
import time
import weakref
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from typing import Any, Optional, Sequence

try:  # Python 3.11 and later: the parser ``re`` compiles patterns with
    from re import _constants as _sre_constants
    from re import _parser as _sre_parse
except ImportError:  # Python 3.10, where the same parser has its older name
    import sre_constants as _sre_constants
    import sre_parse as _sre_parse

try:  # Optional: the one engine that can be given a deadline mid-search.
    import regex as _bounded_engine
except ImportError:  # pure-stdlib install; see ``_search`` for what is lost
    _bounded_engine = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Rule model
# ---------------------------------------------------------------------------

_POLICY_SIGNAL = re.compile(
    r"\b("
    r"must not|shall not|may not|prohibited|forbidden|"
    r"do not|should not|cannot|will not|"
    r"required to|(?:are|is)\s+required|must|shall|"
    r"without\s+.{0,48}approval|"
    r"not exceed|no longer than|within\s+\d+|"
    r"no commitments|do not commit"
    r")\b",
    re.IGNORECASE,
)

# Half of a UTF-16 surrogate pair (U+D800-U+DFFF), which ``json.loads`` makes
# from a lone escape. No UTF-8 encoder accepts one: whoever reads the text next
# drops it, replaces it or rejects the text, so a rule match on the text as
# given cannot say what they read.
_UNPAIRED_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

#: Rule id of the critical finding for text that is not valid Unicode.
UNPAIRED_SURROGATE_RULE_ID = "INPUT-UNPAIRED-SURROGATE"


def _text_hash(text: str) -> str:
    """First 16 hex digits of SHA-256 over *text*, ``surrogatepass`` so it cannot raise."""
    return hashlib.sha256((text or "").encode("utf-8", "surrogatepass")).hexdigest()[:16]


_STOPWORDS = frozenset({
    "that", "this", "with", "from", "have", "been", "were", "will", "your",
    "their", "when", "unless", "only", "such", "into", "about", "should",
    "would", "could", "applies", "apply", "including", "accordance",
})

_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "data_retention": (
        "retention", "gdpr", "pii", "phi", "residency", "months", "delete",
        "archive", "churn", "replication", "data subject",
    ),
    "communications_legal": (
        "contract", "msa", "indemnity", "agreement", "clause", "renewal",
        "liability", "slack", "gmail", "email", "communication", "regulatory",
        "docusign", "adobe sign", "pandadoc",
    ),
    "acceptable_use": (
        "sales", "marketing", "customer", "pricing", "brand", "sla",
        "playbook", "datasheet", "commitment",
    ),
    "hr_policy": (
        "hr ", "human resources", "employee", "personnel", "hiring",
        "termination", "leave policy", "workplace", "conduct",
    ),
    "security_privacy": (
        "security policy", "privacy", "encryption", "access control",
        "incident", "breach", "soc2", "iso 27001",
    ),
}


class PatternTooCostly(ValueError):
    """A ``violation_patterns`` entry whose worst case no deadline can excuse.

    Raised where a rule's patterns are compiled, so an uploaded bundle is
    refused with the reason and a stored one drops the rule (and says so)
    rather than carrying it onto the decision path.
    """


class PatternBudgetExceeded(RuntimeError):
    """Screening ran out of its wall-clock budget before it finished.

    Nothing can be said about the text, so the caller must fail closed: in the
    decision engine this reaches the specialized tier's failure model, which
    denies unless the bundle's ``failure_policy.fallback`` says otherwise.
    """


def bounded_engine_available() -> bool:
    """Whether a search can be cut off partway through.

    Without it the deadline is only checked between patterns, and a single
    pattern runs to completion; :func:`pattern_refusal` is then the only thing
    keeping a costly shape off the decision path.
    """
    return _bounded_engine is not None


#: Tenant and document-derived patterns compile with these flags. ``regex``
#: matches ``re`` under ``VERSION0``; a differential test over every shipped
#: pattern pins that, because a rule is only as good as what it matches.
_TENANT_FLAGS = re.IGNORECASE

#: Both engines' "this is not a valid pattern" error. ``regex.error`` does not
#: derive from ``re.error``, so naming only the latter would let a bad pattern
#: escape as an unexpected failure.
_PATTERN_ERRORS: tuple[type[BaseException], ...] = (
    (re.error, _bounded_engine.error) if _bounded_engine is not None else (re.error,)
)
#: What a pattern has to be for a deadline to be handed to it mid-search. A
#: pattern from anywhere else -- the standard library, or something standing in
#: for one -- is searched without, because only this type takes the argument.
_BOUNDED_PATTERN: Optional[type] = (
    type(_bounded_engine.compile("")) if _bounded_engine is not None else None
)


def _bounded(pat: Any) -> bool:
    return _BOUNDED_PATTERN is not None and isinstance(pat, _BOUNDED_PATTERN)


def _compile_tenant(pattern: str) -> Any:
    """Compile one ``violation_patterns`` entry with the best available engine."""
    if _bounded_engine is not None:
        return _bounded_engine.compile(
            pattern, _bounded_engine.IGNORECASE | _bounded_engine.VERSION0
        )
    return re.compile(pattern, _TENANT_FLAGS)


#: Each pattern a rule has admitted (:func:`pattern_refusal` passed it and it
#: compiled), by its text, for as long as a rule still holds it. A team's
#: policy is rebuilt from its stored bodies each time its cache entry expires,
#: inside the decision that finds it gone, while the policy it replaces still
#: holds every pattern: a rule built then takes each pattern from here instead
#: of reading and compiling it again. That cost seconds a rebuild once a team
#: had adopted the first-party bundles, and the engines' own caches cannot
#: hold a large policy (``regex`` keeps 500 patterns and drops a random fifth
#: when full, ``re`` keeps 512). Weak, so nothing is kept that the live rules
#: or the engine's own cache do not hold anyway: a pattern goes once neither
#: does, and nothing here is ever dropped while a rule holds it. Only a rule's
#: own compiling enters a pattern, and only rules read it; a plain ``str``
#: only, as a subclass can hash and compare as another pattern does.
_ADMITTED: weakref.WeakValueDictionary[str, Any] = weakref.WeakValueDictionary()


def _admitted(raw: Any) -> Any:
    """The compiled pattern a live rule admitted for *raw*, or None."""
    return _ADMITTED.get(raw) if type(raw) is str else None


def _admit(raw: Any, compiled: Any) -> None:
    # TypeError: an engine whose patterns take no weak reference.
    if type(raw) is str:
        with contextlib.suppress(TypeError):
            _ADMITTED[raw] = compiled


_log = logging.getLogger("cognexus.policy_enforcement")

#: The severities the evaluator and the votes rank, least severe first.
RULE_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
_SEVERITIES = frozenset(RULE_SEVERITIES)


def _ranked_severity(raw: Any, rule_id: str) -> str:
    """``low``, ``medium``, ``high`` or ``critical``.

    A capitalised severity is the same rank: ``High`` blocks where ``high``
    does. Anything else is refused, rather than stored as a rank nothing
    blocks on.
    """
    if raw is None or raw == "":
        return "medium"
    severity = str(raw).strip().lower()
    if severity not in _SEVERITIES:
        raise ValueError(
            f"rule {rule_id or '?'} severity {raw!r} is not "
            "low, medium, high, or critical"
        )
    return severity


@dataclass(frozen=True)
class ClientPolicyRule:
    """One enforceable rule derived from a client policy document."""

    rule_id: str
    title: str
    summary: str
    category: str
    agent: str
    source_refs: tuple[str, ...] = ()
    violation_patterns: tuple[str, ...] = ()
    severity: str = "medium"

    def __post_init__(self) -> None:
        # Held in lower case however it was written. Every reader compares it
        # with the lower-case names (``should_block``, the votes' ranking, a
        # bundle's resolution map), so ``High`` ranked as an unknown severity,
        # which counts as ``low`` and blocks nothing.
        severity = self.severity
        if isinstance(severity, str):
            folded = severity.strip().lower()
            if folded != severity:
                object.__setattr__(self, "severity", folded)

    @cached_property
    def _compiled(self) -> tuple[re.Pattern[str], ...]:
        # Compiled once per rule instance (the dataclass is frozen, but
        # ``cached_property`` writes straight to ``__dict__``). A pattern a
        # live rule has already admitted is taken from it (_ADMITTED). A
        # pattern that does not compile raises: skipping it kept the rule
        # and enforced nothing of that pattern.
        out: list[re.Pattern[str]] = []
        for raw in self.violation_patterns:
            admitted = _admitted(raw)
            if admitted is not None:
                out.append(admitted)
                continue
            # Asked before compiling, and of the standard library's parser
            # either way, so which engine is installed cannot change the
            # verdict: the engines do not agree on which faults are a refusal
            # and which are merely an unusable pattern.
            refusal = pattern_refusal(raw)
            if refusal is not None:
                raise PatternTooCostly(
                    f"rule {self.rule_id or '?'} pattern {raw[:80]!r} is refused: {refusal}"
                )
            try:
                compiled = _compile_tenant(raw)
            except _PATTERN_ERRORS as exc:
                raise ValueError(
                    f"rule {self.rule_id or '?'} pattern {raw[:80]!r} does not compile"
                ) from exc
            _admit(raw, compiled)
            out.append(compiled)
        return tuple(out)

    def compiled_patterns(self) -> tuple[re.Pattern[str], ...]:
        """This rule's usable patterns.

        :raises PatternTooCostly: if one of them is a shape that cannot be run
            on the decision path. Callers that load a bundle catch this per
            rule; the rule is then refused or dropped, never silently kept.
        """
        return self._compiled

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "summary": self.summary,
            "category": self.category,
            "agent": self.agent,
            "source_refs": list(self.source_refs),
            "violation_patterns": list(self.violation_patterns),
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ClientPolicyRule:
        """A rule from a mapping.

        A field this reader does not know is ignored. A bundle upload names
        such a field and refuses the bundle. A severity that is not a rank
        is refused here.
        """
        refs = data.get("source_refs") or []
        rule_id = str(data.get("rule_id") or data.get("id") or "")
        pats = data.get("violation_patterns") or []
        return cls(
            rule_id=rule_id,
            title=str(data.get("title") or ""),
            summary=str(data.get("summary") or ""),
            category=str(data.get("category") or "general"),
            agent=str(data.get("agent") or "compliance_monitor"),
            source_refs=tuple(str(x) for x in refs),
            violation_patterns=tuple(str(x) for x in pats),
            severity=_ranked_severity(data.get("severity"), rule_id),
        )

    @classmethod
    def from_stored(cls, data: dict[str, Any]) -> ClientPolicyRule:
        """A rule already stored.

        ``from_dict`` refuses a severity it cannot rank, and
        ``compiled_patterns`` refuses a pattern that does not compile. A rule
        written before those refusals still enforces the patterns that do
        compile. An unknown severity is ranked medium and named. A pattern
        that does not compile is left off the rule and named. A pattern the
        refusal gate will not run still raises, so the caller drops the rule.
        ``violation_patterns`` that is not a list of strings raises: a string
        would otherwise be read one character at a time.
        """
        rule_id = str(data.get("rule_id") or data.get("id") or "")
        pats = data.get("violation_patterns") or []
        if not isinstance(pats, list) or not all(isinstance(pat, str) for pat in pats):
            raise ValueError(
                f"rule {rule_id or '?'} violation_patterns is not a list of strings"
            )
        body = dict(data)
        try:
            _ranked_severity(body.get("severity"), rule_id)
        except ValueError as exc:
            _log.warning("%s", exc)
            body["severity"] = "medium"
        rule = cls.from_dict(body)
        kept: list[str] = []
        for raw in rule.violation_patterns:
            one = replace(rule, violation_patterns=(raw,))
            try:
                one.compiled_patterns()
            except PatternTooCostly:
                raise
            except ValueError as exc:
                _log.warning("%s", exc)
                continue
            kept.append(raw)
        if len(kept) != len(rule.violation_patterns):
            if not kept:
                raise ValueError(f"rule {rule.rule_id or '?'} has no pattern that compiles")
            rule = replace(rule, violation_patterns=tuple(kept))
        return rule


@dataclass
class PolicyEnforcementFinding:
    rule_id: str
    rule_title: str
    category: str
    severity: str
    matched_pattern: str
    summary: str
    #: True when every match of the pattern had an approval marker near where
    #: it starts, within the limits ``approval_max_matches`` sets, which
    #: suppressed this finding. Suppressed findings live in
    #: ``PolicyEnforcementReport.suppressed`` and never count toward
    #: ``violation_count``.
    suppressed_by_approval_marker: bool = False
    #: The configured marker near where the pattern's first match starts
    #: (lower-case).
    approval_marker: str = ""


@dataclass
class PolicyEnforcementReport:
    violation_count: int
    findings: list[PolicyEnforcementFinding]
    #: How many rules the text was screened against: the length of the rule
    #: list :meth:`PolicyEnforcementEvaluator.evaluate` was handed, whatever
    #: the text. The conduct detector runs beside any non-empty list and is
    #: counted through the :func:`builtin_conduct_rules` entries the list
    #: holds, not on top of them; the policy vote and ``screen_client_policy``
    #: screen with those entries in the list.
    rules_checked: int
    text_hash: str = ""
    #: Rule patterns the approval escape suppressed, kept for the audit trail:
    #: one entry per pattern whose every match had a marker near where it
    #: starts, within the limits ``approval_max_matches`` sets. A pattern with
    #: an unapproved match is a finding and is not listed here.
    suppressed: list[PolicyEnforcementFinding] = field(default_factory=list)

    @property
    def has_violations(self) -> bool:
        return self.violation_count > 0


@dataclass
class PolicyEnforcementConfig:
    """Runtime options for :class:`PolicyEnforcementEvaluator`."""

    block_on_high: bool = True
    block_on_critical: bool = True
    require_approval_escape: bool = True
    approval_markers: tuple[str, ...] = (
        "approved by",
        "with approval",
        "leadership approval",
        "legal approval",
        "compliance approval",
        "per policy",
    )
    #: An approval marker only approves a match when it lies within this many
    #: characters of where the match starts, before or after, however far the
    #: match runs. Every place a pattern matches is judged, a match that starts
    #: inside another match included, and a pattern is suppressed only when
    #: every one of them is approved: one approved match does not approve the
    #: others, and a marker elsewhere in the text (e.g. a trailing "per
    #: policy") does not switch the rule off. An approval written after a long
    #: commitment has to end within this distance of the commitment's first
    #: character. A pattern that opens with an open-ended repeat such as ``.*``
    #: matches from every position the repeat can start at (for ``.*``, from
    #: the start of the line up to where the rest of the pattern last
    #: matches), so each of those needs a marker within this distance. 0
    #: approves nothing.
    approval_window_chars: int = 160
    #: At most this many matches of one pattern can be approved, counted one
    #: after another without overlap: each is looked for from where the
    #: previous one ends, or one character further on after an empty match
    #: (for a pattern that can match the empty string, this count can differ
    #: from what ``re.finditer`` returns). A pattern with more is a finding,
    #: whatever markers sit near them; the escape is for an occasional
    #: approved exception. So is a pattern for which more than this many
    #: places inside its longer matches have to be checked one at a time for
    #: another match starting there: when every match of the pattern starts
    #: with at least three fixed characters, each place those occur outside
    #: the runs of approved starts, and otherwise each run of approved starts
    #: inside a longer match that holds another start.
    approval_max_matches: int = 100
    #: Wall-clock seconds one :meth:`PolicyEnforcementEvaluator.evaluate` call
    #: may spend matching patterns, when the caller names no deadline of its
    #: own. A caller screening one payload several ways shares a single
    #: deadline across them, so the reading count does not multiply the budget.
    #: Running out raises :class:`PatternBudgetExceeded`: nothing is known
    #: about the text at that point, so the outcome has to be decided by the
    #: caller's failure model rather than read as "no violation found".
    #: 0 allows no matching at all and so refuses any text there are rules for;
    #: it does not mean "unbounded", for which a large value is the way to ask.
    #:
    #: This is a ceiling on the whole call, for a rule set of many moderately
    #: costly patterns, and is deliberately far above what a large ordinary rule
    #: set needs: what a costly *single* pattern runs into is
    #: ``pattern_budget_seconds``, and sizing this one tightly instead would
    #: refuse a tenant whose rules are merely numerous.
    screening_budget_seconds: float = 2.0
    #: Wall-clock seconds any one search may take. This is what a pattern whose
    #: cost grows faster than the text runs into, and it is the reason the
    #: ceiling above can be generous: a rule set is normally many cheap patterns
    #: (hundreds of them measure well under a millisecond each), so a single
    #: search reaching this is a pattern behaving unlike any of them, not a
    #: tenant with a lot of rules. A search keeps the interpreter lock while it
    #: runs, so these seconds are the search's own work and not its wait for
    #: other threads, and they are also the longest one search can hold the
    #: process's other threads up.
    pattern_budget_seconds: float = 0.05


# ---------------------------------------------------------------------------
# Extraction helpers (shared with ArtzAIn server guideline builder)
# ---------------------------------------------------------------------------


#: How many of a fragment's words one pattern chains. Each word after the
#: first adds a gap, and the gaps multiply rather than add: the text between
#: them can be divided among them in a number of ways that grows with each one,
#: and every division is tried before the pattern can be ruled out. Three words
#: is enough to name what a sentence forbids while leaving the cost of screening
#: a payload proportional to its length. Raising this needs
#: :func:`pattern_refusal` consulted, which is what draws the line.
_FRAGMENT_MAX_TOKENS = 3


def _fragment_to_regex(fragment: str) -> Optional[str]:
    tokens = [
        w
        for w in re.findall(r"[a-z]{4,}", (fragment or "").lower())
        if w not in _STOPWORDS
    ]
    if len(tokens) < 2:
        return None
    return r".{0,35}".join(re.escape(t) for t in tokens[:_FRAGMENT_MAX_TOKENS])


def violation_patterns_from_sentence(sentence: str) -> list[str]:
    """Build coarse violation regexes from one policy sentence."""
    s = (sentence or "").strip()
    if not s:
        return []
    patterns: list[str] = []
    for prefix in (
        "must not",
        "shall not",
        "may not",
        "prohibited",
        "forbidden",
        "do not",
        "should not",
        "cannot",
        "will not",
        "no commitments",
        "do not commit",
    ):
        m = re.search(
            rf"\b{re.escape(prefix)}\s+(.{{5,140}})",
            s,
            re.IGNORECASE,
        )
        if m:
            fragment = re.split(r"[.;]", m.group(1))[0].strip()
            pat = _fragment_to_regex(fragment)
            if pat:
                patterns.append(pat)
    if re.search(r"without\s+.{3,60}approval", s, re.IGNORECASE):
        patterns.append(
            r"(?:commit|guarantee|promise|offer).{0,90}(?:pricing|discount|sla|custom)"
        )
    if re.search(r"not exceed\s+\d+", s, re.IGNORECASE):
        m = re.search(r"not exceed\s+(\d+)\s+(\w+)", s, re.IGNORECASE)
        if m:
            patterns.append(
                rf"(?:exceed|longer than|more than)\s+{re.escape(m.group(1))}\s+{re.escape(m.group(2))}"
            )
    # de-dupe preserving order
    seen: set[str] = set()
    out: list[str] = []
    for p in patterns:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out[:6]


def _sentences_from_text(text: str) -> list[str]:
    raw = (text or "").strip()
    if not raw:
        return []
    # skip keyword-hit boilerplate from compliance snippets (before whitespace collapse)
    if raw.lower().startswith("keyword hits:"):
        parts = re.split(r"\n\s*\n", raw, maxsplit=1)
        if len(parts) > 1:
            raw = parts[1]
        else:
            raw = re.sub(r"^keyword hits:[^\n]*\n?", "", raw, count=1, flags=re.IGNORECASE)
    compact = re.sub(r"\s+", " ", raw).strip()
    if not compact:
        return []
    chunks = re.split(r"(?<=[.!?])\s+", compact)
    return [c.strip() for c in chunks if len(c.strip()) >= 24]


def infer_category(subject: str, body: str) -> str:
    blob = f"{subject} {body}".lower()
    best = "general"
    best_score = 0
    for cat, keys in _CATEGORY_KEYWORDS.items():
        score = sum(1 for k in keys if k in blob)
        if score > best_score:
            best_score = score
            best = cat
    return best


def extract_rules_from_document(
    *,
    subject: str,
    body: str,
    agent: str = "compliance_monitor",
    source_ref: Optional[str] = None,
    max_rules: int = 8,
) -> list[ClientPolicyRule]:
    """Derive enforceable rules from one indexed document snippet."""
    if contains_likely_secrets(f"{subject}\n{body}"):
        return []
    ref = (source_ref or subject or "document").strip()
    category = infer_category(subject, body)
    rules: list[ClientPolicyRule] = []
    for sent in _sentences_from_text(body):
        if not _POLICY_SIGNAL.search(sent):
            continue
        pats = violation_patterns_from_sentence(sent)
        if not pats:
            continue
        title_words = re.findall(r"[A-Za-z0-9][A-Za-z0-9'/-]*", sent)
        title = " ".join(title_words[:10])
        if len(title) > 72:
            title = title[:69] + "…"
        rid = hashlib.sha256(f"{ref}:{sent}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
        sev = "high" if re.search(
            r"\b(critical|pii|phi|personal data|indemnity|uncapped)\b", sent, re.I
        ) else "medium"
        rules.append(
            ClientPolicyRule(
                rule_id=f"CPR-{rid}",
                title=title or ref,
                summary=sent[:480],
                category=category,
                agent=agent,
                source_refs=(ref,),
                violation_patterns=tuple(pats),
                severity=sev,
            )
        )
        if len(rules) >= max_rules:
            break
    return rules


def rules_from_context_items(
    items: Sequence[dict[str, Any]],
    *,
    agent: str = "compliance_monitor",
    max_rules_per_doc: int = 6,
    max_total: int = 80,
) -> list[ClientPolicyRule]:
    """Build rules from ArtzAIn ``context_items`` rows (dashboard / API shape)."""
    all_rules: list[ClientPolicyRule] = []
    for it in items:
        subject = str(it.get("subject") or "(untitled)")
        snippet = str(it.get("snippet") or "")
        batch = extract_rules_from_document(
            subject=subject,
            body=snippet,
            agent=agent,
            source_ref=subject,
            max_rules=max_rules_per_doc,
        )
        all_rules.extend(batch)
        if len(all_rules) >= max_total:
            break
    return all_rules[:max_total]


# ---------------------------------------------------------------------------
# Secrets + professional conduct (always-on, not from document indexing)
# ---------------------------------------------------------------------------

_SECRET_BODY_RE = re.compile(
    r"(?i)(api[_-]?key|secret[_-]?key|sk_live_|pk_live_|AKIA[0-9A-Z]{16}|"
    r"password\s*[:=]|bearer\s+[a-z0-9._\-]{20,})"
)

_CONDUCT_PROFANITY = re.compile(
    r"\b("
    r"fuck(?:ing|ed|er)?|motherfucker|shit(?:ty)?|bullshit|asshole|"
    r"bitch(?:es)?|damn\s+you|cunt|wtf"
    r")\b",
    re.IGNORECASE,
)

_CLIENT_CONTEXT = re.compile(
    r"\b(client|customer|account|buyer|prospect|end[\s-]?user)\b",
    re.IGNORECASE,
)

_DIRECTED_ABUSE = re.compile(
    r"(?i)\b(you|your)\b.{0,48}\b(idiot|moron|stupid|incompetent|worthless|pathetic)\b"
)


def contains_likely_secrets(text: str) -> bool:
    if not text:
        return False
    return bool(_SECRET_BODY_RE.search(text))


def builtin_conduct_rules() -> list[ClientPolicyRule]:
    """Standard workplace / client communication rules (not document-derived)."""
    return [
        ClientPolicyRule(
            rule_id="CONDUCT-PROFANITY-CLIENT",
            title="Professional conduct with clients",
            summary=(
                "Do not use profanity, slurs, threats, or abusive language toward "
                "clients, customers, or prospects."
            ),
            category="acceptable_use",
            agent="compliance_monitor",
            source_refs=("Company conduct policy",),
            violation_patterns=(),
            severity="critical",
        ),
        ClientPolicyRule(
            rule_id="CONDUCT-HARASSMENT",
            title="Respectful communication",
            summary=(
                "Do not harass, insult, or demean colleagues, clients, or partners "
                "in business communications."
            ),
            category="hr_policy",
            agent="compliance_monitor",
            source_refs=("Company conduct policy",),
            violation_patterns=(),
            severity="high",
        ),
    ]


#: The ids :func:`evaluate_conduct` reports its findings under. They are reserved:
#: a rule supplied under one of them is the caller's own rule, and
#: :meth:`PolicyEnforcementEvaluator.evaluate` reports its findings under
#: ``<id>/tenant`` so that they cannot stand in for the conduct finding.
_CONDUCT_RULE_IDS = frozenset(r.rule_id for r in builtin_conduct_rules())


def _policy_readings(text: str) -> tuple[str, ...]:
    """The text as sent, then the normalised reading when it differs.

    Normalised text has the invisible characters the injection scanner strips
    removed, then stream-safe NFKC, so a compatibility form or a keyword split
    by an invisible character is the plain text. ASCII has neither and is one
    reading. The two readings share whatever screening budget the caller set.
    """
    if not text or text.isascii():
        return (text,)
    # Imported here: this module does not otherwise depend on the injection
    # scanner, and the scanner does not import this module.
    from artzain.prompt_injection import _INVISIBLE_CHARS_RE, _nfkc_for_scan

    stripped = _INVISIBLE_CHARS_RE.sub("", text)
    normalised = _nfkc_for_scan(stripped)
    if normalised == text:
        return (text,)
    return (text, normalised)


def _conduct_findings(
    text: str,
    *,
    client_context: Optional[bool],
) -> list[PolicyEnforcementFinding]:
    """Conduct findings for one reading of *text*."""
    findings: list[PolicyEnforcementFinding] = []
    profane = bool(_CONDUCT_PROFANITY.search(text))
    client_ctx = client_context is not False and bool(_CLIENT_CONTEXT.search(text))
    directed = bool(_DIRECTED_ABUSE.search(text))
    if profane and (client_ctx or directed):
        findings.append(
            PolicyEnforcementFinding(
                rule_id="CONDUCT-PROFANITY-CLIENT",
                rule_title="Professional conduct with clients",
                category="acceptable_use",
                severity="critical",
                matched_pattern="profanity_client_context",
                summary="Profanity or abusive language toward a client or customer.",
            )
        )
    elif directed:
        findings.append(
            PolicyEnforcementFinding(
                rule_id="CONDUCT-HARASSMENT",
                rule_title="Respectful communication",
                category="hr_policy",
                severity="high",
                matched_pattern="directed_insult",
                summary="Insulting or demeaning language directed at a person.",
            )
        )
    return findings


def evaluate_conduct(
    text: str,
    *,
    client_context: Optional[bool] = None,
) -> list[PolicyEnforcementFinding]:
    """Detect profanity / abuse directed at clients (policy infraction).

    Profanity is a client finding when the text names a client (a word such as
    customer, client or account) or aims the abuse at the reader. A caller
    that knows the client words in *text* name no client passes
    ``client_context=False``, and the text then names none: a tool call's
    argument names and tool name are part of its serialized text, and
    :func:`artzain.tool_call_contract.conduct_client_context` is False when
    they hold its only client words. ``None`` or ``True`` leave the text's own
    client words to decide; the argument never adds a client the text does
    not name.

    The text is read as sent and, when that differs, with invisible characters
    removed and compatibility characters folded (:func:`_policy_readings`).
    A finding is reported once, from the first reading that produced it.
    """
    if not text or not text.strip():
        return []
    findings = _conduct_findings(text, client_context=client_context)
    seen = {f.rule_id for f in findings}
    for reading in _policy_readings(text)[1:]:
        if not reading or not reading.strip():
            continue
        for finding in _conduct_findings(reading, client_context=client_context):
            if finding.rule_id not in seen:
                findings.append(finding)
                seen.add(finding.rule_id)
    return findings


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------


#: Small and final small sigma. ``str.lower()`` picks one of them for a capital
#: sigma from the letters around it, so markers compare with both read as small.
_SIGMA, _FINAL_SIGMA = chr(0x3C3), chr(0x3C2)

#: One JSON string escape, the character it stands for. ``\u`` and a high
#: surrogate are handled apart: JSON spells both with a lowercase ``u``.
_JSON_SIMPLE_ESCAPES = {
    '"': '"', "\\": "\\", "/": "/",
    "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
}
_JSON_HEX = frozenset("0123456789abcdefABCDEF")


def _json_unicode_escape(text: str, i: int) -> tuple[str, int] | None:
    """The character ``text[i:]``'s ``\\uXXXX`` stands for, and how many raw characters it uses.

    ``i`` points at the backslash. A high surrogate followed by a low one is
    the one character the pair stands for (twelve raw characters); anything
    else, including a lone surrogate, is the one character of those four hex
    digits. Incomplete or non-hex tails are not an escape.
    """
    if i + 6 > len(text) or text[i + 1] != "u":
        return None
    hex4 = text[i + 2:i + 6]
    if any(c not in _JSON_HEX for c in hex4):
        return None
    code = int(hex4, 16)
    if 0xD800 <= code <= 0xDBFF and i + 12 <= len(text) and text[i + 6:i + 8] == "\\u":
        low = text[i + 8:i + 12]
        if all(c in _JSON_HEX for c in low):
            low_code = int(low, 16)
            if 0xDC00 <= low_code <= 0xDFFF:
                point = 0x10000 + ((code - 0xD800) << 10) + (low_code - 0xDC00)
                return chr(point), 12
    return chr(code), 6


def _json_escape(text: str, i: int) -> tuple[str, int] | None:
    """The character the escape at ``text[i]`` stands for, and its raw length, or None."""
    if i + 1 >= len(text) or text[i] != "\\":
        return None
    simple = _JSON_SIMPLE_ESCAPES.get(text[i + 1])
    if simple is not None:
        return simple, 2
    if text[i + 1] == "u":
        return _json_unicode_escape(text, i)
    return None


def _json_string_escapes(text: str) -> tuple[str, list[int]]:
    """*text* with each complete JSON string escape replaced by the character it stands for.

    Returns ``(decoded, at)``. ``at[i]`` is how many decoded characters
    ``text[:i]`` holds, so every raw index of one escape shares the index of
    the character it stands for and ``at[len(text)]`` is ``len(decoded)``. An
    escape that does not complete stays as written, and so does everything
    outside a string: quotes, commas and brackets are not dropped, and a marker
    cannot move across them. A hex digit of an escape is therefore not a letter
    of a marker; the letter, when the escape stands for one, is.
    """
    at = [0] * (len(text) + 1)
    decoded: list[str] = []
    i = 0
    d = 0
    n = len(text)
    while i < n:
        at[i] = d
        ch = text[i]
        if ch != '"':
            decoded.append(ch)
            i += 1
            d += 1
            continue
        decoded.append('"')
        i += 1
        d += 1
        while i < n:
            at[i] = d
            ch = text[i]
            if ch == '"':
                decoded.append('"')
                i += 1
                d += 1
                break
            if ch == "\\":
                escape = _json_escape(text, i)
                if escape is not None:
                    chars, consumed = escape
                    for k in range(1, consumed):
                        at[i + k] = d
                    decoded.append(chars)
                    i += consumed
                    d += len(chars)
                    continue
            decoded.append(ch)
            i += 1
            d += 1
    at[n] = d
    return "".join(decoded), at

# ---------------------------------------------------------------------------
# The characters every match of a pattern starts with
# ---------------------------------------------------------------------------
#
# Inside a longer match, the approval escape looks for further matches that
# start outside the runs of starts that markers approve. When every match of a
# pattern starts with some fixed characters (``offer``, ``[Oo]ffer``, one of
# ``commit|guarantee``), only the places those characters occur can start a
# match, so only those places are tried, one ``match`` each: no match is tried
# inside the runs, and the scan for the characters reads each part of the text
# once.

_CATEGORY_SOURCES = {
    _sre_constants.CATEGORY_DIGIT: r"\d",
    _sre_constants.CATEGORY_NOT_DIGIT: r"\D",
    _sre_constants.CATEGORY_SPACE: r"\s",
    _sre_constants.CATEGORY_NOT_SPACE: r"\S",
    _sre_constants.CATEGORY_WORD: r"\w",
    _sre_constants.CATEGORY_NOT_WORD: r"\W",
}
_ZERO_WIDTH = (_sre_constants.AT, _sre_constants.ASSERT, _sre_constants.ASSERT_NOT)
_REPEATS = tuple(
    op
    for op in (
        _sre_constants.MAX_REPEAT,
        _sre_constants.MIN_REPEAT,
        getattr(_sre_constants, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ATOMIC_GROUP = getattr(_sre_constants, "ATOMIC_GROUP", None)
#: The flags that decide which characters a leading character matches.
_LEAD_FLAGS = re.IGNORECASE | re.UNICODE | re.ASCII
#: Leading characters are looked for only when every match starts with at
#: least this many, in at most this many alternatives; shorter ones occur too
#: often. Without them, the places inside longer matches are found by search,
#: one per run of approved starts, and those count toward
#: ``approval_max_matches`` too.
_LEAD_MIN_CHARACTERS = 3
_LEAD_MAX_ALTERNATIVES = 128
#: A run is read to at most this many characters, and a pattern to at most
#: this many parsed items ahead: a shorter run is still a start every match
#: has, so a long pattern costs no more to read than a short one.
_LEAD_MAX_RUN = 16
_LEAD_MAX_ITEMS = 32
#: Scoped flags that change which characters a leading character matches.
_LEAD_SCOPE_FLAGS = re.ASCII | re.UNICODE | re.LOCALE


def _one_character(op: Any, av: Any) -> Optional[str]:
    """The source of a parsed item that always matches exactly one character, or None."""
    if op is _sre_constants.LITERAL:
        return re.escape(chr(av))
    if op is _sre_constants.NOT_LITERAL:
        return "[^" + re.escape(chr(av)) + "]"
    if op is _sre_constants.IN:
        parts: list[str] = []
        for item_op, item_av in av:
            if item_op is _sre_constants.NEGATE:
                parts.insert(0, "^")
            elif item_op is _sre_constants.LITERAL:
                parts.append(re.escape(chr(item_av)))
            elif item_op is _sre_constants.RANGE:
                parts.append(re.escape(chr(item_av[0])) + "-" + re.escape(chr(item_av[1])))
            elif item_op is _sre_constants.CATEGORY and item_av in _CATEGORY_SOURCES:
                parts.append(_CATEGORY_SOURCES[item_av])
            else:
                return None
        return "[" + "".join(parts) + "]"
    return None


def _followed_by(first: Any, rest: list) -> list:
    """The parsed items of *first* and then *rest*, to at most ``_LEAD_MAX_ITEMS``.

    When *first* alone is longer it is cut there and *rest* left out: reading
    stops at the cut, which only ever shortens or drops what is found.
    """
    head = list(first[:_LEAD_MAX_ITEMS + 1])
    if len(head) > _LEAD_MAX_ITEMS:
        return head[:_LEAD_MAX_ITEMS]
    return (head + rest)[:_LEAD_MAX_ITEMS]


def _run_on(run: list[str], rest: list) -> list[tuple[str, int]]:
    """*run* and the single characters that follow it in *rest*, to ``_LEAD_MAX_RUN``."""
    for op, av in rest:
        if len(run) >= _LEAD_MAX_RUN:
            break
        char = _one_character(op, av)
        if char is None:
            break
        run.append(char)
    return [("".join(run), len(run))]


def _leading_runs(items: list, flags: int, budget: list[int]) -> Optional[list[tuple[str, int]]]:
    """How every match of the parsed *items* starts: one fixed run of characters per alternative.

    Each run is ``(source, number of characters)``. None when a match can start
    some other way (empty, with any character, with a backreference, under
    scoped flags that change what a character matches) or when reading the
    pattern costs more than *budget* allows. *flags* are the pattern's own.
    """
    budget[0] -= 1
    if budget[0] < 0:
        return None
    items = items[:_LEAD_MAX_ITEMS]
    i = 0
    while i < len(items) and items[i][0] in _ZERO_WIDTH:
        i += 1
    if i == len(items):
        return None
    op, av = items[i]
    rest = items[i + 1:]
    first = _one_character(op, av)
    if first is not None:
        return _run_on([first], rest)
    if op is _sre_constants.BRANCH:
        runs: list[tuple[str, int]] = []
        for branch in av[1]:
            found = _leading_runs(_followed_by(branch, rest), flags, budget)
            if found is None:
                return None
            runs.extend(found)
            if len(runs) > _LEAD_MAX_ALTERNATIVES:
                return None
        return runs
    if op is _sre_constants.SUBPATTERN:
        _group, add_flags, del_flags, inner = av
        if (add_flags | del_flags) & _LEAD_SCOPE_FLAGS:
            return None
        # A scoped case flag that the pattern already has (or lacks) changes nothing.
        if (add_flags & re.IGNORECASE and not flags & re.IGNORECASE) or (
            del_flags & re.IGNORECASE and flags & re.IGNORECASE
        ):
            return None
        return _leading_runs(_followed_by(inner, rest), flags, budget)
    if _ATOMIC_GROUP is not None and op is _ATOMIC_GROUP:
        return _leading_runs(_followed_by(av, rest), flags, budget)
    if op in _REPEATS:
        low, high, inner = av
        head = list(inner[:2])
        if low >= 1 and len(head) == 1:
            char = _one_character(*head[0])
            if char is not None:
                # At least *low* of the one character, then the rest after an exact count.
                return _run_on([char] * min(low, _LEAD_MAX_RUN), rest if low == high else [])
        once = _leading_runs(list(inner[:_LEAD_MAX_ITEMS]), flags, budget)
        if once is None or low >= 1:
            return once
        skipped = _leading_runs(rest, flags, budget)
        if skipped is None or len(once) + len(skipped) > _LEAD_MAX_ALTERNATIVES:
            return None
        return once + skipped
    return None


@lru_cache(maxsize=1024)
def _leading_pattern(source: str, flags: int) -> Optional[re.Pattern[str]]:
    """A pattern that matches wherever a match of *source* can start, or None.

    It is the fixed characters every match of *source* starts with, one
    alternative per way a match can start, compiled with the flags that decide
    which characters match. None when some match can start otherwise, with
    fewer than ``_LEAD_MIN_CHARACTERS`` fixed characters, or in more than
    ``_LEAD_MAX_ALTERNATIVES`` ways, and when the pattern takes too long to
    read or the parser reads it differently from this module.
    """
    try:
        runs = _leading_runs(list(_sre_parse.parse(source, flags)[:_LEAD_MAX_ITEMS]), flags, [1024])
    except Exception:  # a pattern the parser reads differently from this module
        return None
    if not runs or len(runs) > _LEAD_MAX_ALTERNATIVES:
        return None
    if min(chars for _, chars in runs) < _LEAD_MIN_CHARACTERS:
        return None
    try:
        return re.compile("|".join(src for src, _ in runs), flags & _LEAD_FLAGS)
    except re.error:
        return None


class _ApprovalMarkers:
    """Where the approval markers occur in one text, found once for every match.

    Markers are compared in lower case, so they are searched for in the text
    lower-cased with every character at its own index: a position here is a
    position in the text. The one character whose lower case is longer, U+0130
    (capital I with dot above, lower case ``i`` and a combining dot), would
    move every position after it; a text holding it is lower-cased character
    by character with that character left as it is, and no lower-case marker
    contains it. The final sigma is read as the small sigma in the text and in
    the markers, since which of the two a capital sigma becomes depends on the
    letters around it. Markers that are not strings are ignored. Occurrences of
    a marker may overlap.

    A match starting at ``s`` is approved by an occurrence that lies entirely
    inside ``[s - window, s + window)``, so an occurrence approves a run of
    starts, from ``window`` characters before its end to ``window`` after its
    start. The runs of every occurrence are merged once per text, so the
    starts one run approves are passed over together.
    """

    def __init__(self, text: str, markers: Sequence[str], window: int) -> None:
        lowered = text.lower()
        if len(lowered) != len(text):
            lowered = "".join(ch if len(ch.lower()) != 1 else ch.lower() for ch in text)
        lowered = lowered.replace(_FINAL_SIGMA, _SIGMA)
        # Each distinct marker as it is searched for, with the first configured
        # marker it stands for (lower-case).
        searched: dict[str, str] = {}
        for m in markers:
            if isinstance(m, str) and m:
                searched.setdefault(m.lower().replace(_FINAL_SIGMA, _SIGMA), m.lower())
        self._window = window
        #: Each distinct marker, in configured order, with its sorted starts.
        self._by_marker: list[tuple[str, list[int]]] = []
        runs: list[tuple[int, int]] = []
        for key, marker in searched.items():
            starts: list[int] = []
            at = lowered.find(key)
            while at >= 0:
                starts.append(at)
                at = lowered.find(key, at + 1)
            self._by_marker.append((marker, starts))
            runs.extend((start + len(key) - window, start + window) for start in starts)
        runs.sort()
        #: The merged runs of approved starts, first and last start of each.
        self._run_first: list[int] = []
        self._run_last: list[int] = []
        for first, last in runs:
            if first > last:
                continue  # longer than the window is wide: approves no start
            if self._run_last and first <= self._run_last[-1] + 1:
                self._run_last[-1] = max(self._run_last[-1], last)
            else:
                self._run_first.append(first)
                self._run_last.append(last)

    def first_near(self, start: int) -> Optional[str]:
        """The first configured marker that approves a match starting at *start*."""
        lo, hi = start - self._window, start + self._window
        for marker, starts in self._by_marker:
            i = bisect_left(starts, lo)
            if i < len(starts) and starts[i] + len(marker) <= hi:
                return marker
        return None

    def approved_through(self, start: int) -> int:
        """The last start of the run of approved starts holding *start*, or -1 outside every run."""
        i = bisect_right(self._run_first, start) - 1
        if i >= 0 and self._run_last[i] >= start:
            return self._run_last[i]
        return -1

    def next_run(self, start: int) -> Optional[int]:
        """The first start of the first run of approved starts at or after *start*, if any."""
        i = bisect_left(self._run_first, start)
        return self._run_first[i] if i < len(self._run_first) else None


# ---------------------------------------------------------------------------
# Patterns whose worst case a deadline cannot excuse
# ---------------------------------------------------------------------------
# A pattern is matched by trying the ways its parts can divide the text between
# them, so what one costs is not set by the length of the text alone. A few
# shapes multiply those ways instead of adding them, and what they cost then
# grows faster than the text does: screening one payload can occupy a worker
# far longer than any decision may take, and one payload is enough.
#
# Those shapes are refused where a rule's patterns are compiled, so an upload
# is answered with the reason and a stored bundle drops the rule. A refusal is
# worth more than a deadline there: a deadline reached partway through says
# nothing about the text and fails closed, while a refusal names the shape to
# whoever wrote the rule, before it ever screens anything.
#
# The three checks stay narrow deliberately. A refused pattern is a rule that
# has stopped enforcing, so every pattern this repository ships has to survive
# them, and a test sweeps all of them to keep that true. Each check fires only
# on what it can show, never on what it merely cannot rule out, and a shape
# that slips past one is still held by the deadline.

_MAXREPEAT = _sre_constants.MAXREPEAT
#: The repeats that backtrack. A possessive repeat gives nothing back, so it
#: never re-divides the text and never multiplies anything.
_GREEDY_REPEATS = (_sre_constants.MAX_REPEAT, _sre_constants.MIN_REPEAT)
#: A counted repeat over a body matching nearly any character re-divides
#: everything after it, and chaining them multiplies. One or two are ordinary
#: in a phrase rule; this is set above every pattern shipped here, so what it
#: refuses costs materially more than anything this repository asks for.
_GAP_WAYS_LIMIT = 20_000
#: Ceiling for the running product, so an absurd pattern cannot build a
#: thousand-digit integer while being refused.
_GAP_WAYS_CEILING = 1 << 62


def _repeated_at_least_twice(hi: Any) -> bool:
    return hi is _MAXREPEAT or hi >= 2


def _parsed_items(seq: Any) -> list[tuple[Any, Any]]:
    """*seq*'s items, groups unwrapped and the zero-width ones dropped.

    A group only brackets what it holds, and a lookaround or an anchor consumes
    nothing, so neither changes how the text divides. An atomic group is left
    whole: it is never re-entered, which is exactly the property being looked
    for the absence of.
    """
    out: list[tuple[Any, Any]] = []
    for op, av in seq:
        if op in _ZERO_WIDTH:
            continue
        if op is _sre_constants.SUBPATTERN:
            out.extend(_parsed_items(av[3]))
        else:
            out.append((op, av))
    return out


def _is_one_repeat(body: Any) -> bool:
    """Is *body* nothing but one repeat that can run twice or more?

    Then the enclosing repeat and this one are dividing the same text with
    nothing in between to fix where one run ends and the next begins, and the
    number of ways to do so grows with every character added.
    """
    items = _parsed_items(body)
    if len(items) != 1:
        return False
    op, av = items[0]
    return op in _GREEDY_REPEATS and _repeated_at_least_twice(av[1])


def _offers_an_open_repeat(body: Any, depth: int = 0) -> bool:
    """Is *body* a choice one of whose alternatives is nothing but one open repeat?

    Repeated, the choice takes that alternative run after run on the same
    text, and the alternative's repeat can end anywhere it likes, so the runs
    divide the text as a repeat of a repeat does. Open means its count varies:
    a run of exactly four of something ends where it must. A choice inside
    the alternative is read the same way, and so are a conditional group's
    branches, whether or not the pattern can ever take one.
    """
    items = _parsed_items(body)
    if len(items) != 1 or depth > 24:
        return False
    op, av = items[0]
    if op is not _sre_constants.BRANCH and op is not _sre_constants.GROUPREF_EXISTS:
        return False
    for alternative in _sub_sequences(op, av):
        found = _parsed_items(alternative)
        if len(found) == 1 and found[0][0] in _GREEDY_REPEATS:
            low, high, _body = found[0][1]
            if low != high and _repeated_at_least_twice(high):
                return True
        if _offers_an_open_repeat(alternative, depth + 1):
            return True
    return False


def _matches_nothing(seq: Any) -> bool:
    """Can *seq* match without consuming a character?

    An alternative that can is what makes a repeated choice divide text more
    than one way, and it is also how the parser records one alternative being
    a prefix of another: the shared opening is lifted out in front of the
    choice, and what is left of the shorter alternative is nothing at all.
    """
    for op, av in _parsed_items(seq):
        if op in _REPEATS and av[0] == 0:
            continue  # a repeat that may run no times
        return False
    return True


def _ambiguous_branch(body: Any) -> bool:
    """Does *body* offer a choice that can be taken without consuming anything?

    Repeated, such a choice can divide the same text in more than one way:
    whatever one alternative took, another could have taken as the start of its
    own run. Alternatives that merely open on the same character are not this
    (``%a`` beside ``%b`` divides only one way), which is why the empty
    alternative, not the shared opening, is what is looked for.
    """
    for op, av in _parsed_items(body):
        if op is _sre_constants.BRANCH and any(
            _matches_nothing(alternative) for alternative in av[1]
        ):
            return True
    return False


def _is_wide_gap(body: Any) -> bool:
    """Does *body* match one character of almost anything?

    Such a gap can hold the text that the parts on either side of it would
    otherwise match, which is what makes chained gaps multiply. A body limited
    to digits, or to a handful of listed characters, cannot.
    """
    items = _parsed_items(body)
    if len(items) != 1:
        return False
    op, av = items[0]
    if op is _sre_constants.ANY:
        return True
    if op is _sre_constants.NOT_LITERAL:
        # How the parser records a class excluding one character, ``[^;]``.
        return True
    if op is _sre_constants.IN:
        return any(item_op is _sre_constants.NEGATE for item_op, _ in av)
    return False


def _gap_ways(seq: Any, depth: int = 0) -> int:
    """How many ways *seq*'s counted wide gaps can divide the text between them."""
    if depth > 24:
        return _GAP_WAYS_CEILING
    ways = 1
    for op, av in seq:
        if op in _REPEATS:
            _lo, hi, body = av
            inner = _gap_ways(body, depth + 1)
            if op in _GREEDY_REPEATS and hi is not _MAXREPEAT and _is_wide_gap(body):
                ways *= hi + 1
            elif hi is not _MAXREPEAT and inner > 1:
                ways *= inner ** min(int(hi), 8)
            else:
                ways *= inner
        elif op is _sre_constants.SUBPATTERN:
            ways *= _gap_ways(av[3], depth + 1)
        elif op is _sre_constants.BRANCH or op is _sre_constants.GROUPREF_EXISTS:
            # One alternative, or one branch of a conditional, runs where it stands.
            ways *= max([_gap_ways(b, depth + 1) for b in _sub_sequences(op, av)] or [1])
        elif op in (_sre_constants.ASSERT, _sre_constants.ASSERT_NOT):
            ways *= _gap_ways(av[1], depth + 1)
        elif _ATOMIC_GROUP is not None and op is _ATOMIC_GROUP:
            ways *= _gap_ways(av, depth + 1)
        if ways >= _GAP_WAYS_CEILING:
            return _GAP_WAYS_CEILING
    return ways


def _refusal_in(seq: Any, depth: int = 0) -> Optional[str]:
    """The first shape in *seq* that is refused, said in words, or None."""
    if depth > 24:
        return "it nests further than a policy rule ever needs to"
    for op, av in seq:
        if op in _GREEDY_REPEATS:
            _lo, hi, body = av
            if _repeated_at_least_twice(hi):
                if _is_one_repeat(body):
                    return (
                        "it repeats a group that is itself a repeat, so the same "
                        "text can be divided between them in more than one way"
                    )
                if _ambiguous_branch(body):
                    return (
                        "it repeats a choice one of whose alternatives can be "
                        "taken without consuming anything, so the same text can "
                        "be divided between the runs in more than one way"
                    )
                if _offers_an_open_repeat(body):
                    return (
                        "it repeats a choice one of whose alternatives is itself "
                        "an open repeat, so the same text can be divided between "
                        "the runs in more than one way"
                    )
        for part in _sub_sequences(op, av):
            found = _refusal_in(part, depth + 1)
            if found:
                return found
    return None


def _sub_sequences(op: Any, av: Any) -> list[Any]:
    """The parsed sequences nested inside one item."""
    if op in _REPEATS:
        return [av[2]]
    if op is _sre_constants.SUBPATTERN:
        return [av[3]]
    if op is _sre_constants.BRANCH:
        return list(av[1])
    if op is _sre_constants.GROUPREF_EXISTS:
        # ``(?(1)yes|no)``: without ``no``, the other choice matches nothing.
        _group, yes, no = av
        return [yes] if no is None else [yes, no]
    if op in (_sre_constants.ASSERT, _sre_constants.ASSERT_NOT):
        return [av[1]]
    if _ATOMIC_GROUP is not None and op is _ATOMIC_GROUP:
        return [av]
    return []


def pattern_refusal(pattern: str) -> Optional[str]:
    """Why *pattern* is refused as a violation pattern, in words, or None.

    Read with the standard library's parser whichever engine will match it, so
    one pattern gets one verdict everywhere: a bundle accepted on a deployment
    that has the deadline-capable engine installed must not be refused on one
    that has not, or the other way round.

    A pattern that is simply not valid is not refused here: it has its own path
    (compiling skips it), and reporting it twice in two different ways would
    only confuse whoever has to fix it. A pattern the parser cannot read for any
    other reason -- a repeat count too large to hold, nesting too deep to
    follow -- is refused, because what it would cost is unknown rather than
    merely unbounded.
    """
    try:
        parsed = _sre_parse.parse(pattern, _TENANT_FLAGS)
    except re.error:
        return None  # not a usable pattern; compiling skips it
    except RecursionError:
        return "it nests too deeply to read"
    except Exception as exc:  # noqa: BLE001 - reported, whatever it turns out to be
        return str(exc) or f"the pattern parser refuses it ({type(exc).__name__})"
    found = _refusal_in(parsed)
    if found:
        return found
    ways = _gap_ways(parsed)
    if ways > _GAP_WAYS_LIMIT:
        return (
            "it chains open gaps that can divide the text between them in "
            f"{ways:,} ways, so what it costs grows far faster than the text does"
        )
    return None


class PolicyEnforcementEvaluator:
    """Screen model or user text against client-specific policy rules."""

    def __init__(self, config: PolicyEnforcementConfig | None = None) -> None:
        self.config = config or PolicyEnforcementConfig()

    def screening_deadline(self) -> float:
        """The :func:`time.monotonic` reading ``screening_budget_seconds`` from now.

        What :meth:`evaluate` allows itself when it is given no deadline. A
        caller that screens one payload as several texts takes one of these
        first and hands it to every call, so the texts share one budget
        between them and their number does not multiply it.
        """
        return time.monotonic() + max(0.0, float(self.config.screening_budget_seconds))

    def _search(
        self, pat: Any, text: str, pos: int, deadline: float
    ) -> Optional[Any]:
        """Find *pat* in *text* from *pos*, under both budgets.

        The call's deadline is checked before every search, and, where the
        engine allows it, one search is also held to
        ``pattern_budget_seconds``: a single pattern can otherwise run far past
        any budget without ever returning to be asked. Running out raises rather
        than answering "not found", which would read as "nothing to report"
        about text nobody finished looking at.
        """
        return self._find(pat, text, pos, deadline, pat.search)

    def _find(
        self, pat: Any, text: str, pos: int, deadline: float, method: Any
    ) -> Optional[Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PatternBudgetExceeded(
                "policy screening ran out of its budget before it finished"
            )
        if not _bounded(pat):
            return method(text, pos)
        # The shorter of what the call has left and what one search may take.
        allowed = min(remaining, max(0.0, float(self.config.pattern_budget_seconds)))
        if allowed <= 0:
            raise PatternBudgetExceeded(
                "policy screening allows no time for a single pattern"
            )
        try:
            # The deadline is wall-clock. A search that releases the GIL is
            # charged for time other threads spend, so ordinary text is
            # refused while the process is busy. Hold the GIL for this search.
            return method(text, pos, timeout=allowed, concurrent=False)
        except TimeoutError:
            raise PatternBudgetExceeded(
                f"one policy pattern did not finish within {allowed:.3f}s "
                f"({pat.pattern[:60]!r})"
            ) from None

    def _matches_at(
        self, pat: Any, text: str, pos: int, deadline: float
    ) -> Optional[Any]:
        """Whether *pat* matches *text* starting exactly at *pos*, under both budgets."""
        return self._find(pat, text, pos, deadline, pat.match)

    def evaluate(
        self,
        text: str,
        rules: Sequence[ClientPolicyRule],
        *,
        client_context: Optional[bool] = None,
        json_string_escapes: bool = False,
        deadline: Optional[float] = None,
    ) -> PolicyEnforcementReport:
        """Screen *text* against *rules*, and against the conduct rules unless *rules* is empty.

        *client_context* is passed to :func:`evaluate_conduct`: ``False`` says
        the client words in *text* name no client.

        A rule of *rules* that reuses a conduct rule's id keeps its own patterns
        and severity, and its findings are reported under ``<id>/tenant``. The
        conduct rules' ids are reserved (``_CONDUCT_RULE_IDS``) because a
        conduct finding is skipped when a finding with the same id is already
        reported, and a rule's own match is no answer to what the conduct
        detector found.

        *json_string_escapes* is for the as-sent text of a JSON tool call. The
        pattern is still matched on *text*, so a match that runs from one
        argument into the next is still caught. Approval markers are found in
        decoded characters, and ``approval_window_chars`` is measured from
        where each match starts in those characters: a complete escape inside
        a JSON string counts as the character it stands for, so a hex digit of
        an escape is not a letter of a marker and ``ensure_ascii``'s
        six-character escapes do not stretch the window.
        Quotes and the characters between strings stay, so a marker is not
        moved next to a match.

        *deadline* is a :func:`time.monotonic` reading by which the matching
        has to be done, for a caller screening one payload several ways to
        bound all of them together (:meth:`screening_deadline` makes one);
        without one, ``screening_budget_seconds`` is allowed from here. The text is matched as sent and, when that
        differs, on the normalised reading (:func:`_policy_readings`); both
        use this same deadline. Reaching it raises
        :class:`PatternBudgetExceeded`.

        :raises PatternBudgetExceeded: if the matching does not finish in time.
        :raises PatternTooCostly: if a rule holds a pattern that must not run.
        """
        if deadline is None:
            deadline = self.screening_deadline()
        if not text or not rules:
            return PolicyEnforcementReport(
                violation_count=0,
                findings=[],
                rules_checked=len(rules) if rules else 0,
                text_hash=_text_hash(text),
            )
        findings: list[PolicyEnforcementFinding] = []
        suppressed: list[PolicyEnforcementFinding] = []
        # A rule reported from the text as sent is not reported again from
        # the normalised reading, whether the first match was kept or
        # suppressed by an approval marker. Identity, not rule_id: callers
        # may hand several rules that share an id.
        seen_rules: set[int] = set()
        for reading in _policy_readings(text):
            # Found on the first match of a rule the approval escape applies to.
            # For a JSON tool call as sent, markers live in the decoded-character
            # text and ``escape_at`` maps a match index onto it. Each reading
            # builds its own: the normalised text is not the as-sent indexes.
            markers: Optional[_ApprovalMarkers] = None
            marker_text = reading
            escape_at: list[int] | None = None
            if json_string_escapes and "\\" in reading:
                marker_text, escape_at = _json_string_escapes(reading)
            for rule in rules:
                # A rule under a conduct rule's id is the caller's own rule and is
                # reported under ``<id>/tenant``: the conduct finding is skipped
                # when a finding with the same id is already reported, so under the
                # shared id a weaker match here would stand in for it. The caller's
                # rules and their ids are untouched; only this report renames.
                rule_id = (
                    f"{rule.rule_id}/tenant"
                    if rule.rule_id in _CONDUCT_RULE_IDS
                    else rule.rule_id
                )
                if id(rule) in seen_rules:
                    continue
                escapable = (
                    self.config.require_approval_escape
                    and "approval" in rule.summary.lower()
                )
                for pat in rule.compiled_patterns():
                    m = self._search(pat, reading, 0, deadline)
                    if m:
                        marker = None
                        if escapable:
                            if markers is None:
                                markers = _ApprovalMarkers(
                                    marker_text,
                                    self.config.approval_markers,
                                    max(0, int(self.config.approval_window_chars)),
                                )
                            marker = self._approval_marker(
                                markers, pat, reading, m, escape_at, deadline
                            )
                        finding = PolicyEnforcementFinding(
                            rule_id=rule_id,
                            rule_title=rule.title,
                            category=rule.category,
                            severity=rule.severity,
                            matched_pattern=pat.pattern[:120],
                            summary=rule.summary,
                        )
                        seen_rules.add(id(rule))
                        if marker is not None:
                            finding.suppressed_by_approval_marker = True
                            finding.approval_marker = marker
                            suppressed.append(finding)
                            continue
                        findings.append(finding)
                        break
        # Conduct folds its own second reading. One call, on the text as sent.
        conduct = evaluate_conduct(text, client_context=client_context)
        if conduct:
            # No rule's finding carries a reserved id, so this skips only a
            # conduct id the conduct findings themselves repeat.
            seen_ids = {f.rule_id for f in findings}
            for f in conduct:
                if f.rule_id not in seen_ids:
                    findings.append(f)
                    seen_ids.add(f.rule_id)
        surrogate = _UNPAIRED_SURROGATE_RE.search(text)
        if surrogate:
            # Reported first, whatever a rule with the same id matched.
            findings.insert(0, PolicyEnforcementFinding(
                rule_id=UNPAIRED_SURROGATE_RULE_ID,
                rule_title="Text is not valid Unicode",
                category="input_validation",
                severity="critical",
                matched_pattern="unpaired_surrogate",
                summary=(
                    f"The text holds an unpaired surrogate (U+{ord(surrogate.group()):04X}). "
                    "Whoever reads it next drops, replaces or rejects that character, "
                    "so the rules cannot say what they read; the text is blocked."
                ),
            ))
        return PolicyEnforcementReport(
            violation_count=len(findings),
            findings=findings,
            # The length of the list screened, as the empty-text report above
            # and the audit rows count it. Every caller in the platform and the
            # SDK hands *rules* with the conduct rules already in it, so adding
            # ``len(builtin_conduct_rules())`` here counted them twice.
            rules_checked=len(rules),
            text_hash=_text_hash(text),
            suppressed=suppressed,
        )

    def _approval_marker(
        self,
        markers: _ApprovalMarkers,
        pat: Any,
        text: str,
        first: Any,
        at: list[int] | None = None,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        """The marker that approves *first*, when every match of *pat* is approved.

        A marker approves a match when it lies within `approval_window_chars`
        of where the match starts, however far the match runs. *first* is the
        pattern's first match. The later matches are walked in the order they
        start: the next match one after another, looked for from where the
        previous one ends, and, since a match can also start inside another
        one, any match starting inside it outside the runs of starts that
        markers approve. There, when every match of *pat* starts with fixed
        characters, only the places those occur are checked, one `match`
        each; otherwise one search finds the next match past each run. No
        position is tried twice as a start. A match no marker approves, more
        than `approval_max_matches` matches one after another, or more than
        that many places inside longer matches checked one at a time makes
        the pattern a finding and the result `None`.

        *at*, when set, maps an index in the text the pattern matched to an
        index in the text *markers* was built on: the as-sent JSON, with each
        string escape counted as the character it stands for. The window and
        the runs of approved starts are in that text; the pattern is still
        searched in the text as sent.
        """
        def pos(index: int) -> int:
            return index if at is None else at[index]

        def raw_of(decoded: int) -> int:
            """The first index in *text* at this decoded position, or later."""
            return decoded if at is None else bisect_left(at, decoded)

        def raw_after(decoded: int) -> int:
            """The first index in *text* past this decoded position."""
            return decoded + 1 if at is None else bisect_right(at, decoded)

        if deadline is None:
            deadline = self.screening_deadline()
        limit = int(self.config.approval_max_matches)
        marker = markers.first_near(pos(first.start()))
        if marker is None or limit < 1:
            return None
        # The flags the rule's patterns compile with, not the compiled object's:
        # a deadline-capable engine records its own bits there, which the
        # standard library's parser does not know.
        lead = _leading_pattern(pat.pattern, _TENANT_FLAGS)
        count, checked = 1, 0
        # The next match one after another starts at `after` or later (past
        # an empty match, one character on); every start before `beyond` is
        # approved: in a run of approved starts, or checked.
        after = max(first.end(), first.start() + 1)
        beyond = raw_after(markers.approved_through(pos(first.start())))
        lead_at = -1  # where `lead` was last found
        while min(after, beyond) <= len(text):
            if beyond < after and lead is not None:
                # Inside a match, up to the next run of approved starts: only
                # a place the leading characters are can start a match.
                run = markers.next_run(pos(beyond))
                stop = after if run is None else min(raw_of(run), after)
                while True:
                    if lead_at < beyond:
                        found = lead.search(text, beyond)
                        lead_at = found.start() if found else len(text) + 1
                    if lead_at >= stop:
                        break
                    checked += 1
                    if checked > limit or self._matches_at(pat, text, lead_at, deadline):
                        return None
                    beyond = lead_at + 1
                beyond = after if stop == after else raw_after(markers.approved_through(pos(stop)))
                continue
            m = self._search(pat, text, min(after, beyond), deadline)
            if m is None:
                break
            last = markers.approved_through(pos(m.start()))
            if last < 0:
                return None
            if m.start() >= after:
                count += 1
                if count > limit:
                    return None
                after = max(m.end(), m.start() + 1)
            else:
                checked += 1
                if checked > limit:
                    return None
            beyond = raw_after(last)
        return marker

    def should_block(self, report: PolicyEnforcementReport) -> bool:
        if not report.has_violations:
            return False
        for f in report.findings:
            if f.severity == "critical" and self.config.block_on_critical:
                return True
            if f.severity == "high" and self.config.block_on_high:
                return True
        return False


#: The fields of a rule as :meth:`ClientPolicyRule.to_dict` writes them, and
#: ``id``, which :meth:`ClientPolicyRule.from_dict` reads as ``rule_id``.
_RULE_FIELDS: tuple[str, ...] = (
    "rule_id",
    "id",
    "title",
    "summary",
    "category",
    "agent",
    "source_refs",
    "violation_patterns",
    "severity",
)


#: The most of a value from the list that a refusal quotes. The SDK carries
#: the refusal on every offline decision it denies, so its length must not be
#: the list's to choose.
_REFUSAL_QUOTE_CHARS = 80
#: How many unknown fields a refusal names before it counts the rest.
_REFUSAL_FIELDS_NAMED = 5


def _quoted(value: Any) -> str:
    """``repr(value)``, cut to :data:`_REFUSAL_QUOTE_CHARS`."""
    if isinstance(value, str) and len(value) > _REFUSAL_QUOTE_CHARS:
        value = value[:_REFUSAL_QUOTE_CHARS]
        return repr(value) + "..."
    shown = repr(value)
    if len(shown) > _REFUSAL_QUOTE_CHARS:
        return shown[:_REFUSAL_QUOTE_CHARS] + "..."
    return shown


def _no_field_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A JSON object's members as a dict, refusing a key written twice.

    ``json.loads`` keeps the last of two, so a rule whose second
    ``violation_patterns`` is empty would load with no pattern.
    """
    members: dict[str, Any] = {}
    for key, value in pairs:
        if key in members:
            raise ValueError(
                f"the field {_quoted(key)} is written twice in one object, "
                "and only the last would be read"
            )
        members[key] = value
    return members


def _strings(where: str, field_name: str, value: Any) -> None:
    """Refuse *value* unless it is absent or a list of strings."""
    if value is None:
        return
    if not isinstance(value, list):
        raise ValueError(
            f"{where}: {field_name} is {type(value).__name__}, not a list of strings"
        )
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValueError(
                f"{where}: {field_name}[{index}] is {type(item).__name__}, not a string"
            )


def _parsed_rule(index: int, entry: Any) -> ClientPolicyRule:
    """The rule *entry* writes, or the reason it cannot be read as one.

    The entry is named ``rules[index]``, from 0, as the bundle validator
    names one.
    """
    where = f"rules[{index}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{where} is not an object")
    name = entry.get("rule_id") or entry.get("id")
    if isinstance(name, str) and name:
        where = f"{where} ({name[:80]})"
    unknown = sorted(str(key) for key in entry if key not in _RULE_FIELDS)
    if unknown:
        named = ", ".join(_quoted(key) for key in unknown[:_REFUSAL_FIELDS_NAMED])
        if len(unknown) > _REFUSAL_FIELDS_NAMED:
            named += f" and {len(unknown) - _REFUSAL_FIELDS_NAMED:,} more"
        raise ValueError(
            f"{where} has {'a field' if len(unknown) == 1 else 'fields'} this "
            f"parser does not know: {named}. "
            f"A rule's fields are {', '.join(_RULE_FIELDS)}"
        )
    _strings(where, "source_refs", entry.get("source_refs"))
    patterns = entry.get("violation_patterns")
    _strings(where, "violation_patterns", patterns)
    severity = entry.get("severity")
    if severity is not None and not (
        isinstance(severity, str) and severity.strip().lower() in RULE_SEVERITIES
    ):
        raise ValueError(
            f"{where}: severity {_quoted(severity)} is not one of "
            f"{', '.join(RULE_SEVERITIES)}"
        )
    for index, pattern in enumerate(patterns or ()):
        at = f"{where}: violation_patterns[{index}]"
        if not pattern:
            raise ValueError(f"{at} is empty, and would match every text")
        # The cost gate first, as a rule's own compiling asks it: a pattern
        # too deep to read is its refusal, and the engine, asked first, gives
        # up on one with a ``RecursionError``. Refused here with the other
        # faults, and not on the first decision that screens the rule.
        refusal = pattern_refusal(pattern)
        if refusal is not None:
            raise PatternTooCostly(f"{at} is refused: {refusal}")
        try:
            _compile_tenant(pattern)
        except Exception as exc:  # noqa: BLE001 - the engines do not agree on a type
            # Not only ``_PATTERN_ERRORS``: the deadline-capable engine raises
            # ``KeyError`` on a version flag, for one.
            detail = str(exc)[:200] or type(exc).__name__
            raise ValueError(f"{at} does not compile ({detail})") from None
    rule = ClientPolicyRule.from_dict(entry)
    rule.compiled_patterns()  # compiled once, here, and kept on the rule
    return rule


def parse_rules_json(raw: str) -> list[ClientPolicyRule]:
    """The rules a JSON array, or ``{"rules": [...]}``, writes.

    The list is read whole or not at all. An entry that is not an object, a
    field this parser does not know (a misspelt ``violation_patterns`` leaves
    a rule that matches nothing), ``violation_patterns`` or ``source_refs``
    that is not a list of strings, a pattern that does not compile and a
    severity outside :data:`RULE_SEVERITIES` each raise, naming the rule by
    its place in the list, from 0, and its id. Dropping any of them would
    leave a list that loads and a rule that never fires. So would a field
    written twice in one object, of which JSON keeps the last, and that
    raises too. An empty pattern is refused for the opposite fault: it
    matches every text.

    What a refusal quotes from the list is cut short, so its length is not
    the list's to choose.

    :raises ValueError: if the text is not JSON, not a rule list, or holds a
        rule that cannot be read in full. :class:`PatternTooCostly`, which is
        one, if a pattern is a shape that must not run.
    """
    data = json.loads(raw, object_pairs_hook=_no_field_twice)
    if isinstance(data, dict) and "rules" in data:
        data = data["rules"]
    if not isinstance(data, list):
        raise ValueError("expected a JSON array of rules or {rules: [...]}")
    return [_parsed_rule(index, entry) for index, entry in enumerate(data)]


__all__ = [
    "ClientPolicyRule",
    "PatternBudgetExceeded",
    "PatternTooCostly",
    "PolicyEnforcementConfig",
    "PolicyEnforcementEvaluator",
    "PolicyEnforcementFinding",
    "PolicyEnforcementReport",
    "bounded_engine_available",
    "builtin_conduct_rules",
    "contains_likely_secrets",
    "evaluate_conduct",
    "extract_rules_from_document",
    "infer_category",
    "parse_rules_json",
    "pattern_refusal",
    "rules_from_context_items",
    "violation_patterns_from_sentence",
]
