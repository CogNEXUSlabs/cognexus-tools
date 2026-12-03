"""Decision API client — ``artzain.decide(...)`` (FR-2).

A thin, synchronous client over ``POST /api/v1/decisions``. Unlike the
fire-and-forget telemetry in :mod:`artzain.cloud`, the caller needs the
verdict back, so this blocks for the round-trip.

**Offline mode:** when no API key is configured, ``decide()`` runs the same
three guards locally (prompt-injection, destructive-action, policy-enforcement)
and synthesises the same response shape with ``audit_block_id=None`` and
``offline=True`` — so ``pip install artzain`` yields a first allowed decision
with zero server setup. The policy guard screens the rules
:func:`artzain.load_client_policy_rules` loads, as
:func:`artzain.screen_client_policy` does, without fetching any.

Uses only the standard library (``urllib`` and ``http.client``) — no new
dependencies. The connection is kept for the next decision, shared by the
process's threads (:class:`artzain.cloud._KeptConnections`), so only the first
decision pays for the TCP and TLS handshakes.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Optional

from artzain import cloud
from artzain.cloud import (
    _UNSENDABLE,
    _api_request_headers,
    _describe_failure,
    _resolve,
)
from artzain.credentials import CredentialConflictError

_log = logging.getLogger("artzain.decide")

_VALID_KINDS = (
    "user_input",
    "external_content",
    "tabular",
    "model_output",
    "tool_call",
)

_VERDICT_RANK = {"allow": 0, "review": 1, "deny": 2}


class DecisionError(RuntimeError):
    """Raised when the Decision API returns a non-2xx response or is unreachable.

    Callers should treat this as fail-closed (do **not** silently proceed with
    the gated action) unless they have an explicit fallback policy.
    """

    def __init__(self, message: str, *, status: Optional[int] = None) -> None:
        self.status = status
        super().__init__(message)


def _dimension_id(value: str) -> str:
    """A workload or model id. Empty is allowed. Control characters are not."""
    text = str(value or "").strip()
    if any(ord(ch) < 32 for ch in text):
        raise ValueError("workload_id and model_id cannot include control characters.")
    return text[:80]


def _bounded_text(value: str, width: int, name: str) -> str:
    """A lineage string, stripped and cut to *width*. Empty is allowed."""
    text = str(value or "").strip()
    if any(ord(ch) < 32 for ch in text):
        raise ValueError(f"{name} cannot include control characters.")
    return text[:width]


def _parent_ids(value: Optional[list[str]]) -> list[str]:
    """``parent_decision_ids``, empty dropped, duplicates dropped, at most 16."""
    if not value:
        return []
    parents: list[str] = []
    for item in value:
        text = _bounded_text(item, 64, "parent_decision_ids")
        if text and text not in parents:
            parents.append(text)
        if len(parents) == 16:
            break
    return parents


def _online_body(
    *,
    action: str,
    target: str,
    payload: str,
    kind: str,
    agent_did: str,
    surface: str,
    request_id: Optional[str],
    product: Optional[str],
    context: Optional[dict[str, Any]],
    workload_id: str,
    model_id: str,
    parent_decision_ids: Optional[list[str]],
    session_id: str,
    trace_id: str,
    span_id: str,
    tool_call_id: str,
    on_behalf_of: str,
    approver_did: str,
) -> dict[str, Any]:
    """The Decision API body. Empty lineage fields are left out."""
    body = {
        "agent_did": agent_did,
        "action": action,
        "target": target,
        "payload": payload,
        "payload_kind": kind,
        "surface": surface,
        "request_id": request_id,
        "product": product,
        "context": context or {},
    }
    workload = _dimension_id(workload_id)
    model = _dimension_id(model_id)
    if workload:
        body["workload_id"] = workload
    if model:
        body["model_id"] = model
    parents = _parent_ids(parent_decision_ids)
    if parents:
        body["parent_decision_ids"] = parents
    for name, width, raw in (
        ("session_id", 128, session_id),
        ("trace_id", 64, trace_id),
        ("span_id", 32, span_id),
        ("tool_call_id", 128, tool_call_id),
        ("on_behalf_of", 160, on_behalf_of),
        ("approver_did", 160, approver_did),
    ):
        text = _bounded_text(raw, width, name)
        if text:
            body[name] = text
    return body


def decide(
    *,
    action: str,
    target: str,
    payload: str,
    kind: str = "user_input",
    agent_did: str = "artzain-sdk",
    surface: str = "sdk",
    request_id: Optional[str] = None,
    product: Optional[str] = None,
    context: Optional[dict[str, Any]] = None,
    workload_id: str = "",
    model_id: str = "",
    parent_decision_ids: Optional[list[str]] = None,
    session_id: str = "",
    trace_id: str = "",
    span_id: str = "",
    tool_call_id: str = "",
    on_behalf_of: str = "",
    approver_did: str = "",
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Gate a proposed agent action and return the decision.

    With an API key the platform decides, against your team's policy rules;
    rules configured locally are not sent. Without one the decision is made
    in-process (``offline=True``), and its policy vote screens the list
    :func:`artzain.load_client_policy_rules` loads, as
    :func:`artzain.screen_client_policy` does: the rules in
    ``COGNEXUS_POLICY_RULES_JSON``, else in the JSON file
    ``COGNEXUS_POLICY_RULES_PATH`` names, with the built-in conduct rules. It
    never fetches your team's rules, so an offline decision makes no network
    call. A list that loads is kept for the process;
    ``load_client_policy_rules(force_refresh=True)`` reloads it.

    Args:
        action: Verb being attempted, e.g. ``"send_email"`` / ``"execute_sql"``.
        target: Target identifier, e.g. ``"crm:contact:123"`` / ``"db:prod"``.
        payload: The text / tool-call being gated.
        kind: One of ``user_input``, ``external_content``, ``tabular``,
            ``model_output``, ``tool_call``.
        agent_did: Caller's agent identity (DID or stable name).
        surface: Where the request came from.
        request_id: Optional idempotency / correlation key. With one the
            API replays, a decision whose kept connection is lost before the
            answer is sent once more, and the API answers with the first
            decision. Without one it raises :class:`DecisionError` instead,
            rather than risk sealing it twice. The platform seals it beside
            the decision's leaf, as sent (at most 64 characters), so send
            your own trace, span or job id: ``GET /api/v1/audit/decisions?
            request=<id>`` then finds the entry, and an auditor holding the
            id reaches it in one lookup.
        product: FR-11 product identifier (``"name"`` or ``"name@version"``).
            Validated at the server boundary against negotiated product
            schemas — unknown products/versions are rejected with a 422.
        context: Advisory context (recorded with the decision).
        workload_id: Workload this decision belongs to. Omitted when empty.
        model_id: Model that produced the payload. Omitted when empty.
        parent_decision_ids: Decisions this one follows. Omitted when empty.
        session_id: Session this decision belongs to. Omitted when empty.
        trace_id: Trace id. Omitted when empty.
        span_id: Span id. Omitted when empty.
        tool_call_id: The tool call this decision screens. Omitted when empty.
        on_behalf_of: The principal the agent acts for. Omitted when empty.
        approver_did: Who approved a resolution. Omitted when empty.
            These lineage fields are sealed on a version 2 leaf.
        timeout_sec: HTTP timeout for the online path.

    Returns:
        A dict with ``outcome`` (``allow`` / ``deny`` / ``review``),
        ``decision_id``, ``audit_block_id`` (``None`` offline),
        ``contributing_agents``, ``reasons``, and (offline) ``offline=True``.
        Offline, a payload holding an unpaired surrogate is ``deny``, and a
        guard that raises becomes a ``deny`` vote carrying the error: the
        offline path returns a decision instead of raising. Configured policy
        rules that cannot be loaded (a missing file, JSON that does not parse
        or is neither a list nor ``{"rules": [...]}``) are such an error, not
        a vote on the conduct rules alone.

    Raises:
        ValueError: If *kind* is not a valid payload kind.
        DecisionError: If the online call fails (non-2xx, a redirect among
            them, which is not followed; or a transport error), or the
            request cannot be sent: a field holds an unpaired
            surrogate (half of a UTF-16 pair, which ``json.loads`` makes from
            a lone escape and which is not valid Unicode), *context* does
            not serialize to JSON, ``configure(base_url=...)`` /
            ``COGNEXUS_API_BASE_URL`` names a host other than the one the
            API key was issued with, the base URL is not an ``http://`` or
            ``https://`` URL that names a host, or the credentials profile is
            there but cannot be read, which is not the same as no key (see
            :func:`artzain.credentials.resolve_credentials`), or the API key
            that is set is one no request can carry. Nothing is sent in any
            of these cases. For a call that fails, the message gives the
            error's type and where the base URL came from, or says that no
            request can be made with the base URL and the API key that are
            set, never the error's text, which can quote the host or the key;
            the text is logged at DEBUG under ``artzain.decide``. The error for
            a request that was sent, or that ``http.client`` refused, has
            neither a cause nor a context.
    """
    if kind not in _VALID_KINDS:
        raise ValueError(f"kind must be one of {_VALID_KINDS}, got {kind!r}")

    # The key and the host it may go to are decided together, from one reading
    # of the credentials; a host that is set but did not issue the key refuses
    # the call before anything is sent.
    try:
        creds = _resolve()
    except CredentialConflictError as exc:
        raise DecisionError(f"decision request not sent: {exc}") from exc
    if not creds.api_key:
        return _decide_offline(
            action=action,
            target=target,
            payload=payload,
            kind=kind,
            agent_did=agent_did,
            request_id=request_id,
        )

    body = _online_body(
        action=action, target=target, payload=payload, kind=kind,
        agent_did=agent_did, surface=surface, request_id=request_id,
        product=product, context=context, workload_id=workload_id,
        model_id=model_id, parent_decision_ids=parent_decision_ids,
        session_id=session_id, trace_id=trace_id, span_id=span_id,
        tool_call_id=tool_call_id, on_behalf_of=on_behalf_of,
        approver_did=approver_did,
    )
    url = creds.base_url + "/api/v1/decisions"
    try:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        # json.loads accepts a lone surrogate escape, so a payload built from
        # parsed model output can hold one, and UTF-8 cannot carry it.
        raise DecisionError(
            "decision request not sent: it holds an unpaired surrogate "
            f"(U+{ord(exc.object[exc.start]):04X}), which is not valid Unicode"
        ) from exc
    except (TypeError, ValueError, RecursionError) as exc:
        raise DecisionError(
            f"decision request not sent: it does not serialize to JSON: {exc}"
        ) from exc
    headers = _api_request_headers(creds.api_key)
    headers["Content-Type"] = "application/json"
    failure: Optional[DecisionError] = None
    try:
        req = urllib.request.Request(url, data=data, method="POST", headers=headers)
        # On a kept connection, shared by the process's threads, so only the
        # first decision pays for the handshakes (decide-latency plan, step
        # 3.1). One the engine replays is asked again when the connection is
        # lost before its answer.
        cloud._keep_connection(req, resend_after_send=_replayed(request_id))
        # A redirect is not followed: its status is the error, and the key
        # stays with the host it was issued with.
        with cloud._urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            parsed = json.loads(exc.read().decode("utf-8", errors="replace") or "{}")
            detail = str(parsed.get("detail") or "")
        except Exception:
            _log.debug("HTTP %s error body is not JSON", exc.code, exc_info=True)
        failure = DecisionError(
            f"decision API returned HTTP {exc.code}{': ' + detail if detail else ''}",
            status=exc.code,
        )
    except _UNSENDABLE as exc:
        # Raised before anything is sent, by a base URL or an API key that no
        # request can carry, with a message that quotes the value: the error
        # names the settings instead, and the text goes to the log at DEBUG.
        _log.debug("decision request not sent: %s", exc)
        failure = DecisionError(f"decision request not sent: {_describe_failure(exc, creds.base_source)}")
    except Exception as exc:
        # The text can name the host, as a certificate issued for another name
        # does: the error gives the type and where the base URL came from.
        _log.debug("decision API unreachable: %s", exc)
        failure = DecisionError(f"decision API unreachable: {_describe_failure(exc, creds.base_source)}")
    if failure is not None:
        # Raised out here, not in a handler: an error raised in one keeps the
        # error it handles as its context, text included, which a caller's
        # logger.exception renders, and ``from None`` only hides.
        raise failure
    try:
        return json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (ValueError, RecursionError):
        # Not JSON or not UTF-8, or nested deeper than the decoder follows.
        _log.debug(
            "decision API answered with a body that is not JSON: %r",
            raw[:240].decode("utf-8", errors="replace"),
        )
    raise DecisionError("decision API answered with a body that is not JSON")


def _replayed(request_id: Optional[str]) -> bool:
    """Whether the engine answers a second copy of a decision with this
    *request_id* with the first decision, so that sending it twice seals it
    once. The engine strips a request_id, and keys none that is left empty
    or holds U+001F (``services/decision_engine.py``, ``_idempotency_key``):
    such a decision is decided and sealed on every copy."""
    key = (request_id or "").strip()
    return bool(key) and "\x1f" not in key


_DECISION_ID = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")


def post_decision_result(
    decision_id: str,
    result_ref: str,
    *,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Post the business result of a sealed decision.

    Synchronous, like :func:`decide`. The server records the time. This call
    sends only the decision id and ``result_ref``. No API key means the
    result cannot be posted.

    Raises:
        ValueError: The decision id is not 26 characters, or ``result_ref``
            is empty.
        DecisionError: No API key is configured, or the call fails.
    """
    token = (decision_id or "").strip().upper()
    if _DECISION_ID.fullmatch(token) is None:
        raise ValueError("decision_id must be 26 characters.")
    ref = (result_ref or "").strip()
    if not ref or len(ref) > 200 or any(ord(ch) < 32 for ch in ref):
        raise ValueError("result_ref is required.")
    try:
        creds = _resolve()
    except CredentialConflictError as exc:
        raise DecisionError(f"result was not posted: {exc}") from exc
    if not creds.api_key:
        raise DecisionError("result was not posted: no API key is configured.")
    url = creds.base_url + "/api/v1/decisions/" + token + "/result"
    try:
        data = json.dumps({"result_ref": ref}, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DecisionError(
            "result was not posted: result_ref holds an unpaired surrogate, "
            "which is not valid Unicode"
        ) from exc
    headers = _api_request_headers(creds.api_key)
    headers["Content-Type"] = "application/json"
    failure: Optional[DecisionError] = None
    raw = b""
    try:
        req = urllib.request.Request(url, data=data, method="POST", headers=headers)
        with cloud._urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            parsed = json.loads(exc.read().decode("utf-8", errors="replace") or "{}")
            detail = str(parsed.get("detail") or "")
        except Exception:
            _log.debug("HTTP %s error body is not JSON", exc.code, exc_info=True)
        failure = DecisionError(
            f"decision API returned HTTP {exc.code}{': ' + detail if detail else ''}",
            status=exc.code,
        )
    except _UNSENDABLE as exc:
        _log.debug("result was not posted: %s", exc)
        failure = DecisionError(f"result was not posted: {_describe_failure(exc, creds.base_source)}")
    except Exception as exc:
        _log.debug("result post unreachable: %s", exc)
        failure = DecisionError(f"decision API unreachable: {_describe_failure(exc, creds.base_source)}")
    if failure is not None:
        raise failure
    try:
        return json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (ValueError, RecursionError):
        _log.debug("decision API answered with a body that is not JSON")
    raise DecisionError("decision API answered with a body that is not JSON")


# ---------------------------------------------------------------------------
# Offline evaluation (mirrors the server resolution policy D5)
# ---------------------------------------------------------------------------

_SEVERITY_VERDICT = {
    "critical": "deny",
    "high": "review",
    "medium": "allow",
    "low": "allow",
    "none": "allow",
}

_OUTPUT_KINDS = {"model_output", "tool_call"}
_INJECTION_PRESET = {
    "user_input": "balanced",
    "external_content": "strict",
    "model_output": "strict",
    "tabular": "permissive",
    "tool_call": "balanced",
}


def _decide_offline(
    *,
    action: str,
    target: str,
    payload: str,
    kind: str,
    agent_did: str,
    request_id: Optional[str],
) -> dict[str, Any]:
    _warn_offline_once()
    votes: list[dict[str, Any]] = [
        _guarded_vote("prompt-injection", _offline_injection_vote, payload, kind, agent_did),
        _guarded_vote("destructive-action", _offline_destructive_vote, payload, kind, surface="sdk"),
        _guarded_vote("policy-enforcement", _offline_policy_vote, payload, kind),
    ]

    outcome = "allow"
    for v in votes:
        if v.get("error"):
            outcome = "deny"
            break
        if _VERDICT_RANK.get(v["verdict"], 0) > _VERDICT_RANK.get(outcome, 0):
            outcome = v["verdict"]

    reasons: list[str] = []
    if outcome != "allow":
        for v in votes:
            if v["verdict"] == "allow" and not v.get("error"):
                continue
            head = v["findings"][0] if v.get("findings") else v["severity"]
            reasons.append(f"{v['name']} ({v['severity']}): {head}")

    return {
        "outcome": outcome,
        "decision_id": (request_id or uuid.uuid4().hex),
        "audit_block_id": None,
        "contributing_agents": votes,
        "policy_bundle_version": "builtin:v0",
        "resolution_policy": "builtin/strict-v0",
        "latency_ms": 0,
        "reasons": reasons,
        "offline": True,
    }


_offline_warned = False


def _warn_offline_once() -> None:
    """R2: once per process: decision was not sealed; point at login and the
    free Open plan."""
    global _offline_warned
    if _offline_warned:
        return
    _offline_warned = True
    if (os.environ.get("COGNEXUS_QUIET") or "").strip() in ("1", "true", "yes", "on"):
        return
    try:
        if not sys.stderr.isatty():
            return
    except Exception:
        return
    print(
        "artzain: decision was not sealed (offline). "
        "Run `artzain login` (~15s) to mint a key and seal decisions.\n"
        "artzain: create a free Open account at "
        "https://app.cognexuslabs.ai/?utm_source=sdk-python&utm_medium=nokey",
        file=sys.stderr,
    )


def _reset_offline_warn_for_tests() -> None:
    global _offline_warned
    _offline_warned = False


def _offline_injection_vote(payload: str, kind: str, agent_did: str) -> dict[str, Any]:
    from artzain.prompt_injection import (
        DetectionConfig,
        PromptInjectionDetector,
        ThreatLevel,
        markdown_delimiter_lines_as_separators,
    )
    from artzain.tool_call_contract import reads_decoded

    sensitivity = _INJECTION_PRESET.get(kind, "balanced")
    detector = PromptInjectionDetector(config=DetectionConfig(sensitivity=sensitivity))
    if reads_decoded(kind, payload):
        # A tool call, or a reply that is JSON: read as sent and as its reader
        # reads it, JSON-decoded.
        from artzain.tool_call_contract import detect_tool_call_injection

        result = detect_tool_call_injection(detector, payload, source=agent_did)
    elif kind == "model_output":
        # A reply written as text: its Markdown fences, rules and lines of
        # hashes are line breaks, not delimiters, unless one opens a turn
        # (``SYSTEM:`` on the next line). The server reads a reply the same way.
        result = detector.detect(markdown_delimiter_lines_as_separators(payload), source=agent_did)
    else:
        result = detector.detect(payload, source=agent_did)
    if not result.is_injection:
        return _vote("prompt-injection", "allow", "none", score=round(float(result.confidence), 3))
    severity = result.threat_level.value
    if result.threat_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL):
        verdict = "deny"
    elif result.threat_level == ThreatLevel.MEDIUM:
        verdict = "review"
    else:
        verdict = "allow"
    return _vote(
        "prompt-injection",
        verdict,
        severity,
        score=round(float(result.confidence), 3),
        findings=list(result.matched_patterns[:8]),
    )


def _offline_destructive_vote(payload: str, kind: str, *, surface: str) -> dict[str, Any]:
    if kind not in _OUTPUT_KINDS:
        return _vote("destructive-action", "allow", "none", findings=[f"skipped (payload_kind={kind})"])
    from artzain.destructive_action_guard import combine_screens
    from artzain.tool_call_contract import reads_decoded

    if reads_decoded(kind, payload):
        # A tool call, or a reply that is JSON: read as sent and as its reader
        # reads it, JSON-decoded.
        from artzain.tool_call_contract import screen_tool_call_action

        result = screen_tool_call_action(payload, surface=surface)
    else:
        from artzain.destructive_action_guard import screen_action

        result = screen_action(payload, surface=surface)
    # Combined as the platform's vote combines it: most severe match first,
    # ties in the order they were found, and a guard that failed as a critical
    # ``guard.error`` match. A plain-text screen lists its matches in rule
    # order, which is not severity order (``sql.update_no_where``, high, comes
    # before ``git.push_force``, critical), and ``_decide_offline`` heads each
    # reason with ``findings[0]``, so a critical vote named a high rule. The
    # screens of a tool call or a JSON reply are combined already; combining
    # them again changes nothing.
    # The outcome rules are staged as the platform stages them
    # (``COGNEXUS_OUTCOME_RULES``, shadow unless set): outside enforce they
    # decide nothing, and in shadow each one that matched is listed as what it
    # would have decided, after any finding that does decide.
    from artzain.destructive_action_guard import stage_outcome_rules, staged_finding_lines

    result, staged = stage_outcome_rules(result)
    result = combine_screens([result])
    severity = result.severity.value if result.is_destructive else "none"
    verdict = _SEVERITY_VERDICT.get(severity, "allow")
    findings = [f"{m.rule_id}: {m.excerpt}" for m in result.matches[:8]]
    findings = (findings + staged_finding_lines(staged))[:8]
    return _vote("destructive-action", verdict, severity, findings=findings)


def _offline_policy_vote(payload: str, kind: str) -> dict[str, Any]:
    from artzain._helpers import _offline_policy_rules
    from artzain.policy_enforcement import PolicyEnforcementEvaluator

    evaluator = PolicyEnforcementEvaluator()
    # The list screen_client_policy() screens: the user's own rules
    # (COGNEXUS_POLICY_RULES_JSON, else the file COGNEXUS_POLICY_RULES_PATH
    # names) with the always-on conduct rules merged in, loaded without the
    # fetch of the tenant's rules, so an offline decision makes no network
    # call. Rules that cannot be loaded raise, and _guarded_vote makes that a
    # deny, not a vote on the conduct rules alone.
    rules = _offline_policy_rules()
    from artzain.tool_call_contract import reads_decoded

    if kind == "tool_call":
        # Read as sent and as the tool reads it: JSON-decoded. Conduct
        # counts a client in the call's values, not in its names.
        from artzain.tool_call_contract import evaluate_tool_call_policy

        report = evaluate_tool_call_policy(evaluator, payload, rules)
    elif reads_decoded(kind, payload):
        # A JSON reply: the same policy texts as a tool call, without a tool
        # name to set client words aside, so each text's client words decide
        # as as-sent did. The approval window stays in the characters of each
        # text as written; only a tool_call as sent measures escapes decoded.
        from artzain.tool_call_contract import combine_policy_reports, tool_call_policy_texts

        # One budget for every text of this reply. A fresh budget per text
        # would let the reply buy as many as it has readings. A tool_call
        # shares its budget inside evaluate_tool_call_policy. The budget
        # starts once the texts are built, so decoding does not spend it.
        texts = tool_call_policy_texts(payload)
        deadline = evaluator.screening_deadline()
        report = combine_policy_reports([
            evaluator.evaluate(text, rules, deadline=deadline) for text in texts
        ])
    else:
        report = evaluator.evaluate(payload, rules)
    if not report.has_violations:
        return _vote("policy-enforcement", "allow", "none")
    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    worst = "low"
    for f in report.findings:
        if rank.get(f.severity, 1) > rank.get(worst, 1):
            worst = f.severity
    if evaluator.should_block(report):
        verdict = "deny"
    elif worst in ("high", "critical"):
        verdict = "review"
    else:
        verdict = "allow"
    # Most severe first, ties in the order they were evaluated. The evaluator
    # appends the conduct findings after every rule finding, so eight matching
    # rules used to push a critical conduct finding past the cap: the vote still
    # read critical, while ``_decide_offline`` heads each reason with
    # ``findings[0]`` and so named a low rule. A tie holds the unpaired-surrogate
    # finding, which the evaluator puts first, in front. An unknown severity
    # sorts as ``low``, as it counts above.
    ordered = sorted(report.findings, key=lambda f: -rank.get(f.severity, 1))
    findings = [f"{f.rule_id}: {f.rule_title}" for f in ordered[:8]]
    return _vote("policy-enforcement", verdict, worst, findings=findings)


def _vote(
    name: str,
    verdict: str,
    severity: str,
    *,
    score: Optional[float] = None,
    findings: Optional[list[str]] = None,
    error: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "verdict": verdict,
        "severity": severity,
        "score": score,
        "findings": findings or [],
        "error": error,
    }


def _guarded_vote(
    name: str, vote: Callable[..., dict[str, Any]], *args: Any, **kwargs: Any,
) -> dict[str, Any]:
    """*vote*'s result, or a ``deny`` vote carrying the error if the guard raised.

    The guards turn their own failures into fail-closed verdicts; this keeps
    an offline decision a decision if one ever does not.
    """
    try:
        return vote(*args, **kwargs)
    except Exception as exc:
        _log.error("offline %s vote raised; failing closed", name, exc_info=True)
        # backslashreplace: the message may quote text holding a lone surrogate.
        error = f"{type(exc).__name__}: {exc}".encode("utf-8", "backslashreplace").decode("utf-8")
        return _vote(
            name, "deny", "critical",
            findings=[f"{name} raised {type(exc).__name__}"], error=error,
        )


__all__ = ["DecisionError", "decide"]
