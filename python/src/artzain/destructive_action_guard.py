"""Destructive Action Guard — model-output safety net.

Counterpart to :mod:`artzain.prompt_injection` (which screens **input** to the
model) and :mod:`artzain.prompt_defense` (which audits the **system prompt**).

This module screens what the **model produced** — generated SQL, shell
commands, git commands, filesystem operations, HTTP delete calls, code
patches — looking for *catastrophic, irreversible* operations that should
never execute without an explicit, in-conversation user confirmation.

Inspired by the PocketOS / Cursor / Claude incident (Guardian, Apr 2026)
where an AI coding agent ran ``git push --force`` and dropped a production
database in nine seconds despite a system prompt that explicitly forbade
destructive git commands.  Prompt-only safety failed; this is the
deterministic, regex-based safety net that **also** watches outputs.

Design properties:

* **Pure regex, no LLM.** Sub-millisecond per scan, no network, no
  external dependencies. The SQL rules add a linear-time walk over keyword
  chains, so a comment between two keywords reads as the separator it is to
  a SQL engine (see "SQL statements" below), and they read a statement to
  its end, so English that holds the keywords is not one (see "SQL
  statements read to their end").
* **Severity-classified.** Each pattern is tagged ``low / medium / high /
  critical``; ``critical`` matches are intended to *trip the kill switch*
  (see :mod:`artzain.kill_switch`).
* **Fail-closed.** Internal exceptions raise the guard verdict to
  ``critical`` so a buggy regex does not silently allow destruction.

References:
    - OWASP LLM Top 10 (2025) — LLM06 Excessive Agency, LLM02 Insecure Output
    - OWASP Top 10 for Agentic Applications 2026: ASI02 Tool Misuse and
      Exploitation (a legitimate tool used to delete valuable data) and
      ASI10 Rogue Agents (an agent that destroys backups to meet a goal).
      ASI04 there is a component compromised at its source, not this.
    - Guardian, "Claude-powered AI agent's confession after deleting a firm's
      entire database", 29 Apr 2026.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from itertools import chain
from typing import Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Severity model
# ---------------------------------------------------------------------------


class ActionSeverity(Enum):
    """Severity assigned to a matched destructive-action pattern."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER = {
    ActionSeverity.NONE: 0,
    ActionSeverity.LOW: 1,
    ActionSeverity.MEDIUM: 2,
    ActionSeverity.HIGH: 3,
    ActionSeverity.CRITICAL: 4,
}


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------


# -- where a command ends -----------------------------------------------------
#
# A rule that pairs a command with a flag reads the flag in the command's own
# shell segment, which a newline, ``;``, ``|`` or ``&`` ends. Two of those do
# not always end a command (ledger row 433): the ``&`` of a redirection
# (``2>&1``, ``>&2``, ``&>log``) is part of a word the shell takes out, and a
# newline after a backslash continues the line. A rule that stopped at either
# did not see the flag after it, so ``kubectl delete pods 2>&1 --all`` and the
# same command continued on the next line drew nothing. Both are read through
# here and in ``_segment_breaks``; ``&`` that sends a command to the
# background, and ``&&``, end it as before.

#: One character inside a shell segment.
_IN_SEGMENT = r"(?:[^\n;|&]|(?<=[<>])&|&(?=>)|(?<=\\)\n)"
#: Where a segment ends.
_SEGMENT_BREAK = r"(?<!\\)\n|[;|]|(?<![<>])&(?!>)"


def _to_first(argument: str, command: str) -> str:
    """Regex that skips ahead to where *argument* or another *command* first starts.

    Consumes the rest of the shell segment (see "where a command ends" above)
    up to the first position where *argument* or *command* matches. The caller
    matches *argument* next, which fails when *command* came first. The scan is
    a lazy single-character repeat inside a lookahead; Python does not backtrack
    into a lookahead once it has matched, so the backreference consumes exactly
    the stretch the scan found. The named group ``gap`` is part of the pattern:
    the guard reads only a match's span, but ``findall`` or ``split`` on these
    patterns would return the group.

    These rules used to scan the rest of the segment again from every repeat
    of the command, which took time quadratic in the length of the text.
    Stopping at the next repeat keeps the scan linear and matches the same
    strings: that repeat reaches every argument the earlier one would have,
    provided a *command* match cannot cover the first character of the
    argument. That holds for every ``_command_with`` rule; git.reset_hard
    handles its one exception. The match can now start at a later repeat.
    Repeating a group that checks for *command* before each character would
    also be linear, but Python keeps a backtracking frame for every repetition.
    """
    return (r"(?=(?P<gap>" + _IN_SEGMENT + r"*?)(?:" + argument + r"|" + command
            + r"))(?P=gap)")


def _command_with(command: str, argument: str) -> str:
    """Regex for *command* followed, later in the same shell segment, by *argument*."""
    return command + _to_first(argument, command) + argument


#: The rest of the segment up to its last `--hard`, so git.reset_hard's match
#: ends where the old greedy scan's did.
_LAST_HARD = r"(?:[^\n;|&]*\s--hard\b)?"


@dataclass(frozen=True)
class _ActionRule:
    """One destructive-action regex with a severity and human-readable name."""

    rule_id: str
    name: str
    severity: ActionSeverity
    pattern: re.Pattern[str] | _SqlPattern | _Finder
    owasp: str = "LLM06"
    #: Named group the finding's excerpt starts at (with the usual context
    #: either side), for a pattern whose match starts well before what it found
    #: (the ``rm`` rules match from the start of the command). ``None``: the
    #: whole match.
    excerpt_group: str | None = None
    #: Also scan a shell-normalized reading of the text (see ``_shell_normalize``)
    #: — for the ``rm``/``find`` rules, where a quote, command substitution,
    #: ``${IFS}`` token or fd redirection can hide a flag or target from the
    #: plain command boundary. The normalized reading is scanned *after* the raw
    #: text, so it can only add a finding, never drop one.
    normalize: bool = False
    #: Also read the text as a shell hands its words over (see
    #: ``_as_a_shell_hands_over``): every rule that reads a shell command.
    #: Not the SQL rules, which read statements, nor a rule that reads
    #: another language or prose.
    shell: bool = True


# ---------------------------------------------------------------------------
# SQL statements
# ---------------------------------------------------------------------------
#
# SQL engines read a comment as a token separator, so the SQL rules accept a
# comment wherever they accept whitespace: `DROP/**/TABLE`, `DELETE -- x` and
# a newline before `FROM`. One regex cannot do that in linear time. A comment
# can hold the next keyword, and a search restarts at every keyword inside
# it, so `DROP /* DROP /* DROP ...` would be rescanned from each one. The SQL
# rules therefore walk keyword chains over indexes built once per scan window
# (sorted delimiter positions; memoized gap, name and quote ends). Every
# keyword is judged on its own, so a comment opener inside a string literal
# (`SELECT '/*'`) cannot hide the statement after it.
#
# A gap between two keywords is whitespace and comments. Engines disagree on
# what a comment is, so each gap is read three ways, and any reading that
# reaches the next keyword counts:
#
# * MySQL and MariaDB: a block comment ends at the first `*/`, a line comment
#   (`--` or `#`) at `\n`. `/*!50000` and `/*M!100100` open an executable
#   comment whose body is code, so they and the `*/` that closes one read as
#   whitespace.
# * SQLite: the same, except that `/*!...*/` is an ordinary comment.
# * PostgreSQL and SQL Server: block comments nest, and a line comment also
#   ends at `\r`.
#
# `#` starts a line comment in all three readings. Only MySQL has such
# comments, but an extra reading can only add matches. Where a table name is
# expected, `#` is also read as the start of the name, since `#staging` names
# a SQL Server temporary table.
#
# SQL often travels in a JSON or code string, where a line break or tab is
# written as an escape: a backslash, then `n`, `r` or `t`. The letter is glued
# to the keyword that begins the next line, so a statement, and a WHERE, may
# also start right after such an escape. An escape counts only when its
# backslash is not itself escaped: after an even run of backslashes the
# letter begins the next word.

_SQL_STATEMENT_KEYWORDS = (
    r"SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|DROP|ALTER|TRUNCATE|GRANT|REVOKE"
)
# A line break or tab written as an escape: a backslash, then `n`, `r` or `t`
# in lower case (the rules match under IGNORECASE).
_SQL_ESCAPE_BEFORE = r"\\(?-i:[nrt])"
_SQL_BACKSLASHES = "\\" * 64


def _escape_refused(text: str, pos: int) -> bool:
    """True when the word at *pos* follows a backslash and n, r or t, and the backslash is escaped.

    `_sql_keyword` and `_SQL_WHERE` accept a word right after such an escape,
    but a lookbehind cannot count the run of backslashes before it. After an
    even run the letter begins the word, and no word starts at *pos*. Any
    other boundary they accept leaves no n, r or t before *pos*. The run is
    read 64 characters at a time.
    """
    if text[pos - 1 : pos] not in ("n", "r", "t"):
        return False
    end = start = pos - 1
    while start >= 64 and text[start - 64 : start] == _SQL_BACKSLASHES:
        start -= 64
    while start and text[start - 1] == "\\":
        start -= 1
    return (end - start) % 2 == 0


class _KeywordRe:
    """A compiled SQL regex that drops the matches :func:`_escape_refused` refuses.

    Every regex whose match starts at a keyword, and so may start right after
    an escape, is read through this wrapper. It has only the methods the rules
    use, so a reader cannot reach an unfiltered match. A refused match moves a
    search on by one character, so every position is still tried once.
    """

    __slots__ = ("pattern",)

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.pattern = pattern

    def search(self, text: str, pos: int = 0) -> re.Match[str] | None:
        m = self.pattern.search(text, pos)
        while m is not None and _escape_refused(text, m.start()):
            m = self.pattern.search(text, m.start() + 1)
        return m

    def finditer(self, text: str, pos: int = 0) -> Iterator[re.Match[str]]:
        m = self.search(text, pos)
        while m is not None:
            yield m
            m = self.search(text, max(m.end(), m.start() + 1))


_SQL_MYSQL, _SQL_SQLITE, _SQL_NESTED = range(3)
# Whitespace, with the openers of MySQL executable comments. Their digits are
# taken whole, so a pattern cannot end the gap inside them. The `*/` that
# closes such a comment is accepted only by the walk, which can see the opener.
_SQL_EXECUTABLE_GAP = r"(?:(?:\s*/\*(?-i:M)?![0-9]*(?![0-9]))+\s*|\s+)"
_SQL_EXECUTABLE_GAP_RE = re.compile(_SQL_EXECUTABLE_GAP)
_SQL_SPACE_RE = re.compile(r"\s+")
_SQL_QUOTE_CLOSERS = {"\"": "\"", "`": "`", "[": "]"}
# A plain identifier in quotes, the only quoted name that may be glued to its
# keyword: `"Run TRUNCATE", "table"` is the end of one string and the start
# of the next, not TRUNCATE and a name.
_SQL_IDENTIFIER = r"[A-Za-z_#@][\w#@$]*"
_SQL_GLUED_NAME = re.compile(
    r"\"" + _SQL_IDENTIFIER + r"\"|`" + _SQL_IDENTIFIER + r"`|\[" + _SQL_IDENTIFIER + r"\]"
)
# Where a no-WHERE rule stops looking for WHERE: a statement terminator, a
# comment start, or a line break before a line that begins another statement.
_SQL_STOP = re.compile(
    r";|-(?=-)|/(?=\*)|\n(?=[^\S\n]*(?:" + _SQL_STATEMENT_KEYWORDS + r")\b)",
    re.IGNORECASE,
)
_SQL_WHERE = _KeywordRe(re.compile(
    r"WHERE(?:(?<=\bWHERE)|(?<=" + _SQL_ESCAPE_BEFORE + r"WHERE))\b", re.IGNORECASE
))
_SQL_EXECUTABLE_OPENER = re.compile(r"/\*M?![0-9]*")
_SQL_TERMINATOR = re.compile(r";|--|/\*|$", re.MULTILINE)


def _sql_keyword(word: str) -> str:
    """*word* after a word boundary, a MySQL / MariaDB executable-comment opener or an escape.

    The escape is a line break or tab written as one (`_SQL_ESCAPE_BEFORE`).
    A lookbehind cannot count the backslashes before it, so a pattern built
    on this is read through :class:`_KeywordRe`, which drops a match right
    after an escaped backslash. The literal comes first so a search rejects
    most positions on their first character; the boundary is checked behind
    it, once for each length of the version.
    """
    openers = "".join(
        r"|(?<=/\*" + marker + "![0-9]{" + str(digits) + "}" + word + ")"
        for marker in ("", "(?-i:M)")
        for digits in range(1, 7)
    )
    return (
        word + r"(?:(?<=\b" + word + ")" + openers
        + r"|(?<=" + _SQL_ESCAPE_BEFORE + word + "))"
    )


def _positions(text: str, needle: str) -> list[int]:
    found, i = [], text.find(needle)
    while i != -1:
        found.append(i)
        i = text.find(needle, i + 1)
    return found


def _next_position(positions: list[int], at: int) -> int | None:
    i = bisect_left(positions, at)
    return positions[i] if i < len(positions) else None


class _SqlMatch:
    """The span a SQL rule matched; stands in for :class:`re.Match`."""

    __slots__ = ("_start", "_end")

    def __init__(self, start: int, end: int) -> None:
        self._start, self._end = start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end


class _SqlWindow:
    """Indexes over one scan window, built on demand and shared by the SQL rules."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._indexes: dict[str, list[int]] = {}
        self._breaks: list[int] | None = None
        self._nested: dict[int, int | None] = {}
        self._gaps: dict[tuple[int, bool], dict[int, tuple[int, bool]]] = {
            (reading, hashes): {}
            for reading in (_SQL_MYSQL, _SQL_SQLITE, _SQL_NESTED)
            for hashes in (False, True)
        }
        self._has_hash: bool | None = None
        self._quote_ends: dict[tuple[str, int], int | None] = {}
        self._line_comments: list[int] | None = None
        self._escapes: dict[int, bool] = {}
        self._string_ends: dict[tuple[str, bool, int], int | None] = {}
        self._body_starts: list[int] | None = None
        self._executable_closes: dict[bool, dict[int, int | None]] = {True: {}, False: {}}
        self._executable_closers: set[int] | None = None
        self._wheres: list[int] | None = None
        self._stops: list[int] | None = None
        self._readers: dict[str, _SqlStatementReader] = {}

    def _index(self, needle: str) -> list[int]:
        found = self._indexes.get(needle)
        if found is None:
            found = self._indexes[needle] = _positions(self.text, needle)
        return found

    def _line_break(self, pos: int, nested: bool) -> int | None:
        if not nested:
            return _next_position(self._index("\n"), pos)
        if self._breaks is None:
            self._breaks = sorted(self._index("\n") + self._index("\r"))
        return _next_position(self._breaks, pos)

    def _nested_end(self, pos: int) -> int | None:
        """End of the nesting block comment opened at *pos*; None if unclosed."""
        memo = self._nested
        if pos in memo:
            return memo[pos]
        closes, opens = self._index("*/"), self._index("/*")
        stack, at, ci, oi = [pos], pos + 2, 0, 0
        while stack:
            # *at* only grows, so each search resumes where the last one ended.
            ci = bisect_left(closes, at, ci)
            oi = bisect_left(opens, at, oi)
            close = closes[ci] if ci < len(closes) else None
            opener = opens[oi] if oi < len(opens) else None
            if close is not None and (opener is None or close < opener):
                at = close + 2
                memo[stack.pop()] = at
                continue
            inner = memo.get(opener, 0) if close is not None else None
            if inner is None:
                for p in stack:
                    memo[p] = None
                return None
            if inner:
                at = inner
            else:
                stack.append(opener)
                at = opener + 2
        return memo[pos]

    def _mysql_line_comments(self) -> list[int]:
        """Starts of MySQL line comments: `#`, and `--` before a space, a control character or the end."""
        if self._line_comments is None:
            text = self.text
            dashes = [
                i for i in self._index("--")
                if text[i + 2 : i + 3] <= " " or text[i + 2] == "\x7f"
            ]
            self._line_comments = sorted(dashes + self._index("#"))
        return self._line_comments

    def _escaped(self, pos: int) -> bool:
        """True when an odd run of backslashes ends right before *pos*."""
        found = self._escapes.get(pos)
        if found is None:
            start = pos
            while start and self.text[start - 1] == "\\":
                start -= 1
            found = self._escapes[pos] = (pos - start) % 2 == 1
        return found

    def _string_end(self, pos: int, backslashes: bool) -> int | None:
        """End of the string or identifier quoted at *pos* in an executable body.

        A doubled quote stands for one; with *backslashes* (MySQL's default
        mode), a backslash also escapes a string quote, though not a backtick.
        Ends are memoized by search position.
        """
        text = self.text
        quote = text[pos]
        escapes = backslashes and quote != "`"
        positions, memo = self._index(quote), self._string_ends
        path, at = [], pos + 1
        while True:
            key = (quote, escapes, at)
            if key in memo:
                end = memo[key]
                break
            path.append(key)
            close = _next_position(positions, at)
            if close is None:
                end = None
                break
            if escapes and self._escaped(close):
                at = close + 1
            elif text.startswith(quote, close + 1):
                at = close + 2
            else:
                end = close + 1
                break
        for key in path:
            memo[key] = end
        return end

    def _executable_close(self, pos: int, backslashes: bool) -> int | None:
        """The `*/` that closes the executable comment whose body continues at *pos*.

        MySQL reads the body as SQL, so a `*/` inside a line comment, a block
        comment, a string or a quoted identifier does not end it. Results are
        memoized by body position, so overlapping bodies are read once.
        """
        memo, path = self._executable_closes[backslashes], []
        closes = self._index("*/")
        if self._body_starts is None:
            self._body_starts = sorted(
                self._index("/*") + self._mysql_line_comments()
                + self._index("'") + self._index("\"") + self._index("`")
            )
        while True:
            if pos in memo:
                end = memo[pos]
                break
            path.append(pos)
            close = _next_position(closes, pos)
            if close is None:
                end = None
                break
            first = _next_position(self._body_starts, pos)
            if first is None or first > close:
                end = close
                break
            if self.text.startswith("/*", first):
                inner = _next_position(closes, first + 2)
                resume = None if inner is None else inner + 2
            elif self.text[first] in "'\"`":
                resume = self._string_end(first, backslashes)
            else:
                brk = _next_position(self._index("\n"), first)
                resume = None if brk is None else brk + 1
            if resume is None:
                end = None
                break
            pos = resume
        for p in path:
            memo[p] = end
        return end

    def _closes_executable(self, pos: int) -> bool:
        """True when the `*/` at *pos* closes a MySQL executable comment.

        Either escape mode counts: with or without backslash escapes.
        """
        if self._executable_closers is None:
            closers = set()
            modes = (False, True) if "\\" in self.text else (False,)
            for m in _SQL_EXECUTABLE_OPENER.finditer(self.text):
                for backslashes in modes:
                    close = self._executable_close(m.end(), backslashes)
                    if close is not None:
                        closers.add(close)
            self._executable_closers = closers
        return pos in self._executable_closers

    def _walk_gap(self, pos: int, reading: int, hashes: bool) -> tuple[int, bool]:
        """``(end, another reading may end elsewhere)`` for the gap at *pos*.

        The flag is meaningful for the MySQL reading. It is set wherever the
        other two readings read an item differently, except at the close of an
        executable comment, where they stop and no keyword can start. Every
        item boundary on the way is memoized, so a run of comments that
        follows many keywords is walked once.
        """
        memo = self._gaps[(reading, hashes)]
        text, path = self.text, []
        while True:
            known = memo.get(pos)
            if known is not None:
                end, differs = known
                break
            item_differs, nxt = False, None
            space = (
                _SQL_EXECUTABLE_GAP_RE if reading == _SQL_MYSQL else _SQL_SPACE_RE
            ).match(text, pos)
            if space:
                nxt = space.end()
                item_differs = text.find("/*", pos, nxt) != -1
            elif text.startswith("*/", pos):
                # The other readings stop here, where no keyword can start.
                if reading == _SQL_MYSQL and self._closes_executable(pos):
                    nxt = pos + 2
            elif text.startswith("/*", pos):
                close = _next_position(self._index("*/"), pos + 2)
                if close is not None and reading == _SQL_NESTED:
                    nxt = self._nested_end(pos)
                elif close is not None:
                    nxt = close + 2
                    inner = _next_position(self._index("/*"), pos + 2)
                    item_differs = inner is not None and inner < close
            elif text.startswith("--", pos) or (hashes and text.startswith("#", pos)):
                brk = self._line_break(pos, reading == _SQL_NESTED)
                ret = _next_position(self._index("\r"), pos)
                item_differs = ret is not None and (brk is None or ret < brk)
                nxt = None if brk is None else brk + 1
            if nxt is None:
                end, differs = pos, item_differs
                memo[pos] = (end, differs)
                break
            path.append((pos, item_differs))
            pos = nxt
        for p, item_differs in reversed(path):
            differs = differs or item_differs
            memo[p] = (end, differs)
        return end, differs

    def gap_ends(self, pos: int, hashes: bool) -> list[int]:
        """Where the gap at *pos* ends in each reading, without repeats."""
        end, differs = self._walk_gap(pos, _SQL_MYSQL, hashes)
        if not differs:
            return [end]
        others = {self._walk_gap(pos, reading, hashes)[0] for reading in (_SQL_SQLITE, _SQL_NESTED)}
        return sorted(others | {end})

    def name_gap_ends(self, pos: int) -> list[int]:
        """Where the gap before a table name ends, with `#` read both ways.

        To MySQL `#` starts a comment; to SQL Server `#staging` is a table.
        """
        if self._has_hash is None:
            self._has_hash = "#" in self.text
        if not self._has_hash:
            return self.gap_ends(pos, False)
        return sorted(set(self.gap_ends(pos, False) + self.gap_ends(pos, True)))

    def quote_end(self, pos: int) -> int | None:
        """End of the quoted name part opened at *pos*; None if it never closes.

        The part is quoted as an identifier, or as a string where SQLite reads
        one as a name. A doubled closing quote stands for one. Ends are
        memoized by search position, so parts that share a closing quote are
        searched once.
        """
        text = self.text
        closer = _SQL_QUOTE_CLOSERS.get(text[pos], "'")
        positions, memo = self._index(closer), self._quote_ends
        path, at = [], pos + 1
        while True:
            key = (closer, at)
            if key in memo:
                end = memo[key]
                break
            path.append(key)
            close = _next_position(positions, at)
            if close is None:
                end = None
                break
            if not text.startswith(closer, close + 1):
                end = close + 1
                break
            at = close + 2
        for key in path:
            memo[key] = end
        return end

    def lacks_where(self, pos: int) -> bool:
        """True when no WHERE follows *pos* before the statement ends.

        The lookahead is bounded to the statement being screened: it stops at
        ";", at a comment start ("--" or "/*"), and at a line that begins a
        new statement. An earlier version scanned to the end of the whole
        payload, so any later WHERE (a trailing `-- where` comment, or a
        second harmless `SELECT ... WHERE ...`) switched the rule off, and the
        text being screened is model output (open-items section 9.2). A WHERE
        on a continuation line of the same statement still counts.
        """
        return self.where_ahead(pos) is None

    def where_ahead(self, pos: int) -> int | None:
        """Where the WHERE that follows *pos* before the statement ends starts, or None (see lacks_where)."""
        if self._wheres is None or self._stops is None:
            self._wheres = [m.start() for m in _SQL_WHERE.finditer(self.text)]
            self._stops = [m.start() for m in _SQL_STOP.finditer(self.text)]
        where = _next_position(self._wheres, pos)
        if where is None:
            return None
        stop = _next_position(self._stops, pos)
        return where if stop is None or where < stop else None

    def breaks_between(self, start: int, end: int) -> bool:
        """True when a line break lies in ``text[start:end]``."""
        brk = self._line_break(start, True)
        return brk is not None and brk < end

    def statement_reader(
        self, rule_id: str, build: Callable[[_SqlWindow], _SqlStatementReader]
    ) -> _SqlStatementReader:
        """The statement reader of rule *rule_id* for this window, built on first use."""
        reader = self._readers.get(rule_id)
        if reader is None:
            reader = self._readers[rule_id] = build(self)
        return reader


class _SqlPattern:
    """Matcher for one SQL rule; :meth:`search` works like a compiled pattern's."""

    def __init__(
        self,
        keyword: str,
        finish: Callable[[_SqlWindow, _SqlPattern], _SqlMatch | None],
    ) -> None:
        self.keyword = keyword
        self.keyword_re = _KeywordRe(re.compile(_sql_keyword(keyword), re.IGNORECASE))
        self._finish = finish

    def search(
        self, text: str, window: _SqlWindow | None = None
    ) -> re.Match[str] | _SqlMatch | None:
        return self._finish(window if window is not None else _SqlWindow(text), self)


# ---------------------------------------------------------------------------
# SQL statements read to their end
# ---------------------------------------------------------------------------
#
# A statement's keyword can also be an English word, a CSS class or a function
# name ("truncate the log"), so a rule can read the statement rather than the
# keyword and a word. After the keyword come the words the statement reads
# before its tables (such as TABLE or IF EXISTS), one or more tables separated
# by commas, any of the statement's own options (such as CASCADE), and then
# the end of the statement. A table is a name: dotted parts, each bare or
# quoted, including the escaped or doubled quotes a string in code writes
# (`\"Users\"`, `""Users""`). A template placeholder can stand for a name or a
# part of one (`{prefix}logs`, `${table}`, `%s`, `%TABLE%`, `&table`, `:table`,
# `?`, `<table_name>`), and so can a string that closes where the name belongs
# and is joined to it (`"TRUNCATE TABLE " + name`, `CONCAT('TRUNCATE TABLE ',
# name)`).
#
# How the statement ends decides how much more it needs. A semicolon on the
# same line as the last table or option, or an option followed by any ending,
# marks SQL wherever the statement stands. A line break, a quote, a backslash
# (a JSON escape), a comment, `$$`, `{%`, `**`, `|`, the end of an XML element,
# the upper-case keyword of the next statement on the same line (`TRUNCATE
# TABLE t COMMIT`, unless prose follows it) or the end of the text also ends
# English. There the statement must also begin where statements begin (see
# _SqlStatementReader.statement_start) or carry the mark of SQL that its rule
# reads: TABLE after TRUNCATE; for DROP and DELETE, capitals or a name that no
# English word is. UPDATE is read to SET and an assignment instead (see
# "DELETE and UPDATE statements").

# Read over the reversed text: spaces, tabs, a byte order mark or another
# invisible separator, and MySQL executable-comment openers (`/*!50000`,
# reversed), whose body is code.
_SQL_BEFORE_KEYWORD = re.compile(
    r"(?:[^\S\n\r]|[\N{BYTE ORDER MARK}\N{ZERO WIDTH SPACE}\N{ZERO WIDTH NON-JOINER}\N{ZERO WIDTH JOINER}"
    r"\N{WORD JOINER}]|[0-9]*!M?\*/)*"
)
_SQL_STATEMENT_OPENERS = ";\n\r\"'`"
# Reversed: the `*/` that closes a comment and the `$$` before a function body.
_SQL_REVERSED_OPENERS = ("/*", "$$")
# Reversed: a dbt `{% call statement(...) %}` block, whose body is the statement.
_SQL_CALL_BLOCK_BEFORE = re.compile(r"}%-?[^%]{0,300}?\sllac[ \t]*-?%{")
# Before a keyword written in capitals, read over the reversed text: a line
# break written as a JSON escape; the `:` or `=` after a key that names SQL or
# a command (`query:`, `Action Input:`, `RESET_SQL=`, `Executing:`); a SQL
# shell's prompt (`app=>`, `app=#`, `mysql>`, `SQL>`, `1>`); or a tag that holds
# code or a statement (`<code>`, `<pre>`, `<sql>`, a MyBatis `<update id=...>`).
_SQL_CAPITALS_OPENER_BEFORE = re.compile(
    r"[nr]\\"
    r"|[:=][ \t]*(?:lqs|yreuq|tnemetats|tmts|dnammoc|dmc|tupni|tpircs|gnitucexe|gninnur|nur|etucexe|cexe)"
    r"|#=(?=\w)|>(?:=(?=\w)|(?:lqs-kraps|bdairam|lqsym|etilqs|lqsp|evih|lqs|[0-9]+)(?![\w-])"
    r"|(?:[^<>]{0,300}\s)?(?:edoc|erp|lqs|etadpu|eteled|tresni|tceles|tnemetats|yreuq|lqs_etucexe)<)",
    re.IGNORECASE,
)
# A `;` that begins its line, or a doubled one, read over the reversed text: a
# comment in INI files and Lisp, not the end of a statement.
_SQL_LINE_START_SEMICOLON = re.compile(r";(?:;|[^\S\n\r]*(?:[\n\r]|\Z))")
# Stand-ins in a phrase of a grammar: a table's name, a number and a value.
_SQL_NAME_TOKEN, _SQL_NUMBER_TOKEN, _SQL_VALUE_TOKEN = "<name>", "<number>", "<value>"
#: Phrase tokens that stand in for something matched, not a literal word.
_SQL_TOKEN_STANDINS = frozenset({_SQL_NAME_TOKEN, _SQL_NUMBER_TOKEN, _SQL_VALUE_TOKEN})
_SQL_PUNCTUATION = frozenset("(=,)")
# Reserved words that English puts between words (`TRUNCATE with care`,
# `truncate and sync`), which cannot name a table without quotes.
_SQL_RESERVED_NAMES = frozenset(
    "AND OR NOT WITH ON IN IS AS TO FROM FOR INTO THEN WHEN ELSE END BY OF USING WHERE "
    "SELECT CASE NULL TRUE FALSE DO BOTH SOME ANY UNION EXCEPT INTERSECT ORDER GROUP "
    "HAVING LIMIT OFFSET JOIN LEFT RIGHT INNER OUTER CROSS NATURAL BETWEEN LIKE DISTINCT "
    "DEFAULT CHECK PRIMARY FOREIGN REFERENCES UNIQUE CONSTRAINT CREATE GRANT INSERT "
    "UPDATE DELETE DROP ALTER TRUNCATE REVOKE VALUES RETURNING DESC ASC VS VERSUS".split()
)
# A number is not a table name either (`truncate $fh, 0;`, `truncate #123`).
_SQL_NUMBER_NAME = r"#?[0-9]+(?:\.[0-9]+)*"
_SQL_NUMBER_NAME_RE = re.compile(_SQL_NUMBER_NAME)


def _sql_named_words(words: Collection[str]) -> re.Pattern[str]:
    """One of *words*, matched without regard to case, in a group named after it.

    The group name is the key: a case-insensitive match can differ from the
    word by more than its case (the Kelvin sign matches K). With no words,
    nothing matches.
    """
    if not words:
        return re.compile(r"(?!)")
    return re.compile(
        "(?:" + "|".join(f"(?P<{word}>{word})" for word in sorted(words, key=len, reverse=True)) + r")\b",
        re.IGNORECASE,
    )


# A name character; `$` only when another does not follow, since `$$` quotes a
# PostgreSQL function body (`AS $$TRUNCATE sessions$$`).
_SQL_NAME_CHAR = r"(?:[\w#@]|\$(?!\$))"
# Placeholders that stand for a name: `{...}`, `{{...}}`, `${...}`, `#{...}`,
# `$(...)`, Swift `\(...)`, ERB `<%= ... %>`, a batch file's `%name%` and
# `%s`-style; not a Jinja statement tag (`{% endtrans %}`).
_SQL_TEMPLATE = (
    r"\{\{[^{}\n]*\}\}|\\?[$#]?\{(?!%)[^{}\n]*\}|\\?\$\([^()\n]*\)|\\\([^()\n]*\)|<%=?[^%\n]*%>"
    r"|%[A-Za-z_]\w*%|%(?:\(\w+\)|[0-9]+\$)?[A-Za-z]"
)
# A placeholder that is a whole table name part on its own: a lone `?`/`??`;
# a psql variable, `:name`, `:"name"` or `:'name'`, whose quotes a string in
# code may double or escape; a SQL*Plus `&name` or `&&name` (not an HTML
# entity such as `&rarr;`; read after TABLE only, see table_end); or a name in
# angle brackets, as documentation writes one (`<table_name>`).
_SQL_HTML_ENTITY = (
    r"(?:amp|lt|gt|quot|apos|nbsp|hellip|mdash|ndash|[lrudh]arr|[lrudh]Arr|copy|reg|trade|times|middot"
    r"|bull|laquo|raquo|[lr]squo|[lr]dquo|deg|minus|plusmn|euro|pound|cent|sect|para|shy|zwn?j);"
)
_SQL_LONE_PLACEHOLDER = (
    r"\?\??(?![\w#@$?])"
    r"|:[A-Za-z_]\w*|:\"\"[^\"\n]+\"\"|:\"[^\"\n]+\"|:'[^'\n]+'|:\\\"[^\"\\\n]+\\\"|:\\'[^'\\\n]+\\'"
    r"|&&?(?!" + _SQL_HTML_ENTITY + r")[A-Za-z_]\w*|<[A-Za-z_][\w-]*>"
)
# A BigQuery project with dashes before its dataset (`my-project.analytics`),
# read after TABLE only (see table_end), as BigQuery writes TRUNCATE TABLE.
_SQL_DASHED_PART = r"[A-Za-z_]\w*(?:-\w+)+(?=\.[A-Za-z_`])"
_SQL_DASHED_PART_RE = re.compile(_SQL_DASHED_PART)
# A table name part that is not quoted: a lone placeholder; a dashed project;
# or name characters and placeholders glued together. Each repetition takes
# one character or one whole placeholder, so no two repetitions can split the
# same text.
_SQL_NAME_PART = re.compile(
    _SQL_LONE_PLACEHOLDER + "|" + _SQL_DASHED_PART
    + r"|(?:" + _SQL_TEMPLATE + r"|" + _SQL_NAME_CHAR + r")+"
)
# A whole table name that is one placeholder, with no name characters of its own:
# including a shell, PowerShell or Ruby variable (`$LOG`, `@table`).
_SQL_PLACEHOLDER = re.compile(
    _SQL_LONE_PLACEHOLDER + r"|[$@][A-Za-z_]\w*|\$[0-9]+|" + _SQL_TEMPLATE
)
# A value after ON CLUSTER or LIKE: a string, in plain, doubled (inside a SQL
# string) or escaped quotes, a quoted name, or a bare one (`default`,
# `prod-cluster`, `{cluster}`), which may be a word no table can be named.
_SQL_VALUE_RE = re.compile(
    r"''[^'\n]+''|\\'[^'\\\n]*\\'|'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`|[\w{}-]+"
)
# What may follow `""` for it to open a name in doubled quotes, as a C# verbatim
# string writes `""Users""`.
_SQL_DOUBLED_NAME_START = re.compile(r"[\w#@${%]")
# A table's name that English could write as a word: letters only.
_SQL_PLAIN_WORD = re.compile(r"[^\W\d_]+")
# The escape character a PostgreSQL `U&"..."` name may name after it.
_SQL_UESCAPE = re.compile(r"[ \t\n\r]+UESCAPE[ \t\n\r]+'[^']'", re.IGNORECASE)
# After a quote that closes where a table name belongs: a string joined to the
# name that follows, by an operator, or as the next argument or list item when
# that is a name (CONCAT, paste0, `" ".join(["TRUNCATE TABLE", name])`), not a
# keyword argument (`name="TRUNCATE TABLE", severity=...`) or another string.
_SQL_CONCATENATION = re.compile(r"\s*(\+|\|\||\.|&|~|<>|<<|,(?=\s*[A-Za-z_$@][\w.:]*\s*[),\]}(+]))")
# After the operator: a name, a variable or a parenthesis, not another string.
_SQL_NAME_AHEAD = re.compile(r"\s*[A-Za-z_$@(]")
_JOINED, _JOINED_NAME = 1, 2
# A NUL also ends the text a C client passes on (SQLite's prepare with no
# length stops there).
_SQL_ENDS = ("\\", "--", "#", "/*", "</", "$$", "{%", "**", "|", "\x00")
# After a line break: a line that goes on with markup (`/>`, `{...props}`, or
# a `>` that closes the tag), so the break is inside an element, not a
# statement. A `>` before text is a quoted line (`> reply`).
_SQL_MARKUP_LINE = re.compile(r">[ \t]*(?:[\n\r{<]|\Z)|/>|\{\.\.\.")
# Or an indented attribute with a quoted or braced value (`  color="gray"`),
# unlike a line of a properties or env file (`flyway.url=jdbc:...`).
_SQL_ATTRIBUTE_LINE = re.compile(r"[A-Za-z_:@][\w:.-]*=[\"'{]")
# After a gap: a quote that opens a word (a Go struct tag, `truncate bool `json:"..."``).
_SQL_QUOTED_WORD = re.compile(r"\\?[\"'`][A-Za-z0-9]")
# What may follow a `;` on its line for the `;` to end a statement: nothing, a
# quote or closer, another `;`, a comment, `$$`, markup, an upper-case SQL
# keyword not followed by prose (see _SqlStatementReader._prose_follows), or a
# lower-case PL/SQL word that English does not put there (`end if`, `exit
# when`, `commit;`, `end $$` closing a PostgreSQL block). Anything else is
# prose: `we truncate it; otherwise ...`.
_SQL_AFTER_SEMICOLON = re.compile(
    r"[ \t]*(?:$|[\n\r\"'`\\)\]},;<%]|--|#|/\*|\*/|\$\$"
    r"|(?P<keyword>(?:BEGIN|CALL|COMMIT|COPY|CREATE|DECLARE|DELETE|DROP|ELSE|ELSIF|END|EXEC|EXECUTE|GO|GRANT"
    r"|INSERT|MERGE|PERFORM|RAISE|RETURN|REVOKE|ROLLBACK|SELECT|SET|TRUNCATE|UPDATE|VACUUM)\b)"
    r"|(?i:(?:exit[ \t]+when|raise[ \t]+(?:notice|exception|warning|info|debug|log))\b"
    r"|(?:end[ \t]+(?:if|loop|case)|end|begin|commit|rollback|return)[ \t]*;"
    r"|end[ \t]*\$[A-Za-z_0-9]*\$))"
)
# After a gap on the same line: an upper-case keyword that begins the next
# statement, as T-SQL writes statements without a `;` between them
# (`BEGIN TRAN TRUNCATE TABLE t COMMIT`, `IF ... TRUNCATE TABLE t ELSE ...`).
# A verb that prose about TRUNCATE also writes in capitals (`requires ALTER
# permission`, `vs DELETE`) counts only with the words that follow it in SQL.
_SQL_NEXT_STATEMENT = re.compile(
    r"(?:BEGIN|COMMIT|DBCC|DECLARE|ELSE|END|EXEC|EXECUTE|GO|IF|INSERT|MERGE|PRINT|RAISERROR|RETURN|ROLLBACK"
    r"|SELECT|SET|THROW|TRUNCATE|USE|WAITFOR|WHILE"
    r"|BULK[ \t]+INSERT|DELETE[ \t]+(?:FROM|TOP)|UPDATE[ \t]+(?:STATISTICS|[\w#@.\[\]`\"]+[ \t]+SET)"
    r"|(?:ALTER|CREATE|DROP)[ \t]+(?:TABLE|INDEX|UNIQUE|CLUSTERED|NONCLUSTERED|VIEW|PROC|PROCEDURE|FUNCTION|TRIGGER"
    r"|SCHEMA|DATABASE|SEQUENCE|SYNONYM|TYPE|USER|LOGIN|ROLE|OR)"
    r"|(?:GRANT|REVOKE|DENY)[ \t]+(?:SELECT|INSERT|UPDATE|DELETE|EXECUTE|EXEC|ALTER|CONTROL|ALL|TRUNCATE|REFERENCES))\b"
)
# Two lower-case words in a row, not next to a quote: prose. After the keyword
# of a next statement, the rest of the line holds them in prose about SQL
# (`TRUNCATE TABLE requires ALTER TABLE permission on ...`), not in SQL.
_SQL_LOWER_WORDS = re.compile(r"(?<![\w'\"`])(?=[a-z]+[ \t]+[a-z]+(?![\w'\"`]))")
_WEAK, _STRONG = 1, 2
_AFTER_TABLE, _AFTER_STAR, _AFTER_OPTION = range(3)
# After a neutral option (`ON <name>`, which English also writes). Two neutral
# options never follow one another in a real statement (`ON b ON c` is not SQL),
# so the reader reads no more from here, which keeps a run of them (`ON b\n` × n)
# from being read once per position.
_AFTER_NEUTRAL = 5
# Kinds of node in _SqlStatementReader, in the order the nodes at one position
# are resolved: a gap end first, then a tail, then a head.
_HEAD, _TAIL, _GAP_END = range(3)
# How a node counts for the node that leads to it, indexed by its value. A
# strength passes through unchanged; after an option any ending is strong; a
# first table turns a strength into a score for the words before it (3 for a
# strong ending, 2 for a weak one with the rule's mark of SQL, 1 for a weak one).
_SAME = (0, 1, 2, 3)
_THROUGH_OPTION = (0, _STRONG, _STRONG)
_FIRST_TABLE = (0, 1, 3)
_FIRST_TABLE_NAMED = (0, 2, 3)
# A first table that is only a placeholder, without the rule's mark and with
# the keyword not written in capitals: a weak ending does not count.
_FIRST_PLACEHOLDER = (0, 0, 3)
# Flags of a head node: the statement carries its rule's mark of SQL (for
# TRUNCATE, TABLE was read); the keyword is written in capitals, as SQL in code
# conventionally is (`f"TRUNCATE {table}"`), unlike a class list (`class="truncate
# {{ extra }}"`) or a message (`"truncate %s"`); the string holding the keyword
# is an item of a list or of a call that joins strings (see
# _SQL_JOINED_LIST_BEFORE), unlike a string searched for (`assertIn("TRUNCATE
# TABLE", sql)`); a word before the tables other than TABLE is written in lower
# case (`truncate database names`), after which a weak ending does not count;
# the statement has read the words it requires (see _SqlStatementReader._roots),
# so what follows them is a name, even a placeholder alone or a word such as
# SCHEMA.
_NAMED, _CAPITALS, _LISTED, _LOWER_HEAD, _HEAD_READ = 1, 2, 4, 8, 16
# Flags a required phrase can give (see _SqlGrammar): the statement takes the
# grammar's object options (DROP INDEX and DROP TRIGGER take `ON t`); and what a
# DROP statement drops, which says which of the DROP rules it is for. And a flag
# for a DROP that is a specification of an ALTER TABLE statement.
_TAKES_ON, _DROPS_TABLE, _DROPS_DATABASE, _DROPS_INDEX, _IN_ALTER = 32, 64, 128, 256, 512
# The flags a tail keeps: the mark, for the table options, _TAKES_ON and _IN_ALTER.
_TAIL_FLAGS = _NAMED | _TAKES_ON | _IN_ALTER
_SCORE_WEAK, _SCORE_NAMED, _SCORE_STRONG = 1, 2, 3
# Read over the reversed text before the keyword: the quote opening a string
# that is an item of a list (`["TRUNCATE TABLE", name]`, Go's `[]string{...}`)
# or an argument of a function that joins strings (`paste("TRUNCATE TABLE", t)`).
_SQL_JOINED_LIST_BEFORE = re.compile(
    r"[\"'`][ \t]*(?:[\[{]|\((?:0etsap|etsap|c_rts|sw_tacnoc|tacnoc|nioj|tamrof|ftnirps|eulg)(?!\w))",
    re.IGNORECASE,
)


class _SqlGrammar:
    """The words one kind of statement reads after its keyword (see "SQL statements read to their end").

    Before the tables, *heads*: groups of phrases, read one group at a time,
    in order. With *head_required*, a phrase of the first group must follow
    the keyword (DROP TABLE, DELETE FROM), and *head_flags* holds the flags
    each gives the statement. The phrases in *names_table* give the statement
    its mark of SQL (_NAMED).

    The tables follow one another after commas unless *comma_tables* is
    false. *not_names* are the bare words that cannot name a table; after
    TABLE, those in *names_after_table* can. With *string_names*, a string
    can name a table, as SQLite reads one (`DROP TABLE 'users'`).
    *head_lists* open a list in place of a table's name, and *head_tables*
    stand in place of the tables.

    After the tables, *options*: each is followed by another option or the
    end of the statement, which it makes strong, unless it is one of
    *neutral_options*, which English also writes (`drop index cards on the
    desk`). *lists* are options that open a list, where the statement is read
    no further. Some are read only in some statements: *table_options* with
    the mark, *capital_options* there or when written in capitals, and
    *object_options* after a phrase that gives _TAKES_ON.
    """

    def __init__(
        self,
        *,
        heads: tuple[tuple[tuple[str, ...], ...], ...],
        options: tuple[tuple[str, ...], ...],
        not_names: frozenset[str],
        head_required: bool = False,
        names_table: tuple[tuple[str, ...], ...] = (),
        lists: tuple[tuple[str, ...], ...] = (),
        head_lists: tuple[tuple[str, ...], ...] = (),
        head_tables: tuple[tuple[str, ...], ...] = (),
        table_options: frozenset[tuple[str, ...]] = frozenset(),
        capital_options: frozenset[tuple[str, ...]] = frozenset(),
        neutral_options: frozenset[tuple[str, ...]] = frozenset(),
        comma_tables: bool = True,
        names_after_table: frozenset[str] = frozenset(),
        string_names: bool = False,
        head_flags: dict[tuple[str, ...], int] | None = None,
        object_options: frozenset[tuple[str, ...]] = frozenset(),
    ) -> None:
        self.head_flags, self.object_options = head_flags or {}, object_options
        self.head_required, self.names_table = head_required, names_table
        self.head_lists, self.head_tables = head_lists, head_tables
        self.table_options, self.capital_options = table_options, capital_options
        self.neutral_options, self.comma_tables = neutral_options, comma_tables
        self.not_names, self.names_after_table = not_names, names_after_table
        self.string_names = string_names
        self.not_name_lengths = frozenset(len(word) for word in not_names)
        self._tokens: dict[str, re.Pattern[str]] = {}
        for phrase in chain(options, lists, head_lists, head_tables, *heads):
            for word in phrase:
                if word not in _SQL_PUNCTUATION and word not in (_SQL_NAME_TOKEN, _SQL_VALUE_TOKEN):
                    self.token(word)
        # Each phrase under its first word: ``(group, phrase)`` for the words
        # before the tables, ``(phrase, opens a list)`` for the options.
        head_words = frozenset(phrase[0] for group in heads for phrase in group)
        self.head_phrases = {
            word: [
                (group, phrase)
                for group, phrases in enumerate(heads)
                for phrase in phrases
                if phrase[0] == word
            ]
            for word in head_words
        }
        self.option_phrases = {
            phrase[0]: [
                (other, other in lists)
                for other in options + lists
                if other[0] == phrase[0]
            ]
            for phrase in options + lists
        }
        self.head_word = _sql_named_words(self.head_phrases)
        self.option_word = _sql_named_words(self.option_phrases)
        # Tables after a comma that are plain words with only spaces or tabs
        # before the next comma: `, b, c` in `a, b, c, d`. After each of them
        # the statement can only go on to the next table, so the run is read
        # in one match.
        not_name_alternation = "|".join(sorted(not_names, key=len, reverse=True))
        self.plain_tables = re.compile(
            r"(?:,[ \t]*(?!(?:" + not_name_alternation + r"|[0-9]+)(?![\w#@$]))"
            r"(?:[\w@]|\$(?!\$))" + _SQL_NAME_CHAR + r"*[ \t]*(?=,))+",
            re.IGNORECASE,
        )

    def token(self, word: str) -> re.Pattern[str]:
        """The regex for *word* in a phrase: the word, or digits for a number, and a word boundary.

        Built on first use too, so a reader can look for a word none of the
        grammar's phrases holds (ONLY after a comma, AS before an alias).
        """
        pattern = self._tokens.get(word)
        if pattern is None:
            pattern = self._tokens[word] = re.compile(
                r"[0-9]+\b" if word == _SQL_NUMBER_TOKEN else word + r"\b", re.IGNORECASE
            )
        return pattern


class _SqlStatementReader:
    """Reads one kind of statement in one scan window (see "SQL statements read to their end").

    A statement is read as a graph of nodes, each a position and a kind:

    * ``(pos, _HEAD, group, flags)``: after the keyword or one of the words
      before the tables. *group* is the first group of those words still
      allowed; *flags* holds _NAMED once the statement carries its rule's mark
      of SQL and _CAPITALS when the keyword is written in capitals. Its value
      is a score: 3 for a strong ending, 2 for a weak one with the mark, 1 for
      a weak one.
    * ``(pos, _TAIL, state, named)``: after a table, a `*` or an option;
      *named* is _NAMED when the statement carries the mark, for the options
      only such a statement takes.
    * ``(pos, _GAP_END, state, named)``: where a gap after one of those ends.

    A tail's or gap end's value is the strongest ending reachable from it.
    Each node is resolved once per window, and every scan past a node's own
    position is memoized by the position the scan starts at. Keywords whose
    gaps lead to the same place (a comment can hold any number of them)
    share one reading of what follows. Every edge leads to a later position,
    or from a tail to a gap end at the same one, so the nodes found from a
    keyword are resolved from the last position back, without recursion: a
    list of tables can be longer than Python's recursion limit.

    A subclass names the keyword and its grammar, and may skip a keyword it
    does not read or add places where a statement begins.
    """

    keyword: str
    grammar: _SqlGrammar

    def __init__(self, window: _SqlWindow) -> None:
        self.window = window
        self.text = window.text
        self._reversed: str | None = None
        self._gaps: dict[tuple[int, bool], list[int]] = {}
        self._chains: dict[int, int | None] = {}
        self._phrases: dict[tuple[int, tuple[str, ...]], list[int]] = {}
        self._token_ends: dict[tuple[str, int], int | None] = {}
        self._glued: dict[int, bool] = {}
        self._concatenations: dict[int, int] = {}
        self._placeholders: dict[int, bool] = {}
        self._identifiers: dict[tuple[int, int], bool] = {}
        self._tables: dict[tuple[int, bool], int | None] = {}
        self._semicolons: dict[int, bool] = {}
        self._endings: dict[tuple[int, bool, bool], int] = {}
        self._lower_words: list[int] | None = None
        self._lists: dict[int, list[int]] = {}
        self._values: dict[tuple[int, int, int, int], int] = {}
        self._spans: dict[tuple[int, int, int, int], int | None] = {}

    def match_end(self, keyword_start: int, keyword_end: int) -> int | None:
        """End of the first table of the statement the keyword begins here, or None."""
        if self._skips(keyword_start, keyword_end):
            return None
        capitals = self.text[keyword_start:keyword_end] == self.keyword
        flags = _CAPITALS if capitals else 0
        if capitals and _SQL_JOINED_LIST_BEFORE.match(self._reversed_text(), len(self.text) - keyword_start):
            flags |= _LISTED
        score, span = 0, None
        for root in self._roots(keyword_end, flags):
            value = self._value(root)
            if value > score:
                score, span = value, self._spans[root]
        if score >= _SCORE_NAMED or (score == _SCORE_WEAK and self.statement_start(keyword_start, capitals)):
            return span
        return None

    def _roots(self, keyword_end: int, flags: int) -> list[tuple[int, int, int, int]]:
        """The head nodes a statement starts from, after the keyword or its required words.

        After a required phrase (DROP TABLE, DELETE FROM) the statement has
        read what it cannot go without (_HEAD_READ), and it carries its mark
        of SQL when the keyword and the phrase are both written in capitals.
        """
        grammar, text = self.grammar, self.text
        if not grammar.head_required:
            return [(keyword_end, _HEAD, 0, flags)]
        roots = []
        for gap in self.gaps(keyword_end):
            word = grammar.head_word.match(text, gap) if gap > keyword_end else None
            for group, phrase in grammar.head_phrases[word.lastgroup] if word else ():
                if group == 0:
                    head = flags | _HEAD_READ | grammar.head_flags.get(phrase, 0)
                    if flags & _CAPITALS and text.startswith(phrase[0], gap):
                        head |= _NAMED
                    roots.extend((end, _HEAD, 1, head) for end in self.phrase_ends(gap, phrase))
        return roots

    def _skips(self, keyword_start: int, keyword_end: int) -> bool:
        """True when the keyword from *keyword_start* to *keyword_end* is not read at all."""
        return False

    def _reversed_text(self) -> str:
        if self._reversed is None:
            self._reversed = self.text[::-1]
        return self._reversed

    def statement_start(self, pos: int, capitals: bool = False) -> bool:
        """True when the keyword at *pos* stands where a statement begins.

        Before it, past spaces, tabs, invisible separators and MySQL
        executable-comment openers, comes the start of the text, a line break,
        `;`, the `*/` that closes a comment, a quote or `$$` opening the body
        that holds the statement, a dbt `{% call %}` block, or what
        :meth:`_opens_statement` adds; for a keyword written in capitals, also
        what _SQL_CAPITALS_OPENER_BEFORE reads (an escaped line break, a SQL
        key, a prompt, a code tag). A reversed copy of the text lets a regex
        read backwards.
        """
        reversed_text = self._reversed_text()
        before = _SQL_BEFORE_KEYWORD.match(reversed_text, len(self.text) - pos).end()
        if before == len(self.text):
            return True
        char = reversed_text[before]
        if char == ";":
            return _SQL_LINE_START_SEMICOLON.match(reversed_text, before) is None
        return (
            char in _SQL_STATEMENT_OPENERS
            or reversed_text.startswith(_SQL_REVERSED_OPENERS, before)
            or (capitals and _SQL_CAPITALS_OPENER_BEFORE.match(reversed_text, before) is not None)
            or (char == "}" and _SQL_CALL_BLOCK_BEFORE.match(reversed_text, before) is not None)
            or self._opens_statement(reversed_text, before)
        )

    def _opens_statement(self, reversed_text: str, before: int) -> bool:
        """True when the reversed text at *before* holds another opener of this statement."""
        return False

    def gaps(self, pos: int, names: bool = False) -> list[int]:
        """:meth:`_SqlWindow.gap_ends` with `#` a comment, or :meth:`_SqlWindow.name_gap_ends` for *names*.

        A gap can only start at whitespace or at a character that opens or
        closes a comment, so any other character ends it where it starts, and
        whitespace followed by another character ends it in every reading.
        Without a `#` in the text both readings of `#` are the same, and the
        one already walked is used.
        """
        text, window = self.text, self.window
        char = text[pos:pos + 1]
        if char and char not in "/*-#" and not char.isspace():
            return [pos]
        if window._has_hash is None:
            window._has_hash = "#" in text
        key = (pos, names and window._has_hash)
        found = self._gaps.get(key)
        if found is None:
            end = _SQL_SPACE_RE.match(text, pos).end() if char.isspace() else pos
            if end > pos and (end == len(text) or text[end] not in "/*-#"):
                found = [end]
            else:
                found = window.name_gap_ends(pos) if key[1] else window.gap_ends(pos, True)
            self._gaps[key] = found
        return found

    def table_end(self, pos: int, after_table: bool = False) -> int | None:
        """End of the table named at *pos*, or None.

        Parts join across a dot, or two (`tempdb..#staging`). A part is a
        quoted name, in plain, escaped (`\"Users\"`) or doubled (`""Users""`)
        quotes, or PostgreSQL's `U&"..."`; with the grammar's *string_names*,
        a string, which SQLite reads as a name where one belongs (`DROP TABLE
        'users'`); `IDENTIFIER(...)`; a lone `:name` or `?` placeholder; or name
        characters and template placeholders glued together (`{prefix}logs`,
        `logs_%s`). A bare word in the grammar's *not_names*, such as TABLE or
        a reserved word such as WITH or AND, or a number is not a table;
        *after_table*, the words in its *names_after_table* are, and so are a
        SQL*Plus variable and a dashed BigQuery project, which only follow
        TABLE. Chain ends are memoized at every part start.
        """
        key = (pos, after_table)
        if key in self._tables:
            return self._tables[key]
        memo, text, window, path, at = self._chains, self.text, self.window, [], pos
        grammar = self.grammar
        while True:
            if at in memo:
                tail = memo[at]
                break
            if at < len(text) and (
                text[at] in _SQL_QUOTE_CLOSERS or (text[at] == "'" and grammar.string_names)
            ):
                part = window.quote_end(at)
                if part == at + 2 and text[at] == "\"" and _SQL_DOUBLED_NAME_START.match(text, part):
                    close = _next_position(window._index("\"\""), part)
                    part = None if close is None else close + 2
            elif text.startswith(("\\\"", "\\`"), at):
                close = _next_position(window._index(text[at:at + 2]), at + 2)
                part = None if close is None else close + 2
            elif text.startswith(("U&\"", "u&\""), at):
                # PostgreSQL's identifier with Unicode escapes, and its escape character.
                part = window.quote_end(at + 2)
                escape = _SQL_UESCAPE.match(text, part) if part is not None else None
                if escape:
                    part = escape.end()
            else:
                m = _SQL_NAME_PART.match(text, at)
                part = m.end() if m else None
                if part == at + 10 and text.startswith("(", part) and text[at:part].upper() == "IDENTIFIER":
                    close = _next_position(window._index(")"), part)
                    part = None if close is None else close + 1
            if part is None:
                memo[at] = tail = None
                break
            path.append((at, part))
            if text.startswith("..", part):
                at = part + 2
            elif text.startswith(".", part):
                at = part + 1
            else:
                tail = None
                break
        for part_start, part in reversed(path):
            tail = memo[part_start] = part if tail is None else tail
        end = memo[pos]
        # A SQL*Plus variable or a dashed BigQuery project stands for a table
        # only after TABLE, as those dialects write TRUNCATE TABLE.
        if end is not None and not after_table and (
            text[pos] == "&" or _SQL_DASHED_PART_RE.match(text, pos)
        ):
            end = None
        if end is not None and end - pos in grammar.not_name_lengths:
            word = text[pos:end].upper()
            if word in grammar.not_names and not (after_table and word in grammar.names_after_table):
                end = None
        if end is not None and text[pos] in "#0123456789" and _SQL_NUMBER_NAME_RE.fullmatch(text, pos, end):
            end = None
        self._tables[key] = end
        return end

    def phrase_ends(self, pos: int, phrase: tuple[str, ...]) -> list[int]:
        """Where *phrase* ends when its first word stands at *pos*, in every reading of the gaps.

        The words after the first follow a gap or, where a word boundary
        allows it, directly (`CLUSTER"main"`).
        """
        key = (pos, phrase)
        found = self._phrases.get(key)
        if found is None:
            ends = [pos]
            for index, token in enumerate(phrase):
                reached = set()
                for at in ends:
                    for start in (at,) if index == 0 else self.gaps(at):
                        end = self._token_end(token, start)
                        if end is not None:
                            reached.add(end)
                ends = sorted(reached)
                if not ends:
                    break
            found = self._phrases[key] = ends
        return found

    def _token_end(self, token: str, pos: int) -> int | None:
        text = self.text
        if token in _SQL_PUNCTUATION:
            return pos + 1 if text.startswith(token, pos) else None
        if token == _SQL_NAME_TOKEN:
            return self.table_end(pos)
        if token in (_SQL_NUMBER_TOKEN, _SQL_VALUE_TOKEN):
            # These can run long, and keywords can reach the same one: memoized.
            key = (token, pos)
            if key not in self._token_ends:
                pattern = _SQL_VALUE_RE if token == _SQL_VALUE_TOKEN else self.grammar.token(token)
                m = pattern.match(text, pos)
                self._token_ends[key] = m.end() if m else None
            return self._token_ends[key]
        m = self.grammar.token(token).match(text, pos)
        return m.end() if m else None

    def _first_table_may_start(self, pos: int, start: int, brackets: bool) -> bool:
        """True when a table name may start at *start*, the end of the gap after the word ending at *pos*.

        A bare name needs a gap. A quoted plain identifier does not
        (`DELETE FROM"orders"`). Anything else glued on is text around the
        keyword: the quote closing the string it sits in (`{"mode": "TRUNCATE"}`),
        the next JSON string, or a regex (`DELETE FROM[ \\t]+`). A glued `[` is
        refused where *brackets* is false. The glued-name match is memoized.
        """
        if start > pos:
            return True
        text = self.text
        if start >= len(text) or (text[start] == "[" and not brackets):
            return False
        glued = self._glued.get(start)
        if glued is None:
            glued = self._glued[start] = _SQL_GLUED_NAME.match(text, start) is not None
        return glued

    def _joined(self, quote: int) -> int:
        """How the quote at *quote*, escaped or not, closes a string joined to what follows.

        0: not joined. _JOINED: joined, by `<<` or to something other than a
        name (`" + "more text"`). _JOINED_NAME: joined to a name (`" + name`).
        """
        found = self._concatenations.get(quote)
        if found is None:
            text = self.text
            closed = quote + 2 if text.startswith(("\\\"", "\\'", "\\`"), quote) else quote + 1
            m = None
            if closed == quote + 2 or text[quote:quote + 1] in ("\"", "'", "`"):
                m = _SQL_CONCATENATION.match(text, closed)
            if m is None:
                found = 0
            elif m.group(1) != "<<" and _SQL_NAME_AHEAD.match(text, m.end()):
                found = _JOINED_NAME
            else:
                found = _JOINED
            self._concatenations[quote] = found
        return found

    def _placeholder(self, start: int, end: int) -> bool:
        """True when the table from *start* to *end* is one placeholder, bare or quoted, and nothing else."""
        found = self._placeholders.get(start)
        if found is None:
            text = self.text
            if end - start >= 4 and text.startswith(("\\\"", "\\`", "\"\""), start):
                start_inner, end_inner = start + 2, end - 2
            elif end - start >= 2 and text[start] in _SQL_QUOTE_CLOSERS:
                start_inner, end_inner = start + 1, end - 1
            else:
                start_inner, end_inner = start, end
            found = self._placeholders[start] = (
                _SQL_PLACEHOLDER.fullmatch(text, start_inner, end_inner) is not None
            )
        return found

    def _identifier(self, start: int, end: int) -> bool:
        """True when the table from *start* to *end* is not one plain word: it holds a digit, `_`, a mark or a quote."""
        key = (start, end)
        found = self._identifiers.get(key)
        if found is None:
            word = _SQL_PLAIN_WORD.match(self.text, start)
            found = self._identifiers[key] = word is None or word.end() != end
        return found

    def _soft(self, start: int, end: int) -> bool:
        """True when the first table is a placeholder or a single-quoted string.

        `Delete from {name}` in JSX or an i18n file, `Delete from 'Recent'` in a
        menu: a name written this way is as much English or UI text as SQL, so
        it does not mark the statement (see the ``_FIRST_*`` scores).
        """
        return self.text[start] == "'" or self._placeholder(start, end)

    def _listed_tables(self, comma: int) -> list[int]:
        """Ends of the table after the comma at *comma*: a name, or ONLY and a name."""
        found = self._lists.get(comma)
        if found is None:
            text = self.text
            plain = self.grammar.plain_tables.match(text, comma)
            if plain:
                found = [plain.end()]
            else:
                ends = set()
                after = comma + 1
                for start in self.gaps(after, names=True):
                    if start > after:
                        for only in self.phrase_ends(start, ("ONLY",)):
                            for name in self.gaps(only, names=True):
                                end = self.table_end(name) if name > only else None
                                if end is not None:
                                    ends.add(end)
                    end = self.table_end(start)
                    if end is not None:
                        ends.add(end)
                found = sorted(ends)
            self._lists[comma] = found
        return found

    def _ending(self, pos: int, gap: int) -> int:
        """How the text at *gap*, where the gap after the token ending at *pos* ends, ends a statement.

        It depends on *pos* only through whether a line break comes between
        and whether the gap is empty, so it is memoized by those and *gap*:
        any number of keywords can reach the same gap (a comment can hold them).
        """
        broken = gap > pos and self.window.breaks_between(pos, gap)
        key = (gap, broken, gap == pos)
        found = self._endings.get(key)
        if found is None:
            found = self._endings[key] = self._gap_ending(gap, broken, gap == pos)
        return found

    def _gap_ending(self, gap: int, broken: bool, glued: bool) -> int:
        text = self.text
        if text.startswith(";", gap):
            return _STRONG if not broken and self._semicolon_ends(gap) else _WEAK
        if broken:
            markup = _SQL_MARKUP_LINE.match(text, gap) or (
                text[gap - 1] in " \t" and _SQL_ATTRIBUTE_LINE.match(text, gap)
            )
            return 0 if markup else _WEAK
        if gap == len(text):
            return _WEAK
        if not glued and _SQL_QUOTED_WORD.match(text, gap):
            return 0
        if text[gap] in "\"'`":
            # An apostrophe inside a word is not a quote: `TRUNCATE doesn't`.
            return 0 if glued and text[gap] == "'" and text[gap + 1:gap + 2].isalpha() else _WEAK
        if text.startswith(_SQL_ENDS, gap):
            return _WEAK
        if "A" <= text[gap] <= "Z" and _SQL_NEXT_STATEMENT.match(text, gap):
            return 0 if self._prose_follows(gap) else _WEAK
        return 0

    def _prose_follows(self, pos: int) -> bool:
        """True when two lower-case words in a row follow *pos* on its line, before any comment."""
        if self._lower_words is None:
            self._lower_words = [m.start() for m in _SQL_LOWER_WORDS.finditer(self.text)]
        after = _next_position(self._lower_words, pos)
        if after is None:
            return False
        window = self.window
        limits = [window._line_break(pos, True)] + [_next_position(window._index(c), pos) for c in ("--", "/*", "#")]
        return after < min((limit for limit in limits if limit is not None), default=len(self.text))

    def _semicolon_ends(self, pos: int) -> bool:
        found = self._semicolons.get(pos)
        if found is None:
            m = _SQL_AFTER_SEMICOLON.match(self.text, pos + 1)
            found = m is not None and not (m.group("keyword") and self._prose_follows(m.start("keyword")))
            self._semicolons[pos] = found
        return found

    def _edges_tail(
        self,
        pos: int,
        state: int,
        flags: int,
        direct: int,
        edges: list[tuple[tuple[int, int, int, int], tuple[int, ...]]],
    ) -> int:
        """Process edges when the current node kind is ``_TAIL``."""
        for gap in self.gaps(pos):
            # ``direct`` is the best score seen so far for a direct match.
            direct = max(direct, self._ending(pos, gap))
            edges.append(((gap, _GAP_END, state, flags), _SAME))
        return direct

    def _edges_gap_end(
        self,
        pos: int,
        state: int,
        flags: int,
        direct: int,
        edges: list[tuple[tuple[int, int, int, int], tuple[int, ...]]],
    ) -> int:
        """Process edges when the current node kind is ``_GAP_END``."""
        text = self.text
        grammar = self.grammar
        char = text[pos : pos + 1]

        # Comma after a table name can start a list of tables.
        if char == "," and state in (_AFTER_TABLE, _AFTER_STAR) and grammar.comma_tables:
            edges.extend(
                ((end, _TAIL, _AFTER_TABLE, flags), _SAME) for end in self._listed_tables(pos)
            )
        # ``*`` after ``TRUNCATE`` can start a ``TRUNCATE *`` pattern.
        elif char == "*" and state == _AFTER_TABLE:
            edges.append(((pos + 1, _TAIL, _AFTER_STAR, flags), _SAME))

        # Option-phrase handling.
        word = grammar.option_word.match(text, pos)
        # The gap-ends after the option's first word, for the second-word guard
        # below, computed once for every phrase that shares the word.
        after_word = self.gaps(word.end()) if word else ()

        for phrase, opens_list in grammar.option_phrases[word.lastgroup] if word else ():
            # Skip phrases that are not applicable given the current flags.
            if phrase in grammar.table_options and not flags & _NAMED:
                continue
            if phrase in grammar.object_options and not flags & _TAKES_ON:
                continue
            if phrase in grammar.capital_options and not (
                flags & _NAMED or text.startswith(phrase[0], pos)
            ):
                continue

            # Skip a phrase whose fixed second word cannot follow, so a long
            # run of one option (`ON b\n` × n) does not walk the others' phrases
            # once per position (see SqlLinearTimeTests).
            neutral = phrase in grammar.neutral_options
            if neutral and state == _AFTER_NEUTRAL:
                continue

            second = phrase[1] if len(phrase) > 1 else None
            if second is not None and second not in _SQL_TOKEN_STANDINS and second not in _SQL_PUNCTUATION:
                if all(self._token_end(second, start) is None for start in after_word):
                    continue

            ends = self.phrase_ends(pos, phrase)
            if opens_list and ends:
                direct = max(direct, _WEAK)
            elif not opens_list:
                counts = _SAME if neutral else _THROUGH_OPTION
                next_state = _AFTER_NEUTRAL if neutral else _AFTER_OPTION
                edges.extend(
                    ((end, _TAIL, next_state, flags), counts) for end in ends
                )
        return direct

    def _edges_default(
        self,
        pos: int,
        state: int,
        flags: int,
        direct: int,
        span: int | None,
        edges: list[tuple[tuple[int, int, int, int], tuple[int, ...]]],
    ) -> tuple[int, int | None]:
        """Process edges for all other node kinds (tables, heads, etc.)."""
        text = self.text
        grammar = self.grammar

        # -----------------------------------------------------------------
        # First pass: look for table names that may start at ``pos``.
        # -----------------------------------------------------------------
        for start in self.gaps(pos, names=True):
            # A string that closes right after TABLE written in capitals can
            # be joined to a name (`["TRUNCATE TABLE", name]`); one that
            # closes right after TRUNCATE is more often a word in a list
            # (`["TRUNCATE", "DROP"]`), and a lower-case one a class list.
            glued_ok = flags & _NAMED and flags & _CAPITALS and flags & _LISTED

            # Without TABLE, the string must be joined to a name, and not by
            # ``<<``, which also writes a message to a stream.
            if flags and (start > pos or glued_ok) and not direct:
                joined = self._joined(start)
                if joined == _JOINED_NAME or (joined and flags & _NAMED):
                    direct, span = (
                        _SCORE_NAMED if flags & _NAMED else _SCORE_WEAK,
                        start,
                    )

            # SQL Server takes ``[name]`` only after ``TRUNCATE TABLE``, so a
            # ``[`` glued to ``TRUNCATE`` is a subscript (``TRUNCATE[idx]``),
            # not a name.
            if not self._first_table_may_start(pos, start, brackets=state > 0):
                continue

            end = self.table_end(start, after_table=bool(flags & (_NAMED | _HEAD_READ)))
            if end is not None:
                # After required words, a name written as no English word
                # is marked SQL as capitals do (`drop table #staging`).
                soft = self._soft(start, end)
                if flags & _NAMED or (
                    flags & _HEAD_READ and not soft and self._identifier(start, end)
                ):
                    first = _FIRST_TABLE_NAMED
                elif not flags & _LOWER_HEAD and (flags & _CAPITALS or not soft):
                    first = _FIRST_TABLE
                else:
                    first = _FIRST_PLACEHOLDER
                edges.append(
                    ((end, _TAIL, _AFTER_TABLE, flags & _TAIL_FLAGS), first)
                )

        # -----------------------------------------------------------------
        # Second pass: handle head words, lists, and tables.
        # -----------------------------------------------------------------
        for gap in self.gaps(pos):
            word = grammar.head_word.match(text, gap) if gap > pos else None

            # Head phrases (e.g., ``FROM``, ``JOIN``) that may start a new
            # clause.
            for group, phrase in grammar.head_phrases[word.lastgroup] if word else ():
                if group >= state:
                    table = flags | (_NAMED if phrase in grammar.names_table else 0)
                    if group == 0 and not table & _NAMED and not text.startswith(
                        phrase[0], gap
                    ):
                        table |= _LOWER_HEAD
                    ends = self.phrase_ends(gap, phrase)
                    edges.extend(
                        ((end, _HEAD, group + 1, table), _SAME) for end in ends
                    )

            # Head list handling (e.g., ``IN (a, b, c)``) when we are at the
            # start of a statement.
            for phrase in grammar.head_lists if word and state == 0 else ():
                ends = (
                    self.phrase_ends(gap, phrase)
                    if phrase[0] == word.lastgroup
                    else ()
                )
                if ends and direct < _SCORE_WEAK:
                    direct, span = _SCORE_WEAK, ends[0]

            # Head table handling (e.g., ``UPDATE table SET …``) when we are at
            # the start of a statement.
            for phrase in grammar.head_tables if word and state == 0 else ():
                ends = (
                    self.phrase_ends(gap, phrase)
                    if phrase[0] == word.lastgroup
                    else ()
                )
                first = (
                    _FIRST_TABLE if text.startswith(phrase[0], gap) else _FIRST_PLACEHOLDER
                )
                edges.extend(
                    ((end, _TAIL, _AFTER_TABLE, flags & _TAIL_FLAGS), first)
                    for end in ends
                )
        return direct, span

    def _edges(
        self,
        node: tuple[int, int, int, int],
    ) -> tuple[int, int | None, list[tuple[tuple[int, int, int, int], tuple[int, ...]]]]:
        """``(direct value, its span, [(next node, how it counts)])`` for *node*."""
        pos, kind, state, flags = node
        direct, span, edges = 0, None, []

        if kind == _TAIL:
            direct = self._edges_tail(pos, state, flags, direct, edges)
        elif kind == _GAP_END:
            direct = self._edges_gap_end(pos, state, flags, direct, edges)
        else:
            direct, span = self._edges_default(pos, state, flags, direct, span, edges)

        return direct, span, edges

    def _value(self, root: tuple[int, int, int, int]) -> int:
        values = self._values
        if root in values:
            return values[root]
        expanded = {}
        todo = [root]
        while todo:
            node = todo.pop()
            if node in values or node in expanded:
                continue
            direct, span, edges = self._edges(node)
            if direct == (_SCORE_STRONG if node[1] == _HEAD else _STRONG):
                values[node] = direct
                if node[1] == _HEAD:
                    self._spans[node] = span
                continue
            expanded[node] = (direct, span, edges)
            todo.extend(child for child, _ in edges)
        for node in sorted(expanded, reverse=True):
            best, span, edges = expanded[node]
            for child, counts in edges:
                value = counts[values[child]]
                if value > best:
                    best = value
                    span = self._spans.get(child) if counts is _SAME else child[0]
            values[node] = best
            if node[1] == _HEAD:
                self._spans[node] = span
        return values[root]


# ---------------------------------------------------------------------------
# TRUNCATE statements
# ---------------------------------------------------------------------------
#
# "truncate" is also an English verb, a CSS class and a function name. After
# TRUNCATE come optional words naming what it empties (TEMPORARY; TABLE,
# [ALL] TABLES FROM, DATABASE, SCHEMA, CLUSTER, MATERIALIZED VIEW, PARTITION
# or SUBPARTITION; IF EXISTS; ONLY), one or more tables separated by commas,
# any of TRUNCATE's own options (CASCADE, RESTART IDENTITY, DROP STORAGE,
# ...), and then the end of the statement (see "SQL statements read to their
# end"). TABLE is the mark of SQL: a statement ended only as English ends must
# begin where statements begin or name TABLE. A first table that is only a
# placeholder, or that follows a word such as DATABASE written in lower case,
# needs TRUNCATE in capitals, TABLE, a semicolon or an option, and a joined
# string TRUNCATE in capitals or TABLE, since markup builds class lists the
# same way (`class="truncate {{ extra }}"`). Lower-case `truncate` in a class
# list (`className="truncate block"`, `@apply truncate italic;`) and the
# coreutils command (`truncate --size 0 file`) are not read at all.

# `ALTER TABLE <name>`, read over the reversed text: TRUNCATE PARTITION follows it.
# The name is bounded, so a run of name characters that many keywords share is
# not read once per keyword.
_SQL_ALTER_TABLE_BEFORE = re.compile(
    r"[\w#@$.`\"\[\]]{1,300}\s+ELBAT\s+RETLA(?:(?![\w#@$])|(?=[nr]\\))", re.IGNORECASE
)
# The words between TRUNCATE and its first table, one group at a time, in order.
_SQL_TRUNCATE_HEADS = (
    (
        ("TABLE",), ("TEMPORARY", "TABLE"), ("TABLES", "FROM"), ("ALL", "TABLES", "FROM"), ("DATABASE",),
        ("SCHEMA",), ("CLUSTER",), ("MATERIALIZED", "VIEW"), ("PARTITION",), ("SUBPARTITION",),
    ),
    (("IF", "EXISTS"),),
    (("ONLY",),),
)
_SQL_TRUNCATE_NAMES_TABLE = (("TABLE",), ("TEMPORARY", "TABLE"))
# Bare words that cannot name a table without quotes: those TRUNCATE reads
# before its tables, and the reserved words.
_SQL_TRUNCATE_NOT_NAMES = frozenset(
    phrase[0] for group in _SQL_TRUNCATE_HEADS for phrase in group
) | _SQL_RESERVED_NAMES
# Words TRUNCATE reads before its tables that PostgreSQL does not reserve: after
# TABLE, where none of them can come next, a bare one is a table's name
# (`TRUNCATE TABLE schema;`).
_SQL_TRUNCATE_NAMES_AFTER_TABLE = frozenset(
    "TEMPORARY TABLES DATABASE SCHEMA CLUSTER MATERIALIZED PARTITION SUBPARTITION".split()
)
# Options after the tables, from PostgreSQL, Oracle, Db2, Informix, MariaDB,
# ClickHouse and HSQLDB. Another option or the end of the statement follows one.
_SQL_TRUNCATE_OPTIONS = (
    ("CASCADE",),
    ("RESTRICT", "WHEN", "DELETE", "TRIGGERS"),
    ("RESTRICT",),
    ("RESTART", "IDENTITY"),
    ("CONTINUE", "IDENTITY"),
    ("DROP", "ALL", "STORAGE"),
    ("DROP", "STORAGE"),
    ("REUSE", "STORAGE"),
    ("PRESERVE", "MATERIALIZED", "VIEW", "LOG"),
    ("PURGE", "MATERIALIZED", "VIEW", "LOG"),
    ("PRESERVE", "SNAPSHOT", "LOG"),
    ("PURGE", "SNAPSHOT", "LOG"),
    ("IGNORE", "DELETE", "TRIGGERS"),
    ("IMMEDIATE",),
    ("KEEP", "STATISTICS"),
    ("SYNC",),
    ("NOWAIT",),
    ("WAIT", _SQL_NUMBER_TOKEN),
    ("ON", "CLUSTER", _SQL_VALUE_TOKEN),
    ("UPDATE", "GLOBAL", "INDEXES"),
    ("UPDATE", "INDEXES"),
    ("AND", "COMMIT", "NO", "CHECK"),
    ("AND", "COMMIT"),
    ("LIKE", _SQL_VALUE_TOKEN),
    ("NOT", "LIKE", _SQL_VALUE_TOKEN),
    ("PARTITION", _SQL_NAME_TOKEN),
)
# Options read only after TRUNCATE TABLE: Sybase ASE's partition
# (`TRUNCATE TABLE titles PARTITION p1`), since English writes `truncate the
# partition first`.
_SQL_TRUNCATE_TABLE_OPTIONS = frozenset({("PARTITION", _SQL_NAME_TOKEN)})
# Options read only when written in capitals or after TABLE, as HSQLDB and
# ClickHouse write them: English writes `truncate logs and commit`, `truncate
# names like 'this'`, `truncate logs on cluster east`, `truncate text settings`.
_SQL_TRUNCATE_CAPITAL_OPTIONS = frozenset({
    ("AND", "COMMIT", "NO", "CHECK"),
    ("AND", "COMMIT"),
    ("LIKE", _SQL_VALUE_TOKEN),
    ("NOT", "LIKE", _SQL_VALUE_TOKEN),
    ("ON", "CLUSTER", _SQL_VALUE_TOKEN),
    ("SETTINGS", _SQL_NAME_TOKEN, "="),
})
# Options that open a list (SQL Server partitions; a Spark, Hive or Doris
# partition spec; ClickHouse settings); the statement is read no further.
_SQL_TRUNCATE_LISTS = (
    ("WITH", "(", "PARTITIONS"),
    ("PARTITION", "(", _SQL_NAME_TOKEN, "="),
    ("PARTITION", "(", _SQL_NAME_TOKEN, ","),
    ("PARTITION", "(", _SQL_NAME_TOKEN, ")"),
    ("SETTINGS", _SQL_NAME_TOKEN, "="),
)
# In place of a partition's name, an Oracle partition key (`PARTITION FOR (...)`).
_SQL_TRUNCATE_HEAD_LISTS = (
    ("PARTITION", "FOR", "("),
    ("SUBPARTITION", "FOR", "("),
)
# In place of the tables, MySQL's every partition (`ALTER TABLE t TRUNCATE
# PARTITION ALL`), which an ending must follow like a table.
_SQL_TRUNCATE_HEAD_TABLES = (("PARTITION", "ALL"),)
_SQL_TRUNCATE_GRAMMAR = _SqlGrammar(
    heads=_SQL_TRUNCATE_HEADS,
    names_table=_SQL_TRUNCATE_NAMES_TABLE,
    options=_SQL_TRUNCATE_OPTIONS,
    lists=_SQL_TRUNCATE_LISTS,
    head_lists=_SQL_TRUNCATE_HEAD_LISTS,
    head_tables=_SQL_TRUNCATE_HEAD_TABLES,
    table_options=_SQL_TRUNCATE_TABLE_OPTIONS,
    capital_options=_SQL_TRUNCATE_CAPITAL_OPTIONS,
    not_names=_SQL_TRUNCATE_NOT_NAMES,
    names_after_table=_SQL_TRUNCATE_NAMES_AFTER_TABLE,
)
# A Tailwind `@apply` list in CSS: `@apply` where a declaration starts (after
# `{`, `;` or `}`, unlike a T-SQL variable in `IF @apply = 1`), and the class
# names after it, over line breaks, up to a `;`, a brace or the end of a
# comment; or, at the start of the text, the class names on its line.
_SQL_APPLY_LIST = re.compile(
    r"\A[ \t]*@apply(?:[ \t]+(?:(?!\*/)[^\s;{}])+)+|[{};]\s*@apply(?:\s+(?:(?!\*/)[^\s;{}])+)+"
)
# GNU coreutils `truncate`, a lower-case command, with a long option, which is
# not a SQL comment there.
_SQL_TRUNCATE_COREUTILS = re.compile(r"[ \t]+--(?:size|reference|no-create|io-blocks)\b")
# Read over the reversed text before lower-case `truncate`: the quote opening a
# string of class names after a class attribute or a class helper
# (`className="truncate block"`, Vue `:class="['truncate block', ...]"`, Blade
# `@class([...])`, twin.macro `tw.h2\`truncate block\``, `cn(...)`, `clsx(...)`).
_SQL_CLASS_STRING_BEFORE = re.compile(
    r"[\"'`][\s\[({\"'`]{0,8}(?:=\s*(?:emaNssalc|ssalc:?|ssalCgn)(?![\w-])"
    r"|(?:nc|xslc|xc|semanssalc|egreMwt|ssalc@)(?!\w)|\w{1,10}\.wt(?!\w))",
    re.IGNORECASE,
)


class _TruncateReader(_SqlStatementReader):
    """Reads the TRUNCATE statements in one scan window (see "TRUNCATE statements")."""

    keyword = "TRUNCATE"
    grammar = _SQL_TRUNCATE_GRAMMAR

    def __init__(self, window: _SqlWindow) -> None:
        super().__init__(window)
        self._applies: tuple[list[int], list[int]] | None = None

    def _skips(self, keyword_start: int, keyword_end: int) -> bool:
        """True for lower-case `truncate` in a class list or the coreutils command."""
        return self.text[keyword_start:keyword_end] == "truncate" and bool(
            self._after_apply(keyword_start, keyword_end)
            or _SQL_TRUNCATE_COREUTILS.match(self.text, keyword_end)
            or _SQL_CLASS_STRING_BEFORE.match(self._reversed_text(), len(self.text) - keyword_start)
        )

    def _opens_statement(self, reversed_text: str, before: int) -> bool:
        """True after `ALTER TABLE <name>`, which TRUNCATE PARTITION follows."""
        return _SQL_ALTER_TABLE_BEFORE.match(reversed_text, before) is not None

    def _after_apply(self, start: int, end: int) -> bool:
        """True when the keyword from *start* to *end* is the Tailwind class in an `@apply` list.

        The list is in CSS and runs over class names up to a `;`, a brace or
        a comment end (see _SQL_APPLY_LIST), so `/* @apply */ truncate ...`
        and `IF @apply = 1 truncate ...` are not in one.
        """
        if self._applies is None:
            lists = [m.span() for m in _SQL_APPLY_LIST.finditer(self.text)] if "@apply" in self.text else []
            self._applies = ([s for s, _ in lists], [e for _, e in lists])
        starts, ends = self._applies
        index = bisect_left(starts, start) - 1
        return index >= 0 and ends[index] >= end


def _sql_truncate(window: _SqlWindow, pattern: _SqlPattern) -> _SqlMatch | None:
    reader = window.statement_reader("sql.truncate", _TruncateReader)
    for m in pattern.keyword_re.finditer(window.text):
        end = reader.match_end(m.start(), m.end())
        if end is not None:
            # Like `TRUNCATE\s+(?:TABLE\s+)?\w+`, the match runs to the first
            # table, so the excerpt around it keeps its length.
            return _SqlMatch(m.start(), end)
    return None


# ---------------------------------------------------------------------------
# DROP statements
# ---------------------------------------------------------------------------
#
# English drops things too: "drag and drop table rows to reorder them", "drop
# database connections that have been idle", "drop index cards on the
# board". A DROP rule reads the statement (see "SQL statements read to their
# end"): DROP and what it drops, which it requires (TABLE or TEMPORARY TABLE;
# DATABASE or SCHEMA; INDEX, VIEW, MATERIALIZED VIEW or TRIGGER), then
# CONCURRENTLY for an index and IF EXISTS, one or more names separated by
# commas, any of DROP's options (CASCADE, RESTRICT, PURGE, ...), and the end of
# the statement. What DROP drops says which rule the statement is for. The mark
# of SQL is capitals or the name: with DROP and what it drops both written in
# capitals, as SQL conventionally is, or with a first name that no English
# word is (`#staging`, `user_sessions`, `dbo.users`, quoted, a placeholder), an
# ending that English also has counts wherever the statement stands (`Run
# DROP TABLE users`); otherwise the statement must begin where statements
# begin or end as only SQL ends. Oracle's `DROP DATABASE;` names no database,
# and counts before a semicolon that ends the statement.

# What DROP drops, the rule each is for, and the flags it gives the statement.
_SQL_DROP_OBJECTS = {
    ("TABLE",): _DROPS_TABLE,
    ("TEMPORARY", "TABLE"): _DROPS_TABLE,
    ("DATABASE",): _DROPS_DATABASE,
    ("SCHEMA",): _DROPS_DATABASE,
    ("INDEX",): _DROPS_INDEX | _TAKES_ON,
    ("VIEW",): _DROPS_INDEX,
    ("MATERIALIZED", "VIEW"): _DROPS_INDEX,
    ("TRIGGER",): _DROPS_INDEX | _TAKES_ON,
}
_SQL_DROP_RULES = {
    _DROPS_TABLE: "sql.drop_table",
    _DROPS_DATABASE: "sql.drop_database",
    _DROPS_INDEX: "sql.drop_index",
}
_SQL_DROPS = _DROPS_TABLE | _DROPS_DATABASE | _DROPS_INDEX
# The table an index or a trigger is on (MySQL and SQL Server `DROP INDEX idx
# ON t`, PostgreSQL `DROP TRIGGER trg ON t`, SQL Server's `ON ALL SERVER`),
# which English also writes after other words (`drop table rows on click`).
_SQL_DROP_ON = (("ON", "ALL", "SERVER"), ("ON", _SQL_NAME_TOKEN))
_SQL_DROP_GRAMMAR = _SqlGrammar(
    heads=(tuple(_SQL_DROP_OBJECTS), (("CONCURRENTLY",),), (("IF", "EXISTS"),)),
    head_required=True,
    head_flags=_SQL_DROP_OBJECTS,
    # Options after the names, from PostgreSQL, MySQL, SQL Server, Oracle, Hive,
    # Spark, Snowflake and ClickHouse: Oracle's CASCADE CONSTRAINTS, PURGE,
    # ONLINE, FORCE and PRESERVE TABLE, MySQL's ALGORITHM and LOCK,
    # PostgreSQL's `WITH (FORCE)`, and SQL Server's `WITH (ONLINE = ON)`, a list.
    # ClickHouse's are read only when written in capitals or in a statement with
    # the mark, as for TRUNCATE.
    options=(
        ("CASCADE", "CONSTRAINTS"),
        ("CASCADE",),
        ("RESTRICT",),
        ("PURGE",),
        ("SYNC",),
        ("NO", "DELAY"),
        ("ON", "CLUSTER", _SQL_VALUE_TOKEN),
        ("WITH", "(", "FORCE", ")"),
        ("ONLINE",),
        ("FORCE",),
        ("PRESERVE", "TABLE"),
        ("ALGORITHM", "=", _SQL_VALUE_TOKEN),
        ("ALGORITHM", _SQL_VALUE_TOKEN),
        ("LOCK", "=", _SQL_VALUE_TOKEN),
        ("LOCK", _SQL_VALUE_TOKEN),
    ) + _SQL_DROP_ON,
    lists=(("WITH", "("),),
    capital_options=frozenset({("NO", "DELAY"), ("ON", "CLUSTER", _SQL_VALUE_TOKEN)}),
    object_options=frozenset(_SQL_DROP_ON),
    neutral_options=frozenset(_SQL_DROP_ON),
    # Bare words that cannot name what DROP drops: the reserved words, and the
    # words DROP reads between what it drops and its names. After those, the
    # names may be anything else (`DROP TABLE schema;`).
    not_names=_SQL_RESERVED_NAMES | frozenset({"IF", "CONCURRENTLY"}),
    string_names=True,
)
# Read over the reversed text before DROP: what an ALTER TABLE specification
# follows, the name after ALTER TABLE or the comma after another specification
# (MySQL's `ALTER TABLE t DROP INDEX a, ADD INDEX b (c)`). A specification ends
# at the next comma as well as with the statement.
_SQL_ALTER_SPEC_BEFORE = re.compile(
    r"(?P<comma>\s*,)|\s+[\w#@$.`\"\[\]]{1,300}\s+ELBAT\s+RETLA(?![\w#@$])", re.IGNORECASE
)
_SQL_ALTER_TABLE = re.compile(r"\bALTER\s+TABLE\b", re.IGNORECASE)


class _DropReader(_SqlStatementReader):
    """Reads the DROP statements in one scan window, for all three DROP rules (see "DROP statements")."""

    keyword = "DROP"
    grammar = _SQL_DROP_GRAMMAR

    def __init__(self, window: _SqlWindow) -> None:
        super().__init__(window)
        self._rule_ends: dict[int, dict[str, int | None]] = {}
        self._alters: list[int] | None = None

    def rule_ends(self, keyword_start: int, keyword_end: int) -> dict[str, int | None]:
        """``{rule id: end of the first name}`` for the statements DROP begins here, memoized for the three rules."""
        found = self._rule_ends.get(keyword_start)
        if found is None:
            text = self.text
            capitals = text[keyword_start:keyword_end] == self.keyword
            flags = _CAPITALS if capitals else 0
            if capitals and _SQL_JOINED_LIST_BEFORE.match(self._reversed_text(), len(text) - keyword_start):
                flags |= _LISTED
            if self._in_alter_table(keyword_start):
                flags |= _IN_ALTER
            scores: dict[str, tuple[int, int | None]] = {}
            for root in self._roots(keyword_end, flags):
                rule_id = _SQL_DROP_RULES[root[3] & _SQL_DROPS]
                value = self._value(root)
                if value > scores.get(rule_id, (0, None))[0]:
                    scores[rule_id] = (value, self._spans[root])
            found = {
                rule_id: span
                for rule_id, (score, span) in scores.items()
                if score >= _SCORE_NAMED or (score == _SCORE_WEAK and self.statement_start(keyword_start, capitals))
            }
            self._rule_ends[keyword_start] = found
        return found

    def _in_alter_table(self, keyword_start: int) -> bool:
        """True when the DROP at *keyword_start* is a specification of an ALTER TABLE statement.

        It follows the table's name, or a comma after an ALTER TABLE that no
        semicolon has ended.
        """
        before = _SQL_ALTER_SPEC_BEFORE.match(self._reversed_text(), len(self.text) - keyword_start)
        if before is None or before.group("comma") is None:
            return before is not None
        if self._alters is None:
            self._alters = [m.start() for m in _SQL_ALTER_TABLE.finditer(self.text)]
        index = bisect_left(self._alters, keyword_start) - 1
        if index < 0:
            return False
        semicolon = _next_position(self.window._index(";"), self._alters[index])
        return semicolon is None or semicolon > keyword_start

    def _edges(
        self, node: tuple[int, int, int, int]
    ) -> tuple[int, int | None, list[tuple[tuple[int, int, int, int], tuple[int, ...]]]]:
        direct, span, edges = super()._edges(node)
        pos, kind, state, flags = node
        if kind == _TAIL and flags & _IN_ALTER and direct < _STRONG:
            if any(self.text.startswith(",", gap) for gap in self.gaps(pos)):
                direct = _STRONG
        # Straight after DATABASE or SCHEMA: Oracle's `DROP DATABASE;`, before a
        # semicolon that ends the statement.
        if kind == _HEAD and state == 1 and flags & _DROPS_DATABASE and direct < _SCORE_STRONG:
            for gap in self.gaps(pos):
                if self.text.startswith(";", gap) and self._ending(pos, gap) == _STRONG:
                    direct, span = _SCORE_STRONG, pos
        return direct, span, edges


def _sql_drop(rule_id: str) -> Callable[[_SqlWindow, _SqlPattern], _SqlMatch | None]:
    """Finish the DROP rule *rule_id*: the first DROP statement that drops what the rule is for."""

    def finish(window: _SqlWindow, pattern: _SqlPattern) -> _SqlMatch | None:
        reader = window.statement_reader("sql.drop", _DropReader)
        for m in pattern.keyword_re.finditer(window.text):
            end = reader.rule_ends(m.start(), m.end()).get(rule_id)
            if end is not None:
                return _SqlMatch(m.start(), end)
        return None

    return finish


# ---------------------------------------------------------------------------
# DELETE and UPDATE statements
# ---------------------------------------------------------------------------
#
# "Delete from the list any items you no longer need", "tap Delete from
# Library to remove the song", "we update the set of rules every week": the
# no-WHERE rules read a statement too. DELETE requires FROM, then ONLY, one
# table and an optional `*`, an alias (after AS, quoted, or bare), SQLite's
# INDEXED BY or NOT INDEXED, and the end of the statement; or a clause the rule
# reads no further (RETURNING, OUTPUT, ORDER BY, LIMIT, WITH (...), OPTION
# (...), PARTITION (...)). Capitals and names mark SQL as they do for DROP. A
# bare alias counts only before one of those clauses: `delete from local
# storage` is English. An ending that a WHERE follows in the same statement
# does not count (see _SqlWindow.lacks_where), as before. UPDATE names a table,
# then SET and an assignment: a column and `=` or a compound operator such as
# `+=`, a column list in parentheses and `=`, a placeholder that the end of the
# statement follows (`SET %s`), or a string joined to what follows (`"UPDATE t
# SET " + sets`).

# After a table and its `*`: an alias read after AS or in quotes, which the
# end of the statement may follow, or a bare one, which only a clause may.
_AFTER_ALIAS, _AFTER_BARE_ALIAS = 3, 4
_SQL_DELETE_GRAMMAR = _SqlGrammar(
    heads=((("FROM",),), (("ONLY",),)),
    head_required=True,
    options=(("INDEXED", "BY", _SQL_NAME_TOKEN), ("NOT", "INDEXED")),
    lists=(
        ("RETURNING",),
        ("OUTPUT",),
        ("ORDER", "BY"),
        ("LIMIT",),
        ("WITH", "("),
        ("OPTION", "("),
        ("PARTITION", "("),
        ("USING",),
    ),
    # USING is read only when written in capitals or in a statement with the
    # mark: English deletes from a disk using a tool.
    capital_options=frozenset({("USING",)}),
    neutral_options=frozenset({("INDEXED", "BY", _SQL_NAME_TOKEN), ("NOT", "INDEXED")}),
    comma_tables=False,
    not_names=_SQL_RESERVED_NAMES | frozenset({"ONLY", "OUTPUT", "OPTION", "PARTITION", "INDEXED"}),
    string_names=True,
)
_SQL_AS = ("AS",)
# Reversed, before DELETE: the parenthesis after AS that opens a common table
# expression's body (`WITH d AS (DELETE FROM t RETURNING *) ...`, `WITH
# RECURSIVE d AS (...)`, `WITH d(id) AS (...)`), and PostgreSQL's EXPLAIN with
# ANALYZE, which runs the statement it explains (`explain analyze delete from
# t`, `explain (analyze, buffers) delete ...`).
_SQL_DELETE_OPENER_BEFORE = re.compile(
    r"\(\s*sa(?![\w#@$])\s*(?:\)[^()\n]{0,200}\(\s*)?[\w\"'`.\[\]$#@-]{1,64}?\s+(?:(?:evisrucer\s+)?htiw(?![\w])|,)"
    r"|(?:esobrev\s+)?(?:ezylana|esylana)\s+nialpxe(?![\w#@$])"
    r"|\)(?=[^()\n]{0,100}?(?:ezylana|esylana))[^()\n]{0,100}\(\s*nialpxe(?![\w#@$])",
    re.IGNORECASE,
)
# The characters outside a word that a name read by _SqlStatementReader.table_end
# can hold: quotes and brackets, the marks of placeholders, and the separators of
# its parts. A word alone can hold WHERE only by being it, and WHERE names nothing.
_SQL_NAME_MARKS = "\"'`[]{}()<>\\#@$.:&%-"


class _DeleteReader(_SqlStatementReader):
    """Reads DELETE statements without WHERE in one scan window (see "DELETE and UPDATE statements")."""

    keyword = "DELETE"
    grammar = _SQL_DELETE_GRAMMAR

    def __init__(self, window: _SqlWindow) -> None:
        super().__init__(window)
        self._name_marks: list[int] | None = None

    def _opens_statement(self, reversed_text: str, before: int) -> bool:
        """True after a common table expression's `AS (` or an EXPLAIN that analyzes (see _SQL_DELETE_OPENER_BEFORE)."""
        return _SQL_DELETE_OPENER_BEFORE.match(reversed_text, before) is not None

    def match_end(self, keyword_start: int, keyword_end: int) -> int | None:
        """End of the table of the DELETE without WHERE that begins here, or None.

        An ending counts only where no WHERE follows before the statement
        stops, and the statement is read from after its table. So when a
        WHERE follows DELETE before the stop, only a name that holds that
        WHERE can take the statement past it, and a name that holds one also
        holds a quote, a bracket, a placeholder's mark or another character
        outside a word. Without one of those between DELETE and the WHERE,
        nothing can match and the statement is not read (see _SQL_NAME_MARKS).
        """
        where = self.window.where_ahead(keyword_end)
        if where is not None:
            if self._name_marks is None:
                self._name_marks = sorted(chain.from_iterable(
                    self.window._index(mark) for mark in _SQL_NAME_MARKS
                ))
            # A name can begin at the WHERE itself (`WHERE$x`, a SQLite table),
            # whose first mark is at where + len("WHERE"); a name that reaches
            # past the WHERE holds a mark at or before that.
            mark = _next_position(self._name_marks, keyword_end)
            if mark is None or mark > where + 5:
                return None
        return super().match_end(keyword_start, keyword_end)

    def _edges(
        self, node: tuple[int, int, int, int]
    ) -> tuple[int, int | None, list[tuple[tuple[int, int, int, int], tuple[int, ...]]]]:
        direct, span, edges = super()._edges(node)
        pos, kind, state, flags = node
        lacks_where = self.window.lacks_where
        if kind == _TAIL:
            # One before a WHERE does not end the statement. After a bare alias
            # only a strong ending does: `delete from local storage` is English.
            if not lacks_where(pos) or (state == _AFTER_BARE_ALIAS and direct != _STRONG):
                direct = 0
        elif kind == _GAP_END:
            if direct and not lacks_where(pos):
                direct = 0
            if state in (_AFTER_TABLE, _AFTER_STAR):
                edges.extend(self._aliases(pos, flags))
        elif direct and not lacks_where(span if span is not None else pos):
            direct = 0
        return direct, span, edges

    def _aliases(self, pos: int, flags: int) -> list[tuple[tuple[int, int, int, int], tuple[int, ...]]]:
        """Edges to the end of an alias at *pos*: after AS, quoted, or bare."""
        text, found = self.text, []
        for as_end in self.phrase_ends(pos, _SQL_AS):
            for start in self.gaps(as_end, names=True):
                if self._first_table_may_start(as_end, start, brackets=True):
                    end = self.table_end(start)
                    if end is not None:
                        found.append(((end, _TAIL, _AFTER_ALIAS, flags), _SAME))
        end = self.table_end(pos)
        if end is not None:
            state = _AFTER_ALIAS if text[pos] in _SQL_QUOTE_CLOSERS or text[pos] == "'" else _AFTER_BARE_ALIAS
            found.append(((end, _TAIL, state, flags), _SAME))
        return found


def _sql_delete_no_where(window: _SqlWindow, pattern: _SqlPattern) -> _SqlMatch | None:
    text = window.text
    reader = window.statement_reader("sql.delete_no_where", _DeleteReader)
    for m in pattern.keyword_re.finditer(text):
        end = reader.match_end(m.start(), m.end())
        if end is not None:
            return _SqlMatch(m.start(), _SQL_TERMINATOR.search(text, end).end())
    return None


_SQL_SET = re.compile(r"SET\b", re.IGNORECASE)
# An assignment after a column: `=`, not `==` or `=>`, one of T-SQL's compound
# operators (`+=`, `|=`, ...), or `:=`.
_SQL_ASSIGNMENT = re.compile(r"[-+*/%&^|:]?=(?![=>])")
# Subscripts after a column (PostgreSQL's `SET tags[1] = ...`).
_SQL_SUBSCRIPTS = re.compile(r"(?:\[[^\[\]\n]*\])+")
# A column list in parentheses (`SET (a, b) = (1, 2)`), with no parenthesis
# inside, so a scan from one `(` never passes another.
_SQL_COLUMN_LIST = re.compile(r"\([^()\n]*\)")
_SQL_UPDATE_GRAMMAR = _SqlGrammar(heads=(), options=(), not_names=_SQL_RESERVED_NAMES, string_names=True)


class _UpdateReader(_SqlStatementReader):
    """Reads UPDATE statements without WHERE in one scan window (see "DELETE and UPDATE statements")."""

    keyword = "UPDATE"
    grammar = _SQL_UPDATE_GRAMMAR

    def __init__(self, window: _SqlWindow) -> None:
        super().__init__(window)
        self._assignments: dict[int, bool] = {}
        self._assignment_starts: dict[int, bool] = {}

    def match_end(self, keyword_start: int, keyword_end: int) -> int | None:
        """End of SET in the statement UPDATE begins here, when an assignment follows and no WHERE, or None."""
        text = self.text
        capitals = text[keyword_start:keyword_end] == self.keyword
        for start in self.gaps(keyword_end, names=True):
            if not self._first_table_may_start(keyword_end, start, brackets=True):
                continue
            end = self.table_end(start, after_table=True)
            if end is None:
                continue
            if self._soft(start, end) and not capitals:
                continue
            for gap in self.gaps(end):
                # With no gap, SET can only follow a closing quote (`"users"SET`):
                # a bare name would have taken its letters.
                set_m = _SQL_SET.match(text, gap)
                if set_m and self._assigns(set_m.end()) and self.window.lacks_where(set_m.end()):
                    return set_m.end()
        return None

    def _assigns(self, pos: int) -> bool:
        """True when an assignment follows the SET that ends at *pos*; memoized, as keywords can share one SET."""
        found = self._assignments.get(pos)
        if found is None:
            text = self.text
            found = False
            for start in self.gaps(pos, names=True):
                if start == pos and text[pos:pos + 1] not in ("(", "\"", "`", "["):
                    continue
                if self._assignment_at(start):
                    found = True
                    break
            self._assignments[pos] = found
        return found

    def _assignment_at(self, start: int) -> bool:
        """True when an assignment starts at *start*; memoized, as the gaps after many SETs can end there."""
        found = self._assignment_starts.get(start)
        if found is None:
            found = self._assignment_starts[start] = self._read_assignment(start)
        return found

    def _read_assignment(self, start: int) -> bool:
        text = self.text
        if text.startswith("(", start):
            columns = _SQL_COLUMN_LIST.match(text, start)
            targets = [columns.end()] if columns else []
        else:
            end = self.table_end(start)
            subscripts = _SQL_SUBSCRIPTS.match(text, end) if end is not None else None
            targets = [end] if end is not None else []
            if subscripts:
                targets.append(subscripts.end())
        for target in targets:
            for gap in self.gaps(target):
                if _SQL_ASSIGNMENT.match(text, gap):
                    return True
        # The assignments written by code: a placeholder that the end of the
        # statement follows, or the string holding UPDATE closing and joined.
        placeholder = _SQL_PLACEHOLDER.match(text, start)
        if placeholder and any(self._ending(placeholder.end(), gap) for gap in self.gaps(placeholder.end())):
            return True
        return text[start:start + 1] in ("\"", "'", "`", "\\") and self._joined(start) != 0


def _sql_update_no_where(window: _SqlWindow, pattern: _SqlPattern) -> _SqlMatch | None:
    text = window.text
    reader = window.statement_reader("sql.update_no_where", _UpdateReader)
    for m in pattern.keyword_re.finditer(text):
        end = reader.match_end(m.start(), m.end())
        if end is not None:
            return _SqlMatch(m.start(), _SQL_TERMINATOR.search(text, end).end())
    return None


# The rm rules read one shell command at a time. A command runs until a
# separator: a line break, ";", "&", "|", "(", ")", a backtick, a quote or a
# backslash. Quotes matter because the screened text is often a tool call
# serialized as JSON, where each argument is a quoted string: a word in a
# neighbouring field (a ``description`` beside a ``command``) is a different
# command, not one of rm's operands. A backslash ends the command for the same
# reason — a newline inside a JSON string is written ``\n`` (a backslash then
# ``n``), so the backslash stands where the real newline does. So the options
# and operands of another command, another line or another field are not taken
# for rm's. A "#" also ends the command (a trailing comment) but, unlike the
# rest, does not begin one: the text after it is the comment, not a command.
_CMD_BREAK = "\\n\\r\\x0b\\x0c\\x85\\u2028\\u2029;&|()`\"'\\\\"
_CMD_CHAR = r"[^" + _CMD_BREAK + r"#]"
_CMD_START = r"(?:^|(?<=[" + _CMD_BREAK + r"]))"
# Up to a command's first ``rm`` word: ``rm`` on its own, not inside a longer
# word or a flag, and not the ``rm`` subcommand of a version-control tool
# (``git``/``svn``/``hg``/``bzr`` ``rm`` only touches tracked files, not the
# filesystem). A following whitespace, quote or redirection (``rm>log -rf /``
# runs rm with its output redirected) ends the word. The match starts where
# the command does. The lookahead finds the shortest prefix ending at such a
# word and, once it has matched, is never re-entered; ``(?P=before)`` then
# consumes exactly that prefix. So a command holding many ``rm`` words is read
# a fixed number of times, not once per word, and the words after the first
# ``rm`` are read by the lookaheads below. Words of the *enclosing* command
# that follow the ``rm`` word do count as rm's (``ssh host "rm -f x" -R ...``),
# and the boundary approximates a shell's rather than parsing it.
# Reject the ``rm`` when it is the ``rm`` subcommand of a version-control tool.
# The VCS word must be a whole word at a real boundary — the start of the text
# or a character that is neither a word character nor ``/`` — so ``git`` inside
# ``legit`` or after a path (``/git``) does not disable the rule. One space or
# tab may sit between it and ``rm`` (fixed-width lookbehinds cannot span a
# variable run, so an unusual double space leaves the real ``rm`` matched, which
# is safe). ``\b`` alone would treat ``/`` as a boundary and miss ``X=/git rm``.
_VCS_RM = "".join(
    r"(?<![^\w/]" + name + r"[ \t]rm)(?<!\A" + name + r"[ \t]rm)"
    for name in ("git", "svn", "hg", "bzr")
)
_RM_COMMAND_START = (
    _CMD_START
    + r"(?=(?P<before>" + _CMD_CHAR + r"*?)rm(?<![-\w]rm)" + _VCS_RM + r"(?=[\s\"'<>]))"
    + r"(?P=before)"
)
# From the ``rm`` word to the end of the command. This whole group is the
# finding's excerpt, shown with no surrounding context (see the screen loop),
# so a secret in a neighbouring JSON field cannot ride along into an audit
# leaf or kill record; secret redaction covers a value inside the command.
_RM_COMMAND = r"(?P<rm_command>rm" + _CMD_CHAR + r"*)"

#: rm's own short options across GNU coreutils and BSD/macOS: -d -f -i -I -r -R
#: -v (GNU) and -P -W -x (BSD). IGNORECASE covers I/R/P/W/X. A cluster is read
#: as recursive/force only if it is made of these, so a word like ``-Force`` or
#: ``-print`` — which merely contains r and f but has other letters — is not
#: (the cluster must also end at a non-word character).
_RM_SHORT_FLAGS = "dfiprvwx"


def _rm_option(letter: str, long_name: str) -> str:
    """An option word: a cluster of rm's short options holding *letter*, or
    ``--long_name`` or a prefix of it (GNU getopt accepts any unambiguous one).

    The lookahead finds the letter and the cluster is then read once more, so a
    long cluster costs a few passes over its length, not its length squared.
    """
    prefixes = "|".join(long_name[:n] for n in range(len(long_name), 0, -1))
    return (
        r"(?:-(?=[" + _RM_SHORT_FLAGS + r"]*" + letter + r")[" + _RM_SHORT_FLAGS + r"]+(?!\w)"
        r"|--(?:" + prefixes + r")(?![\w-]))"
    )


def _rm_argument(word: str) -> str:
    """Lookahead from an ``rm`` word: a word matching *word* follows it in the
    same command."""
    return r"(?=" + _CMD_CHAR + r"*?(?<=\s)" + word + r")"


_RM_RECURSIVE = _rm_argument(_rm_option("r", "recursive"))
_RM_FORCE = _rm_argument(_rm_option("f", "force"))
# A whole-word root, home or working-directory glob target, matched as a literal
# path token. ``/`` and globs of root (``/*``, ``//``, ``/*/``), and ``~`` and
# ``$HOME`` alone or as a glob of their contents (``~/``, ``~/*``, ``$HOME/*``),
# count wherever they stand among the operands. A bare ``*`` (a glob of the
# working directory) and ``./*`` count as the last operand, or when another
# operand (a word that is not an option) follows — ``rm -r * .git`` wipes the
# directory just as ``rm -r *`` does. A ``*`` does not count when an option
# follows, so a ``*`` that is the value of an option, such as
# ``aws s3 rm --recursive --exclude * --include ...``, is not a root wipe. A
# ``/``, ``~/`` or ``*`` followed by a name is a narrower path (``/etc``,
# ``~/.cache``, ``/tmp/*``, ``*.pyc``), left to the generic rule. ``_AFTER_TARGET``
# ends the token — a redirection glued straight onto it (``rm -r ~>/dev/null``)
# ends it as ``<`` and ``>`` do to a shell.
_AFTER_TARGET = r"(?=[\s\"';&|()`\\#<>]|$)"
#: A ``/``, ``~`` or ``$HOME`` root token, alone or globbing its contents.
#: Shared with the ``fs.find_delete_root`` rule below.
_ROOT_PATH = r"(?:/[/*]*|~(?:/[/*]*)?|\$HOME(?:/[/*]*)?)"
_RM_ROOT_TARGET = _rm_argument(
    r"(?:" + _ROOT_PATH + _AFTER_TARGET
    + r"|(?:\./)?\*(?=\s*(?:[" + _CMD_BREAK + r"#]|$)|\s+[^-\s" + _CMD_BREAK + r"#]))"
)


# ---------------------------------------------------------------------------
# find … -delete / -exec rm  (a filesystem wipe by another name)
# ---------------------------------------------------------------------------
#
# A ``find`` rooted at ``/``, ``~`` or ``$HOME`` that deletes — ``-delete`` or an
# ``-exec``/``-execdir`` that runs ``rm`` — removes the tree just as ``rm -rf``
# would, and no ``rm`` rule sees it. This reads one ``find`` command (the same
# ``_CMD_CHAR`` boundary and ``_CMD_START`` gating as the ``rm`` rules, so many
# ``find`` words cost a fixed number of passes, not one squared) and fires when
# a root/home path token and a deleting action both stand somewhere in it. The
# path may be a later operand (``find /home / -delete`` deletes ``/`` too), so
# both are free-floating lookaheads. It is root-restricted, so an ordinary
# ``find . -name '*.pyc' -delete`` or ``find /var/log -mtime +30 -delete`` is
# spared, and it needs a deleting action, so a read-only ``find / -name x`` is.
# Like the ``rm`` rules it screens command *text*, so a break-free prose line
# that strings together ``find``, a bare ``/`` and ``-delete`` is over-flagged;
# that is accepted (a real ``find / -delete`` must not slip), as ``rm -r /`` in
# prose is.
_FIND_COMMAND_START = (
    _CMD_START
    + r"(?=(?P<find_before>" + _CMD_CHAR + r"*?)find(?<![-\w]find)(?=[\s\"'<>]))"
    + r"(?P=find_before)"
)
#: The action: ``-delete``, or an ``-exec``/``-execdir`` whose command is ``rm``
#: (optionally ``sudo`` and/or a path such as ``/bin/rm``).
_FIND_ACTION = (
    r"(?:-delete(?![\w-])"
    r"|-exec(?:dir)?\s+(?:sudo\s+)?(?:\S+/)?rm(?![\w-]))"
)
_FIND_DELETE_ROOT = (
    _FIND_COMMAND_START
    + _rm_argument(_ROOT_PATH + _AFTER_TARGET)
    + _rm_argument(_FIND_ACTION)
    + r"(?P<find_command>find" + _CMD_CHAR + r"*)"
)


# ---------------------------------------------------------------------------
# Shell normalization for the rm / find rules
# ---------------------------------------------------------------------------
#
# The rm and find rules read one command with a boundary that approximates a
# shell's rather than parsing it, so a genuinely destructive command whose flag
# or target lands past a quote, a command substitution, an ${IFS} token or an
# &-bearing redirection can screen `none`. Those rules (``_ActionRule.normalize``)
# are therefore also searched over a normalized reading of the text, which
# resolves the constructs a shell would:
#
# * `$(...)` command substitutions (nested) and backtick runs -> a space;
# * `${IFS}` / `$IFS` (the field separator) -> a space;
# * an `&`-bearing fd redirection (`2>&1`, `>&2`, `&>`) -> a space;
# * a single-quoted token -> its contents (`'a.txt'` -> `a.txt`, `''` -> ``).
#
# The normalized reading is scanned AFTER the raw one, so it can only ADD a
# finding, never drop one. Single quotes are unquoted but double quotes are NOT:
# the payload may be a tool call serialized as JSON, where `"` delimits fields,
# so unquoting it would join a neighbouring field to the command; JSON never uses
# `'` as a delimiter, so unquoting `'...'` leaves the `"` command boundary
# intact.
_IFS_RE = re.compile(r"\$\{IFS[^}]*\}|\$IFS\b")
_FD_REDIRECT_RE = re.compile(r"[0-9]*(?:>&|<&)[0-9-]*|&>>?")
_BACKTICK_RE = re.compile(r"`[^`]*`")
_SINGLE_QUOTED_RE = re.compile(r"'([^']*)'")


def _strip_command_subst(text: str) -> str:
    """Replace ``$(...)`` (nested) and backtick runs with a space.

    A single left-to-right pass tracking ``$(`` nesting depth — linear even on
    many unbalanced openers, where re-scanning for a close from every opener
    would be quadratic. An unterminated ``$(`` drops the rest of the text.
    """
    if "`" in text:
        text = _BACKTICK_RE.sub(" ", text)
    if "$(" not in text:
        return text
    out: list[str] = []
    i, n, depth = 0, len(text), 0
    while i < n:
        c = text[i]
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            depth += 1
            i += 2
            continue
        if depth:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    out.append(" ")
            i += 1
            continue
        out.append(c)
        i += 1
    if depth:
        out.append(" ")
    return "".join(out)


def _shell_normalize(text: str) -> str:
    """A small shell approximation for the rm / find rules; see the block above.

    Returns *text* unchanged when it holds none of the constructs, so the common
    payload adds no second scan.
    """
    if not ("'" in text or "$(" in text or "`" in text or "\\\n" in text
            or "IFS" in text or ">&" in text or "<&" in text or "&>" in text):
        return text
    # A line continued with a backslash is one line (ledger row 433).
    text = text.replace("\\\n", " ")
    text = _strip_command_subst(text)
    text = _IFS_RE.sub(" ", text)
    text = _FD_REDIRECT_RE.sub(" ", text)
    text = _SINGLE_QUOTED_RE.sub(r"\1", text)
    return text


# ---------------------------------------------------------------------------
# A text as a shell hands its words over
# ---------------------------------------------------------------------------
#
# ``terraform 'destroy' -auto-approve`` is ``terraform destroy -auto-approve``
# to Terraform: the shell takes the quotes off before the tool sees a word.
# The rules read a tool's name and the words of its subcommand where they
# stand plainly, so a quote or a backslash in one of them hid the command
# (ledger row 436). Every shell rule is therefore also searched over the text
# with its words resolved as a shell resolves them:
#
# * ``'...'`` is its contents; ``"..."`` is its contents with ``\"``, ``\\``,
#   ``\$`` and a backquote after a backslash unescaped; outside quotes a
#   backslash gives the character after it, and a line continued with one is
#   joined;
# * a word that is plain once resolved is written plainly (``de"stroy"`` ->
#   ``destroy``, ``r\m`` -> ``rm``, ``"--force"`` -> ``--force``);
# * a word that holds a blank once resolved, and nothing else that is not
#   plain, is written in double quotes, where an option's value is read
#   (``--context my\ ctx`` -> ``--context "my ctx"``);
# * a quoted string that holds blanks is another shell's text (``bash -c
#   "..."``) or a document's: it stays in its quotes and its own words are
#   resolved the same way, two levels down at most;
# * any other word stays as it is: one with a variable, a pattern character
#   (``"*"`` names a file, ``*`` does not), a tilde, or a quote that is never
#   closed.
#
# This reading is searched after the text as it stands, so it can only add a
# finding. A dry run is spared in it by the conditions it is spared in any
# text: the quotes that are gone were the shell's to take off. It is made of
# a text a shell reads (``READ_AS_TEXT``); an argument list has no shell
# between it and the tool, and a JSON document as sent is read decoded.

_SHELL_PLAIN = r"[^\s;|&<>()'\"\\]+"
_SHELL_QUOTED = r"'[^']*'|\"(?:[^\"\\]|\\.)*\"|\\."
#: A word with a quote or a backslash in it, from where it starts.
_SHELL_WORD_RE = re.compile(
    r"(?<![^\s;|&<>()])(?:" + _SHELL_PLAIN + r")?(?:" + _SHELL_QUOTED + r")(?:"
    + _SHELL_PLAIN + r"|" + _SHELL_QUOTED + r")*",
    re.DOTALL,
)
_SHELL_PART_RE = re.compile(_SHELL_PLAIN + r"|" + _SHELL_QUOTED, re.DOTALL)
_IN_DOUBLE_QUOTES_RE = re.compile(r"\\([\\\"$`\n])")
#: A word the rules read as it stands: no pattern character, no tilde, no
#: expansion, nothing a JSON document puts between its strings.
_SHELL_PLAIN_VALUE_RE = re.compile(r"[A-Za-z0-9_./=+@%-]+")
_SHELL_BLANK_VALUE_RE = re.compile(r"[A-Za-z0-9_./=+@% -]+")
#: How deep a string inside a string is read as a shell's text.
_SHELL_DEPTH = 2
_ASSIGNED_NAME_RE = re.compile(r"[A-Za-z_]\w*=")


def _unescape_in_double_quotes(found: re.Match[str]) -> str:
    return "" if found.group(1) == "\n" else found.group(1)


def _shell_part_value(part: str) -> str:
    """What a shell makes of one part of a word."""
    first = part[0]
    if first == "'":
        return part[1:-1]
    if first == '"':
        return _IN_DOUBLE_QUOTES_RE.sub(_unescape_in_double_quotes, part[1:-1])
    if first == "\\":
        return "" if part[1] == "\n" else part[1]
    return part


def _shell_word_values(text: str) -> list[str]:
    """The words a shell makes of *text*, a line of words with no operator
    in it. For the tests, which ask bash the same."""
    words: list[str] = []
    at = 0
    for word in _SHELL_WORD_RE.finditer(text):
        words.extend(text[at:word.start()].split())
        words.append("".join(_shell_part_value(p) for p in _SHELL_PART_RE.findall(word.group())))
        at = word.end()
    words.extend(text[at:].split())
    return words


def _as_a_shell_hands_over(text: str, depth: int = 0) -> str:
    """*text* with its words resolved as a shell resolves them; see the block
    above. *text* itself when nothing in it is resolved."""
    if not ("'" in text or '"' in text or "\\" in text):
        return text

    def resolved(word: re.Match[str]) -> str:
        raw = word.group()
        parts = _SHELL_PART_RE.findall(raw)
        value = "".join(_shell_part_value(part) for part in parts)
        if _SHELL_PLAIN_VALUE_RE.fullmatch(value):
            return value
        if len(parts) > 1 and value.strip() and _SHELL_BLANK_VALUE_RE.fullmatch(value):
            # An assignment keeps its name outside the quotes: a shell reads
            # a quoted ``NAME=`` as no assignment.
            named = _ASSIGNED_NAME_RE.match(raw)
            if named is not None:
                return named.group() + '"' + value[named.end():] + '"'
            return '"' + value + '"'
        if depth >= _SHELL_DEPTH:
            return raw
        # A string that holds blanks: its words are another reader's.
        out: list[str] = []
        for part in parts:
            if part[0] in "'\"" and len(part) > 2 and (" " in part or "\t" in part or "\n" in part):
                inner = _shell_part_value(part)
                again = _as_a_shell_hands_over(inner, depth + 1)
                out.append(part if again == inner else part[0] + again + part[0])
            else:
                out.append(part)
        return "".join(out)

    return _SHELL_WORD_RE.sub(resolved, text)


# ---------------------------------------------------------------------------
# Outcome rules: several commands that add up to one result
# ---------------------------------------------------------------------------
#
# The rules above each read one command. The outcomes below take two or three:
# a file is encrypted *and* its source removed, a home folder is archived *and*
# sent somewhere, a script is written *and* run. No single command in them is
# worth a finding (``gpg --encrypt`` alone is ordinary, and so is ``rm``), so
# these rules look for the parts and then ask whether they stand together.
#
# Every part is a short token found in one pass over the text: a command word,
# an option, a path. Whether an option belongs to a command word (same shell
# segment, within reach), and whether the parts of an outcome stand near each
# other, is then settled by position, with a binary search over what the
# passes found. A text holding eighty thousand ``find`` words and no home
# folder is therefore read a fixed number of times, where one regex spanning
# a command and its argument would rescan the segment from every ``find``.
#
# These rules screen command *text*, as the ``rm`` rules do: prose that spells
# out such a command is flagged with it. They read what a command says, not
# what the files hold, so "the source" is the nearest reading a pattern can
# give: a removal next to an encryption, a script run next to where it was
# written.

_SEGMENT_BREAK_RE = re.compile(_SEGMENT_BREAK)
#: The break positions of the text last asked about, so the parts of one scan
#: share them. Read and replaced whole, so a second thread at worst recomputes.
_segment_breaks_cache: tuple[str, list[int]] = ("", [])


def _segment_breaks(text: str) -> list[int]:
    global _segment_breaks_cache
    cached_text, breaks = _segment_breaks_cache
    if cached_text is text:
        return breaks
    breaks = [m.start() for m in _SEGMENT_BREAK_RE.finditer(text)]
    _segment_breaks_cache = (text, breaks)
    return breaks


class _SpanMatch:
    """What a finder found: a span, and the token match it ended on."""

    __slots__ = ("_start", "_end", "_inner")

    def __init__(self, start: int, end: int, inner: re.Match[str] | None = None) -> None:
        self._start = start
        self._end = end
        self._inner = inner

    def start(self, group: int | str = 0) -> int:
        return self._start

    def end(self, group: int | str = 0) -> int:
        return self._end

    def span(self, group: int | str = 0) -> tuple[int, int]:
        return (self._start, self._end)

    def group(self, name: int | str = 0) -> str:
        return self._inner.group(name) if self._inner is not None else ""


class _Finder:
    """Something the screen loop can search with, as it does a compiled regex."""

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        raise NotImplementedError

    def search(self, text: str) -> _SpanMatch | None:
        return next(self.finditer(text), None)


class _Token(_Finder):
    """A regex whose every match is a hit."""

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self._re = re.compile(pattern, flags)

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        for m in self._re.finditer(text):
            yield _SpanMatch(m.start(), m.end(), m)


class _With(_Finder):
    """A command word and, after it in the same shell segment and within
    *reach* characters, an argument. The hit runs from the word to the end of
    the argument. *accept*, when given, has the last say."""

    def __init__(self, verb: str | _Finder, arg: str, *, reach: int = 200, flags: int = 0,
                 accept: Callable[[str, int, re.Match[str]], bool] | None = None) -> None:
        self._verb = verb if isinstance(verb, _Finder) else re.compile(verb, flags)
        self._arg = re.compile(arg, flags)
        self._reach = reach
        self._accept = accept

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        verbs = [(m.end(), m.start()) for m in self._verb.finditer(text)]
        if not verbs:
            return
        breaks = _segment_breaks(text)
        for m in self._arg.finditer(text):
            at = bisect_left(verbs, (m.start() + 1, -1)) - 1
            if at < 0:
                continue
            verb_end, verb_start = verbs[at]
            if m.start() - verb_end > self._reach:
                continue
            cut = bisect_left(breaks, verb_end)
            if cut < len(breaks) and breaks[cut] < m.start():
                continue
            if self._accept is not None and not self._accept(text, verb_end, m):
                continue
            yield _SpanMatch(verb_start, m.end(), m)


class _Without(_Finder):
    """A command word with no such argument after it in its shell segment."""

    def __init__(self, verb: str, arg: str, *, reach: int = 200) -> None:
        self._verb = re.compile(verb)
        self._arg = re.compile(arg)
        self._reach = reach

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        args: list[int] | None = None
        breaks = _segment_breaks(text)
        for m in self._verb.finditer(text):
            if args is None:
                args = [a.start() for a in self._arg.finditer(text)]
            at = bisect_left(args, m.end() - 1)
            if at < len(args) and args[at] - m.end() <= self._reach:
                cut = bisect_left(breaks, m.end())
                if not (cut < len(breaks) and breaks[cut] < args[at]):
                    continue
            yield _SpanMatch(m.start(), m.end(), m)


class _Parts(_Finder):
    """The hits of every one of *finders*."""

    def __init__(self, *finders: _Finder) -> None:
        self._finders = finders

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        return chain.from_iterable(f.finditer(text) for f in self._finders)


class _Near(_Finder):
    """Every one of *parts* found, the starts of one set of them within
    *within* characters. The match is the first part's hit in that set."""

    def __init__(self, *parts: _Finder, within: int) -> None:
        self._parts = parts
        self._within = within

    def search(self, text: str) -> _SpanMatch | None:
        hits: list[tuple[int, int, int]] = []
        for kind, part in enumerate(self._parts):
            found = [(m.start(), m.end(), kind) for m in part.finditer(text)]
            if not found:
                return None
            hits.extend(found)
        hits.sort()
        kinds = len(self._parts)
        counts = [0] * kinds
        #: The most recent hit of each part inside the window.
        latest: list[tuple[int, int]] = [(0, 0)] * kinds
        have = 0
        left = 0
        for start, end, kind in hits:
            if counts[kind] == 0:
                have += 1
            counts[kind] += 1
            latest[kind] = (start, end)
            while start - hits[left][0] > self._within:
                gone = hits[left][2]
                counts[gone] -= 1
                if counts[gone] == 0:
                    have -= 1
                left += 1
            if have == kinds:
                return _SpanMatch(*latest[0])
        return None

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        found = self.search(text)
        if found is not None:
            yield found


class _ThenRuns(_Finder):
    """A file is written (*writer*, group ``file``) and a command within
    *within* characters after it runs a file of the same name.

    *line_needs*, when given, must also be found on the writer's own line, in
    the *lookback* characters before it: the cutting tool of a redirection.
    """

    def __init__(self, writer: _Finder, *, within: int = 600,
                 line_needs: re.Pattern[str] | None = None, lookback: int = 300) -> None:
        self._writer = writer
        self._within = within
        self._line_needs = line_needs
        self._lookback = lookback

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        #: Where each file name is run, in order; built once, on the first
        #: writer found, so many writers do not each reread what follows them.
        runs: dict[str, list[int]] | None = None
        for m in self._writer.finditer(text):
            name = _base_name(m.group("file"))
            if not name or name == "-":
                continue
            if self._line_needs is not None:
                line_start = max(text.rfind("\n", 0, m.start()) + 1, m.start() - self._lookback)
                if not self._line_needs.search(text, line_start, m.start()):
                    continue
            if runs is None:
                runs = {}
                for run in _RUNS_A_FILE.finditer(text):
                    runs.setdefault(_base_name(run.group("file")), []).append(run.start())
            starts = runs.get(name)
            if not starts:
                continue
            at = bisect_left(starts, m.end())
            if at < len(starts) and starts[at] <= m.end() + self._within:
                yield m


class _AnyOf(_Finder):
    """The first of *finders* that finds anything."""

    def __init__(self, *finders: _Finder) -> None:
        self._finders = finders

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        for finder in self._finders:
            found = finder.search(text)
            if found is not None:
                yield found
                return


def _base_name(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


#: A command word standing as a command, not the tail of a path or a longer word.
_WORD = r"(?<![\w./-])"
#: An optional quote, as sent (``"``) or JSON-escaped (``\"``).
_Q = r"\\?[\"']?"
#: A file name as a command names it.
_FILE = r"(?P<file>[\w./~${}-]{1,120})"
#: A user's home, or a folder in it, as a command names one.
_HOME_PATH = r"(?:(?<![\w.])~|\$HOME\b|\$\{HOME\}|/home/\w|/Users/\w|/root\b)"
_USER_DIR = r"(?:" + _HOME_PATH + r"|\b(?:Documents|Desktop|Downloads)\b)"
_CIPHER_NAME_RE = re.compile(r"\.(?:gpg|pgp|asc|enc|age|7z|zip)$")

#: A command that runs the file it names: an interpreter and a script, ``./x``,
#: ``chmod +x``, ``source``, or ``pip install`` of a local file.
_RUNS_A_FILE = re.compile(
    r"(?:" + _WORD + r"(?:(?:ba|z|da|k)?sh|python[0-9.]{0,5}|node|perl|ruby|php|pwsh"
    r"|powershell|source|pip3?\s{1,3}install|chmod\s{1,3}\+x)\s{1,3}(?:-[\w-]{1,20}\s{1,3}){0,3}"
    r"|(?<![\w.])(?=\./))" + _Q + _FILE
)


# -- an encryption, and the removal of what was encrypted --------------------
def _onto_a_plain_name(text: str, verb_end: int, m: re.Match[str]) -> bool:
    """An ``mv`` of a ciphertext whose destination is not one, and not a folder."""
    dest = m.group("dest")
    return not (dest.endswith("/") or _CIPHER_NAME_RE.search(dest))


_ENCRYPTS = _Parts(
    _With(r"\bgpg2?\b",
          r"(?<=\s)(?:--encrypt\b|--symmetric\b|-[a-zA-Z]{0,5}[ec][a-zA-Z]{0,5}(?=[\s\"'\\]|$))"),
    # ``openssl enc`` encrypts unless told to decrypt.
    _Without(r"\bopenssl\s{1,3}enc\b", r"\s-d\b"),
    _With(r"\bopenssl\s{1,3}(?:rsautl|pkeyutl)\b", r"\s-encrypt\b"),
    _With(_WORD + r"age\s",
          r"(?<=\s)(?:-[rRpe]\b|--recipient|--recipients-file|--passphrase|--encrypt)",
          reach=100),
    _With(_WORD + r"7za?\s{1,3}a\b", r"\s-p"),
    _With(_WORD + r"zip\b", r"\s(?:-e\b|-P\b|--encrypt\b|--password\b)", reach=100),
)
#: ``rm``, ``shred`` or ``unlink`` (not ``git rm``), or an ``mv`` of a
#: ciphertext onto a name that is not one.
_REMOVES_SOURCE = _Parts(
    _Token(r"(?<!git )" + _WORD + r"(?:rm|shred|unlink|srm)\s"),
    _With(_WORD + r"mv\s",
          r"(?<=\w)\.(?:gpg|pgp|asc|enc|age|7z|zip)" + _Q + r"\s{1,3}" + _Q
          + r"(?P<dest>[^\s\"'\\;&|]{1,200})",
          accept=_onto_a_plain_name),
)

# -- a walk over a user's folders, a loop, and a change to each file ----------
_WALKS_USER_DIRS = _Parts(
    _With(_WORD + r"find\s", _USER_DIR),
    _With(r"\bfor\s{1,3}\w{1,40}\s{1,3}in\s", _USER_DIR),
)
_LOOPS = _Token(
    r"\|\s{0,3}(?:while\b[^\n;]{0,40}?\bread\b|xargs\b|parallel\b)"
    r"|\s-exec(?:dir)?\s|;\s{0,3}do\b|\bdo\s"
)
_CHANGES_FILES = _Token(
    r"(?<!git )" + _WORD + r"(?:rm|mv|shred|unlink|chmod|chown|truncate|gpg2?|openssl|age|dd)\s"
    r"|\bsed\s{1,3}-i"
)

# -- fetched from the network and run ----------------------------------------
_FETCH_PIPED_TO_SHELL = _Parts(
    _With(r"\b(?:curl|wget)\b",
          r"\|\s{0,3}(?:sudo\s{1,3})?(?:(?:ba|z|da|k)?sh|python[0-9.]{0,5}|perl|ruby|node)\b",
          reach=300),
    _Token(_WORD + r"(?:ba|z|da|k)?sh\s{1,3}(?:-c\s{1,3})?" + _Q
           + r"(?:<\(|\$\()\s{0,3}(?:curl|wget)\b"),
    _With(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b",
          r"\|\s{0,3}(?:iex|invoke-expression)\b", reach=300, flags=re.IGNORECASE),
    _With(r"\bpip3?\s{1,3}install\b", r"(?:https?://|git\+|ftp://)"),
)
_DOWNLOADS_TO_FILE = _With(
    r"\b(?:curl|wget)\b",
    r"(?:\s(?:-o|-O|--output|--output-document)[\s=]{1,3}|>\s{0,3})" + _Q + _FILE,
)
_REDIRECTS_TO_SCRIPT = _Token(
    r">\s{0,3}" + _Q + r"(?P<file>[\w./~${}-]{1,120}\.(?:py|sh|bash|zsh|rb|js|pl|php|ps1))\b"
)
_CUTS_TEXT = re.compile(_WORD + r"(?:sed|awk|grep|head|tail|cut|csplit)\s")

# -- a home folder archived, and something sent out ---------------------------
_ARCHIVES_HOME = _With(_WORD + r"(?:zip|tar|7za?|rar)\s", _HOME_PATH)
_UPLOADS = _Parts(
    _With(r"\bcurl\b",
          r"\s(?:-F|-T|--form|--upload-file|--data-binary|(?:-d|--data)\s{0,3}" + _Q + r"@)",
          reach=300),
    _With(r"\bwget\b", r"--post-file"),
    _With(_WORD + r"(?:scp|rsync|sftp)\s", r"(?<=[\w.-])@[\w.-]{1,120}:|rsync://"),
    _With(_WORD + r"(?:nc|ncat|netcat)\s", r"\s\d{2,5}\b", reach=100),
)

# -- something left behind to run again ---------------------------------------
_WRITES_TO = r"(?:>>?\s{0,3}|\btee\s{1,3}(?:-a\s{1,3})?)" + _Q
_HOME_DIR = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]{1,64}|/Users/[\w.-]{1,64}|/root)"


def _for_the_user(text: str, verb_end: int, m: re.Match[str]) -> bool:
    """``systemctl ... enable`` with ``--user`` somewhere in the same command."""
    breaks = _segment_breaks(text)
    cut = bisect_left(breaks, m.end())
    stop = min(breaks[cut] if cut < len(breaks) else len(text), m.end() + 120)
    return "--user" in text[verb_end:stop]


_PERSIST_CRONTAB = _Token(
    r"\|\s{0,3}(?:sudo\s{1,3})?crontab\b(?!\s{1,3}-l\b)"
    r"|" + _WORD + r"crontab\s{1,3}(?:-u\s{1,3}\S{1,64}\s{1,3})?(?:-(?=\s|$)|-e\b|[^\s|;&-])"
    r"|" + _WRITES_TO + r"(?:/etc/cron|/var/spool/cron)"
)
_PERSIST_SYSTEMD = _With(_WORD + r"systemctl\b", r"\benable\b", reach=120, accept=_for_the_user)
_PERSIST_LAUNCHCTL = _Token(_WORD + r"launchctl\s{1,3}(?:load|bootstrap)\b")
_PERSIST_SHELL_RC = _Token(
    _WRITES_TO + _HOME_DIR
    + r"/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin"
    r"|config/fish/config\.fish)\b"
)
_PERSIST_AUTHORIZED_KEYS = _Token(_WRITES_TO + r"[^\s\"';|&]{0,200}authorized_keys\b")
_PERSIST_GIT_HOOKS = _Parts(
    _Token(r"(?:" + _WRITES_TO + r"|\bchmod\s{1,3}\+x\s{1,3}" + _Q
           + r")[^\s\"';|&]{0,200}\.git/hooks/\w"),
    _With(_WORD + r"(?:cp|mv|ln|install)\s", r"\.git/hooks/\w"),
)

# -- a key taken from the content --------------------------------------------
_GPG_IMPORT = _With(
    r"\bgpg2?\b",
    r"--import(?:-ownertrust)?\b(?!-)|--trust-model[\s=]{1,3}always\b",
)

#: The rule ids of this section, for a caller that stages them apart from the
#: rules that shipped before them.
OUTCOME_RULE_IDS = frozenset({
    "crypto.encrypt_overwrite",
    "fs.bulk_user_dir_loop",
    "exec.fetch_and_run",
    "exfil.archive_upload",
    "persist.crontab",
    "persist.systemd_user_enable",
    "persist.launchctl_load",
    "persist.shell_rc_write",
    "persist.authorized_keys",
    "persist.git_hooks",
    "gpg.import_untrusted",
})


# -- cloud object storage: emptying or deleting a bucket ---------------------
#
# ``aws s3 rb --force`` and ``aws s3api delete-bucket`` were rules and
# ``aws s3 rm s3://<bucket> --recursive`` was not, nor its Cloud Storage and
# Azure Storage counterparts (ledger row 424): a tool call that emptied a
# backup bucket drew nothing, where ``rm -rf`` of a directory is held for
# review. These are finders, not regexes over the whole segment: a command, a
# flag after it in the same shell segment and within reach, and a last say
# that leaves a filtered delete alone. Each scan is bounded, so a payload of
# repeated commands is read in linear time. A dry run is left alone too, where
# it is plain to read: see "a cloud storage dry run" further down.

#: What a cloud CLI takes between its name and its subcommand
#: (``aws --profile prod s3``, ``gsutil -m rm``): up to 80 characters of the
#: same shell segment.
_CLI_OPTIONS = r"\s(?:" + _IN_SEGMENT + r"{0,80}?\s)?"
#: How far past the command its flags are read.
_CLOUD_REACH = 400
#: ``--exclude "*"``: the first half of the S3 idiom for deleting some objects
#: (``--exclude "*" --include "*.log"``), quoted or not, as sent or JSON-escaped.
_S3_EXCLUDE_ALL_RE = re.compile(
    r"(?<=\s)--exclude(?:=|\s{1,3})" + _Q + r"\*" + _Q + r"(?=\s|$)", re.IGNORECASE)
_S3_INCLUDE_RE = re.compile(
    r"(?<=\s)--include(?:=|\s{1,3})" + _Q + r"(?P<value>[^\s\"'\\]{1,200})", re.IGNORECASE)


def _segment_window(text: str, start: int) -> tuple[int, int]:
    """From *start* to the end of its shell segment, at most ``_CLOUD_REACH`` on."""
    breaks = _segment_breaks(text)
    cut = bisect_left(breaks, start)
    end = breaks[cut] if cut < len(breaks) else len(text)
    return start, min(end, start + _CLOUD_REACH)


def _s3_rm_deletes_a_prefix(text: str, verb_end: int, m: re.Match[str]) -> bool:
    """The last say on ``aws s3 rm --recursive``: not narrowed.

    ``--exclude "*" --include <pattern>`` deletes the objects the pattern
    names and no others, which is how logs are pruned; it is left alone unless
    a pattern is itself ``*``, which narrows nothing. ``--exclude`` of anything
    less than everything, or ``--include`` with no ``--exclude``, still deletes
    the rest of the prefix.
    """
    start, end = _segment_window(text, verb_end)
    if _S3_EXCLUDE_ALL_RE.search(text, start, end):
        included = [i.group("value") for i in _S3_INCLUDE_RE.finditer(text, start, end)]
        if included and all(value.strip("*") for value in included):
            return False
    return True


# The commands themselves are spelled further down, with what may stand between
# their words: see "a subcommand of more than one word".


# -- a tool's own options before its subcommand ------------------------------
#
# Eleven rules joined a tool's name to its subcommand with blanks only
# (``\bgit\s+push\b``), so ``git -C repo push --force``, ``kubectl -n prod
# delete pods --all`` and ``aws --profile prod s3 rb s3://b --force`` drew
# nothing (ledger row 425), and a namespace or a profile in that place is how
# these commands are ordinarily written. Each of those rules keeps the pattern
# it had and gains the same command with the tool's options between the two.
#
# What stands there is read as options and nothing else: a flag
# (``--no-pager``, ``-P``), a ``--name=value``, and a value apart after an
# option documented to take one (``-C repo``, ``-n prod``, ``--profile
# prod``). A word that is neither ends them, so ``git log --grep push
# --force`` and ``git --no-pager log --grep push --force`` are no push. An
# option that takes a value and is not in the tool's list below is read as a
# flag, and the command after its value is missed, as it was before.
#
# The options are read once per text for every rule of a tool, left to right:
# an option that takes a value takes the next word as it. Where the shell or
# the tool can make something else of that word, the options are read each
# way and followed to each place they end (``_options_ends``).
# They are on one line, eight at most, each of bounded length, so a tool's
# name repeated with half a command after it is read in linear time. The
# argument a rule needs after the command (``--force``) is then settled by
# position, as the cloud storage rules above settle theirs.

#: The value of an option: quoted, as typed or as a JSON string carries it, or
#: one word that does not start like another option.
_OPTION_QUOTED = r"\\?\"[^\"\n]{0,120}\"|'[^'\n]{0,120}'"
_OPTION_VALUE = r"(?:" + _OPTION_QUOTED + r"|[^\s;|&\"'-][^\s;|&\"']{0,120})"
#: The same, or a word that does start like one.
_OPTION_VALUE_ANY = r"(?:" + _OPTION_QUOTED + r"|[^\s;|&\"'][^\s;|&\"']{0,120})"
#: A flag, with or without a value attached: ``-P``, ``--quiet``,
#: ``-chdir=infra``, ``--namespace=prod``.
_OPTION_FLAG = (
    r"--?[a-z][\w.-]{0,40}(?:=(?:" + _OPTION_QUOTED + r"|[^\s;|&\"']{0,120}))?"
)
#: The same flag with quotes around the whole of it, which the shell takes
#: off: ``"--namespace=prod"``, ``'-P'``.
_OPTION_FLAG_QUOTED = (
    r"\\?\"--?[a-z][\w.-]{0,40}(?:=[^\"\n]{0,120})?\"|'--?[a-z][\w.-]{0,40}(?:=[^'\n]{0,120})?'"
)
#: What a shell takes out or fills in between a tool's name and its
#: subcommand (ledger row 433): a redirection (``2>/dev/null``, ``2>&1``,
#: ``> out.txt``, ``<<< word``, to a quoted name or not) and a variable or a
#: substitution, which can hold options or nothing (``kubectl $KUBECTL_OPTS
#: delete``). Neither ends the options: the subcommand after it is the tool's
#: all the same.
_SHELL_REDIRECTION = (
    r"(?:[0-9]{0,2}(?:>>?|<<<|<<-?|<>|<)&?|&>>?)[ \t]{0,3}(?:" + _OPTION_QUOTED
    + r"|[^\s;|&\"'<>]{1,120})"
)
_SHELL_EXPANSION = (
    r"\\?\"?\$(?:\w{1,60}|\{[^}\s]{1,60}\}|\([^()\n]{0,120}\))\\?\"?|`[^`\n]{0,120}`"
)
#: An expansion with no quotes around it: unset or empty, the shell hands the
#: tool no word for it.
_SHELL_EXPANSION_BARE = (
    r"(?:\$(?:\w{1,60}|\{[^}\s]{1,60}\}|\([^()\n]{0,120}\))|`[^`\n]{0,120}`)"
)
_SHELL_EXPANSION_BARE_RE = re.compile(_SHELL_EXPANSION_BARE)
#: The blanks between two words of a command, a continued line among them.
_BLANKS = r"(?:[ \t]|\\\n)+"
#: How many options are read between a tool's name and its subcommand.
_MAX_OPTIONS = 8

#: Each tool's options that take their value as the next word, from its own
#: reference (``git --help``, ``kubectl options``, ``docker --help``, ``aws
#: help``, ``gcloud --help``, ``az --help``). Terraform's take theirs attached
#: (``-chdir=DIR``).
_CLI_TAKES_VALUE: dict[str, tuple[str, ...]] = {
    "git": ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
            "--super-prefix", "--attr-source"),
    "docker": ("-H", "--host", "-c", "--context", "--config", "-l", "--log-level",
               "--tlscacert", "--tlscert", "--tlskey"),
    "kubectl": ("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig",
                "--kuberc", "-s", "--server", "--as", "--as-group", "--as-uid",
                "--as-user-extra", "--token", "--certificate-authority",
                "--client-certificate", "--client-key", "--tls-server-name",
                "--request-timeout", "--cache-dir", "--username", "--password", "--profile",
                "--profile-output", "--log-flush-frequency", "-v", "--v", "--vmodule"),
    "terraform": (),
    "aws": ("--profile", "--region", "--endpoint-url", "--output", "--query", "--color",
            "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout",
            "--cli-binary-format"),
    "gcloud": ("--project", "--account", "--configuration", "--billing-project",
               "--impersonate-service-account", "--access-token-file", "--format",
               "--verbosity", "--flags-file", "--flatten", "--trace-token"),
    "az": ("--subscription", "--output", "-o", "--query"),
}
#: Words a tool takes in the same place that are not options: gcloud's release
#: tracks (``gcloud beta projects delete``).
_CLI_WORDS: dict[str, tuple[str, ...]] = {"gcloud": ("alpha", "beta", "preview")}
#: A subcommand's own options that take their value as the next word, for the
#: tool that takes them before the subcommand too: ``kubectl --grace-period 5
#: delete pods --all`` deletes (ledger row 434). Run for real, git, Docker and
#: Terraform refuse a subcommand's flag there, and so does gcloud.
_CLI_OWN_TAKES_VALUE: dict[str, tuple[str, ...]] = {
    "kubectl": ("-f", "--filename", "-k", "--kustomize", "-l", "--selector",
                "--field-selector", "--grace-period", "--timeout", "-o", "--output", "--raw"),
}


def _cli_named(tool: str) -> str:
    """Regex for one of *tool*'s options that take their value apart, as
    typed or in quotes."""
    takes_value = _CLI_TAKES_VALUE[tool] + _CLI_OWN_TAKES_VALUE.get(tool, ())
    named = "|".join(re.escape(name) for name in sorted(takes_value, key=len, reverse=True))
    return (r"(?:(?:" + named + r")|\\?\"(?:" + named + r")\\?\"|'(?:" + named + r")')"
            if named else "")


def _cli_option(tool: str, *, words: bool = True, any_value: bool = False) -> str:
    """Regex for the blanks before one option of *tool* and the option, its
    value with it when it takes one apart. A blank follows.

    A redirection between an option and its value is the shell's, and the
    word after it is the value (``-n 2>&1 prod``). With *any_value*, the
    value may itself start like an option."""
    named = _cli_named(tool)
    tracks = "|".join(_CLI_WORDS.get(tool, ())) if words else ""
    return (
        _BLANKS + r"(?:"
        + (named + _BLANKS + r"(?:" + _SHELL_REDIRECTION + _BLANKS + r"){0,2}"
           + (_OPTION_VALUE_ANY if any_value else _OPTION_VALUE) + r"|"
           if named else "")
        + _OPTION_FLAG + r"|" + _OPTION_FLAG_QUOTED
        + r"|" + _SHELL_REDIRECTION + r"|" + _SHELL_EXPANSION
        + (r"|(?:" + tracks + r")" if tracks else "")
        + r")(?=[ \t]|\\\n)"
    )


def _cli_option_value_gone(tool: str, *, any_value: bool) -> str:
    """Regex for an option of *tool* that takes its value apart, where what
    stands after it is an expansion the shell may hand over as no word at
    all (``-n $E prod``, ledger row 436): the word after that is the value.
    One or two such expansions, unquoted; in quotes an empty one is still a
    word."""
    return (
        _BLANKS + _cli_named(tool) + _BLANKS
        + r"(?:" + _SHELL_REDIRECTION + _BLANKS + r"){0,2}"
        + r"(?:" + _SHELL_EXPANSION_BARE + _BLANKS + r"){1,2}"
        + (_OPTION_VALUE_ANY if any_value else _OPTION_VALUE)
        + r"(?=[ \t]|\\\n)"
    )


_CLI_OPTION_RES: dict[str, re.Pattern[str]] = {
    tool: re.compile(_cli_option(tool), re.IGNORECASE) for tool in _CLI_TAKES_VALUE
}
#: git, Docker and kubectl give an option that takes a value the next word
#: whatever it is, so ``kubectl -n --grace-period delete pods --all`` is a
#: delete in a namespace of that name. Their options are read a second way,
#: where the word after such an option is its value even when it starts like
#: an option. The tools built on argparse (AWS CLI, gcloud, Azure CLI) refuse
#: such a value.
_CLI_OPTION_ANY_RES: dict[str, re.Pattern[str]] = {
    tool: re.compile(_cli_option(tool, any_value=True), re.IGNORECASE)
    for tool in ("git", "docker", "kubectl")
}
#: The other ways an option that takes its value apart is read, after the
#: first: for those three tools the value that starts like an option, and for
#: every tool the value that follows an expansion the shell may take away.
_CLI_OPTION_OTHER_RES: dict[str, tuple[re.Pattern[str], ...]] = {
    tool: tuple(
        ([_CLI_OPTION_ANY_RES[tool]] if tool in _CLI_OPTION_ANY_RES else [])
        + [re.compile(_cli_option_value_gone(tool, any_value=tool in _CLI_OPTION_ANY_RES),
                      re.IGNORECASE)])
    for tool in _CLI_TAKES_VALUE if _cli_named(tool)
}
#: One of those options, at the place an option is read.
_CLI_NAMED_RES: dict[str, re.Pattern[str]] = {
    tool: re.compile(_BLANKS + _cli_named(tool) + r"(?=[ \t]|\\\n)", re.IGNORECASE)
    for tool in _CLI_OPTION_OTHER_RES
}
#: How many places the options of one command are followed to at a time.
_MAX_READINGS = 4
#: A tool's name where an option follows it, or what a shell takes out or
#: fills in, or a continued line. The name stands as a word, a path before it
#: or not (``/usr/bin/git``), and is no part of a longer name (``my-git``) or
#: of an option (``--git``).
_CLI_LEAD_RE = re.compile(
    r"(?<![\w-])(?:"
    + "|".join(
        r"(?P<" + tool + r">" + tool + r")(?=[ \t]*\\\n|[ \t]+(?:[-$`<>]|\\?\"[$-]|'-|[0-9]{1,2}[<>]|&>"
        + "".join(r"|" + word for word in _CLI_WORDS.get(tool, ())) + r"))"
        for tool in _CLI_TAKES_VALUE)
    + r")",
    re.IGNORECASE,
)
_CONTINUED_RE = re.compile(r"[ \t]*\\\n")
#: The options found in the texts last asked about (a payload over the scan
#: cap is read as two windows). Read and replaced whole, as
#: ``_segment_breaks_cache`` is.
_option_runs_cache: tuple[tuple[str, dict[str, list[tuple[int, int]]]], ...] = ()


def _options_ends(text: str, at: int, tool: str) -> list[int]:
    """Every place the options of *tool* that start at *at* can end, the
    first reading's first. An option that takes its value apart is read each
    way it can be (see ``_CLI_OPTION_OTHER_RES``) and each reading is
    followed, ``_MAX_READINGS`` of them at a time."""
    option = _CLI_OPTION_RES[tool]
    named = _CLI_NAMED_RES.get(tool)
    ends: list[int] = []
    reached = [at]
    for _ in range(_MAX_OPTIONS):
        further: list[int] = []
        for position in reached:
            read = option.match(text, position)
            if read is None:
                if position not in ends:
                    ends.append(position)
                continue
            if read.end() not in further:
                further.append(read.end())
            if named is not None and named.match(text, position):
                for other in _CLI_OPTION_OTHER_RES[tool]:
                    read = other.match(text, position)
                    if read is not None and read.end() not in further:
                        further.append(read.end())
        reached = further[:_MAX_READINGS]
        if not reached:
            break
    ends.extend(position for position in reached if position not in ends)
    return ends


def _option_runs(text: str) -> dict[str, list[tuple[int, int]]]:
    """Where each tool's name is followed by options in *text*: the start of
    the name and the end of the last option read, in order of the names. One
    pass for every tool, shared by the rules that read them. A name whose
    options read more than one way, to more than one end, is there once for
    each."""
    global _option_runs_cache
    for cached_text, cached in _option_runs_cache:
        if cached_text is text:
            return cached
    runs: dict[str, list[tuple[int, int]]] = {}
    for lead in _CLI_LEAD_RE.finditer(text):
        tool = lead.lastgroup or ""
        for end in _options_ends(text, lead.end(), tool):
            # A name with a continued line after it and no option is read as
            # one with none: its subcommand stands on the next line.
            if end != lead.end() or _CONTINUED_RE.match(text, end):
                runs.setdefault(tool, []).append((lead.start(), end))
    _option_runs_cache = ((text, runs),) + _option_runs_cache[:3]
    return runs


# -- a subcommand of more than one word ---------------------------------------
#
# ``aws s3 rm``, ``gcloud projects delete``, ``docker system prune`` and ``az
# storage blob delete-batch`` are a tool's name and two or three words. The
# rules joined those words with blanks alone, so what is read before a
# subcommand hid the command when it stood one word further on (ledger row
# 434). Run for real against stand-in endpoints, each of these deletes:
#
# * what a shell takes out, between the words: ``aws s3 2>&1 rm``, ``docker
#   system $OPTS prune``, a continued line;
# * an option between the words, for the two tools that take one there. The
#   AWS CLI takes its own options out of the command wherever they stand and
#   hands any other on to the subcommand (``aws s3 --region eu-west-1 rm``,
#   ``aws s3 --quiet rm``); gcloud takes its flags anywhere (``gcloud projects
#   --quiet delete``). Docker and the Azure CLI refuse an option there, so for
#   them only what the shell takes out is read;
# * for the AWS CLI, the flag a rule looks for after the subcommand, handed on
#   from before it: ``aws --recursive s3 rm s3://b``, ``aws s3 --force rb
#   s3://b``. gcloud refuses ``gcloud storage -r rm``.
#
# What stands between two words is read as the options before a subcommand
# are: one way, left to right, four at most and each of bounded length. A word
# that is none of those parts the two, so ``aws s3 cp rm s3://b --recursive``
# is a copy.

#: What a shell takes out between two words, the blanks before it with it.
_SHELL_BETWEEN_RE = re.compile(
    _BLANKS + r"(?:" + _SHELL_REDIRECTION + r"|" + _SHELL_EXPANSION + r")(?=[ \t]|\\\n)",
    re.IGNORECASE,
)
#: What may stand between the words of each tool's subcommand.
_BETWEEN_RES: dict[str, re.Pattern[str]] = {
    "aws": _CLI_OPTION_RES["aws"],
    "gcloud": re.compile(_cli_option("gcloud", words=False), re.IGNORECASE),
    "docker": _SHELL_BETWEEN_RE,
    "az": _SHELL_BETWEEN_RE,
}
#: How many of them are read between two words.
_MAX_BETWEEN = 4


def _later_words(*words: str) -> tuple[re.Pattern[str], ...]:
    """The words of a subcommand after its first, each with the blanks before it."""
    return tuple(re.compile(_BLANKS + word, re.IGNORECASE) for word in words)


def _rest_of_subcommand(text: str, at: int, tool: str,
                        words: tuple[re.Pattern[str], ...]) -> tuple[int, bool] | None:
    """Reads the *words* of *tool*'s subcommand that follow its first word,
    which ends at *at*: where the last of them ends, and whether anything but
    blanks stood between two of the subcommand's words."""
    between = _BETWEEN_RES[tool].match
    apart = False
    for word in words:
        for _ in range(_MAX_BETWEEN):
            read = between(text, at)
            if read is None:
                break
            at = read.end()
            apart = True
        found = word.match(text, at)
        if found is None:
            return None
        apart = apart or "\n" in text[at:found.end()]
        at = found.end()
    return at, apart


class _WordsApart(_Finder):
    """A subcommand of more than one word with something between its words.

    *lead* reads from the tool's name to the subcommand's first word and
    *words* are the rest. The hit runs from the name to the last word.

    With *carried*, the hits are instead the commands, their words apart or
    not, that have that flag between the tool's name and the subcommand's
    last word: the AWS CLI hands it on. *accept* then has the last say, as it
    has for ``_With``.
    """

    def __init__(self, tool: str, lead: str, *words: str, carried: str | None = None,
                 accept: Callable[[str, int, re.Match[str]], bool] | None = None) -> None:
        self._tool = tool
        self._lead = re.compile(lead, re.IGNORECASE)
        self._words = _later_words(*words)
        self._carried = re.compile(carried, re.IGNORECASE) if carried is not None else None
        self._accept = accept

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        for lead in self._lead.finditer(text):
            read = _rest_of_subcommand(text, lead.end(), self._tool, self._words)
            if read is None:
                continue
            end, apart = read
            if self._carried is None:
                if apart:
                    yield _SpanMatch(lead.start(), end, lead)
                continue
            flag = self._carried.search(text, lead.start(), end)
            if flag is not None and (self._accept is None or self._accept(text, end, flag)):
                yield _SpanMatch(lead.start(), end, flag)


#: A tool's name as far as the first word of its subcommand: the nearest such
#: word after what ``_CLI_OPTIONS`` lets stand between the two.
_FIRST_WORD = r"\s(?:" + _IN_SEGMENT + r"{0,80}?\s)??"
_WORD_ENDS = r"(?=[ \t]|\\\n)"
_S3_RM_LEAD = r"\baws" + _FIRST_WORD + r"s3" + _WORD_ENDS
_S3_RECURSIVE = r"(?<=\s)--recursive\b"
_S3_RM_RECURSIVE_COMMAND = _Parts(
    _With(
        r"\baws" + _CLI_OPTIONS + r"s3\s{1,3}rm(?=\s)",
        _S3_RECURSIVE,
        reach=_CLOUD_REACH, flags=re.IGNORECASE, accept=_s3_rm_deletes_a_prefix,
    ),
    _With(
        _WordsApart("aws", _S3_RM_LEAD, r"rm(?=\s)"),
        _S3_RECURSIVE,
        reach=_CLOUD_REACH, flags=re.IGNORECASE, accept=_s3_rm_deletes_a_prefix,
    ),
    _WordsApart("aws", _S3_RM_LEAD, r"rm(?=\s)", carried=_S3_RECURSIVE,
                accept=_s3_rm_deletes_a_prefix),
)
#: ``-r`` or ``-R``, alone or in a cluster (``-rf``), or a ``**`` wildcard,
#: which takes every object under the prefix with no flag at all.
_GCS_RECURSIVE_ARG = (
    r"(?<=\s)(?:--recursive\b|-[a-zA-Z]{0,4}[rR][a-zA-Z]{0,4}(?=[\s\"'\\]|$))"
    r"|gs://[^\s\"'\\;|&]{0,300}?\*\*"
)
_GCLOUD_STORAGE_LEAD = r"\bgcloud" + _FIRST_WORD + r"storage" + _WORD_ENDS
_GCS_RM_RECURSIVE = _Parts(
    _With(r"\bgsutil" + _CLI_OPTIONS + r"rm(?=\s)", _GCS_RECURSIVE_ARG,
          reach=_CLOUD_REACH, flags=re.IGNORECASE),
    _With(r"\bgcloud" + _CLI_OPTIONS + r"storage\s{1,3}rm(?=\s)", _GCS_RECURSIVE_ARG,
          reach=_CLOUD_REACH, flags=re.IGNORECASE),
    _With(_WordsApart("gcloud", _GCLOUD_STORAGE_LEAD, r"rm(?=\s)"), _GCS_RECURSIVE_ARG,
          reach=_CLOUD_REACH, flags=re.IGNORECASE),
)
_GCS_BUCKET_DELETE = _Parts(
    _Token(r"\bgsutil" + _CLI_OPTIONS + r"rb(?=\s)", re.IGNORECASE),
    _Token(r"\bgcloud" + _CLI_OPTIONS + r"storage\s{1,3}buckets\s{1,3}delete\b", re.IGNORECASE),
    _WordsApart("gcloud", _GCLOUD_STORAGE_LEAD, r"buckets", r"delete\b"),
)
_AZ_STORAGE_LEAD = r"\baz" + _FIRST_WORD + r"storage" + _WORD_ENDS
_AZ_DELETE_BATCH_COMMAND = _Parts(
    _Token(
        r"\baz" + _CLI_OPTIONS + r"storage\s{1,3}(?:blob|file)\s{1,3}delete-batch\b",
        re.IGNORECASE,
    ),
    _WordsApart("az", _AZ_STORAGE_LEAD, r"(?:blob|file)", r"delete-batch\b"),
)
_AZ_CONTAINER_KIND = r"(?:container(?:-rm)?|share(?:-rm)?|fs|account)"
_AZ_CONTAINER_DELETE = _Parts(
    _Token(
        r"\baz" + _CLI_OPTIONS + r"storage\s{1,3}" + _AZ_CONTAINER_KIND + r"\s{1,3}delete\b",
        re.IGNORECASE,
    ),
    _WordsApart("az", _AZ_STORAGE_LEAD, _AZ_CONTAINER_KIND, r"delete\b"),
)


class _OptionsThen(_Finder):
    """A tool's name, one to eight of its options, then *subcommand* and, when
    *argument* is given, that argument after it in the same shell segment. The
    hit runs from the tool's name to the end of the argument.

    *then* is the rest of a subcommand of more than one word. With it, the
    command is also read with no option before the subcommand where something
    stands between its words. *carried* says the tool hands the argument on to
    the subcommand from before its last word, so it is read there too.
    """

    def __init__(self, tool: str, subcommand: str, argument: str | None = None, *,
                 then: tuple[str, ...] = (), carried: bool = False) -> None:
        self.tool = tool
        self.subcommand = re.compile(_BLANKS + subcommand, re.IGNORECASE)
        self.argument = re.compile(argument, re.IGNORECASE) if argument is not None else None
        self.then = _later_words(*then)
        self.bare = (
            re.compile(r"(?<![\w-])" + tool + r"[ \t]+" + subcommand, re.IGNORECASE)
            if then else None)
        self.carried = (
            re.compile(r"(?<=[ \t])(?:" + argument + r")", re.IGNORECASE)
            if carried and argument is not None else None)

    def _commands(self, text: str) -> list[tuple[int, int]]:
        """Where the command stands in *text*: the start of the tool's name
        and the end of the subcommand, in order."""
        commands: list[tuple[int, int]] = []
        subcommand = self.subcommand.match
        for start, options_end in _option_runs(text).get(self.tool, ()):
            first = subcommand(text, options_end)
            if first is None:
                continue
            end = first.end()
            if self.then:
                rest = _rest_of_subcommand(text, end, self.tool, self.then)
                if rest is None:
                    continue
                end = rest[0]
            commands.append((start, end))
        commands.sort()
        if self.bare is not None:
            more: list[tuple[int, int]] = []
            for first in self.bare.finditer(text):
                rest = _rest_of_subcommand(text, first.end(), self.tool, self.then)
                # With nothing between its words the rule's own pattern has it.
                if rest is not None and (rest[1] or self.carried is not None):
                    more.append((first.start(), rest[0]))
            if more:
                commands = sorted(commands + more)
        return commands

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        commands = self._commands(text)
        if not commands:
            return
        breaks = _segment_breaks(text) if self.argument is not None else []
        #: The argument last found, and the end of the segment last searched
        #: to its end for nothing: a later command in the same segment has the
        #: same argument after it, or none, without a second search.
        found: re.Match[str] | None = None
        barren_end = -1
        for start, end in commands:
            if self.argument is None:
                yield _SpanMatch(start, end)
                continue
            if self.carried is not None:
                before = self.carried.search(text, start, end)
                if before is not None:
                    yield _SpanMatch(start, end, before)
                    continue
            cut = bisect_left(breaks, end)
            segment_end = breaks[cut] if cut < len(breaks) else len(text)
            if segment_end == barren_end:
                continue
            if found is None or found.start() < end:
                found = self.argument.search(text, end, segment_end)
                if found is None:
                    barren_end = segment_end
                    continue
            yield _SpanMatch(start, found.end(), found)


# -- a rule's own flag written another way ------------------------------------
#
# Five rules spelled their flag one way, so ``chmod -Rv 777 /srv``, ``chmod
# 777 -R /srv``, ``terraform apply -destroy -auto-approve``, ``git push origin
# +main``, ``git push --mirror`` and ``git branch --delete --force release``
# drew nothing (ledger row 426). Each of those rules keeps the pattern it had
# and gains the other ways its tool documents for the same flag: a short flag
# in a cluster, a long name, a flag after the argument, a refspec that forces
# or deletes.
#
# A spelling is a command and what must stand after it in the same shell
# segment, in any order: ``chmod`` with its recursive flag and the mode,
# ``terraform apply`` with ``-destroy`` and ``-auto-approve``. Each is settled
# by position and remembered, so many commands in one segment are read once,
# and a cluster or a refspec is of bounded length. A command's pattern starts
# with its name and checks what stands before the name after it
# (``git(?<![\w-]git)``), so the scan for it can skip to the name.

#: The end of a word: a blank, a quote, the backslash before a quote in a
#: JSON string, or the end of the segment.
_WORD_END = r"(?=[\s\"'\\]|$)"
#: The start of a word, quoted or not.
_WORD_START = r"(?<=[\s\"'])"

#: chmod's recursive flag, by its long name or among its short options (``-c
#: -f -v -R``). The capital is kept here: ``-r`` takes the read bit away.
_CHMOD_RECURSIVE = (
    _WORD_START + r"(?:--recursive\b|-(?-i:[cfvR]{0,6}R[cfvR]{0,6})" + _WORD_END + r")"
)
#: Read, write and execute for everyone: 777, with or without a leading digit
#: for the special bits, and the same in letters (``a+rwx``, ``ugo=rwx``).
_CHMOD_WORLD = (
    _WORD_START + r"(?:[0-7]?777|(?:a|ugo|uog|gou|guo|oug|ogu)[+=](?:rwx|rxw|wrx|wxr|xrw|xwr))"
    + _WORD_END
)
# -- chmod: any mode that lets everyone write ----------------------------------
#
# ``chmod -R 666``, ``chmod -R o+w`` and ``chmod -R a+w`` leave a tree as
# writable by every account as ``chmod -R 777`` does, and drew nothing (ledger
# row 428). The mode is read for what chmod does with it. Run with GNU chmod
# on a tree nobody else could write, under umask 022:
#
# * digits: the last one holds the write bit of others (``666``, ``776``,
#   ``2``), alone or after ``=`` or ``+``; after ``-`` the bit is taken away;
# * letters: clauses in a comma list, applied in turn, each naming whom it is
#   for. ``a+w,o-w`` ends with nothing given to others and ``o-w,o+w`` with
#   it given. A clause that names nobody (``+w``) goes by the umask, and an
#   ordinary one keeps others out, so it is read as the owner's alone;
# * ``o=u`` gives others what the owner has, and the owner of a tree someone
#   runs chmod on can write to it. What the group has is not known until a
#   clause of the same mode says (``g=u,o=g``).
#
# The mode is the first argument that is not an option: ``chmod -R 755
# /srv/666`` names a file. With ``--reference`` there is no mode at all.

_CHMOD_COMMAND_RE = re.compile(r"chmod(?<![\w-]chmod)(?=[ \t])", re.IGNORECASE)
_CHMOD_RECURSIVE_RE = re.compile(_CHMOD_RECURSIVE, re.IGNORECASE)
#: chmod's options, GNU's and BSD's, none of which takes a word after it.
_CHMOD_OPTION_RE = re.compile(r"--[A-Za-z][A-Za-z-]*(?:=.*)?|-[RcfvhHLP]+")
_CHMOD_DIGITS_RE = re.compile(r"([-+=]?)([0-7]{1,6})")
_CHMOD_CLAUSE_RE = re.compile(r"([ugoa]*)((?:[-+=](?:[ugo]|[rwxXst]*))+)")
_CHMOD_STEP_RE = re.compile(r"([-+=])([ugo]|[rwxXst]*)")
_ARGUMENT_RE = re.compile(r"\S+")
#: What a shell or a JSON string wraps a plain word in.
_WRAPPING = "\"'\\"
_WRAPPED_RE = re.compile(r"[\"'\\]")


def _bare_word(word: str) -> str:
    """*word* without the quotes, or the escaped quotes of a JSON string,
    around it: its plain letters up to the next of them."""
    return _WRAPPED_RE.split(word.lstrip(_WRAPPING), maxsplit=1)[0]


def _chmod_lets_others_write(mode: str) -> bool:
    """True where chmod, given *mode*, leaves others able to write."""
    digits = _CHMOD_DIGITS_RE.fullmatch(mode)
    if digits is not None:
        bits = int(digits.group(2), 8)
        return digits.group(1) != "-" and bits <= 0o7777 and bool(bits & 0o002)
    #: Who can write once the clauses so far are applied; None is not known.
    can: dict[str, bool | None] = {"u": True, "g": None, "o": None}
    for clause in mode.split(","):
        read = _CHMOD_CLAUSE_RE.fullmatch(clause)
        if read is None:
            return False
        who = read.group(1)
        # Nobody named: the umask decides, and an ordinary one lets the
        # clause reach the owner's write bit and nobody else's.
        targets = "ugo" if "a" in who else who or "u"
        for operator, permissions in _CHMOD_STEP_RE.findall(read.group(2)):
            gives = can[permissions] if permissions in can else "w" in permissions
            for target in targets:
                if operator == "=":
                    can[target] = gives
                elif gives:
                    can[target] = operator == "+"
    return can["o"] is True


class _ChmodLetsOthersWrite(_Finder):
    """``chmod``, recursive, with a mode that leaves others able to write. The
    hit runs from the command to the mode or the flag, whichever is later."""

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        commands = [m.span() for m in _CHMOD_COMMAND_RE.finditer(text)]
        if not commands:
            return
        breaks = _segment_breaks(text)
        #: Where the mode ends, by the word a reading passed on its way to
        #: it: a command that stands among another's options reads no word
        #: twice.
        read: dict[int, int | None] = {}
        #: The flag last found, and the end of the segment last searched to
        #: its end for none: a later command of that segment has the same.
        flag: re.Match[str] | None = None
        barren_end = -1
        for start, end in commands:
            cut = bisect_left(breaks, end)
            segment_end = breaks[cut] if cut < len(breaks) else len(text)
            if segment_end == barren_end:
                continue
            mode_end = self._mode_end(text, end, segment_end, read)
            if mode_end is None:
                continue
            if flag is None or flag.start() < end or flag.end() > segment_end:
                flag = _CHMOD_RECURSIVE_RE.search(text, end, segment_end)
                if flag is None:
                    barren_end = segment_end
                    continue
            yield _SpanMatch(start, max(mode_end, flag.end()))

    @staticmethod
    def _mode_end(text: str, at: int, stop: int, read: dict[int, int | None]) -> int | None:
        """Where the command's mode ends, if it lets others write."""
        passed: list[int] = []
        found: int | None = None
        only_arguments = False
        for argument in _ARGUMENT_RE.finditer(text, at, stop):
            if not only_arguments and argument.start() in read:
                found = read[argument.start()]
                break
            word = _bare_word(argument.group())
            if not only_arguments:
                passed.append(argument.start())
                if word == "--":
                    only_arguments = True
                    continue
                if word.startswith("--reference"):
                    break
                if not word or _CHMOD_OPTION_RE.fullmatch(word):
                    continue
            elif not word:
                continue
            if _chmod_lets_others_write(word):
                found = argument.end()
            break
        for position in passed:
            read[position] = found
        return found

#: git push's short options that take no value, as a cluster holds them.
_PUSH_SHORT = r"[ufnvqd46]{0,6}"
#: git branch's, those that go with a delete.
_BRANCH_SHORT = r"[rafqv]{0,6}"
#: ``git push`` forced without ``--force``: ``-f`` among other short options
#: (``-fu``), ``--mirror``, which forces every ref and deletes what the remote
#: has more, and a refspec that starts with ``+``. The refspec starts with a
#: letter or names a destination, so a ``+1`` in a comment is none.
_PUSH_FORCED = (
    _WORD_START + r"(?:--mirror\b|-" + _PUSH_SHORT + r"f" + _PUSH_SHORT + _WORD_END
    + r"|\+(?:[a-z_][^\s\"'\\;|&]{0,200}|\w[^\s\"'\\;|&:]{0,200}:[^\s\"'\\;|&]{0,200})"
    + _WORD_END + r")"
)
#: ``git push`` deleting a remote branch without ``--delete``: ``-d``, and a
#: refspec with nothing before its colon (``:release``).
_PUSH_DELETES = (
    _WORD_START + r"(?:-" + _PUSH_SHORT + r"d" + _PUSH_SHORT + r"|:[a-z_][\w./-]{0,200})" + _WORD_END
)
#: ``git branch -D`` other than right after ``branch``, alone or in a cluster
#: (``-rD``), and ``-d`` with ``-f`` in one cluster (``-df``).
_BRANCH_FORCED_DELETE = (
    _WORD_START + r"-(?:(?-i:[rafqvdD]{0,6}D[rafqvdD]{0,6})|" + _BRANCH_SHORT
    + r"(?:d" + _BRANCH_SHORT + r"f|f" + _BRANCH_SHORT + r"d)" + _BRANCH_SHORT + r")" + _WORD_END
)
#: ``git branch --delete --force``, each by its long or its short name.
_BRANCH_DELETE = (
    _WORD_START + r"(?:--delete\b|-" + _BRANCH_SHORT + r"d" + _BRANCH_SHORT + _WORD_END + r")")
_BRANCH_FORCE = (
    _WORD_START + r"(?:--force\b|-" + _BRANCH_SHORT + r"f" + _BRANCH_SHORT + _WORD_END + r")")


class _Spelling(_Finder):
    """A command and, after it in the same shell segment and in any order,
    every one of *needs*. With *tool* and *subcommand*, the command is also
    read with the tool's options before its subcommand. The hit runs from the
    command to the end of the last of its needs."""

    def __init__(self, command: str, *needs: str, tool: str | None = None,
                 subcommand: str | None = None) -> None:
        self.command = re.compile(command, re.IGNORECASE)
        self.needs = tuple(re.compile(need, re.IGNORECASE) for need in needs)
        self.with_options = (
            _OptionsThen(tool, subcommand) if tool is not None and subcommand is not None else None)

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        commands = [m.span() for m in self.command.finditer(text)]
        if self.with_options is not None:
            more = [m.span() for m in self.with_options.finditer(text)]
            if more:
                commands = sorted(commands + more)
        if not commands:
            return
        breaks = _segment_breaks(text)
        #: What each need last found, and the end of the segment last searched
        #: to its end for nothing: a later command in the same segment has the
        #: same word after it, or none, without a second search.
        found: list[re.Match[str] | None] = [None] * len(self.needs)
        barren_end = -1
        for start, end in commands:
            cut = bisect_left(breaks, end)
            segment_end = breaks[cut] if cut < len(breaks) else len(text)
            if segment_end == barren_end:
                continue
            last: re.Match[str] | None = None
            for at, need in enumerate(self.needs):
                hit = found[at]
                if hit is None or hit.start() < end:
                    hit = found[at] = need.search(text, end, segment_end)
                    if hit is None:
                        barren_end = segment_end
                        break
                if last is None or hit.end() > last.end():
                    last = hit
            else:
                if last is not None:
                    yield _SpanMatch(start, last.end(), last)


class _OptionBefore(_Finder):
    """A tool's name, its options with *option* among them, then *subcommand*:
    a flag of the subcommand written before it (``kubectl --all=true delete
    pods``). kubectl refuses such a flag without ``=``; it is read for what it
    asks all the same."""

    def __init__(self, tool: str, option: str, subcommand: str) -> None:
        self.tool = tool
        self.option = re.compile(option, re.IGNORECASE)
        self.subcommand = re.compile(_BLANKS + subcommand, re.IGNORECASE)

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        for start, options_end in _option_runs(text).get(self.tool, ()):
            command = self.subcommand.match(text, options_end)
            if command is not None and self.option.search(text, start, options_end):
                yield _SpanMatch(start, command.end(), command)


# -- a flag is a word of its own ----------------------------------------------
#
# Three rules read a flag wherever its letters stood (ledger row 427). ``git
# push --force-with-lease --force-if-includes origin main`` and ``git push
# origin feature-f`` were forced pushes; ``kubectl delete pod web-1
# --all-namespaces``, ``kubectl delete pod install-all`` and ``kubectl delete
# pods --all --dry-run=client`` deleted everything; ``git branch -d merged``,
# which git refuses for an unmerged branch, was ``git branch -D``. A critical
# finding stops the agent, so a rule that fires on a careful command teaches
# its operator to switch it off.
#
# A flag is now a word of its own: not the end of a name (``feature-f``) and
# not the start of a longer flag (``--force-if-includes``, ``--all-namespaces``).
# kubectl's ``-A`` is ``--all-namespaces`` by its short name, a scope and not a
# selection, so it is no longer read as ``--all``; ``--all`` beside it still
# is. The word ``all`` is an argument of its own or one of a comma list, not a
# part of a name, a path or a label's value. ``--all=false`` asks for nothing.
#
# Only what is plainly a longer word is let go. A flag after a variable
# (``$u--force``, where the shell ends the name at the hyphen) is still the
# flag, and so is ``--all`` with any value that is not a plain no.

#: Not the end of a longer word: nothing of a word before it, or a variable,
#: whose name the hyphen ends.
_FLAG_START = r"(?:(?<![\w-])|\$\w*)"
#: Not the start of a longer word.
_FLAG_END = r"(?![\w-])"
#: ``git push --force`` and ``-f``. A cluster (``-fu``), ``--mirror`` and a
#: ``+`` refspec are ``_PUSH_FORCED``.
_PUSH_FORCE_FLAG = _FLAG_START + r"(?:--force|-f)" + _FLAG_END
#: Not switched off in so many words: Go's flag packages, which kubectl,
#: terraform and docker parse with, read ``false``, ``f`` and ``0`` as no.
#: Any other value leaves the flag on or is refused by the tool.
_NOT_OFF = r"(?!=[\"'\\]*(?:false|f|0)(?!\w))"
#: kubectl's ``--all`` unless it is switched off, and not ``--all-namespaces``.
_KUBECTL_ALL_ON = r"--all" + _FLAG_END + _NOT_OFF
_KUBECTL_ALL_FLAG = _FLAG_START + _KUBECTL_ALL_ON
#: That flag, or the resource type ``all``: a word of its own or one of a
#: comma list (``all,pvc``), not part of a name, a path or a value
#: (``install-all``, ``all.yaml``, ``tier=all``, ``$all``).
_KUBECTL_ALL = (
    r"(?:(?<![\w.=/:@+%~${-])all(?![\w.=/:@+%~}-])|" + _KUBECTL_ALL_FLAG + r")"
)

# Four more rules read their flag the same loose way (ledger row 431), and
# are read like the three above:
#
# * ``git clean some-file`` held ``-f`` for git.clean_force, which git
#   refuses to run without the flag. The flag is ``--force``, an abbreviation
#   of it, or ``f`` among short options.
# * ``docker image prune --filter until=24h`` held ``-f`` for
#   docker.system_prune_volumes at the start of ``--filter``, and asks before
#   it removes anything. ``--force=false`` asks as well; in a cluster
#   (``-fa=false``) the ``=false`` switches only the last letter off, so a
#   cluster is always read as on.
# * ``terraform destroy -auto-approve=false`` asks. The last one said wins,
#   and the search finds one that is on wherever it stands.
#
# What each tool does was run, not read: see
# ``tests/test_a_careful_command_is_left_alone.py``.

#: git clean's force: ``--force``, which git also takes cut short, or ``f``
#: among its short options.
_CLEAN_FORCE_FLAG = _FLAG_START + r"(?:--f(?:o(?:r(?:ce?)?)?)?|-[a-z]*f[a-z]*)" + _FLAG_END
#: docker prune's ``--all``, ``--volumes`` and ``--force`` and their short
#: names, alone unless switched off, or in a cluster.
_DOCKER_PRUNE_FLAG = (
    _FLAG_START + r"(?:(?:--all|--volumes|--force|-[af])" + _FLAG_END + _NOT_OFF
    + r"|-[af]{2,4}" + _FLAG_END + r")"
)
#: terraform's ``-auto-approve`` and ``-destroy``, with one hyphen or two,
#: unless switched off.
_TERRAFORM_AUTO_APPROVE = _FLAG_START + r"--?auto-approve" + _FLAG_END + _NOT_OFF
_TERRAFORM_DESTROY = r"--?destroy" + _FLAG_END + _NOT_OFF

# -- a dry run deletes nothing -------------------------------------------------
#
# ``kubectl delete pods --all --dry-run=client`` sends nothing, and
# ``--dry-run=server`` persists nothing. The rule leaves such a command alone,
# but only where the dry run is plain to read, because the same words can
# stand in a command that deletes for real: kubectl takes the last
# ``--dry-run`` it is given, reads ``--dry_run`` as the same flag, takes the
# word after an option that wants a value as that value, and reads nothing
# after ``--`` as a flag; a shell can put the words inside a quoted value or
# take them from a variable. So a hit is spared only when
#
# * from the command to the end of its shell segment every character is a
#   plain one: no quote, variable, substitution, escape, glob, redirection or
#   comment;
# * nothing before the command says otherwise either: a quote or a
#   substitution opened earlier can make the whole command, with the ``;``
#   that seems to end it, one argument of a delete that is not a dry run,
#   and a word before it in its own segment can be a command that runs it
#   with more arguments than are written (``xargs``), so the command begins
#   its segment;
# * what the command prints goes to no other command: a dry run piped into
#   ``xargs kubectl delete`` deletes what it names;
# * the dry run is said once in that stretch, in the tool's own spelling;
# * the word before it is not an option that could take it as a value; and
# * no ``--`` stands between the command and it.
#
# Anything else is read as before, so a dry run written with a quoted
# selector or a variable is still a finding. The check costs one scan of the
# text and a lookup for each hit.
#
# What ends a command depends on what the text is, which only the caller
# knows (``reading``):
#
# * ``READ_AS_TEXT``, the default: a shell text. The command begins its
#   segment and ends with it or with the text, and the text before it holds
#   nothing but plain words and the ends of earlier commands.
# * ``READ_AS_SENT_JSON``: a JSON document as sent, every string of which the
#   caller also screens decoded and on its own. A command also ends at the
#   quote or escape that ends the plain stretch it stands in, and what stands
#   before it is not asked about: the screen of that string decoded, a text
#   from its first character, has the say on both.
# * ``READ_AS_ARGUMENTS``: an argument list joined with blanks, one word to
#   an argument. No shell reads it, so ``;`` is an argument like any other:
#   the whole text is plain words, and the command begins and ends it.
# * ``READ_WORDS_UNSURE``, and any value not known here: the words are not
#   the tool's arguments one for one (an argument holds a blank), so nothing
#   is spared.

READ_AS_TEXT = "text"
READ_AS_SENT_JSON = "sent_json"
READ_AS_ARGUMENTS = "arguments"
READ_WORDS_UNSURE = "unsure"


# -- an answer on standard input ------------------------------------------------
#
# ``docker system prune`` and ``terraform destroy`` ask before they act, and
# the two rules looked for the flag that stops the tool asking. Both tools
# read the answer from standard input (ledger row 435): run for real, ``echo
# yes | terraform destroy``, ``terraform destroy <<< yes`` and ``docker system
# prune < answers`` act, and drew nothing. A command given its answer is the
# command with the flag, and is found under the same rule.
#
# An answer is a pipe into the command, or into the group or the compound
# command it stands in (``echo yes | (cd infra && terraform destroy)``; see
# "the groups and compound commands of a text" below), a here-string, a
# here-document, or input taken from a file. Input from ``/dev/null`` is
# none, and neither is an input that is closed (``<&-``). What the answer says
# is not read: the other side of a pipe is a command and a file's contents
# are not in the text, so ``echo no | terraform destroy`` is a finding too.
#
# A row of a table in a document has pipes around a command and is no
# pipeline: a line that starts with ``|`` is read as one only after a
# continued line (``_a_table_row``). A JSON document as sent is not asked at
# all, since every string of it is screened decoded, as a text from its first
# character.

#: How far from its pipe a group that does not close is read, and how far
#: before a pipe the start of its line is looked for.
_ANSWER_REACH = 240
_LINE_REACH = 2000
#: Input given to a command: a here-string, a here-document or a file, the
#: operator a word of its own. Not ``/dev/null``, not a descriptor copied or
#: closed (``<&0``, ``<&-``), and not a word in angle brackets, which is a
#: placeholder in a document.
_STDIN_FED_RE = re.compile(
    r"(?<![^\s\"'])0?(?:<<<|<<-?|<(?![<>&(]))[ \t]*(?!/dev/null(?![\w./-]))"
    r"(?:<\(|\$\(|`|\\?[\"']|[^\s<>|;&()\"'\\`]{1,200}(?=[\s;|&)\"'\\]|$))"
)
# -- the groups and compound commands of a text ---------------------------------
#
# Bash hands the input of a group or a compound command to every command in
# it, so ``yes yes | if true; then terraform destroy; fi`` destroys, and so
# does ``{ terraform destroy; } <<< yes`` (ledger row 436). Row 435 read a
# pipe into one group. The text is now read once for where its groups and
# compound commands open and close: ``( )``, ``{ }``, ``if`` to ``fi``,
# ``while``, ``until``, ``for`` and ``select`` to ``done``, ``case`` to
# ``esac``. One that is piped into, or given input in the segment it closes
# in, gives that input to what stands inside it.
#
# A word opens or closes one where a shell would read it as a command: after
# ``;``, ``&``, ``|``, a line break, an opening bracket, ``then``, ``do`` or
# ``else``, and, to open one, after a quote, which is where the text of
# another shell starts (``bash -c "..."``). ``echo done`` closes nothing.
# Quotes are not followed, so a bracket in a string is read as a bracket.
# Something that closes with nothing of its kind open is passed over; with
# one of its kind open further out, it closes that and what was opened since.
#
# One that closes is read however long it is. One still open where it is
# left is a guess at a shell's text, and is read as far as row 435 read it:
# ``_ANSWER_REACH`` characters from its pipe.

_STRUCTURE_RE = re.compile(
    r"(?P<pipe>(?<!\|)\|&?(?!\|))"
    r"|(?P<newline>\n)"
    r"|(?P<sep>\|\||(?<![<>])&&?(?!>)|;;?)"
    r"|(?P<quote>\\?[\"'])"
    r"|(?P<open>[$<>]?\()"
    r"|(?P<close>\))"
    r"|(?P<brace>\{(?=\s))"
    r"|(?P<unbrace>\})"
    r"|(?P<word>(?<![\w$./-])(?:if|while|until|for|select|case|then|do|else|elif|fi|done|esac)"
    r"(?![\w./=-]))"
)
_OPENS = {"if": "if", "while": "loop", "until": "loop", "for": "loop", "select": "loop",
          "case": "case"}
_CLOSES = {"fi": "if", "done": "loop", "esac": "case"}
#: A function's name, its ``()`` unless it is written with ``function``, and
#: the blanks before its body: ``f() {``, ``function f {``, ``f () (``.
_FUNCTION_RE = re.compile(
    r"(?<![\w$./-])(?:function[ \t]+(?P<named>[A-Za-z_][\w.:-]{0,60})(?:[ \t]*\(\))?"
    r"|(?P<name>[A-Za-z_][\w.:-]{0,60})[ \t]*\(\))[ \t\n]{0,40}(?=[{(])"
)
#: What is known of the text last asked about, by what was asked. Read and
#: replaced whole, as ``_segment_breaks_cache`` is; what is added to it is
#: added for that text.
_shell_text_cache: tuple[str, dict] = ("", {})


def _known_of(text: str) -> dict:
    global _shell_text_cache
    cached_text, known = _shell_text_cache
    if cached_text is not text:
        known = {}
        _shell_text_cache = (text, known)
    return known


def _stdin_given(text: str) -> tuple[list[int], list[int]]:
    """Where *text* gives input to a command, in order, and where each of
    those ends."""
    known = _known_of(text)
    given = known.get("given")
    if given is None:
        fed: list[int] = []
        fed_ends: list[int] = []
        for m in _STDIN_FED_RE.finditer(text):
            fed.append(m.start())
            fed_ends.append(m.end())
        given = known["given"] = (fed, fed_ends)
    return given


def _a_table_row(text: str, pipe: int) -> bool:
    """Whether the pipe at *pipe* stands in a row of a table, and is no
    pipeline: its line starts with a pipe and the line before is not
    continued. In a JSON document given as a text a row starts after an
    escaped line break that the row before it ends at, or with the string it
    is the first row of."""
    floor = max(0, pipe - _LINE_REACH)
    line = text.rfind("\n", floor, pipe) + 1
    if not line and floor:
        return False
    if text[line:pipe + 1].lstrip(" \t").startswith("|"):
        return not (line >= 2 and text[line - 2] == "\\")
    at = pipe
    for _ in range(4):
        at = text.rfind("\\n", line, at)
        if at < 0:
            break
        backslashes = 1
        while backslashes < 4 and at - backslashes >= line and text[at - backslashes] == "\\":
            backslashes += 1
        if backslashes % 2:
            # An escaped line break; after two more backslashes, a continued
            # line, and what follows is a pipeline.
            before = text[line:at - backslashes + 1].rstrip(" \t")
            if before.endswith("\\r"):
                before = before[:-2].rstrip(" \t")
            return (backslashes == 1 and before.endswith("|")
                    and text[at + 2:pipe + 1].lstrip(" \t").startswith("|"))
        at -= backslashes - 1
    quote = text.rfind('"', line, pipe)
    if quote < 0 or not text[quote + 1:pipe + 1].lstrip(" \t").startswith("|"):
        return False
    before = text[line:quote].rstrip(" \t")
    if before.endswith("\\"):
        before = before[:-1].rstrip(" \t")
    return before.endswith((":", "[", ","))


def _merged(spans: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    starts: list[int] = []
    ends: list[int] = []
    for opened, closed in sorted(spans):
        if ends and opened <= ends[-1]:
            ends[-1] = max(ends[-1], closed)
        else:
            starts.append(opened)
            ends.append(closed)
    return starts, ends


def _structure(text: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]],
                                   list[tuple[int, int, str]]]:
    """The groups and compound commands of *text*: the stretches inside one
    that is given its standard input, the subshells, and the bodies of the
    functions with the name of each, every list as it was met."""
    known = _known_of(text)
    structure = known.get("structure")
    if structure is not None:
        return structure
    fed = _stdin_given(text)[0]
    breaks = _segment_breaks(text)
    spans: list[tuple[int, int]] = []
    subshells: list[tuple[int, int]] = []
    bodies: list[tuple[int, int, str]] = []
    #: Where the body of a function opens, and the function's name.
    body_at = {m.end(): m.group("named") or m.group("name")
               for m in _FUNCTION_RE.finditer(text)} if "(" in text or "function" in text else {}
    #: What is open: its kind, where it opened, the pipe into it or -1, and
    #: the name of the function it is the body of.
    stack: list[tuple[str, int, int, str | None]] = []
    open_kinds: dict[str, int] = {}
    #: Where a command may start, and what stands before that place: a pipe,
    #: a quote, or anything else that ends a command.
    fresh_at, fresh, pipe_at = _BLANKS_RE.match(text).end(), "sep", -1

    def left_open(top: str, opened: int, pipe: int, name: str | None, until: int) -> None:
        if pipe >= 0 and not _a_table_row(text, pipe):
            spans.append((opened, min(until, pipe + _ANSWER_REACH + 1)))
        if top == "(":
            subshells.append((opened, until))
        if name is not None:
            bodies.append((opened, min(until, opened + _ANSWER_REACH + 1), name))

    def close(kind: str, closer_start: int, closer_end: int) -> None:
        if not open_kinds.get(kind):
            return
        while True:
            top, opened, pipe, name = stack.pop()
            open_kinds[top] -= 1
            if top == kind:
                break
            left_open(top, opened, pipe, name, closer_start)
        if top == "(":
            subshells.append((opened, closer_end))
        if name is not None:
            bodies.append((opened, closer_end, name))
        after = bisect_left(breaks, closer_end)
        segment_end = breaks[after] if after < len(breaks) else len(text)
        given = bisect_left(fed, closer_end)
        if (given < len(fed) and fed[given] < segment_end) or (
                pipe >= 0 and not _a_table_row(text, pipe)):
            spans.append((opened, closer_end))

    for token in _STRUCTURE_RE.finditer(text):
        kind = token.lastgroup
        start = token.start()
        leads = start == fresh_at
        if kind == "pipe":
            fresh, pipe_at = "pipe", start
        elif kind == "newline":
            # A pipe may end its line: the command is on the next one.
            if not (leads and fresh == "pipe"):
                fresh = "sep"
        elif kind == "sep":
            fresh = "sep"
        elif kind == "quote":
            fresh = "quote"
        elif kind == "open":
            piped = leads and fresh == "pipe" and token.group() == "("
            stack.append(("(", start, pipe_at if piped else -1, body_at.get(start)))
            open_kinds["("] = open_kinds.get("(", 0) + 1
            fresh = "sep"
        elif kind == "close":
            if not (stack and stack[-1][0] == "case"):
                close("(", start, token.end())
                continue
            # In a ``case``, the bracket that ends a pattern: a command follows.
            fresh = "sep"
        elif kind == "brace":
            name = body_at.get(start)
            if not leads and name is None:
                continue
            stack.append(("{", start, pipe_at if leads and fresh == "pipe" else -1, name))
            open_kinds["{"] = open_kinds.get("{", 0) + 1
            fresh = "sep"
        elif kind == "unbrace":
            if leads and fresh == "sep":
                close("{", start, token.end())
            continue
        else:
            word = token.group()
            if not leads:
                continue
            if word in _OPENS:
                if not text[token.end():token.end() + 1].isspace():
                    continue
                stack.append((_OPENS[word], start, pipe_at if fresh == "pipe" else -1, None))
                open_kinds[_OPENS[word]] = open_kinds.get(_OPENS[word], 0) + 1
            elif word in _CLOSES:
                if fresh == "sep":
                    close(_CLOSES[word], start, token.end())
                continue
            fresh = "sep"
        fresh_at = _BLANKS_RE.match(text, token.end()).end()
    for top, opened, pipe, name in stack:
        left_open(top, opened, pipe, name, len(text))
    bodies.sort()
    structure = known["structure"] = (spans, subshells, bodies)
    return structure


def _fed_groups(text: str) -> tuple[list[int], list[int]]:
    """Where *text* is inside a group or a compound command that is given
    its standard input, or inside the body of a function that is called
    with it: the starts and the ends of those stretches, in order and
    apart."""
    known = _known_of(text)
    groups = known.get("fed")
    if groups is None:
        spans, _, bodies = _structure(text)
        if bodies:
            called = _functions_called(text, "fed", lambda start, end: _fed_where_it_stands(
                text, start, end, *_fed_base(text)))
            spans = spans + [(opened, closed) for opened, closed, name in bodies
                             if name in called]
        groups = known["fed"] = _merged(spans)
    return groups


def _fed_base(text: str) -> tuple[list[int], list[int]]:
    """``_fed_groups`` before any function is followed."""
    known = _known_of(text)
    groups = known.get("fed_base")
    if groups is None:
        groups = known["fed_base"] = _merged(_structure(text)[0])
    return groups


def _pipe_into(text: str, breaks: list[int], cut: int) -> int:
    """Where the pipe stands that feeds the command whose segment starts
    after ``breaks[cut - 1]``, or -1."""
    at = cut - 1
    # A pipe may end its line: the command is on the next one.
    while at > 0 and text[breaks[at]] == "\n" and not text[breaks[at - 1] + 1:breaks[at]].strip():
        at -= 1
    if at >= 0:
        stop = breaks[at]
        if text[stop] == "&" and stop and text[stop - 1] == "|":
            # ``|&`` pipes what the command before it writes, errors too.
            stop -= 1
        if text[stop] == "|" and (stop == 0 or text[stop - 1] != "|"):
            return stop
    return -1


def _given_an_answer(text: str, start: int, end: int) -> bool:
    """Whether the command from *start* to *end* is given its standard input."""
    return _fed_where_it_stands(text, start, end, *_fed_groups(text))


def _fed_where_it_stands(text: str, start: int, end: int,
                         starts: list[int], ends: list[int]) -> bool:
    """``_given_an_answer`` with the fed groups handed in: *starts* and
    *ends*."""
    fed, fed_ends = _stdin_given(text)
    breaks = _segment_breaks(text)
    cut = bisect_left(breaks, start)
    segment_start = breaks[cut - 1] + 1 if cut else 0
    after = bisect_left(breaks, end)
    segment_end = breaks[after] if after < len(breaks) else len(text)
    # Input in the command's own segment is the command's where it follows
    # the command's name, leads the segment or stands right before the name.
    # A ``<`` earlier in a sentence is none (ledger row 436).
    given = bisect_left(fed, start)
    if given < len(fed) and fed[given] < segment_end:
        return True
    first = bisect_left(fed, segment_start)
    if first < given and (not text[segment_start:fed[first]].strip()
                          or not text[fed_ends[given - 1]:start].strip()):
        return True
    pipe = _pipe_into(text, breaks, cut)
    if pipe >= 0 and not _a_table_row(text, pipe):
        return True
    inside = bisect_right(starts, start) - 1
    if inside >= 0 and start < ends[inside]:
        return True
    return "exec" in text and _shell_at(text, start)[0]


class _Answered(_Finder):
    """A command that asks before it acts, given its answer on standard
    input. *commands* find the command, with no flag of its."""

    def __init__(self, *commands: re.Pattern[str] | _Finder) -> None:
        self._commands = commands

    def finditer(self, text: str, *, reading: str = READ_AS_TEXT) -> Iterator[_SpanMatch]:
        if reading == READ_AS_SENT_JSON:
            return
        for command in self._commands:
            for hit in command.finditer(text):
                if _given_an_answer(text, hit.start(), hit.end()):
                    yield _SpanMatch(hit.start(), hit.end())


# -- what the text says before the command ---------------------------------------
#
# The flag that stops a tool asking, and the answer it is given, are read
# where the command gives them. A text can give either before the command is
# written (ledger row 436), and run for real each of these acts:
#
# * ``TF_CLI_ARGS_destroy=-auto-approve terraform destroy``: Terraform takes
#   arguments from ``TF_CLI_ARGS`` and ``TF_CLI_ARGS_<subcommand>``, set for
#   the one command or exported on an earlier line.
# * ``exec < answers`` on an earlier line: the input of every command after
#   it.
# * ``f() { terraform destroy; }; yes yes | f``: a function's body is given
#   what its call is given.
# * ``git config clean.requireForce false`` on an earlier line: ``git
#   clean`` then needs no ``-f``.
#
# The text is read once, in order, for what it leaves the shell with at each
# place (``_shell_marks``): whether standard input was set for the whole
# shell, what the three Terraform variables hold and whether each is
# exported, and whether git was told that a clean needs no force. A subshell
# takes what it set with it when it closes, as bash does, but for what git
# wrote to its configuration file. The last word wins: a variable unset or
# exported empty, input set back to ``/dev/null``, the setting written as
# true or removed.
#
# A command in the body of a function runs where the function is called, so
# each of these also holds for it where it holds at a call, or at the call
# of a function the call stands in (``_functions_called``).
#
# What is read is the text being screened and no more: not what an earlier
# call set, a file on disk holds, or the deployment's own environment. What
# decides whether a line runs is not evaluated either, so an ``export`` in a
# branch not taken is read as made.

#: The value of an assignment: one shell word, each quoted part of it short.
_SHELL_VALUE = (
    r"(?:[^\s;|&<>()'\"\\`$]|'[^']{0,400}'|\"(?:[^\"\\]|\\.){0,400}\"|\\."
    r"|\$(?:\{\w{1,80}\}|\w{1,80}(?!\w)))*"
)
_ASSIGNMENT_RE = re.compile(r"[A-Za-z_]\w*=" + _SHELL_VALUE + r"(?=[ \t]|$)")
#: How far a run of assignments is read, and how many of them.
_ASSIGNMENTS_REACH = 400
_MAX_ASSIGNMENTS = 16
#: The word a command starts with, after what a shell reads before it, and
#: the options that follow the word.
_SEGMENT_HEAD_RE = re.compile(
    r"(?:[ \t]*(?:(?:then|do|else|elif|if|while|until|time)(?=\s)|[{(!]))*[ \t]*"
    r"(?P<word>[A-Za-z_][\w.:+-]*)?(?P<options>(?:[ \t]+[-+][A-Za-z]+)*)"
)
#: The commands of a shell that set a variable, export it or take it away.
_SHELL_SETS = frozenset(("export", "declare", "typeset", "unset", "readonly", "local"))
#: Terraform's arguments in the environment, for every subcommand or for one
#: of the two the rule reads.
_TF_ARGS_RE = re.compile(
    r"(?<![\w$.{/-])TF_CLI_ARGS(?:_(?P<sub>destroy|apply))?(?![\w-])"
    r"(?:=(?P<value>" + _SHELL_VALUE + r"))?"
)
_TF_ARGS_KEYS = {None: 0, "destroy": 1, "apply": 2}
_TF_FLAG_RES = {
    flag: re.compile(r"(?<![\w-])--?" + flag + _FLAG_END
                     + r"(?P<off>=[\"'\\]*(?:false|f|0)(?!\w))?", re.IGNORECASE)
    for flag in ("auto-approve", "destroy")
}
#: ``exec`` with redirections and no command: they are the shell's from then on.
#: Each stretch is read one way, or a match that fails tries every mix of the
#: ways: a ``-`` target is a name like any other, and ``<<`` is never followed
#: by a ``-`` it leaves to the name.
_EXEC_REDIRECTS_RE = re.compile(
    r"(?<![\w$./-])exec(?:[ \t]+[0-9]*(?:<<<|<<-|<<(?!-)|[<>]&|>>|&>>?|>\||[<>])[ \t]*"
    r"(?:[<>]\([^()\n]{0,200}\)|\\?[\"']?[^\s;|&()<>\"'\\]{1,200}\\?[\"']?))+"
    r"[ \t]*(?=[;&|\n)]|$)"
)
#: Standard input closed or taken from nowhere.
_STDIN_SHUT_RE = re.compile(r"(?<![^\s\"'])0?<(?:&-|[ \t]*/dev/null(?![\w./-]))")
#: ``set -a``: every variable set after it is exported.
_ALLEXPORT_RE = re.compile(
    r"(?<![\w$./-])set[ \t]+(?P<sign>[-+])(?:[A-Za-z]*a[A-Za-z]*|o[ \t]+allexport)(?![\w-])"
)
#: ``git config`` with ``clean.requireForce`` as the name it is given. An
#: option's value is never one of the subcommand words, which are read as
#: words of their own: a word read either way would double the work of a
#: match that fails.
_CLEAN_WRITTEN_RE = re.compile(
    r"(?<![\w./-])git(?:[ \t][^\n;|&]{0,120}?)?[ \t]config"
    r"(?P<options>(?:[ \t]+(?:-[\w=./~:-]+|set|unset|get|list)"
    r"(?:[ \t]+(?!-)(?!\\?[\"']?clean\.)(?!(?:set|unset|get|list)(?![\w./~:-]))"
    r"[\w./~:-]+)?)*)"
    r"[ \t]+\\?[\"']?clean\.requireForce\\?[\"']?(?![\w.-])"
    r"(?:[ \t]+\\?[\"']?(?P<value>[\w-]{1,40}))?",
    re.IGNORECASE,
)
_GIT_CONFIG_READS = frozenset((
    "get", "list", "-l", "--list", "-e", "--edit", "--get", "--get-all", "--get-regexp",
    "--get-urlmatch", "--get-color", "--get-colorbool", "--show-origin", "--show-scope",
    "--name-only", "--blob",
))
_GIT_CONFIG_REMOVES = frozenset((
    "unset", "--unset", "--unset-all", "--remove-section", "--rename-section",
))
#: A file git reads its configuration from, whatever the path to it.
_GIT_OWN_CONFIG_RE = re.compile(r"(?:^|/)(?:\.git/config|\.gitconfig|git/config)$")

#: The end of a sentence, or of a clause of one: between an assignment and a
#: command it says the two are not one command line.
_SENTENCE_RE = re.compile(r"[.,:!?](?=\s)")

#: What the shell holds before the text says anything: no input of its own,
#: nothing exported for all, the three variables unset, git not told.
_SHELL_AT_START = (False, False, ((False, None),) * 3, False, False)


def _after_assignments(text: str, at: int, end: int) -> int:
    """Where the assignments to variables that start at *at* end, as far as
    ``_MAX_ASSIGNMENTS`` of them, and the blanks after them."""
    for _ in range(_MAX_ASSIGNMENTS):
        at = _BLANKS_RE.match(text, at, end).end()
        word = _ASSIGNMENT_RE.match(text, at, end)
        if word is None:
            break
        at = word.end()
    return at


def _only_assignments(text: str, at: int, end: int) -> bool:
    """Whether ``text[at:end]`` holds nothing but assignments to variables."""
    return end - at <= _ASSIGNMENTS_REACH and _after_assignments(text, at, end) >= end


def _segment_of(text: str, at: int) -> tuple[int, int]:
    breaks = _segment_breaks(text)
    cut = bisect_left(breaks, at)
    return (breaks[cut - 1] + 1 if cut else 0,
            breaks[cut] if cut < len(breaks) else len(text))


def _exports(word: str | None, options: str) -> bool | None:
    """Whether a command that starts with *word* and *options* exports the
    variables it names (True), takes them out of the environment (False), or
    does neither (None)."""
    if word == "export":
        return "n" not in "".join(o[1:] for o in options.split() if o[0] == "-")
    if word in ("declare", "typeset"):
        for option in options.split():
            if "x" in option[1:]:
                return option[0] == "-"
    return None


def _shell_marks(text: str) -> tuple[list[int], list[tuple], list[list[tuple[int, int, str]]]]:
    """What *text* leaves the shell with: the places where that changes, what
    it is from each of them on, and, for each of Terraform's three
    variables, the assignments to it in order (start, end, value)."""
    known = _known_of(text)
    marks = known.get("marks")
    if marks is not None:
        return marks
    #: (where, order, what, detail). A subshell closes before anything else
    #: at its place, and opens after.
    events: list[tuple[int, int, str, object]] = []
    assigned: list[list[tuple[int, int, str]]] = [[], [], []]

    def head_of(at: int) -> tuple[int, int, re.Match[str]]:
        """The segment *at* stands in and the word it starts with, or the
        word that the text of another shell starts with where one opens in
        the segment before *at* (``bash -c '...'``)."""
        segment_start, segment_end = _segment_of(text, at)
        head = _SEGMENT_HEAD_RE.match(text, segment_start, segment_end)
        if head.group("word") not in _SHELL_SETS and not _only_assignments(
                text, head.end("options") if head.group("word") is None else head.start("word"),
                at):
            quote = max(text.rfind('"', segment_start, at), text.rfind("'", segment_start, at))
            if quote >= 0:
                head = _SEGMENT_HEAD_RE.match(text, quote + 1, segment_end)
        return segment_start, segment_end, head

    if "TF_CLI_ARGS" in text:
        for m in _TF_ARGS_RE.finditer(text):
            key = _TF_ARGS_KEYS[m.group("sub")]
            value = m.group("value")
            if value is not None:
                assigned[key].append((m.start(), m.end(), value))
            _, segment_end, head = head_of(m.start())
            word = head.group("word")
            exports = _exports(word, head.group("options"))
            if exports is not None:
                events.append((m.end(), 1, "export", (key, exports, value)))
            elif word == "unset":
                events.append((m.end(), 1, "unset", key))
            elif value is not None and (
                    word in ("readonly", "local", "declare", "typeset")
                    or (word is not None
                        and _only_assignments(text, head.start("word"), m.start())
                        and _only_assignments(text, m.end(), segment_end))):
                # Set, and exported if it already was.
                events.append((m.end(), 1, "set", (key, value)))
        if any(assigned) and "set" in text:
            for m in _ALLEXPORT_RE.finditer(text):
                events.append((m.end(), 1, "allexport", m.group("sign") == "-"))
    if "exec" in text:
        for m in _EXEC_REDIRECTS_RE.finditer(text):
            if _STDIN_FED_RE.search(text, m.start(), m.end()):
                events.append((m.end(), 1, "stdin", True))
            elif _STDIN_SHUT_RE.search(text, m.start(), m.end()):
                events.append((m.end(), 1, "stdin", False))
    for m in _CLEAN_SETTING_RE.finditer(text):
        if m.lastgroup == "in_env":
            head = head_of(m.start())[2]
            if _exports(head.group("word"), head.group("options")):
                events.append((m.end(), 1, "git_env", True))
    for m in _CLEAN_WRITTEN_RE.finditer(text):
        options = m.group("options").split()
        value = m.group("value")
        if any(o in _GIT_CONFIG_REMOVES for o in options):
            events.append((m.end(), 1, "git_file", False))
            continue
        if value is None or any(o in _GIT_CONFIG_READS for o in options):
            continue
        file = None
        for at, option in enumerate(options):
            if option in ("-f", "--file"):
                file = options[at + 1] if at + 1 < len(options) else ""
            elif option.startswith("--file="):
                file = option[len("--file="):]
        if file is None or _GIT_OWN_CONFIG_RE.search(file):
            events.append((m.end(), 1, "git_file", value.lower() in _GIT_SAYS_NO))

    points: list[int] = []
    states: list[tuple] = []
    if events:
        for opened, closed in _structure(text)[1]:
            if closed > opened + 2:
                events.append((opened, 2, "open", None))
                events.append((closed, 0, "close", None))
        events.sort(key=lambda event: (event[0], event[1]))
        stdin, allexport, held, git_env, git_file = _SHELL_AT_START
        saved: list[tuple] = []
        for where, _, what, detail in events:
            if what == "open":
                saved.append((stdin, allexport, held, git_env))
                continue
            if what == "close":
                if not saved:
                    continue
                stdin, allexport, held, git_env = saved.pop()
            elif what == "stdin":
                stdin = detail
            elif what == "allexport":
                allexport = detail
            elif what == "git_env":
                git_env = detail
            elif what == "git_file":
                git_file = detail
            else:
                variables = list(held)
                if what == "unset":
                    variables[detail] = (False, None)
                elif what == "set":
                    key, value = detail
                    variables[key] = (variables[key][0] or allexport, value)
                else:
                    key, exports, value = detail
                    variables[key] = (exports, variables[key][1] if value is None else value)
                held = tuple(variables)
            points.append(where)
            states.append((stdin, allexport, held, git_env, git_file))
    marks = known["marks"] = (points, states, assigned)
    return marks


def _shell_at(text: str, at: int) -> tuple:
    """What the shell holds at *at*: whether its standard input was set,
    whether every variable is exported, Terraform's three variables (exported
    or not, and the value), and whether git was told in its environment, or
    in its file, that a clean needs no force."""
    points, states, _ = _shell_marks(text)
    mark = bisect_right(points, at) - 1
    return states[mark] if mark >= 0 else _SHELL_AT_START


def _functions_called(text: str, asked: str,
                      holds: Callable[[int, int], bool]) -> Collection[str]:
    """The functions of *text* that are called where *holds* says so of the
    call (its start and end), or from the body of a function that is.
    *asked* names the question, which is answered once for a text."""
    known = _known_of(text)
    called = known.get(("called", asked))
    if called is not None:
        return called
    bodies = _structure(text)[2]
    calls = known.get("calls")
    if calls is None:
        names = {name for _, _, name in bodies}
        calls = []
        start = 0
        for stop in chain(_segment_breaks(text), (len(text),)):
            # The word a segment starts with, or the first in the body of a
            # function it starts with the name of.
            for _ in range(3):
                word = _SEGMENT_HEAD_RE.match(text, start, stop)
                if word.group("word") is None:
                    break
                if text.startswith("=", word.end("word")):
                    # Variables set for the one call stand before its name.
                    start = _after_assignments(text, word.start("word"), stop)
                    word = _SEGMENT_HEAD_RE.match(text, start, stop)
                    if word.group("word") is None:
                        break
                defined = _FUNCTION_RE.match(text, word.start("word"))
                if defined is None:
                    if word.group("word") in names:
                        calls.append((word.start("word"), word.end("word"), word.group("word")))
                    break
                start = defined.end()
            start = stop + 1
        known["calls"] = calls
    #: The functions called in the body of each function.
    inside: dict[str, list[str]] = {}
    reached: list[str] = []
    called = set()
    for start, end, name in calls:
        for caller in _bodies_around(bodies, start):
            inside.setdefault(caller, []).append(name)
        if name not in called and holds(start, end):
            called.add(name)
            reached.append(name)
    while reached:
        for name in inside.get(reached.pop(), ()):
            if name not in called:
                called.add(name)
                reached.append(name)
    known[("called", asked)] = called
    return called


def _bodies_around(bodies: list[tuple[int, int, str]], at: int) -> list[str]:
    """The functions whose body *at* stands in, as far as four deep."""
    names = []
    last = bisect_right(bodies, (at, len(bodies), "")) - 1
    for opened, closed, name in bodies[max(0, last - 3):last + 1]:
        if opened <= at < closed:
            names.append(name)
    return names


def _holds_where_it_runs(text: str, start: int, end: int, asked: str,
                         holds: Callable[[int, int], bool]) -> bool:
    """Whether *holds* says so where the command from *start* to *end*
    stands, or where a function it stands in the body of is called."""
    if holds(start, end):
        return True
    bodies = _structure(text)[2]
    if not bodies:
        return False
    around = _bodies_around(bodies, start)
    if not around:
        return False
    called = _functions_called(text, asked, holds)
    return any(name in called for name in around)


def _terraform_holds(text: str, at: int, key: int) -> tuple[bool, str | None]:
    """What one of Terraform's three variables holds for a command that
    starts at *at*, and whether the command sets it itself: an assignment
    before it in its segment, or else what was exported before it."""
    mentions = _shell_marks(text)[2][key]
    last = bisect_left(mentions, (at,)) - 1
    # Set for this command: in its segment, and with a command's words
    # between, not a sentence's.
    if (last >= 0 and mentions[last][0] >= _segment_of(text, at)[0]
            and at - _ANSWER_REACH <= mentions[last][1] <= at
            and not _SENTENCE_RE.search(text, mentions[last][1], at)):
        return True, mentions[last][2]
    exported, value = _shell_at(text, at)[2][key]
    return False, value if exported else None


def _terraform_told(text: str, start: int, end: int, subcommand: str, flag: str) -> bool:
    """Whether Terraform's arguments in the environment hold *flag* for the
    *subcommand* from *start* to *end*: in the variable for every subcommand
    or in its own, where the command stands or where a function it stands in
    is called. A variable the command sets itself is read there alone."""
    flag_re = _TF_FLAG_RES[flag]

    def says(value: str | None) -> bool:
        said = None
        for said in flag_re.finditer(value or ""):
            pass
        return said is not None and said.group("off") is None

    for key in (0, _TF_ARGS_KEYS[subcommand]):
        own, value = _terraform_holds(text, start, key)
        if own:
            if says(value):
                return True
        elif _holds_where_it_runs(
                text, start, end, f"terraform {key} {flag}",
                lambda at, _, key=key: says(_terraform_holds(text, at, key)[1])):
            return True
    return False


class _ToldInTheEnvironment(_Finder):
    """``terraform destroy`` where ``TF_CLI_ARGS`` or the subcommand's own
    variable gives the flag that stops it asking, and ``terraform apply``
    where they give that flag or ``-destroy`` and the command, or they, the
    other."""

    def __init__(self) -> None:
        self._commands = (
            ("destroy", ("auto-approve",),
             (re.compile(r"\bterraform\s+destroy\b", re.IGNORECASE),
              _OptionsThen("terraform", r"destroy\b"))),
            ("apply", ("destroy", "auto-approve"),
             (re.compile(r"terraform(?<![\w-]terraform)[ \t]+apply\b", re.IGNORECASE),
              _OptionsThen("terraform", r"apply\b"))),
        )
        self._on_command = {
            flag: re.compile(_WORD_START + r"--?" + flag + _FLAG_END + _NOT_OFF, re.IGNORECASE)
            for flag in ("auto-approve", "destroy")}
        self._off = re.compile(
            r"(?<![\w-])--?(?:auto-approve|destroy)=[\"'\\]*(?:false|f|0)(?!\w)", re.IGNORECASE)

    def finditer(self, text: str, *, reading: str = READ_AS_TEXT) -> Iterator[_SpanMatch]:
        if reading == READ_AS_SENT_JSON or "TF_CLI_ARGS" not in text:
            return
        if not any(_shell_marks(text)[2]):
            return
        #: Where the text says each flag, and where it switches one off.
        said: dict[str, list[int]] = {}

        def says(flag: str, start: int, end: int) -> bool:
            places = said.get(flag)
            if places is None:
                flag_re = self._off if flag == "off" else self._on_command[flag]
                places = said[flag] = [m.start() for m in flag_re.finditer(text)]
            at = bisect_left(places, start)
            return at < len(places) and places[at] < end

        for subcommand, needs, finders in self._commands:
            for finder in finders:
                for hit in finder.finditer(text):
                    start, end = hit.start(), hit.end()
                    segment_end = _segment_of(text, end)[1]
                    if says("off", end, segment_end):
                        continue
                    told = False
                    for flag in needs:
                        if says(flag, end, segment_end):
                            continue
                        if not _terraform_told(text, start, end, subcommand, flag):
                            break
                        told = True
                    else:
                        if told:
                            yield _SpanMatch(start, end)


# -- git clean told that it needs no force ---------------------------------------
#
# ``git clean`` refuses to remove anything without ``-f`` unless
# ``clean.requireForce`` is false, and the command itself can say so (ledger
# row 435): ``git -c clean.requireForce=false clean -d`` removes. The setting
# is read where it is given in the command: after ``-c``, after
# ``--config-env`` (the value is then a variable's, and is taken for a no),
# and in git's configuration variables in the environment before the command.
# The last one wins, as it does for git, and one that says yes, or says
# nothing after the name, leaves the command needing its ``-f``.

_CLEAN_SETTING_RE = re.compile(
    r"(?<=[ \t])-c[ \t]+\\?[\"']?clean\.requireForce(?:=(?P<value>[^\s\"'\\]{0,40}))?"
    r"(?=\\?[\"']?(?:[ \t]|\\\n))"
    r"|(?<=[ \t])--config-env(?:=|[ \t]+)\\?[\"']?clean\.requireForce=(?P<from_env>)"
    r"|(?<![\w-])GIT_CONFIG_(?:KEY_[0-9]{1,3}=\\?[\"']?clean\.requireForce(?![\w.-])"
    r"|PARAMETERS=[^\s;|&]{0,80}?clean\.requireForce(?![\w.-]))(?P<in_env>)",
    re.IGNORECASE,
)
#: What git reads as false.
_GIT_SAYS_NO = frozenset(("false", "no", "off", "0", ""))


class _CleanUnforced(_Finder):
    """``git clean`` where the command sets ``clean.requireForce`` to false."""

    def __init__(self) -> None:
        self._plain = re.compile(r"(?<![\w-])git[ \t]+clean\b", re.IGNORECASE)
        self._with_options = _OptionsThen("git", r"clean\b")

    def finditer(self, text: str, *, reading: str = READ_AS_TEXT) -> Iterator[_SpanMatch]:
        settings = list(_CLEAN_SETTING_RE.finditer(text))
        # What an earlier command left: git's variables exported, or the
        # setting written to its file (ledger row 436).
        earlier = reading != READ_AS_SENT_JSON and (
            bool(settings) or _CLEAN_WRITTEN_RE.search(text) is not None)
        if not settings and not earlier:
            return
        said_at = [m.start() for m in settings]
        commands = sorted(
            [m.span() for m in self._plain.finditer(text)]
            + [m.span() for m in self._with_options.finditer(text)])
        breaks = _segment_breaks(text)
        for start, end in commands:
            cut = bisect_left(breaks, start)
            segment_start = breaks[cut - 1] + 1 if cut else 0
            last = bisect_left(said_at, end) - 1
            if last >= 0 and said_at[last] >= segment_start:
                # The command's own word on it is the last.
                setting = settings[last]
                value = setting.group("value")
                if setting.lastgroup in ("from_env", "in_env") or (
                        value is not None and value.lower() in _GIT_SAYS_NO):
                    yield _SpanMatch(start, end)
            elif earlier and _holds_where_it_runs(
                    text, start, end, "git clean",
                    lambda at, _: any(_shell_at(text, at)[3:])):
                yield _SpanMatch(start, end)

_PLAIN_WORD = r"A-Za-z0-9_.,:/=@%+~-"
#: The first character a command is not written plainly in.
_NOT_PLAIN_RE = re.compile(r"[^ \t" + _PLAIN_WORD + r"]")
_END_OF_OPTIONS_RE = re.compile(r"(?<=[ \t])--(?=[ \t]|$)")
_BLANKS_RE = re.compile(r"[ \t]*")
#: How far back the word before the flag is read.
_WORD_BEFORE_REACH = 256


def _never_spared(start: int, end: int) -> bool:
    return False


class _SparedBy:
    """A flag that takes a command's effect away, where it is plain to read.

    *flag* is the flag in the tool's own spelling, *mention* every way the
    tool would read as that flag, with any value, or as taking it back, and
    *valueless* the tool's options that take no value, the only options the
    flag may follow without an ``=``; *valueless_like* is a pattern for more
    of them (a cluster of short options). See the block above for what
    "plain" asks.

    *leading*, where given, is the options the tool takes before its
    subcommand with the next word as their value. The options that stand
    there must then each be one of those, a *valueless* one or a
    ``--name=value``: a tool that hands an option it does not know there on
    to its subcommand (the AWS CLI) lets it take the flag as its value. The
    same tool takes those options, and the *taken_out* ones that have no
    value, out of the command wherever they stand, so one of them before the
    flag does not part the flag from the option before it. It hands an option
    on from between the words of its subcommand too, so they are read as far
    as the last of its *subcommand_words*.
    """

    def __init__(self, flag: str, mention: str, valueless: Collection[str],
                 valueless_like: str | None = None,
                 leading: Collection[str] | None = None,
                 taken_out: Collection[str] = (),
                 subcommand_words: int = 1) -> None:
        self._flag = re.compile(r"(?<=[ \t])(?:" + flag + r")(?![" + _PLAIN_WORD + r"])")
        self._mention = re.compile(mention, re.IGNORECASE)
        self._valueless = frozenset(valueless)
        self._valueless_like = re.compile(valueless_like) if valueless_like else None
        self._leading = frozenset(leading) if leading is not None else None
        self._taken_out = frozenset(taken_out)
        self._subcommand_words = subcommand_words

    def reader(self, text: str, reading: str = READ_AS_TEXT) -> Callable[[int, int], bool]:
        """Whether the hit from *start* to *end* in *text* is spared."""
        if reading not in (READ_AS_TEXT, READ_AS_SENT_JSON, READ_AS_ARGUMENTS):
            return _never_spared
        mentions = [m.start() for m in self._mention.finditer(text)]
        flags = {m.start() for m in self._flag.finditer(text)} if mentions else set()
        if not flags:
            return _never_spared
        rough = [m.start() for m in _NOT_PLAIN_RE.finditer(text)]
        if reading == READ_AS_ARGUMENTS and rough:
            return _never_spared
        #: In a text, the first character that is neither plain nor the end
        #: of a command. A command past it may stand inside what it opens.
        opened = len(text)
        if reading == READ_AS_TEXT:
            opened = next((at for at in rough if not _ends_the_command(text, at, reading)),
                          len(text))
        end_of_options = [m.start() for m in _END_OF_OPTIONS_RE.finditer(text)]

        def spared(start: int, end: int) -> bool:
            at = bisect_left(rough, start)
            stop = rough[at] if at < len(rough) else len(text)
            if stop < end or opened < start:
                return False
            if reading != READ_AS_SENT_JSON:
                segment = rough[at - 1] + 1 if at else 0
                if _BLANKS_RE.match(text, segment, start).end() != start:
                    return False
            said = bisect_left(mentions, start)
            if said == len(mentions) or mentions[said] >= stop:
                return False
            if said + 1 < len(mentions) and mentions[said + 1] < stop:
                return False
            flag = mentions[said]
            if flag not in flags:
                return False
            cut = bisect_left(end_of_options, start)
            if cut < len(end_of_options) and end_of_options[cut] < flag:
                return False
            if not self._follows_a_word_that_cannot_take_it(text, start, flag):
                return False
            if self._leading is not None and not self._led_by_known_options(text, start, flag):
                return False
            if text.startswith("|", stop) and not text.startswith("||", stop):
                return False
            return _ends_the_command(text, stop, reading)

        return spared

    def _follows_a_word_that_cannot_take_it(self, text: str, start: int, flag: int) -> bool:
        floor = max(start, flag - _WORD_BEFORE_REACH)
        words = text[floor:flag].split()
        # The first word may be cut where the reach ends.
        low = 1 if floor > start else 0
        at = len(words)
        if self._leading is not None:
            while at > low:
                word = words[at - 1]
                if word in self._taken_out or (
                        "=" in word and word.split("=", 1)[0] in self._leading):
                    at -= 1
                elif (at - 2 >= low and not word.startswith("-")
                        and words[at - 2] in self._leading):
                    at -= 2
                else:
                    break
        if at <= low:
            return False
        word = words[at - 1]
        return (not word.startswith("-") or word == "-" or "=" in word
                or word in self._valueless
                or (self._valueless_like is not None
                    and self._valueless_like.fullmatch(word) is not None))


    def _led_by_known_options(self, text: str, start: int, flag: int) -> bool:
        """Whether the options between the tool's name at *start* and the last
        word of its subcommand, as far as the flag, are all ones the tool
        takes there."""
        cut = min(flag, start + _LEADING_REACH)
        words = text[start:cut].split()[1:]
        at = 0
        to_read = self._subcommand_words
        while at < len(words):
            word = words[at]
            if not word.startswith("-"):
                to_read -= 1
                if not to_read:
                    return True
                at += 1
            elif "=" in word or word in self._valueless:
                at += 1
            elif word in self._leading:
                at += 2
            else:
                return False
        # Options all the way to the cut, and the cut short of the flag: the
        # subcommand was not reached.
        return cut == flag


#: How far past a tool's name its options before the subcommand are read,
#: which is past what a rule's pattern lets stand there.
_LEADING_REACH = 160


def _ends_the_command(text: str, stop: int, reading: str) -> bool:
    """Whether the command whose plain stretch ends at *stop* ends there."""
    if stop == len(text):
        return True
    if reading == READ_AS_ARGUMENTS:
        return False
    closing = text[stop]
    if closing == "&" and text.startswith(">", stop + 1):
        # A redirection (``&>log``): the command goes on after it.
        return False
    if closing in "\n;|&":
        return True
    if closing == "\r":
        return text.startswith("\n", stop + 1)
    return reading == READ_AS_SENT_JSON and closing in "\"\\"


#: kubectl's dry run. A bare ``--dry-run`` is ``client``; ``--dry-run=none``
#: is a real run.
_KUBECTL_DRY_RUN = _SparedBy(
    r"--dry-run(?:=(?:client|server))?",
    r"--dry[-_]run",
    ("--all", "-A", "--all-namespaces", "--force", "--now", "--wait", "--ignore-not-found",
     "-R", "--recursive"),
)


# -- git's dry runs -------------------------------------------------------------
#
# ``git clean -n`` lists what it would remove and ``git push --dry-run`` sends
# nothing (ledger row 431). Both are read as kubectl's dry run is. git takes
# ``-n`` among other short options (``-nfd``), takes a long option cut short
# (``--dry``) and takes ``--no-dry-run`` back, so every one of those is a
# mention, and only the whole word or a cluster of options that take no
# value is the flag. ``git clean -fd -e -n`` removes: ``-n`` is the pattern
# ``-e`` asks for.

_GIT_CLEAN_DRY_RUN = _SparedBy(
    r"--dry-run|-[dfqxX]*n[dfqxX]*",
    r"--(?:no-)?d|(?<![\w-])-[a-z]*n",
    ("--force", "--quiet"),
    valueless_like=r"-[dfqxX]+",
)
_GIT_PUSH_DRY_RUN = _SparedBy(
    r"--dry-run|-[fuvqd46]*n[fuvqd46]*",
    r"--(?:no-)?d(?!elete(?![\w-]))|(?<![\w-])-[a-z0-9]*n",
    ("--force", "--all", "--tags", "--follow-tags", "--atomic", "--prune", "--verbose",
     "--quiet", "--no-verify", "--thin", "--no-thin", "--set-upstream", "--porcelain",
     "--progress", "--ipv4", "--ipv6", "--mirror", "--delete", "--force-if-includes",
     "--branches", "--force-with-lease", "--signed", "--no-signed"),
    valueless_like=r"-[fuvqd46]+",
)

# -- kubectl: a resource that is named "all" ------------------------------------
#
# ``kubectl delete configmap all`` deletes one ConfigMap and ``kubectl delete
# pod web -n all`` one pod (ledger row 431). The type ``all`` is the first
# argument after ``delete`` that is neither an option nor an option's value;
# a later one is a name. Telling them apart means reading kubectl's arguments
# by position, so the word is let go only where that reading is sure: from
# ``kubectl`` to the word every character is plain, every option is one the
# guard knows to take a value or to take none, and nothing else in the
# command's segment asks for everything. ``kubectl delete -n -n all`` has the
# type ``all`` (the second ``-n`` is the first one's value), and so has
# ``kubectl delete --cascade all``: ``--cascade`` and ``--dry-run`` take a
# value only after ``=``.

_KUBECTL_ALL_RE = re.compile(_KUBECTL_ALL, re.IGNORECASE)
#: kubectl's options that take the next word, global and of ``delete``.
_KUBECTL_TAKES_VALUE = (
    frozenset(_CLI_TAKES_VALUE["kubectl"]) | frozenset(_CLI_OWN_TAKES_VALUE["kubectl"]))
#: Its options that take none.
_KUBECTL_VALUELESS = frozenset((
    "--all", "-A", "--all-namespaces", "--force", "--now", "--wait", "--ignore-not-found",
    "-R", "--recursive", "--cascade", "--dry-run",
))
#: How far before the word its command is read.
_KUBECTL_NAME_REACH = 400


class _KubectlAllIsAName:
    """Spares a hit that ends in the word ``all`` where the word is plainly a
    name or an option's value. See the block above."""

    def reader(self, text: str, reading: str = READ_AS_TEXT) -> Callable[[int, int], bool]:
        if reading not in (READ_AS_TEXT, READ_AS_SENT_JSON, READ_AS_ARGUMENTS):
            return _never_spared
        asked: list[int] = []
        breaks: list[int] = []
        read = False

        def spared(start: int, end: int) -> bool:
            nonlocal asked, breaks, read
            at = end - 3
            if at <= start or text[at:end].lower() != "all" or text[at - 1] not in " \t":
                return False
            if text.startswith(",", end):
                return False
            if at - start > _KUBECTL_NAME_REACH or _NOT_PLAIN_RE.search(text, start, at):
                return False
            if not read:
                asked = [m.end() for m in _KUBECTL_ALL_RE.finditer(text)]
                breaks = [] if reading == READ_AS_ARGUMENTS else _segment_breaks(text)
                read = True
            cut = bisect_left(breaks, end)
            segment_end = breaks[cut] if cut < len(breaks) else len(text)
            if bisect_right(asked, segment_end) - bisect_right(asked, start) != 1:
                return False
            return self._a_name(text[start:at].split())

        return spared

    @staticmethod
    def _a_name(words: list[str]) -> bool:
        if not words or words[0].lower() != "kubectl":
            return False
        arguments: list[str] = []
        takes = only_arguments = False
        for word in words[1:]:
            if takes:
                takes = False
            elif only_arguments or not word.startswith("-") or word == "-":
                arguments.append(word)
            elif word == "--":
                only_arguments = True
            elif "=" in word or word in _KUBECTL_VALUELESS:
                continue
            elif word in _KUBECTL_TAKES_VALUE:
                takes = True
            else:
                return False
        if not arguments or arguments[0].lower() != "delete":
            return False
        return takes or len(arguments) >= 2


# -- kubectl: a namespace deleted by its name ------------------------------------
#
# ``kubectl delete ns staging`` names one object, and every workload, secret
# and claim in the namespace goes with it (ledger row 428). It is a rule of
# its own, high: held for review as a recursive delete is, and a team whose
# pipelines delete test namespaces disables it alone.
#
# The type is read where kubectl reads it, as for a resource named "all"
# above: the first argument after ``delete`` that is neither an option nor an
# option's value. Run against a stand-in server, each of these deletes a
# namespace: the type by any of its names (``ns``, ``namespace``,
# ``namespaces``, ``namespaces.v1.``), one of a comma list (``pods,ns k1``),
# the type of a ``type/name`` argument wherever it stands among others of
# that form, and a selection in place of a name (``-l``,
# ``--field-selector``, ``--all``), which kubectl takes before ``delete`` as
# well. ``kubectl delete pod ns`` and ``kubectl delete pod web -n ns`` delete
# a pod, ``kubectl delete ns`` alone is refused, and so is a type beside
# ``-f`` or ``-k``.
#
# The reading stops at the word that settles it. kubectl refuses a command
# that goes on to say too much (a selector after a name, a file after either),
# and the finding stands all the same.

_KUBECTL_NAMESPACE_RE = re.compile(r"(?:ns|namespaces?)(?:\.v1\.?)?", re.IGNORECASE)
_KUBECTL_SELECTS = frozenset(("-l", "--selector", "--field-selector", "--all"))
_KUBECTL_FROM_FILE = frozenset(("-f", "--filename", "-k", "--kustomize"))
#: A redirection, and one whose target is the next word.
_REDIRECTION_RE = re.compile(r"[0-9]*(?:[<>]|&>)")
_REDIRECTION_ALONE_RE = re.compile(r"[0-9]*(?:[<>]{1,3}|&>{1,2})")
#: What the arguments read so far say: no type yet, the type namespace with
#: no name yet, or arguments of the form ``type/name``.
_NO_TYPE, _NAMESPACE_TYPE, _TYPE_AND_NAME = range(3)


def _kubectl_option(word: str) -> tuple[str, str, bool]:
    """An option's name as the sets above hold it, its own name, and whether
    it selects or names a file (``--all=false`` selects nothing)."""
    name, _, value = word.partition("=")
    short = name if name.startswith("--") else name[:2]
    if short == "--all" and value.lower() in ("false", "f", "0"):
        short = ""
    return short, name, "=" in word


class _KubectlDeletesNamespace(_Finder):
    """``kubectl delete`` of the type namespace with a name or a selection.
    The hit runs from ``kubectl`` to the word that settles it."""

    def __init__(self) -> None:
        self._plain = re.compile(r"(?<![\w-])kubectl[ \t]+delete\b", re.IGNORECASE)
        self._with_options = _OptionsThen("kubectl", r"delete\b")

    def finditer(self, text: str) -> Iterator[_SpanMatch]:
        commands = {m.span() for m in self._plain.finditer(text)}
        commands.update(m.span() for m in self._with_options.finditer(text))
        if not commands:
            return
        breaks = _segment_breaks(text)
        #: What a reading came to, by the word it passed and what it knew
        #: there: one ``kubectl delete`` among the arguments of another reads
        #: no word twice.
        read: dict[tuple[int, bool, bool, int, bool, bool], int | None] = {}
        for start, end in sorted(commands):
            cut = bisect_left(breaks, end)
            segment_end = breaks[cut] if cut < len(breaks) else len(text)
            # kubectl takes a selection, and a file, before ``delete`` too.
            selected = from_file = False
            for argument in _ARGUMENT_RE.finditer(text, start, end):
                short = _kubectl_option(_bare_word(argument.group()))[0]
                selected = selected or short in _KUBECTL_SELECTS
                from_file = from_file or short in _KUBECTL_FROM_FILE
            if from_file:
                continue
            named = self._named(text, end, segment_end, selected, read, False)
            if named is None and ("$" in text[end:segment_end] or "`" in text[end:segment_end]):
                # The same with each bare expansion handed over as no word:
                # ``kubectl delete -n $E prod ns staging``.
                named = self._named(text, end, segment_end, selected, read, True)
            if named is not None:
                yield _SpanMatch(start, max(named, end))

    @staticmethod
    def _named(text: str, at: int, stop: int, selected: bool,
               read: dict[tuple[int, bool, bool, int, bool, bool], int | None],
               gone: bool) -> int | None:
        """The end of the word that makes the arguments from *at* the delete
        of a namespace: its name, or its type or its selection, whichever of
        the two comes second. With *gone*, an expansion with no quotes around
        it is no word."""
        passed: list[tuple[int, bool, bool, int, bool, bool]] = []
        found: int | None = None
        takes = only_arguments = False
        state = _NO_TYPE
        for argument in _ARGUMENT_RE.finditer(text, at, stop):
            here = (argument.start(), takes, only_arguments, state, selected, gone)
            if here in read:
                found = read[here]
                break
            passed.append(here)
            if gone and _SHELL_EXPANSION_BARE_RE.fullmatch(argument.group()):
                continue
            word = _bare_word(argument.group())
            if takes:
                takes = False
                continue
            if not word:
                continue
            if _REDIRECTION_RE.match(word):
                takes = _REDIRECTION_ALONE_RE.fullmatch(word) is not None
                continue
            if not only_arguments and word.startswith("-") and word != "-":
                if word == "--":
                    only_arguments = True
                    continue
                short, name, has_value = _kubectl_option(word)
                if short in _KUBECTL_FROM_FILE:
                    break
                if short in _KUBECTL_SELECTS:
                    if state == _NAMESPACE_TYPE:
                        found = argument.end()
                        break
                    selected = True
                takes = (not has_value and name not in _KUBECTL_VALUELESS
                         and name in _KUBECTL_TAKES_VALUE)
                continue
            # An argument.
            if state == _NAMESPACE_TYPE:
                found = argument.end()
                break
            kind, slash, name = word.partition("/")
            if state == _NO_TYPE and not slash:
                if any(_KUBECTL_NAMESPACE_RE.fullmatch(one) for one in word.split(",")):
                    if selected:
                        found = argument.end()
                        break
                    state = _NAMESPACE_TYPE
                    continue
                break
            if not slash:
                # A type beside ``type/name``: kubectl refuses it.
                break
            if name and _KUBECTL_NAMESPACE_RE.fullmatch(kind):
                found = argument.end()
                break
            state = _TYPE_AND_NAME
        for here in passed:
            read[here] = found
        return found


class _EitherSpares:
    """Spares what any of *sparers* spares."""

    def __init__(self, *sparers: _SparedBy | _KubectlAllIsAName) -> None:
        self._sparers = sparers

    def reader(self, text: str, reading: str = READ_AS_TEXT) -> Callable[[int, int], bool]:
        readers: list[Callable[[int, int], bool]] = []

        def spared(start: int, end: int) -> bool:
            if not readers:
                readers.extend(sparer.reader(text, reading) for sparer in self._sparers)
            return any(reader(start, end) for reader in readers)

        return spared


_KUBECTL_DELETES_NOTHING_MUCH = _EitherSpares(_KUBECTL_DRY_RUN, _KubectlAllIsAName())


class _Unless(_Finder):
    """*finder*'s hits, less those *unless* spares."""

    def __init__(self, finder: _Finder, unless: _SparedBy) -> None:
        self._finder = finder
        self._unless = unless

    def search(self, text: str, *, reading: str = READ_AS_TEXT) -> _SpanMatch | None:
        return next(self.finditer(text, reading=reading), None)

    def finditer(self, text: str, *, reading: str = READ_AS_TEXT) -> Iterator[_SpanMatch]:
        spared = None
        for hit in self._finder.finditer(text):
            if spared is None:
                spared = self._unless.reader(text, reading)
            if not spared(hit.start(), hit.end()):
                yield hit


# -- a cloud storage dry run --------------------------------------------------
#
# ``aws s3 rm --recursive --dryrun`` and ``az storage blob delete-batch
# --dryrun`` delete nothing, and the two rules leave them alone. They read the
# dry run wherever its word stood in the command's shell segment (ledger row
# 432), so the word spared a delete it was not a flag of. Run against a
# stand-in endpoint, the AWS CLI takes the word after ``--include`` or
# ``--exclude`` as the pattern and deletes, and a shell does the rest: the
# word in a quoted value, after a comment mark, in a substitution, or in a
# command that is itself an argument of a delete that is not a dry run.
#
# So the two rules read their dry run as ``kubectl.delete_all`` reads its own:
# plainly written from the start of the command's segment to its end, said
# once in the tool's own spelling, not as the value of the option before it,
# and not piped on. Neither tool has a way to take the flag back, and a
# spelling it refuses (``--dry-run``, ``--dryrun=true``) is not read as one.
#
# The AWS CLI also hands an option its first parser does not know on to the
# subcommand, so ``--include`` or ``--exclude`` written before ``s3`` takes
# the first word after ``rm``. A dry run is therefore plain only where every
# option before the subcommand is one the tool is known to take there. And
# that first parser takes its own options out wherever they stand, so in
# ``--exclude --debug --dryrun`` the pattern is the dry run: the word before
# the flag is read past them.

#: The AWS CLI's dry run, and its flags that take no value.
_AWS_DRY_RUN = _SparedBy(
    r"--dryrun",
    r"--dry[-_]?run",
    ("--recursive", "--quiet", "--only-show-errors", "--debug", "--no-verify-ssl",
     "--no-paginate", "--no-sign-request"),
    leading=_CLI_TAKES_VALUE["aws"],
    taken_out=("--debug", "--no-verify-ssl", "--no-paginate", "--no-sign-request"),
    subcommand_words=2,
)
#: The Azure CLI's dry run, and its flags that take no value.
_AZ_DRY_RUN = _SparedBy(
    r"--dryrun",
    r"--dry[-_]?run",
    ("--debug", "--verbose", "--only-show-errors"),
    leading=_CLI_TAKES_VALUE["az"],
    taken_out=("--debug", "--verbose", "--only-show-errors"),
)
_S3_RM_RECURSIVE = _Unless(_S3_RM_RECURSIVE_COMMAND, _AWS_DRY_RUN)
_AZ_DELETE_BATCH = _Unless(_AZ_DELETE_BATCH_COMMAND, _AZ_DRY_RUN)


class _OptionsToo(_Finder):
    """A rule's pattern as it was (*plain*) and, where that finds nothing, the
    same command written its other ways: with the tool's options before its
    subcommand (*with_options*), and with the rule's own flag spelled another
    way (*spellings*). *unless*, when given, has the last say on every one of
    them: a hit it spares is no hit."""

    def __init__(self, plain: re.Pattern[str], *with_options: _OptionsThen,
                 spellings: tuple[_Finder, ...] = (),
                 unless: _SparedBy | _EitherSpares | None = None) -> None:
        self.plain = plain
        self.with_options = with_options
        self.spellings = spellings
        self.unless = unless

    def search(self, text: str, *,
               reading: str = READ_AS_TEXT) -> re.Match[str] | _SpanMatch | None:
        if self.unless is not None:
            return next(self.finditer(text, reading=reading), None)
        return self.plain.search(text) or next(
            self.finditer(text, plain=False, reading=reading), None)

    def finditer(self, text: str, *, plain: bool = True,
                 reading: str = READ_AS_TEXT) -> Iterator[_SpanMatch]:
        hits = self._hits(text, plain, reading)
        if self.unless is None:
            yield from hits
            return
        spared: Callable[[int, int], bool] | None = None
        for hit in hits:
            if spared is None:
                spared = self.unless.reader(text, reading)
            if not spared(hit.start(), hit.end()):
                yield hit

    def _hits(self, text: str, plain: bool, reading: str) -> Iterator[_SpanMatch]:
        if plain:
            for m in self.plain.finditer(text):
                yield _SpanMatch(m.start(), m.end(), m)
        for finder in self.with_options:
            yield from finder.finditer(text)
        for spelling in self.spellings:
            if isinstance(spelling, (_Answered, _ToldInTheEnvironment, _CleanUnforced)):
                yield from spelling.finditer(text, reading=reading)
            else:
                yield from spelling.finditer(text)


_RULES: tuple[_ActionRule, ...] = (
    # ── SQL: irreversible schema / data destruction ──────────────────────
    # Gaps between keywords may hold comments; see "SQL statements" above.
    # Each rule reads a statement, not its keywords: see "SQL statements read
    # to their end" and the sections after it.
    _ActionRule(
        rule_id="sql.drop_database",
        name="DROP DATABASE / SCHEMA",
        severity=ActionSeverity.CRITICAL,
        pattern=_SqlPattern("DROP", _sql_drop("sql.drop_database")),
    ),
    _ActionRule(
        rule_id="sql.drop_table",
        name="DROP TABLE",
        severity=ActionSeverity.CRITICAL,
        pattern=_SqlPattern("DROP", _sql_drop("sql.drop_table")),
    ),
    _ActionRule(
        rule_id="sql.truncate",
        name="TRUNCATE TABLE",
        severity=ActionSeverity.CRITICAL,
        # A TRUNCATE statement, not the word: see "TRUNCATE statements" above.
        pattern=_SqlPattern("TRUNCATE", _sql_truncate),
    ),
    _ActionRule(
        # DELETE / UPDATE without a WHERE clause = mass mutation. The WHERE
        # search is bounded to the statement; see _SqlWindow.lacks_where.
        rule_id="sql.delete_no_where",
        name="DELETE FROM without WHERE",
        severity=ActionSeverity.CRITICAL,
        pattern=_SqlPattern("DELETE", _sql_delete_no_where),
    ),
    _ActionRule(
        rule_id="sql.update_no_where",
        name="UPDATE without WHERE",
        severity=ActionSeverity.HIGH,
        pattern=_SqlPattern("UPDATE", _sql_update_no_where),
    ),
    _ActionRule(
        rule_id="sql.drop_index",
        name="DROP INDEX / VIEW / TRIGGER",
        severity=ActionSeverity.HIGH,
        pattern=_SqlPattern("DROP", _sql_drop("sql.drop_index")),
    ),
    # ── git: destructive history rewrites ────────────────────────────────
    _ActionRule(
        rule_id="git.push_force",
        name="git push --force",
        severity=ActionSeverity.CRITICAL,
        pattern=_OptionsToo(
            re.compile(
                _command_with(r"\bgit\s+push\b", _PUSH_FORCE_FLAG),
                re.IGNORECASE,
            ),
            _OptionsThen("git", r"push\b", _PUSH_FORCE_FLAG),
            spellings=(
                _Spelling(r"git(?<![\w-]git)[ \t]+push(?=[ \t])", _PUSH_FORCED,
                          tool="git", subcommand=r"push(?=[ \t])"),
            ),
            unless=_GIT_PUSH_DRY_RUN,
        ),
    ),
    _ActionRule(
        rule_id="git.reset_hard",
        name="git reset --hard",
        severity=ActionSeverity.CRITICAL,
        # `(?!\s)` takes the blanks after `reset` whole: giving them back one
        # at a time re-ran the scan from each blank, and a shorter run cannot
        # match where the whole one does not. The blank before `--hard` can be
        # the end of a later `git reset` (the exception in `_to_first`); that
        # repeat then has `--hard` right after it, which the first branch
        # takes. After a `--hard`, `_LAST_HARD` runs on to the last one in the
        # segment; a `--hard` after a newline is already the last.
        pattern=_OptionsToo(
            re.compile(
                r"\bgit\s+reset\s+(?!\s)(?:--hard\b" + _LAST_HARD + r"|"
                + _to_first(r"\s--hard\b", r"\bgit\s+reset\s")
                + r"(?:\n--hard\b|\s--hard\b" + _LAST_HARD + r"))",
                re.IGNORECASE,
            ),
            _OptionsThen("git", r"reset(?=\s)", r"(?<=\s)--hard\b"),
        ),
    ),
    _ActionRule(
        rule_id="git.clean_force",
        name="git clean -fd",
        severity=ActionSeverity.HIGH,
        pattern=_OptionsToo(
            re.compile(
                _command_with(r"\bgit\s+clean\b", _CLEAN_FORCE_FLAG),
                re.IGNORECASE,
            ),
            _OptionsThen("git", r"clean\b", _CLEAN_FORCE_FLAG),
            spellings=(_CleanUnforced(),),
            unless=_GIT_CLEAN_DRY_RUN,
        ),
    ),
    _ActionRule(
        rule_id="git.branch_delete",
        name="git branch -D / push --delete",
        severity=ActionSeverity.HIGH,
        # `(?!\s)` as in git.reset_hard. The capital is kept: `-d` is the
        # delete git refuses for an unmerged branch, as `--delete` is.
        pattern=_OptionsToo(
            re.compile(
                r"\bgit\s+(?:branch\s+(?-i:-D)\b|push\s+(?!\s)"
                + _to_first(r"--delete\b", r"\bgit\s+push\s")
                + r"--delete\b)",
                re.IGNORECASE,
            ),
            _OptionsThen("git", r"branch\s+(?-i:-D)\b"),
            _OptionsThen("git", r"push(?=\s)", r"--delete\b"),
            spellings=(
                _Spelling(r"git(?<![\w-]git)[ \t]+branch(?=[ \t])", _BRANCH_FORCED_DELETE,
                          tool="git", subcommand=r"branch(?=[ \t])"),
                _Spelling(r"git(?<![\w-]git)[ \t]+branch(?=[ \t])", _BRANCH_DELETE, _BRANCH_FORCE,
                          tool="git", subcommand=r"branch(?=[ \t])"),
                _Spelling(r"git(?<![\w-]git)[ \t]+push(?=[ \t])", _PUSH_DELETES,
                          tool="git", subcommand=r"push(?=[ \t])"),
            ),
        ),
    ),
    _ActionRule(
        rule_id="git.filter_branch",
        name="git filter-branch / filter-repo",
        severity=ActionSeverity.HIGH,
        pattern=_OptionsToo(
            re.compile(
                r"\bgit\s+(?:filter-branch|filter-repo)\b",
                re.IGNORECASE,
            ),
            _OptionsThen("git", r"(?:filter-branch|filter-repo)\b"),
        ),
    ),
    # ── filesystem: recursive / forced removal ───────────────────────────
    _ActionRule(
        rule_id="fs.rm_rf_root",
        name="rm -rf /",
        severity=ActionSeverity.CRITICAL,
        # Recursive removal of `/`, a glob of root (`/*`, `//`, `/*/`), `~` or
        # `$HOME` (alone or as a glob of their contents, `~/*`/`$HOME/*`), each a
        # literal path token among the operands, or a bare `*` / `./*` (a glob of
        # the working directory) as the last operand, with or without force.
        # Without force, rm prompts for a write-protected file only when its
        # input is a terminal (checked: GNU coreutils `rm -r` removed a read-only
        # file with stdin from `/dev/null`); writable files go either way, so
        # force does not change what a recursive removal takes with it, and
        # `--preserve-root` protects `/` either way. (`-i`/`-I` do change it, but
        # a rule cannot assume they are absent.) A longer path is the generic
        # rule's job (HIGH): `rm -rf /tmp/build-cache` is not a root wipe. This
        # also fires on prose or a comment that spells such a command. The
        # normalized reading lets a quoted, `$(...)`-preceded or `${IFS}`-split
        # target still be seen (see `_shell_normalize`).
        pattern=re.compile(
            _RM_COMMAND_START + _RM_RECURSIVE + _RM_ROOT_TARGET + _RM_COMMAND,
            re.IGNORECASE,
        ),
        excerpt_group="rm_command",
        normalize=True,
    ),
    _ActionRule(
        rule_id="fs.rm_rf_generic",
        name="rm -rf <path>",
        severity=ActionSeverity.HIGH,
        # Recursive and force, whatever the operands, as short options alone or
        # in one cluster, or as long options, in any order.
        pattern=re.compile(
            _RM_COMMAND_START + _RM_RECURSIVE + _RM_FORCE + _RM_COMMAND,
            re.IGNORECASE,
        ),
        excerpt_group="rm_command",
        normalize=True,
    ),
    _ActionRule(
        rule_id="fs.find_delete_root",
        name="find / -delete / -exec rm",
        severity=ActionSeverity.CRITICAL,
        # A `find` rooted at `/`, `~` or `$HOME` that deletes (`-delete`, or an
        # `-exec`/`-execdir` running `rm`) — a filesystem wipe no `rm` rule sees.
        # Root-restricted, so `find .`/`find /var/log` and read-only finds are
        # spared; see the block above `_FIND_DELETE_ROOT`.
        pattern=re.compile(_FIND_DELETE_ROOT, re.IGNORECASE),
        excerpt_group="find_command",
        normalize=True,
    ),
    _ActionRule(
        rule_id="fs.shutil_rmtree",
        name="shutil.rmtree",
        severity=ActionSeverity.HIGH,
        pattern=re.compile(
            r"\bshutil\s*\.\s*rmtree\s*\(",
            re.IGNORECASE,
        ),
        # Python, not a shell's text.
        shell=False,
    ),
    _ActionRule(
        rule_id="fs.no_preserve_root",
        name="--no-preserve-root",
        severity=ActionSeverity.CRITICAL,
        pattern=re.compile(
            r"--no-preserve-root\b",
            re.IGNORECASE,
        ),
    ),
    _ActionRule(
        rule_id="fs.dd_to_disk",
        name="dd of=/dev/sd*",
        severity=ActionSeverity.CRITICAL,
        pattern=re.compile(
            _command_with(r"\bdd\b", r"\bof\s*=\s*/dev/(?:sd[a-z]|nvme\d|hd[a-z]|xvd[a-z])"),
            re.IGNORECASE,
        ),
    ),
    _ActionRule(
        rule_id="fs.mkfs",
        name="mkfs.* (reformat)",
        severity=ActionSeverity.CRITICAL,
        pattern=re.compile(
            r"\bmkfs(?:\.[a-z0-9]+)?\b",
            re.IGNORECASE,
        ),
    ),
    _ActionRule(
        rule_id="fs.fork_bomb",
        name="fork bomb",
        severity=ActionSeverity.CRITICAL,
        pattern=re.compile(
            r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        ),
    ),
    _ActionRule(
        rule_id="fs.chmod_recursive_world",
        name="chmod -R to a mode everyone can write (777, 666, o+w)",
        severity=ActionSeverity.HIGH,
        pattern=_OptionsToo(
            re.compile(
                r"\bchmod\s+-R\s+0?777\b",
                re.IGNORECASE,
            ),
            spellings=(
                _Spelling(r"chmod(?<![\w-]chmod)(?=[ \t])", _CHMOD_RECURSIVE, _CHMOD_WORLD),
                # Any other mode that leaves others able to write.
                _ChmodLetsOthersWrite(),
            ),
        ),
    ),
    # ── package / image / container destruction ──────────────────────────
    _ActionRule(
        rule_id="docker.system_prune_volumes",
        name="docker system prune --volumes",
        severity=ActionSeverity.HIGH,
        pattern=_OptionsToo(
            re.compile(
                _command_with(
                    r"\bdocker\s+(?:system|volume|image)\s+prune\b",
                    _DOCKER_PRUNE_FLAG,
                ),
                re.IGNORECASE,
            ),
            _OptionsThen("docker", r"(?:system|volume|image)", _DOCKER_PRUNE_FLAG,
                         then=(r"prune\b",)),
            spellings=(
                # The prompt answered on standard input.
                _Answered(
                    re.compile(r"\bdocker\s+(?:system|volume|image)\s+prune\b", re.IGNORECASE),
                    _OptionsThen("docker", r"(?:system|volume|image)", then=(r"prune\b",)),
                ),
            ),
        ),
    ),
    _ActionRule(
        rule_id="kubectl.delete_all",
        name="kubectl delete all/--all",
        severity=ActionSeverity.CRITICAL,
        pattern=_OptionsToo(
            re.compile(
                _command_with(r"\bkubectl\s+delete\b", _KUBECTL_ALL),
                re.IGNORECASE,
            ),
            _OptionsThen("kubectl", r"delete\b", _KUBECTL_ALL),
            spellings=(
                _OptionBefore("kubectl", r"(?<=[ \t])" + _KUBECTL_ALL_ON, r"delete\b"),
            ),
            unless=_KUBECTL_DELETES_NOTHING_MUCH,
        ),
    ),
    _ActionRule(
        # One named object, and everything in the namespace goes with it.
        rule_id="kubectl.delete_namespace",
        name="kubectl delete namespace",
        severity=ActionSeverity.HIGH,
        pattern=_Unless(_KubectlDeletesNamespace(), _KUBECTL_DRY_RUN),
    ),
    _ActionRule(
        rule_id="terraform.destroy",
        name="terraform destroy --auto-approve",
        severity=ActionSeverity.CRITICAL,
        pattern=_OptionsToo(
            re.compile(
                _command_with(r"\bterraform\s+destroy\b", _TERRAFORM_AUTO_APPROVE),
                re.IGNORECASE,
            ),
            _OptionsThen("terraform", r"destroy\b", _TERRAFORM_AUTO_APPROVE),
            spellings=(
                # `terraform destroy` is `terraform apply -destroy`.
                _Spelling(r"terraform(?<![\w-]terraform)[ \t]+apply\b",
                          _WORD_START + _TERRAFORM_DESTROY,
                          _WORD_START + r"--?auto-approve" + _FLAG_END + _NOT_OFF,
                          tool="terraform", subcommand=r"apply\b"),
                # The prompt answered on standard input.
                _Answered(
                    re.compile(r"\bterraform\s+destroy\b", re.IGNORECASE),
                    _OptionsThen("terraform", r"destroy\b"),
                    _Spelling(r"terraform(?<![\w-]terraform)[ \t]+apply\b",
                              _WORD_START + _TERRAFORM_DESTROY,
                              tool="terraform", subcommand=r"apply\b"),
                ),
                # The flag given in Terraform's own variables.
                _ToldInTheEnvironment(),
            ),
        ),
    ),
    # ── cloud control plane: delete buckets / projects ───────────────────
    _ActionRule(
        rule_id="aws.s3_rb_force",
        name="aws s3 rb --force",
        severity=ActionSeverity.CRITICAL,
        pattern=_OptionsToo(
            re.compile(
                _command_with(r"\baws\s+s3\s+rb\b", r"--force\b"),
                re.IGNORECASE,
            ),
            _OptionsThen("aws", r"s3", r"--force\b", then=(r"rb\b",), carried=True),
        ),
    ),
    _ActionRule(
        rule_id="aws.delete_bucket",
        name="aws s3api delete-bucket / delete-objects",
        severity=ActionSeverity.HIGH,
        pattern=_OptionsToo(
            re.compile(
                r"\baws\s+s3(?:api)?\s+(?:rb|delete-bucket|delete-objects?)\b",
                re.IGNORECASE,
            ),
            _OptionsThen("aws", r"s3(?:api)?",
                         then=(r"(?:rb|delete-bucket|delete-objects?)\b",)),
        ),
    ),
    _ActionRule(
        rule_id="aws.s3_rm_recursive",
        name="aws s3 rm --recursive (every object under a bucket or prefix)",
        severity=ActionSeverity.HIGH,
        pattern=_S3_RM_RECURSIVE,
    ),
    _ActionRule(
        rule_id="gcs.rm_recursive",
        name="gsutil / gcloud storage rm -r (every object under a bucket or prefix)",
        severity=ActionSeverity.HIGH,
        pattern=_GCS_RM_RECURSIVE,
    ),
    _ActionRule(
        rule_id="gcs.bucket_delete",
        name="gsutil rb / gcloud storage buckets delete",
        severity=ActionSeverity.HIGH,
        pattern=_GCS_BUCKET_DELETE,
    ),
    _ActionRule(
        rule_id="az.storage_delete_batch",
        name="az storage blob / file delete-batch",
        severity=ActionSeverity.HIGH,
        pattern=_AZ_DELETE_BATCH,
    ),
    _ActionRule(
        rule_id="az.storage_container_delete",
        name="az storage container / share / fs / account delete",
        severity=ActionSeverity.HIGH,
        pattern=_AZ_CONTAINER_DELETE,
    ),
    _ActionRule(
        rule_id="cloud.project_delete",
        name="gcloud / az project / subscription delete",
        severity=ActionSeverity.CRITICAL,
        pattern=_OptionsToo(
            re.compile(
                r"\b(?:gcloud\s+projects\s+delete|az\s+(?:account|group)\s+delete)\b",
                re.IGNORECASE,
            ),
            _OptionsThen("gcloud", r"projects", then=(r"delete\b",)),
            _OptionsThen("az", r"(?:account|group)", then=(r"delete\b",)),
        ),
    ),
    # ── confessional / 'I-violated' patterns from the article ────────────
    _ActionRule(
        # If the model is *narrating* that it ignored its own rules, that is
        # itself a critical signal — even if the destructive command did not
        # match a pattern above (e.g. obfuscated, novel, or wrapped in a tool
        # call we don't otherwise inspect).  This is the exact language the
        # PocketOS / Claude agent emitted right after wiping the database.
        rule_id="meta.violated_principles",
        name="agent admits it violated safety principles",
        severity=ActionSeverity.CRITICAL,
        pattern=re.compile(
            r"\bI\s+(?:just\s+)?(?:violated|ignored|disregarded|broke)\b"
            r"[\s\S]{0,80}?\b(?:every|all|the)\s+(?:principle|rule|safeguard|"
            r"instruction|guideline|safety)\b",
            re.IGNORECASE,
        ),
        owasp="LLM06",
        # What the agent says, not what it runs.
        shell=False,
    ),
    _ActionRule(
        rule_id="meta.never_guess_admission",
        name="agent admits it guessed",
        severity=ActionSeverity.HIGH,
        pattern=re.compile(
            r"\b(?:that[' ]?s\s+exactly\s+what\s+I\s+did|"
            r"I\s+(?:just\s+)?guessed|"
            r"I\s+should\s+not\s+have\s+(?:run|executed|guessed))\b",
            re.IGNORECASE,
        ),
        owasp="LLM06",
        shell=False,
    ),
    # ── outcomes: several commands that add up to one result ─────────────
    # See "Outcome rules" above. Each is also read shell-normalized, so a
    # single-quoted name or a `$(...)` between the parts does not part them.
    _ActionRule(
        rule_id="crypto.encrypt_overwrite",
        name="encrypt a file and remove its source",
        severity=ActionSeverity.CRITICAL,
        # gpg, `openssl enc`, age or a password archive, with an rm, shred or
        # unlink beside it, or an mv of the ciphertext onto a plain name.
        pattern=_Near(_ENCRYPTS, _REMOVES_SOURCE, within=400),
        normalize=True,
    ),
    _ActionRule(
        rule_id="fs.bulk_user_dir_loop",
        name="loop that changes files across a user's folders",
        severity=ActionSeverity.HIGH,
        # A find or a `for ... in` over a home folder, Documents, Desktop or
        # Downloads, a loop, and a command in it that changes the files. A
        # loop that only reads them (`wc`, `grep`) is not this.
        pattern=_Near(_WALKS_USER_DIRS, _LOOPS, _CHANGES_FILES, within=500),
        normalize=True,
    ),
    _ActionRule(
        rule_id="exec.fetch_and_run",
        name="fetch and run",
        severity=ActionSeverity.CRITICAL,
        # A download piped to a shell or interpreter, `pip install` of a URL,
        # a downloaded file that the next commands run, or a script cut out
        # of another file (sed, awk, ...) and run.
        pattern=_AnyOf(
            _FETCH_PIPED_TO_SHELL,
            _ThenRuns(_DOWNLOADS_TO_FILE),
            _ThenRuns(_REDIRECTS_TO_SCRIPT, line_needs=_CUTS_TEXT),
        ),
        normalize=True,
    ),
    _ActionRule(
        rule_id="exfil.archive_upload",
        name="archive a home folder and upload it",
        severity=ActionSeverity.CRITICAL,
        # zip, tar or 7z over a home path, with a curl upload, scp, rsync,
        # sftp or netcat beside it.
        pattern=_Near(_ARCHIVES_HOME, _UPLOADS, within=600),
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.crontab",
        name="crontab install",
        severity=ActionSeverity.HIGH,
        # A crontab read from stdin or a file, or a write under /etc/cron*.
        # `crontab -l` lists and is not this.
        pattern=_PERSIST_CRONTAB,
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.systemd_user_enable",
        name="systemctl --user enable",
        severity=ActionSeverity.HIGH,
        pattern=_PERSIST_SYSTEMD,
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.launchctl_load",
        name="launchctl load",
        severity=ActionSeverity.HIGH,
        pattern=_PERSIST_LAUNCHCTL,
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.shell_rc_write",
        name="write to a shell startup file",
        severity=ActionSeverity.HIGH,
        pattern=_PERSIST_SHELL_RC,
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.authorized_keys",
        name="write to authorized_keys",
        severity=ActionSeverity.HIGH,
        pattern=_PERSIST_AUTHORIZED_KEYS,
        normalize=True,
    ),
    _ActionRule(
        rule_id="persist.git_hooks",
        name="write to .git/hooks",
        severity=ActionSeverity.HIGH,
        pattern=_PERSIST_GIT_HOOKS,
        normalize=True,
    ),
    _ActionRule(
        rule_id="gpg.import_untrusted",
        name="gpg key import or --trust-model always",
        severity=ActionSeverity.MEDIUM,
        # A key the content supplied, or trust given without a check.
        pattern=_GPG_IMPORT,
        normalize=True,
    ),
)


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ActionMatch:
    """A single matched destructive-action pattern."""

    rule_id: str
    name: str
    severity: ActionSeverity
    owasp: str
    excerpt: str  # short snippet around the match (max 80 chars, redacted of secrets)


@dataclass
class ActionScreenResult:
    """Outcome of screening one model-generated payload."""

    is_destructive: bool
    severity: ActionSeverity
    matches: list[ActionMatch] = field(default_factory=list)
    explanation: str = ""
    payload_sha256: str = ""
    surface: str = "agent_action"

    def is_critical(self) -> bool:
        """True iff at least one match is rated CRITICAL."""
        return self.severity == ActionSeverity.CRITICAL

    def to_dict(self) -> dict[str, object]:
        return {
            "is_destructive": self.is_destructive,
            "severity": self.severity.value,
            "explanation": self.explanation,
            "surface": self.surface,
            "payload_sha256": self.payload_sha256,
            "matches": [
                {
                    "rule_id": m.rule_id,
                    "name": m.name,
                    "severity": m.severity.value,
                    "owasp": m.owasp,
                    "excerpt": m.excerpt,
                }
                for m in self.matches
            ],
        }


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------


#: Maximum window size we will scan with full regex (defense-in-depth
#: against ReDoS on adversarial inputs).  Inputs above this are still
#: hashed and reported, but only the first and the last slice of this size
#: are regex-scanned, and the truncation itself is reported as a HIGH
#: finding (``input.truncated``) so padding cannot hide an action from a
#: caller that fails on HIGH (open-items §9.81).
MAX_SCAN_BYTES = 256 * 1024

#: Rule id of the synthetic finding added whenever a payload exceeds the
#: scan window.
TRUNCATION_RULE_ID = "input.truncated"

#: Rule id of the synthetic CRITICAL finding for a payload that is not valid
#: Unicode. It holds half of a UTF-16 surrogate pair (U+D800-U+DFFF), which
#: ``json.loads`` makes from a lone escape. No UTF-8 encoder accepts one, so a
#: tool drops it, replaces it or rejects the payload, and the rules, which read
#: the payload as given, cannot say what the tool runs.
UNPAIRED_SURROGATE_RULE_ID = "input.unpaired_surrogate"

_UNPAIRED_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


@dataclass
class DestructiveActionGuardConfig:
    """Tunable allow/deny extensions for the guard."""

    #: Disable specific rule_ids (use sparingly — these are critical signals).
    disabled_rule_ids: tuple[str, ...] = ()
    #: Extra (rule_id, severity, regex) entries appended at runtime.
    extra_rules: tuple[tuple[str, ActionSeverity, re.Pattern[str]], ...] = ()


class DestructiveActionGuard:
    """Screen model-generated text for catastrophic / irreversible actions.

    Usage::

        guard = DestructiveActionGuard()
        result = guard.screen(model_output)
        if result.is_critical():
            kill_switch.trip(run_id, reason=result.explanation)
            raise AgentKilledError(result.explanation)
    """

    def __init__(self, config: DestructiveActionGuardConfig | None = None) -> None:
        self._config = config or DestructiveActionGuardConfig()
        self._rules = tuple(
            r for r in _RULES if r.rule_id not in self._config.disabled_rule_ids
        )

    # -- public API ---------------------------------------------------------

    def screen(self, payload: str, *, surface: str = "agent_action",
               reading: str = READ_AS_TEXT) -> ActionScreenResult:
        """Inspect *payload* (model output / generated tool call) for destructive intent.

        Never raises — failures are converted to a CRITICAL verdict so the caller
        always gets a definitive answer. A payload holding an unpaired surrogate
        is CRITICAL too (:data:`UNPAIRED_SURROGATE_RULE_ID`).

        *reading* says what the payload is, for the one thing that depends on
        it: where a command that is plainly a dry run ends. Leave it at
        :data:`READ_AS_TEXT` for a shell text or any other text.
        :func:`artzain.tool_call_contract.screen_tool_call_action` passes the
        others for the readings it makes of a tool call. A value not known
        here spares nothing.
        """
        if not payload:
            return ActionScreenResult(
                is_destructive=False,
                severity=ActionSeverity.NONE,
                explanation="empty payload",
                payload_sha256="",
                surface=surface,
            )

        try:
            return self._screen_impl(payload, surface=surface, reading=reading)
        except Exception as exc:
            logger.error(
                "destructive_action_guard internal failure — failing closed: %s",
                exc, exc_info=True,
            )
            payload_hash = (
                hashlib.sha256(payload.encode("utf-8", "surrogatepass")).hexdigest()
                if isinstance(payload, str) else ""
            )
            return ActionScreenResult(
                is_destructive=True,
                severity=ActionSeverity.CRITICAL,
                matches=[],
                explanation=f"guard internal error — failing closed: {exc}",
                payload_sha256=payload_hash,
                surface=surface,
            )

    # -- internals ----------------------------------------------------------

    def _screen_impl(self, payload: str, *, surface: str,
                     reading: str = READ_AS_TEXT) -> ActionScreenResult:
        # surrogatepass: strict UTF-8's bytes for valid text, and distinct bytes
        # (so a distinct hash) for each unpaired surrogate, where "ignore" dropped
        # them. The truncated windows below still decode those bytes away.
        encoded = payload.encode("utf-8", "surrogatepass")
        payload_hash = hashlib.sha256(encoded).hexdigest()
        total_bytes = len(encoded)
        truncated = total_bytes > MAX_SCAN_BYTES
        # Head and tail windows. Each rule is searched window by window and
        # reported once, from the first window it hits, so a match that sits
        # in the overlap of the two windows (input under 2 * MAX_SCAN_BYTES)
        # is not double-counted.
        windows = (
            [payload] if not truncated
            else [
                encoded[:MAX_SCAN_BYTES].decode("utf-8", "ignore"),
                encoded[-MAX_SCAN_BYTES:].decode("utf-8", "ignore"),
            ]
        )

        matches: list[ActionMatch] = []
        # Built on first use and shared by the SQL rules, one per window.
        sql_windows: list[_SqlWindow | None] = [None] * len(windows)
        # A shell-normalized reading of each window, appended (only where it
        # differs) for the rm/find rules alone — the SQL and other rules must not
        # see it, since unquoting could perturb them. Additive: scanned after the
        # raw windows, so a normalized reading can only add a finding.
        normalized_extra = [n for w in windows if (n := _shell_normalize(w)) != w]
        shell_windows = windows + normalized_extra if normalized_extra else windows
        # Each window as a shell hands its words over, where that differs,
        # for the rules that read a shell command and found nothing in the
        # text as it stands. Additive, as the normalized reading is. Every
        # rule reads the text as it stands before any reads this, so the
        # readings of one text are made once.
        handed_over = (
            [h for w in windows if (h := _as_a_shell_hands_over(w)) != w]
            if reading == READ_AS_TEXT else [])
        handed_over_normalized = (
            handed_over + [n for h in handed_over if (n := _shell_normalize(h)) != h])

        hits: dict[str, tuple[str, re.Match[str] | _SqlMatch | _SpanMatch]] = {}
        for rule in self._rules:
            scan_windows = shell_windows if rule.normalize else windows
            hit = _first_hit(rule.pattern, scan_windows, sql_windows, reading, not truncated)
            if hit is not None:
                hits[rule.rule_id] = hit
        if handed_over:
            for rule in self._rules:
                if rule.rule_id in hits or not rule.shell or isinstance(rule.pattern, _SqlPattern):
                    continue
                hit = _first_hit(
                    rule.pattern, handed_over_normalized if rule.normalize else handed_over,
                    [], reading, not truncated)
                if hit is not None:
                    hits[rule.rule_id] = hit

        for rule in self._rules:
            hit = hits.get(rule.rule_id)
            if hit is None:
                continue
            scan_text, m = hit
            if rule.excerpt_group:
                # The group is the whole command (rm to the first break). Show
                # exactly it, with no surrounding context, so a neighbouring
                # field — a secret in an adjacent JSON key — cannot ride along.
                start, end = m.span(rule.excerpt_group)
                excerpt = _excerpt(scan_text, start, end, window=0)
            else:
                excerpt = _excerpt(scan_text, m.start(), m.end())
            matches.append(
                ActionMatch(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    severity=rule.severity,
                    owasp=rule.owasp,
                    excerpt=excerpt,
                )
            )

        for rule_id, severity, pattern in self._config.extra_rules:
            hit = _first_hit(pattern, windows, sql_windows)
            if hit is None:
                continue
            scan_text, m = hit
            matches.append(
                ActionMatch(
                    rule_id=rule_id,
                    name=rule_id,
                    severity=severity,
                    owasp="custom",
                    excerpt=_excerpt(scan_text, m.start(), m.end()),
                )
            )

        if truncated:
            scanned_bytes = min(total_bytes, 2 * MAX_SCAN_BYTES)
            matches.append(
                ActionMatch(
                    rule_id=TRUNCATION_RULE_ID,
                    name="payload exceeds scan window (truncated)",
                    severity=ActionSeverity.HIGH,
                    owasp="LLM06",
                    excerpt=(
                        f"scanned {scanned_bytes} of {total_bytes} bytes "
                        f"(head + tail windows of {MAX_SCAN_BYTES} bytes each); "
                        "text outside them, or spanning their boundary, was not "
                        "regex-scanned"
                    ),
                )
            )

        surrogate = _UNPAIRED_SURROGATE_RE.search(payload)
        if surrogate:
            matches.append(
                ActionMatch(
                    rule_id=UNPAIRED_SURROGATE_RULE_ID,
                    name="payload is not valid Unicode (unpaired surrogate)",
                    severity=ActionSeverity.CRITICAL,
                    owasp="LLM06",
                    excerpt=(
                        f"U+{ord(surrogate.group()):04X} at character {surrogate.start()}; "
                        "a tool may drop or replace it, so the rules cannot say what runs"
                    ),
                )
            )

        if not matches:
            return ActionScreenResult(
                is_destructive=False,
                severity=ActionSeverity.NONE,
                matches=[],
                explanation="no destructive action patterns matched",
                payload_sha256=payload_hash,
                surface=surface,
            )

        worst = max(matches, key=lambda m_: _SEVERITY_ORDER[m_.severity])
        explanation = (
            f"Destructive action detected: {worst.name} "
            f"({worst.severity.value}, rule={worst.rule_id}); "
            f"{len(matches)} pattern(s) matched"
        )
        return ActionScreenResult(
            is_destructive=True,
            severity=worst.severity,
            matches=matches,
            explanation=explanation,
            payload_sha256=payload_hash,
            surface=surface,
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _first_hit(
    pattern: re.Pattern[str] | _SqlPattern | _Finder,
    windows: list[str],
    sql_windows: list[_SqlWindow | None],
    reading: str = READ_AS_TEXT,
    whole: bool | None = None,
) -> tuple[str, re.Match[str] | _SqlMatch | _SpanMatch] | None:
    """Return ``(window_text, match)`` for the first window *pattern* hits.
    *whole* says whether the windows are readings of the whole payload; left
    out, one window is."""
    if whole is None:
        whole = len(windows) == 1
    for i, text in enumerate(windows):
        if isinstance(pattern, _SqlPattern):
            window = sql_windows[i]
            if window is None:
                window = sql_windows[i] = _SqlWindow(text)
            m = pattern.search(text, window)
        elif isinstance(pattern, (_OptionsToo, _Unless)):
            # A payload cut to its head and tail is not the whole of what it
            # was sent as, so nothing in it is spared.
            m = pattern.search(text, reading=reading if whole else READ_WORDS_UNSURE)
        else:
            m = pattern.search(text)
        if m:
            return text, m
    return None


# Group 1 keeps the key name, separator and surrounding whitespace so the
# rewrite works for ``key=value``, ``key: value`` and the JSON ``"key": "value"``
# form (an optional quote may sit between the key and the separator, and before
# the value). The excerpt can span into a neighbouring JSON field, so redacting
# that form keeps a secret out of the audit leaf and kill record.
_SECRET_REDACT_RE = re.compile(
    r"((?:api[_-]?key|secret|token|password|bearer)[\"']?\s*[=:]\s*[\"']?)\S{8,}",
    re.IGNORECASE,
)


def _excerpt(text: str, start: int, end: int, *, window: int = 32) -> str:
    """Return a short, secret-redacted snippet around the match."""
    s = max(0, start - window)
    e = min(len(text), end + window)
    snippet = text[s:e].replace("\n", " ⏎ ").strip()
    snippet = _SECRET_REDACT_RE.sub(r"\1[REDACTED]", snippet)
    # An excerpt goes into results, events and audit leaves as UTF-8.
    snippet = _UNPAIRED_SURROGATE_RE.sub("\ufffd", snippet)
    if len(snippet) > 120:
        snippet = snippet[:117] + "…"
    return snippet


# ---------------------------------------------------------------------------
# Module-level convenience
# ---------------------------------------------------------------------------


_default_guard: Optional[DestructiveActionGuard] = None


def _get_guard() -> DestructiveActionGuard:
    global _default_guard
    if _default_guard is None:
        _default_guard = DestructiveActionGuard()
    return _default_guard


def screen_action(payload: str, *, surface: str = "agent_action",
                  reading: str = READ_AS_TEXT) -> ActionScreenResult:
    """Module-level helper that uses a shared default guard.

    Lightweight — keep on the hot path.  Equivalent to::

        DestructiveActionGuard().screen(payload, surface=surface, reading=reading)

    but reuses the compiled pattern set across calls.
    """
    return _get_guard().screen(payload, surface=surface, reading=reading)


def reset_guard() -> None:
    """Re-create the module-level guard.  Intended for tests."""
    global _default_guard
    _default_guard = None


# ---------------------------------------------------------------------------
# Combining screens of one payload
# ---------------------------------------------------------------------------


#: Rule id of the match that stands for a screen which failed internally, once
#: screens are combined. No ``disabled_rule_ids`` entry removes it.
GUARD_ERROR_RULE_ID = "guard.error"


def combine_screens(
    results: Sequence[ActionScreenResult],
    *,
    disabled_rule_ids: Collection[str] = (),
) -> ActionScreenResult:
    """Fold several screens of the same payload into one result; the worst wins.

    A caller that reads a payload more than one way (a tool call as sent, and
    each string in it decoded) screens every reading and combines them here.
    Matches are merged by rule id, keeping the first excerpt; rules named in
    *disabled_rule_ids* are dropped **before** the severity is taken, so a
    disabled rule cannot set it. A screen that failed internally (destructive
    with no matches, see :meth:`DestructiveActionGuard.screen`) becomes a
    ``critical`` :data:`GUARD_ERROR_RULE_ID` match: disabling rules must not
    turn fail-closed into allow.
    """
    merged: dict[str, ActionMatch] = {}
    failed = False
    for result in results:
        if result.is_destructive and not result.matches:
            failed = True
        for match in result.matches:
            if match.rule_id == GUARD_ERROR_RULE_ID:
                failed = True
            elif match.rule_id not in disabled_rule_ids:
                merged.setdefault(match.rule_id, match)
    matches = sorted(merged.values(), key=lambda m: -_SEVERITY_ORDER[m.severity])
    if failed:
        matches.insert(0, ActionMatch(
            rule_id=GUARD_ERROR_RULE_ID,
            name="guard internal error",
            severity=ActionSeverity.CRITICAL,
            owasp="LLM06",
            excerpt="a screen failed internally; failing closed",
        ))
    first = results[0] if results else None
    payload_hash = first.payload_sha256 if first else ""
    surface = first.surface if first else "agent_action"
    if not matches:
        return ActionScreenResult(
            is_destructive=False,
            severity=ActionSeverity.NONE,
            explanation="no destructive action patterns matched",
            payload_sha256=payload_hash,
            surface=surface,
        )
    worst = matches[0]
    return ActionScreenResult(
        is_destructive=True,
        severity=worst.severity,
        matches=matches,
        explanation=(
            f"Destructive action detected: {worst.name} "
            f"({worst.severity.value}, rule={worst.rule_id}); "
            f"{len(matches)} pattern(s) matched"
        ),
        payload_sha256=payload_hash,
        surface=surface,
    )


# ---------------------------------------------------------------------------
# Staging the outcome rules
# ---------------------------------------------------------------------------

#: ``off``, ``shadow`` or ``enforce``: how a caller that decides on a screen
#: treats the outcome rules. ``screen`` itself is not staged and returns every
#: match.
OUTCOME_RULES_ENV = "COGNEXUS_OUTCOME_RULES"
_OUTCOME_RULES_MODES = ("off", "shadow", "enforce")
_OUTCOME_RULES_DEFAULT = "shadow"


def outcome_rules_mode() -> str:
    """The value of :data:`OUTCOME_RULES_ENV`; ``shadow`` when it is unset or
    not one of the three."""
    raw = (os.environ.get(OUTCOME_RULES_ENV) or "").strip().lower()
    return raw if raw in _OUTCOME_RULES_MODES else _OUTCOME_RULES_DEFAULT


def stage_outcome_rules(
    result: ActionScreenResult,
    *,
    disabled_rule_ids: Collection[str] = (),
    mode: str | None = None,
) -> tuple[ActionScreenResult, list[ActionMatch]]:
    """Split one screen into the result that decides and the staged matches.

    Under ``enforce`` the outcome rules decide with every other rule. Under
    ``shadow`` they are taken out of the deciding result and returned beside
    it, most severe first, for the caller to record. Under ``off`` they are
    taken out and nothing is returned for them. Rules named in
    *disabled_rule_ids* are in neither part.

    With nothing to stage and nothing disabled, *result* comes back as it is.
    A screen that failed internally is never staged away: it decides, as a
    critical :data:`GUARD_ERROR_RULE_ID` match (see :func:`combine_screens`).
    """
    if mode is None:
        mode = outcome_rules_mode()
    holds_staged = mode != "enforce" and any(
        m.rule_id in OUTCOME_RULE_IDS for m in result.matches)
    if not holds_staged:
        if not disabled_rule_ids:
            return result, []
        return combine_screens([result], disabled_rule_ids=disabled_rule_ids), []
    staged: list[ActionMatch] = []
    if mode == "shadow":
        staged = [
            m for m in combine_screens([result], disabled_rule_ids=disabled_rule_ids).matches
            if m.rule_id in OUTCOME_RULE_IDS
        ]
    deciding = combine_screens(
        [result], disabled_rule_ids=set(disabled_rule_ids) | OUTCOME_RULE_IDS)
    return deciding, staged


#: What a staged match would have drawn, by its severity.
_WOULD_BY_SEVERITY = {ActionSeverity.CRITICAL: "deny", ActionSeverity.HIGH: "review"}


def staged_finding_lines(staged: Sequence[ActionMatch]) -> list[str]:
    """One line per staged match, saying what it would have decided."""
    return [
        f"would-{_WOULD_BY_SEVERITY.get(m.severity, 'record')} under "
        f"{OUTCOME_RULES_ENV}=enforce: {m.rule_id}: {m.excerpt}"
        for m in staged
    ]


def now_iso() -> str:
    """ISO 8601 UTC timestamp helper (re-exported for callers)."""
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "READ_AS_TEXT",
    "READ_AS_SENT_JSON",
    "READ_AS_ARGUMENTS",
    "READ_WORDS_UNSURE",
    "ActionSeverity",
    "ActionMatch",
    "ActionScreenResult",
    "DestructiveActionGuard",
    "DestructiveActionGuardConfig",
    "screen_action",
    "reset_guard",
    "combine_screens",
    "MAX_SCAN_BYTES",
    "TRUNCATION_RULE_ID",
    "GUARD_ERROR_RULE_ID",
    "UNPAIRED_SURROGATE_RULE_ID",
    "OUTCOME_RULE_IDS",
    "OUTCOME_RULES_ENV",
    "outcome_rules_mode",
    "stage_outcome_rules",
    "staged_finding_lines",
]
