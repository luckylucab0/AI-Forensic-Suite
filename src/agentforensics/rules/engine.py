"""Running a pack of rules over a case.

One pass over the events, every rule offered every event it applies to. Deliberately not
clever: no index of rules by field, no query pushed down into SQLite. A case is bounded by
what one endpoint wrote, the expensive part is the regexes rather than the row fetch, and a
detection engine an analyst cannot follow in one reading is a detection engine nobody will
trust the output of.

Three properties are load-bearing.

**A finding is keyed by its evidence, not by a counter.** The identifier is derived from
the rule id and the event ids it rests on, so re-scanning a case leaves it unchanged rather
than doubling its findings, and a finding cited in a report last week still resolves to the
same row. Same as the event model's own idempotence, for the same reason.

**A scan that found nothing is recorded.** `scan_runs` gets a row naming every rule that
ran, whether or not any fired. Without it, a case with no findings and a case nobody
scanned are the same case, and those are opposite conclusions. This is the same rule the
collection side follows for a glob it declined to search.

**A rule that fires says what fired it.** The finding carries the matched values, the
condition in words, and the rule file's hash. A finding that only named a rule would be
something an analyst has to take on trust, and the whole point of the provenance in this
tool is that nothing has to be taken on trust. The exception is a rule marked `redact`,
where the matched value is the credential itself; there the finding says what kind of thing
matched and where, and the event holds the original.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from agentforensics import __version__
from agentforensics.model import Case
from agentforensics.model.results import outcomes
from agentforensics.rules.conditions import Leaf
from agentforensics.rules.model import SEVERITY_ORDER, Aggregate, Rule, unmapped
from agentforensics.rules.select import EventView, as_text

# How much of a matched value a finding quotes. Long enough to recognise a command line,
# short enough that a findings CSV stays readable. The event holds the whole thing, which
# is where an analyst goes for the rest, so nothing is lost by stopping here.
QUOTE_LIMIT = 300

# How many matched values one finding quotes. A rule that matched sixty paths is better
# described by six of them and a count than by sixty, and the events are all linked.
QUOTE_COUNT = 6

# Public text an agent's vendor or a marketplace publishes and the agent downloads for
# itself, with the reason a match in it says nothing about what happened on the endpoint.
# Matches there are counted, never reported as findings unless asked for. ADR 0046.
REFERENCE_COPIES = {
    "claude_code.changelog_cache": "the vendor's release notes, which name the options and "
    "files the rules look for",
    "claude_code.plugin_marketplaces_clones": "the marketplace's catalogue. A plugin that is "
    "installed runs from its own copy under plugins/cache, which is scanned as usual",
}

# Installed programs. Every rule reads them, but one that matches any `password = ...` finds
# the variable names of ordinary code there, so its matches are counted instead. ADR 0047.
PROGRAM_FILES = {
    "claude_code.plugin_cache": "the files of installed plugins",
    "claude_code.plugins_synced": "the files of plugins synchronized from the account",
    "crosscutting.npm_global_install_dirs": "programs installed on the machine",
}
COUNTED_IN_PROGRAM_FILES = frozenset({"AFX-SECRETS-005"})


@dataclass(frozen=True, slots=True)
class Finding:
    """One thing a rule found, and the evidence it rests on."""

    finding_id: str
    rule: Rule
    event_ids: tuple[str, ...]
    ts_utc: str | None
    agent: str | None
    user: str | None
    session_id: str | None
    summary: str
    matched: dict[str, Any]
    # observed or inferred, and the sentence saying why. Never corroborated: a scan only has
    # the case to go on, and that level takes a source from outside it. ADR 0045.
    evidence: str = "inferred"
    evidence_reason: str = ""
    # The events themselves, so the outcome of a call can be looked up after the scan.
    members: tuple[EventView, ...] = field(default=(), repr=False, compare=False)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.rule.severity, len(SEVERITY_ORDER))


@dataclass
class ScanReport:
    """What one scan did, in the terms a report will quote."""

    run_id: str
    started_utc: str
    finished_utc: str
    events_read: int = 0
    rules_run: int = 0
    findings: list[Finding] = field(default_factory=list)
    # Rules that matched nothing. Listed rather than counted, because "this rule ran and
    # found nothing" is the sentence that makes an empty result meaningful.
    silent: list[str] = field(default_factory=list)
    # Events the case holds that no rule could even look at, because their kind is not one
    # any rule applies to. A large number here is not a clean case, it is a gap in the
    # pack, and it is the number a pack's author should read first.
    events_no_rule_applied: int = 0
    # Matches in REFERENCE_COPIES and PROGRAM_FILES, by artifact and then by rule. Not findings, and not
    # silence either.
    set_aside: dict[str, dict[str, int]] = field(default_factory=dict)

    def by_severity(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.findings:
            out[finding.rule.severity] = out.get(finding.rule.severity, 0) + 1
        return out

    def by_evidence(self) -> dict[str, int]:
        found = [finding.evidence for finding in self.findings]
        return {level: found.count(level) for level in ("observed", "inferred") if level in found}

    def summary(self) -> str:
        lines = [
            f"scan {self.run_id}",
            f"  {self.rules_run} rule(s) over {self.events_read} event(s)",
            f"  {len(self.findings)} finding(s)",
        ]
        counts = self.by_severity()
        if counts:
            ordered = sorted(counts.items(), key=lambda item: SEVERITY_ORDER.get(item[0], 9))
            lines.append("  by severity: " + ", ".join(f"{name} {n}" for name, n in ordered))
            lines.append(
                "  by evidence: "
                + ", ".join(f"{name} {n}" for name, n in self.by_evidence().items())
            )
        if self.silent:
            lines.append(
                f"  {len(self.silent)} rule(s) ran and matched nothing, which is what makes "
                "an empty result mean something"
            )
        if self.events_no_rule_applied:
            lines.append(
                f"  {self.events_no_rule_applied} event(s) no rule in this pack looks at. "
                "That is a gap in the pack rather than a clean case."
            )
        for artifact, matched in sorted(self.set_aside.items()):
            lines.append(
                f"  {sum(matched.values())} match(es) in {artifact} set aside, not findings: "
                f"{(REFERENCE_COPIES | PROGRAM_FILES)[artifact]}. "
                "--include-reference-copies reports them."
            )
        return "\n".join(lines)


def events(case: Case) -> Iterator[EventView]:
    """Every event in a case, in a stable order, as a rule sees it.

    Ordered the same way the timeline is: undated first, because their position is unknown
    rather than early, then by time, then by where they came from. Two scans of one case
    therefore produce findings in the same order, which is what makes two reports
    comparable.
    """
    rows = case.query(
        """
        SELECT e.event_id, e.kind, e.agent, e.actor, e.ts_utc, e.client,
               h.name AS host, u.name AS user, e.session_id, e.project_path, e.git_branch,
               e.parse_problem, e.payload, e.raw,
               e.bundle_uuid, e.original_path, e.file_sha256, e.artifact_id, e.locator
          FROM events e
          LEFT JOIN users u ON u.user_id = e.user_id
          LEFT JOIN hosts h ON h.host_id = e.host_id
         ORDER BY e.ts_utc IS NULL DESC, e.ts_utc, e.original_path, e.locator, e.kind
        """
    )
    for row in rows:
        yield _view(row)


def _view(row: sqlite3.Row) -> EventView:
    return EventView(
        event_id=row["event_id"],
        kind=row["kind"],
        agent=row["agent"],
        actor=row["actor"],
        ts_utc=row["ts_utc"],
        client=row["client"],
        host=row["host"],
        user=row["user"],
        session_id=row["session_id"],
        project_path=row["project_path"],
        git_branch=row["git_branch"],
        parse_problem=row["parse_problem"],
        payload=_decode(row["payload"]),
        raw=_decode_any(row["raw"]),
        provenance={
            "bundle_uuid": row["bundle_uuid"],
            "original_path": row["original_path"],
            "sha256": row["file_sha256"],
            "artifact_id": row["artifact_id"],
            "locator": row["locator"],
        },
    )


def _decode(text: Any) -> dict[str, Any]:
    value = _decode_any(text)
    return value if isinstance(value, dict) else {}


def _decode_any(text: Any) -> Any:
    """Decode a stored JSON column, tolerating one that will not decode.

    A column this build cannot read is not a reason to abandon a scan: the rest of the
    event is still there, and the text itself is returned so a rule searching whole-record
    text still sees it. Losing the event would be worse than reading it coarsely.
    """
    if text is None:
        return None
    if not isinstance(text, str):
        return text
    try:
        return json.loads(text)
    except ValueError:
        return text


def scan(
    case: Case,
    rules: Sequence[Rule],
    *,
    store: bool = True,
    include_reference_copies: bool = False,
) -> ScanReport:
    """Run every rule over every event, and record what happened."""
    started = _now()
    report = ScanReport(
        run_id="scan-" + uuid.uuid4().hex[:12],
        started_utc=started,
        finished_utc=started,
        rules_run=len(rules),
    )

    simple = [rule for rule in rules if rule.aggregate is None]
    grouped = [rule for rule in rules if rule.aggregate is not None]
    fired: set[str] = set()
    # Per aggregate rule, the events it matched, keyed by group.
    buckets: dict[str, dict[tuple[Any, ...], list[EventView]]] = {rule.id: {} for rule in grouped}

    for event in events(case):
        report.events_read += 1
        looked = False
        artifact = str(event.provenance.get("artifact_id"))
        for rule in simple:
            if not rule.applies_to(event):
                continue
            looked = True
            if rule.condition.matches(event):
                fired.add(rule.id)
                if not include_reference_copies and _only_counted(artifact, rule):
                    _set_aside(report, artifact, rule)
                else:
                    report.findings.append(_finding(rule, [event]))
        for rule in grouped:
            if not rule.applies_to(event):
                continue
            looked = True
            aggregate = rule.aggregate
            if aggregate is not None and rule.condition.matches(event):
                if not include_reference_copies and _only_counted(artifact, rule):
                    fired.add(rule.id)
                    _set_aside(report, artifact, rule)
                    continue
                key = tuple(_group_value(event, name) for name in aggregate.group_by)
                buckets[rule.id].setdefault(key, []).append(event)
        if not looked:
            report.events_no_rule_applied += 1

    for rule in grouped:
        aggregate = rule.aggregate
        if aggregate is None:  # pragma: no cover - grouped is filtered on this
            continue
        for members in buckets[rule.id].values():
            for window in _windows(members, aggregate):
                if len(window) >= aggregate.min_count and _distinct_enough(window, aggregate):
                    fired.add(rule.id)
                    report.findings.append(_finding(rule, window))

    report.findings = _with_outcomes(case, report.findings)
    report.findings.sort(key=lambda item: (item.severity_rank, item.ts_utc or "", item.finding_id))
    report.silent = sorted(rule.id for rule in rules if rule.id not in fired)
    report.finished_utc = _now()

    if store:
        _store(case, report, rules)
    return report


def _only_counted(artifact: str, rule: Rule) -> bool:
    return artifact in REFERENCE_COPIES or (
        artifact in PROGRAM_FILES and rule.id in COUNTED_IN_PROGRAM_FILES
    )


def _set_aside(report: ScanReport, artifact: str, rule: Rule) -> None:
    matched = report.set_aside.setdefault(artifact, {})
    matched[rule.id] = matched.get(rule.id, 0) + 1


# How a finding on a tool call or its effect words what is known about whether it ran. A
# transcript records what the agent asked for; only a result says what happened to it.
_OUTCOME_WORDS = {
    "completed": "a result was recorded for it",
    "error": "attempted, and its result is an error or a refusal, so it did not run as asked",
    "no_result": "attempted, and whether it ran is not recorded",
    "ambiguous": "attempted, and more than one result is recorded for it, so whether it ran "
    "is ambiguous",
}


def _with_outcomes(case: Case, findings: list[Finding]) -> list[Finding]:
    """Say on each finding over a tool call whether the call is only an attempt, and rate
    every finding's evidence.

    The rules match what the agent asked for. A command the user refused is in the
    transcript exactly like one that ran, so a finding that said "ran" for both would be
    the suite asserting the one fact it does not have.
    """
    members = {
        event.event_id: event
        for finding in findings
        for event in finding.members
        if event.kind != "tool.result" and event.payload.get("tool_use_id") is not None
    }
    known = outcomes(
        case,
        (
            {
                "event_id": event.event_id,
                "bundle_uuid": event.provenance.get("bundle_uuid"),
                "session_id": event.session_id,
                "original_path": event.provenance.get("original_path"),
                "payload": event.payload,
            }
            for event in members.values()
        ),
    )
    out = []
    for unrated in findings:
        level, reason = _evidence(unrated, known)
        finding = replace(unrated, evidence=level, evidence_reason=reason)
        found = [known[e.event_id]["outcome"] for e in finding.members if e.event_id in known]
        if not found:
            out.append(finding)
            continue
        if len(set(found)) == 1:
            outcome: Any = found[0]
            words = _OUTCOME_WORDS[found[0]]
        else:
            outcome = {name: found.count(name) for name in sorted(set(found))}
            words = "outcomes differ: " + ", ".join(f"{n} {k}" for k, n in outcome.items())
        out.append(
            replace(
                finding,
                matched={**finding.matched, "outcome": outcome},
                summary=f"{finding.summary} ({words})",
            )
        )
    return out


# Kinds that record something being done. Without a result beside it, such a record shows
# that the thing was asked for, typed or proposed, and not that it happened.
_ACTION_KINDS = frozenset(
    {
        "command.exec",
        "file.read",
        "file.write",
        "mcp.call",
        "network.request",
        "prompt.history",
        "tool.call",
    }
)


def _evidence(finding: Finding, known: dict[str, dict[str, Any]]) -> tuple[str, str]:
    """The evidence level of a finding, and why, from what its rule's title asserts."""
    claim = finding.rule.claim
    if claim == "record":
        return "observed", "The artifact itself contains what the title says."
    if claim == "conclusion":
        return (
            "inferred",
            "The artifact contains what matched. What the title says is concluded from that and "
            "is not itself recorded.",
        )
    unshown = sum(not _shown_to_have_happened(event, known) for event in finding.members)
    if not unshown:
        return "observed", "The artifact records this, and a result where it is an action."
    return (
        "inferred",
        f"For {unshown} of {len(finding.members)} event(s) the artifact does not show that the "
        "action was carried out: no single successful result is recorded, or the record's "
        "format is not mapped.",
    )


def _shown_to_have_happened(event: EventView, known: dict[str, dict[str, Any]]) -> bool:
    if unmapped(event):
        return False
    paired = known.get(event.event_id)
    if paired is not None and paired["outcome"] != "no_result":
        return bool(paired["outcome"] == "completed")
    if paired is None and event.kind not in _ACTION_KINDS:
        return True
    # Some stores write the exit code onto the command itself instead of a separate result.
    commands = event.payload.get("commands")
    codes = [
        entry.get("exit_code")
        for entry in (commands if isinstance(commands, list) else [])
        if isinstance(entry, dict)
    ]
    return bool(codes) and all(code == 0 for code in codes)


def _group_value(event: EventView, name: str) -> Any:
    """One grouping key, with an absent value kept distinct from an empty one."""
    value = getattr(event, name, None)
    return ("\x00absent",) if value is None else value


def _distinct_enough(window: list[EventView], aggregate: Aggregate) -> bool:
    """Whether a group holds enough DIFFERENT values of the field the rule names.

    Applied after the size test and inside the same window, so a rule can ask for both "at
    least two events" and "from at least two products" without those meaning the same thing.

    An absent value counts as a value of its own, through the same helper the grouping uses.
    Dropping the events that did not say would turn "one product and some rows that did not
    say" into "one product", which is a smaller claim than the evidence supports.
    """
    if aggregate.distinct is None or aggregate.distinct_gte is None:
        return True
    seen = {_group_value(event, aggregate.distinct) for event in window}
    return len(seen) >= aggregate.distinct_gte


def _windows(members: list[EventView], aggregate: Aggregate) -> list[list[EventView]]:
    """The groups an aggregate rule fires on.

    Without a window, one group. With one, every maximal run of events inside it, so a rule
    about a burst does not fire on the same number of events spread over a week.

    Undated events are put in a group of their own rather than folded into a window they
    might not belong to. Their position is unknown, and a burst assembled out of events
    that might not have been close together would be a finding built on a guess.
    """
    if aggregate.window_minutes is None:
        return [members]

    dated = sorted((event for event in members if event.ts_utc), key=lambda item: item.ts_utc or "")
    undated = [event for event in members if not event.ts_utc]

    out: list[list[EventView]] = []
    span = aggregate.window_minutes * 60
    start = 0
    for end in range(len(dated)):
        while start < end and _seconds(dated[end]) - _seconds(dated[start]) > span:
            start += 1
        if end - start + 1 >= aggregate.min_count:
            out.append(dated[start : end + 1])
    # The longest run wins rather than every prefix of it, so a burst of thirty is one
    # finding and not eleven overlapping ones.
    if out:
        out = [max(out, key=len)]
    if undated:
        out.append(undated)
    return out


def _seconds(event: EventView) -> float:
    """An event's time in seconds, best effort.

    Best effort is honest: a producer can write a time this build cannot parse, and a rule
    about a burst should degrade to "all in one group" rather than raise. The precision the
    event carries says how much to trust the ordering anyway.
    """
    text = (event.ts_utc or "").replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _finding(rule: Rule, members: Sequence[EventView]) -> Finding:
    first = members[0]
    dated = [event.ts_utc for event in members if event.ts_utc]
    matched = _matched(rule, members)
    return Finding(
        finding_id=_finding_id(rule, members),
        rule=rule,
        event_ids=tuple(event.event_id for event in members),
        ts_utc=min(dated) if dated else None,
        agent=first.agent,
        user=first.user,
        session_id=first.session_id,
        summary=_summary(rule, members, matched),
        matched=matched,
        members=tuple(members),
    )


def _finding_id(rule: Rule, members: Sequence[EventView]) -> str:
    """Derived from the rule and its evidence, so a re-scan changes nothing.

    The rule's file hash is deliberately not in it. A finding is about the evidence, and an
    edit to a rule's prose should not produce a second finding about the same events; which
    version of the rule produced it is recorded on the row instead.
    """
    digest = hashlib.sha256()
    digest.update(rule.id.encode("utf-8"))
    for event_id in sorted(event.event_id for event in members):
        digest.update(b"\x00")
        digest.update(event_id.encode("utf-8"))
    return digest.hexdigest()[:32]


def _matched(rule: Rule, members: Sequence[EventView]) -> dict[str, Any]:
    """What fired the rule, in the form a finding carries.

    Collected from the leaves rather than re-derived, so the finding quotes the value the
    condition actually accepted. For a redacted rule the values are replaced by their shape:
    which field, how long, and the first few characters, which is enough to find it in the
    event and not enough to be the secret.
    """
    values: dict[str, list[str]] = {}
    for leaf in _leaves(rule.condition):
        for event in members:
            for value in leaf.hits(event):
                text = as_text(value)
                bucket = values.setdefault(leaf.selector, [])
                if rule.redact:
                    shown = f"<redacted, {len(text)} characters, begins {text[:4]!r}>"
                else:
                    shown = text if len(text) <= QUOTE_LIMIT else text[:QUOTE_LIMIT] + " ..."
                if shown not in bucket:
                    bucket.append(shown)

    out: dict[str, Any] = {}
    for selector, bucket in values.items():
        out[selector] = bucket[:QUOTE_COUNT]
        if len(bucket) > QUOTE_COUNT:
            out[selector + " (more)"] = len(bucket) - QUOTE_COUNT
    if rule.redact:
        out["note"] = (
            "The matched values are not quoted here. This rule matches credentials, and a "
            "finding is exported and pasted into reports, so the value stays in the event "
            "it came from."
        )
    return out


def _leaves(condition: Any) -> Iterator[Leaf]:
    if isinstance(condition, Leaf):
        yield condition
        return
    for part in getattr(condition, "parts", ()):
        yield from _leaves(part)


# How much of the matched value the one-line summary carries. The finding's matched field
# keeps the whole of it; this is the part that has to fit on a line an analyst scans. A
# whole-record text view can be a screenful, and a summary that spanned one would make a
# findings list unreadable.
SUMMARY_QUOTE = 120


def _one_line(value: Any) -> str:
    """A matched value as one line, short enough to read in a list."""
    text = " ".join(str(value).split())
    return text if len(text) <= SUMMARY_QUOTE else text[:SUMMARY_QUOTE] + " ..."


def _summary(rule: Rule, members: Sequence[EventView], matched: dict[str, Any]) -> str:
    """The one line an analyst reads first.

    The title, then what the finding is about, then where. Written here rather than in the
    rule file because the second and third parts are properties of the evidence, and a rule
    file that tried to phrase them would be guessing.
    """
    where = members[0].provenance.get("original_path") or "an unknown path"
    quoted = ""
    # The gate a rule uses to confine an arm to a record nobody has mapped is not the
    # evidence, and quoting it puts a parser's own note where an analyst expects the thing
    # that matched. It is only used when nothing else matched.
    ordered = sorted(matched.items(), key=lambda item: item[0] == "parse_problem")
    for key, value in ordered:
        if isinstance(value, list) and value:
            quoted = f"{key} {_one_line(value[0])}"
            break
    parts = [rule.title]
    if len(members) > 1:
        parts.append(f"{len(members)} events")
    if quoted:
        parts.append(quoted)
    parts.append(f"in {where}")
    if any(unmapped(member) for member in members):
        # The rule is usually about a particular kind of event and this record has none,
        # because it came out of a format nobody has a mapping for. Said on the finding so
        # that a line reading "the agent ran this" is never quoted from a record where the
        # only thing established is that the text is in the file. See ADR 0030.
        parts.append(
            "from a record in a format nobody has mapped, so what kind of event it is has "
            "not been established"
        )
    return ", ".join(parts)


def _store(case: Case, report: ScanReport, rules: Sequence[Rule]) -> None:
    """Write the findings and the run into the case.

    One transaction, so a scan either lands or does not. A case holding half a scan would
    have counts nobody could trust, and a count is what an analyst reads first.

    Findings are inserted with the conflict ignored rather than replaced, for the same
    reason events are: the same evidence and the same rule always produce the same row, so
    a second scan has nothing to say the first did not.
    """
    scanned = _now()
    with case.transaction() as connection:
        for finding in report.findings:
            connection.execute(
                """
                INSERT INTO findings (
                    finding_id, rule_id, pack, severity, title, ts_utc, agent, user_id,
                    session_id, summary, matched, event_count, rule_sha256, scanned_utc,
                    evidence, evidence_reason
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(finding_id) DO NOTHING
                """,
                (
                    finding.finding_id,
                    finding.rule.id,
                    finding.rule.pack,
                    finding.rule.severity,
                    finding.rule.title,
                    finding.ts_utc,
                    finding.agent,
                    case.user_id(finding.user),
                    finding.session_id,
                    finding.summary,
                    json.dumps(finding.matched, sort_keys=True, ensure_ascii=False, default=str),
                    len(finding.event_ids),
                    finding.rule.sha256,
                    scanned,
                    finding.evidence,
                    finding.evidence_reason,
                ),
            )
            for event_id in finding.event_ids:
                connection.execute(
                    "INSERT OR IGNORE INTO finding_events (finding_id, event_id) VALUES (?,?)",
                    (finding.finding_id, event_id),
                )

        connection.execute(
            """
            INSERT INTO scan_runs (
                run_id, started_utc, finished_utc, rules_run, rule_ids, events_read,
                findings, tool_version
            ) VALUES (?,?,?,?,?,?,?,?)
            """,
            (
                report.run_id,
                report.started_utc,
                report.finished_utc,
                len(rules),
                # Every rule that ran, named. This is what turns "no findings" from an
                # absence into a statement about which questions were asked.
                json.dumps(sorted(rule.id for rule in rules)),
                report.events_read,
                len(report.findings),
                __version__,
            ),
        )


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


__all__ = ["QUOTE_COUNT", "QUOTE_LIMIT", "Finding", "ScanReport", "events", "scan"]
