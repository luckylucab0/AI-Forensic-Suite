"""Regression tests for the defects an external review reproduced.

Each test builds the smallest case that shows one defect and fails on the code before the
fix. They are written against hand-made events rather than the synthetic profile, because
the profile was built under the same assumptions as the code and never contained the
situation that went wrong.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agentforensics.bundle import BundleError
from agentforensics.catalog import load_catalogue
from agentforensics.ingest import ingest
from agentforensics.model import BundleRecord, Case, Event, Provenance
from agentforensics.rules import load as load_rules
from agentforensics.rules import scan
from agentforensics.rules.engine import Finding
from agentforensics.webui import api

REPO = Path(__file__).resolve().parents[2]


def _bundle(case: Case, uuid: str) -> None:
    case.add_bundle(BundleRecord(bundle_uuid=uuid, source_kind="directory", source_path=uuid))


def _event(
    kind: str,
    bundle: str,
    session: str | None,
    locator: str,
    payload: dict[str, object],
    path: str = "/home/a/.claude/projects/p/s.jsonl",
) -> Event:
    return Event(
        kind=kind,
        provenance=Provenance(bundle, path, "0" * 64, "claude_code.transcripts", locator),
        agent="claude_code",
        raw=payload,
        actor="assistant" if kind != "tool.result" else "system",
        session_id=session,
        payload=payload,
    )


def _call(bundle: str, session: str | None, use_id: str, command: str, line: int) -> list[Event]:
    call = {"tool": "Bash", "tool_use_id": use_id, "input": {"command": command}}
    effect = {"tool": "Bash", "tool_use_id": use_id, "commands": [{"command": command}]}
    return [
        _event("tool.call", bundle, session, f"line:{line}#tool0", call),
        _event("command.exec", bundle, session, f"line:{line}#effect0", effect),
    ]


def _result(bundle: str, session: str | None, use_id: str, error: bool, line: int) -> Event:
    payload = {"tool_use_id": use_id, "is_error": error, "output": "denied" if error else "ok"}
    return _event("tool.result", bundle, session, f"line:{line}#result0", payload)


# ----------------------------------------------------------- results bound to their session


def test_a_result_from_another_session_is_not_attached_to_a_call(tmp_path: Path) -> None:
    """Two sessions that reuse one call id each keep their own result.

    Before the fix the lookup matched by id across the whole case, so session A's call came
    back with session B's result, and whichever was read last won for both.
    """
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(
                [
                    *_call("b1", "A", "toolu_1", "rm -rf /tmp/x", 1),
                    *_call("b1", "B", "toolu_1", "ls", 3),
                    _result("b1", "B", "toolu_1", False, 4),
                ]
            )
        rows = {row["session_id"]: row for row in api.tool_calls(case)["rows"]}
    assert rows["A"]["result"] is None
    assert rows["A"]["outcome"] == "no_result"
    assert rows["B"]["result"] is not None
    assert rows["B"]["outcome"] == "completed"


def test_a_result_from_another_bundle_is_not_attached_to_a_call(tmp_path: Path) -> None:
    """The same session id in two collections is two pieces of evidence, not one."""
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            _bundle(case, "b2")
            case.add_events(
                [
                    *_call("b1", "A", "toolu_1", "rm -rf /tmp/x", 1),
                    _result("b2", "A", "toolu_1", True, 2),
                ]
            )
        rows = api.tool_calls(case)["rows"]
        assert api.tool_calls(case, failed_only=True)["rows"] == []
    assert [row["outcome"] for row in rows] == ["no_result"]


def test_two_results_for_one_call_are_reported_as_ambiguous(tmp_path: Path) -> None:
    """A repeated id inside one session is flagged rather than resolved by read order."""
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(
                [
                    *_call("b1", "A", "toolu_1", "ls", 1),
                    _result("b1", "A", "toolu_1", False, 2),
                    _result("b1", "A", "toolu_1", True, 3),
                ]
            )
        rows = api.tool_calls(case)["rows"]
    assert rows[0]["outcome"] == "ambiguous"
    assert rows[0]["result"] is None


def test_a_call_without_a_session_only_matches_results_from_its_own_file(tmp_path: Path) -> None:
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(
                [
                    *_call("b1", None, "call_1", "ls", 1),
                    _event(
                        "tool.result",
                        "b1",
                        None,
                        "line:9#result0",
                        {"tool_use_id": "call_1", "is_error": False},
                        path="/other/file.jsonl",
                    ),
                ]
            )
        rows = api.tool_calls(case)["rows"]
    assert rows[0]["outcome"] == "no_result"


# ----------------------------------------------------- attempted versus actually executed


def _findings_for(case: Case, rule_id: str) -> list[Finding]:
    rules = [rule for rule in load_rules(REPO / "rules") if rule.id == rule_id]
    return list(scan(case, rules, store=False).findings)


def test_a_finding_on_a_refused_command_says_it_did_not_run(tmp_path: Path) -> None:
    """A command the user refused is an attempt, and a finding must not say "ran"."""
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(
                [
                    *_call("b1", "A", "toolu_1", "rm -rf /", 1),
                    _result("b1", "A", "toolu_1", True, 2),
                ]
            )
        findings = _findings_for(case, "AFX-DANGEROUSCOMMANDS-001")
    assert len(findings) == 1
    assert findings[0].matched["outcome"] == "error"
    assert "attempted" in findings[0].summary


def test_a_finding_on_a_command_with_no_result_says_the_outcome_is_unknown(
    tmp_path: Path,
) -> None:
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(_call("b1", "A", "toolu_1", "rm -rf /", 1))
        findings = _findings_for(case, "AFX-DANGEROUSCOMMANDS-001")
    assert findings[0].matched["outcome"] == "no_result"
    assert "not recorded" in findings[0].summary


def test_a_finding_on_a_completed_command_says_so(tmp_path: Path) -> None:
    with Case.open(tmp_path / "case.sqlite") as case:
        with case.transaction():
            _bundle(case, "b1")
            case.add_events(
                [
                    *_call("b1", "A", "toolu_1", "rm -rf /", 1),
                    _result("b1", "A", "toolu_1", False, 2),
                ]
            )
        findings = _findings_for(case, "AFX-DANGEROUSCOMMANDS-001")
    assert findings[0].matched["outcome"] == "completed"


# ------------------------------------------------------------------ integrity on import


def _native_bundle(root: Path, content: bytes = b'{"type":"user"}\n') -> Path:
    (root / "files").mkdir(parents=True)
    (root / "files" / "a.jsonl").write_bytes(content)
    manifest = {
        "format_version": 1,
        "collection": {"uuid": "c0ffee00-0000-4000-8000-000000000001"},
        "tool": {"name": "test"},
        "files": [
            {
                "original_path": "/home/a/a.jsonl",
                "bundle_path": "files/a.jsonl",
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
                "collected": True,
            }
        ],
    }
    raw = json.dumps(manifest).encode("utf-8")
    (root / "manifest.json").write_bytes(raw)
    record = {"seq": 0, "event": "sealed", "prev_sha256": None}
    record["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    record["sha256"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    (root / "chain_of_custody.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def catalogue():  # type: ignore[no-untyped-def]
    return load_catalogue(REPO / "catalog")


def test_a_tampered_bundle_is_refused_on_import(tmp_path: Path, catalogue) -> None:  # type: ignore[no-untyped-def]
    bundle = _native_bundle(tmp_path / "bundle")
    (bundle / "files" / "a.jsonl").write_bytes(b'{"type":"edited"}\n')
    with Case.open(tmp_path / "case.sqlite") as case:
        with pytest.raises(BundleError, match="integrity"):
            ingest(case, bundle, catalogue)
        assert case.counts()["events"] == 0


def test_a_tampered_bundle_can_be_imported_on_request_and_says_so(
    tmp_path: Path,
    catalogue,  # type: ignore[no-untyped-def]
) -> None:
    bundle = _native_bundle(tmp_path / "bundle")
    (bundle / "files" / "a.jsonl").write_bytes(b'{"type":"edited"}\n')
    with Case.open(tmp_path / "case.sqlite") as case:
        ingest(case, bundle, catalogue, allow_unverified=True)
        gaps = case.query("SELECT kind FROM collection_gaps")
        verified = case.query("SELECT integrity FROM bundles")[0]["integrity"]
    assert "integrity_check_failed" in {row["kind"] for row in gaps}
    assert verified == "failed"


def test_an_intact_bundle_is_recorded_as_verified(tmp_path: Path, catalogue) -> None:  # type: ignore[no-untyped-def]
    bundle = _native_bundle(tmp_path / "bundle")
    with Case.open(tmp_path / "case.sqlite") as case:
        ingest(case, bundle, catalogue)
        assert case.query("SELECT integrity FROM bundles")[0]["integrity"] == "verified"


# ------------------------------------------------------- evidence states on re-import


def test_a_changed_tree_is_a_new_evidence_state_not_an_overwrite(
    tmp_path: Path,
    catalogue,  # type: ignore[no-untyped-def]
) -> None:
    """Re-importing a tree whose files changed keeps both states side by side.

    Before the fix the tree's bundle id came from its path alone, so the second import
    wrote over the first one's hashes in `artifacts` without a trace.
    """
    tree = tmp_path / "alice" / ".claude"
    tree.mkdir(parents=True)
    target = tree / "settings.json"
    target.write_text('{"a": 1}', encoding="utf-8")
    with Case.open(tmp_path / "case.sqlite") as case:
        first = ingest(case, tmp_path / "alice", catalogue)
        old = case.query("SELECT sha256 FROM artifacts WHERE bundle_uuid = ?", [first.bundle_uuid])
        target.write_text('{"a": 2}', encoding="utf-8")
        second = ingest(case, tmp_path / "alice", catalogue)
        kept = case.query("SELECT sha256 FROM artifacts WHERE bundle_uuid = ?", [first.bundle_uuid])
        bundles = case.query("SELECT bundle_uuid, supersedes FROM bundles ORDER BY rowid")
    assert first.bundle_uuid != second.bundle_uuid
    assert [row["sha256"] for row in old] == [row["sha256"] for row in kept]
    assert [row["supersedes"] for row in bundles] == [None, first.bundle_uuid]


def test_an_unchanged_tree_still_imports_idempotently(tmp_path: Path, catalogue) -> None:  # type: ignore[no-untyped-def]
    tree = tmp_path / "alice" / ".claude"
    tree.mkdir(parents=True)
    (tree / "settings.json").write_text('{"a": 1}', encoding="utf-8")
    with Case.open(tmp_path / "case.sqlite") as case:
        first = ingest(case, tmp_path / "alice", catalogue)
        before = case.counts()
        second = ingest(case, tmp_path / "alice", catalogue)
        assert case.counts() == before
    assert first.bundle_uuid == second.bundle_uuid


def test_a_bundle_whose_manifest_changed_under_the_same_uuid_is_refused(
    tmp_path: Path,
    catalogue,  # type: ignore[no-untyped-def]
) -> None:
    """Same collection id, different manifest: two evidence states claiming one identity."""
    first = _native_bundle(tmp_path / "one")
    second = _native_bundle(tmp_path / "two", b'{"type":"assistant"}\n')
    with Case.open(tmp_path / "case.sqlite") as case:
        ingest(case, first, catalogue)
        with pytest.raises(BundleError, match="manifest"):
            ingest(case, second, catalogue)


def test_normalize_refuses_a_tampered_bundle_too(tmp_path: Path, catalogue) -> None:  # type: ignore[no-untyped-def]
    """The log path reads the same bundles as the case path, so it checks them the same."""
    from agentforensics.unified import normalize

    bundle = _native_bundle(tmp_path / "bundle")
    (bundle / "files" / "a.jsonl").write_bytes(b'{"type":"edited"}\n')
    with pytest.raises(BundleError, match="integrity"):
        normalize(bundle, catalogue)
    _, report = normalize(bundle, catalogue, allow_unverified=True)
    assert report.integrity == "failed"
    assert "nothing in this log is verified" in report.summary()


def test_normalize_records_an_intact_bundle_as_verified(tmp_path: Path, catalogue) -> None:  # type: ignore[no-untyped-def]
    from agentforensics.unified import normalize

    _, report = normalize(_native_bundle(tmp_path / "bundle"), catalogue)
    assert report.integrity == "verified"
