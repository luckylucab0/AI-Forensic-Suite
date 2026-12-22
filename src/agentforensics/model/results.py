"""Pairing a tool call, or the effect it recorded, with the result the harness wrote back.

The agent's own call id is only unique inside one conversation. Two sessions, two
collections of one machine, or one file read twice can carry the same id, so a result is
only accepted from the same bundle and the same session as the call, or, when the record
names no session, from the same file. Two results in that scope are reported as ambiguous
rather than resolved by read order.

The outcome is what separates an attempted action from one that happened:

- ``completed``: a result was recorded and it is not marked as an error.
- ``error``: a result was recorded and marked as an error, which includes a command that
  ended with a non-zero exit code. A refusal by the user or a permission check lands here
  as well; the result text or its status says which.
- ``no_result``: the call is recorded, a result is not. The action was attempted, whether it
  ran is not established.
- ``ambiguous``: more than one result in scope.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from typing import Any

TRUE_VALUES = (1, "1", "true", "True", True)

# SQLite's ceiling on bound values in one statement is far above this; the batch keeps one
# statement small whatever the page size.
_BATCH = 400


def _scope(bundle_uuid: Any, session_id: Any, original_path: Any) -> tuple[Any, ...]:
    if session_id is not None:
        return (bundle_uuid, "session", session_id)
    return (bundle_uuid, "file", original_path)


def _payload(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def use_id(payload: Any) -> str | None:
    """The agent's call id from a stored or decoded payload, if it has one."""
    value = _payload(payload).get("tool_use_id")
    return None if value is None else str(value)


def outcomes(case: Any, calls: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """The outcome of each call that carries a call id, keyed by the call's event id.

    Each call is a mapping or sqlite3.Row with event_id, bundle_uuid, session_id, original_path and
    payload. A call without an id is left out: there is nothing to pair it by.
    """
    wanted: dict[str, tuple[str, tuple[Any, ...]]] = {}
    for call in calls:
        found = use_id(call["payload"])
        if found is not None:
            wanted[call["event_id"]] = (
                found,
                _scope(call["bundle_uuid"], call["session_id"], call["original_path"]),
            )
    if not wanted:
        return {}

    ids = sorted({found for found, _ in wanted.values()})
    by_key: dict[tuple[str, tuple[Any, ...]], list[sqlite3.Row]] = {}
    for start in range(0, len(ids), _BATCH):
        batch = ids[start : start + _BATCH]
        for row in case.query(
            # One '?' per id and nothing else interpolated.
            "SELECT e.event_id, e.ts_utc, e.payload, e.bundle_uuid, e.session_id, "  # noqa: S608
            "       e.original_path, json_extract(e.payload, '$.tool_use_id') AS use_id "
            "  FROM events e WHERE e.kind = 'tool.result' "
            f"   AND json_extract(e.payload, '$.tool_use_id') IN ({', '.join('?' * len(batch))})",
            batch,
        ):
            key = (
                str(row["use_id"]),
                _scope(row["bundle_uuid"], row["session_id"], row["original_path"]),
            )
            by_key.setdefault(key, []).append(row)

    out: dict[str, dict[str, Any]] = {}
    for event_id, key in wanted.items():
        found_rows = by_key.get(key, [])
        if not found_rows:
            out[event_id] = {"outcome": "no_result", "result": None, "candidates": []}
        elif len(found_rows) > 1:
            out[event_id] = {
                "outcome": "ambiguous",
                "result": None,
                "candidates": sorted(row["event_id"] for row in found_rows),
            }
        else:
            result = _result(found_rows[0])
            out[event_id] = {
                "outcome": "error" if result["is_error"] else "completed",
                "result": result,
                "candidates": [result["event_id"]],
            }
    return out


def _result(row: sqlite3.Row) -> dict[str, Any]:
    payload = _payload(row["payload"])
    exit_codes = [
        entry.get("exit_code")
        for entry in [payload, *(payload.get("commands") or [])]
        if isinstance(entry, dict) and entry.get("exit_code") is not None
    ]
    return {
        "event_id": row["event_id"],
        "ts_utc": row["ts_utc"],
        "is_error": payload.get("is_error") in TRUE_VALUES,
        "exit_code": exit_codes[0] if exit_codes else None,
        "output": payload.get("output")
        if payload.get("output") is not None
        else payload.get("text"),
    }


# The same pairing in SQL, for a filter that has to run over the whole table. `e` is the
# call. Kept beside `outcomes` so the two cannot drift apart.
SAME_SCOPE_RESULT = (
    "r.kind = 'tool.result'"
    " AND r.bundle_uuid = e.bundle_uuid"
    " AND r.session_id IS e.session_id"
    " AND (e.session_id IS NOT NULL OR r.original_path = e.original_path)"
    " AND json_extract(r.payload, '$.tool_use_id') = json_extract(e.payload, '$.tool_use_id')"
)


__all__ = ["SAME_SCOPE_RESULT", "TRUE_VALUES", "outcomes", "use_id"]
