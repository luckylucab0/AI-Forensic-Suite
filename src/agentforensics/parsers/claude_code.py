"""Parse Claude Code's on-disk records.

Three formats, all line-delimited JSON, all with the same problem: the record types are not
a closed set. The vendor adds one when it adds a feature, and a transcript written by a
version newer than this parser will contain types it has never seen. So the mapping is
written the other way round from the usual: a type this module recognises becomes the
events it stands for, and everything else becomes an unparsed record carrying the original
line. A transcript from next year's version therefore still produces a readable timeline
with visible holes, rather than an empty one.

The one structural thing worth knowing before reading the code: a single assistant record
holds a list of content blocks, and one record legitimately produces several events. A turn
that thinks, answers and calls two tools is five events sharing a line number, which is why
the event id hashes the kind along with the locator.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from agentforensics.model import Event, unparsed
from agentforensics.model.event import Actor
from agentforensics.parsers.base import (
    Line,
    ParseContext,
    first_word,
    iter_lines,
    normalise_ts,
    text_of,
)
from agentforensics.parsers.instructions import hidden_characters

# Tool names whose effect is worth a facet row, mapped to what they do. Taken from the
# vendor's own tool reference. A name not in here still produces a tool.call event with its
# input kept verbatim: the list decides what gets an indexed facet, never what is recorded.
_FILE_READ = ("Read", "NotebookRead", "Glob", "Grep")
_FILE_WRITE = ("Write", "Edit", "MultiEdit", "NotebookEdit")
# PowerShell is the shell tool Claude Code uses on Windows, beside Bash.
_COMMAND = ("Bash", "PowerShell", "BashOutput", "KillShell")
_NETWORK = ("WebFetch", "WebSearch")

# The vendor calls the transcript format internal and documents no record types
# (https://code.claude.com/docs/en/sessions), so the tables below rest on transcripts written
# by 2.1.354, read beside the session that wrote them. A type that is not listed stays
# unparsed: a name that sounds clear is not evidence of what the record means.

# Attachments whose text was put in front of the model, and the field that holds it. An
# instruction and not a prompt: it came from a hook, a server or the vendor, not the person.
INSTRUCTION_ATTACHMENTS = {
    "hook_additional_context": "content",
    "mcp_instructions_delta": "addedBlocks",
    "prompt_snapshot": "systemPrompt",
    "session_context": "context",
    "skill_listing": "content",
}
# Attachments that state how the session was set up, in fields that name themselves.
SETUP_ATTACHMENTS = (
    "agent_listing_delta",
    "credential_org",
    "date",
    "deferred_tools_delta",
    "environment",
    "model",
)
# Records that are not attachments and are shown the same way, every field as text.
# api-request-route names the provider and the kind of credential. call-started repeats the
# id, name and input of a call the assistant record also carries (21 of 21 matched), so it is
# kept as a record: mapped as a tool call, every such call would count twice.
SETUP_RECORDS = ("api-request-route", "call-started")
# The session's title: customTitle is the one a person set with /rename. These two were not
# in the transcripts read here. https://agentgrep.org/backends/claude/ and
# https://pkg.go.dev/github.com/driangle/vibeview/apps/lib/claude agree on both.
TITLES = {"custom-title": "customTitle", "ai-title": "aiTitle"}


class ClaudeCodeParser:
    """Transcripts, the prompt history file and subagent transcripts."""

    name = "claude_code"

    # Taken from the catalogue's own ids. Four transcript entries rather than one because
    # the vendor keeps conversations in four places: the live session, a session set aside
    # when it was superseded, a subagent's own transcript, and a workflow run's journal.
    # All four are the same line-delimited format, and leaving any of them out would drop a
    # conversation that is on disk.
    _TRANSCRIPTS = frozenset(
        {
            "claude_code.transcripts",
            "claude_code.transcripts_set_aside",
            "claude_code.subagent_transcripts",
            "claude_code.workflow_runs",
        }
    )
    _HISTORY = frozenset({"claude_code.history_jsonl"})

    def handles(self, artifact_id: str | None) -> bool:
        return artifact_id in self._TRANSCRIPTS or artifact_id in self._HISTORY

    def parse(self, context: ParseContext) -> Iterator[Event]:
        if context.artifact_id in self._HISTORY:
            yield from self._history(context)
            return
        yield from self._transcript(context)

    # ------------------------------------------------------------- transcripts

    def _transcript(self, context: ParseContext) -> Iterator[Event]:
        prompt_mode = None
        for line in iter_lines(context.local_path):
            if not line.ok:
                yield unparsed(
                    context.provenance(line.locator),
                    self.name,
                    line.text or None,
                    line.problem or "the line could not be read",
                    user=context.user,
                    host=context.host,
                )
                continue
            yield from self._record(context, line, line.value, prompt_mode)
            if line.value.get("type") == "user":
                prompt_mode = line.value.get("permissionMode") or prompt_mode

    def _record(
        self, context: ParseContext, line: Line, record: dict[str, Any], prompt_mode: Any = None
    ) -> Iterator[Event]:
        ts, precision, note = normalise_ts(record.get("timestamp"))
        common: dict[str, Any] = {
            "ts_utc": ts,
            "ts_precision": precision,
            "ts_source": "timestamp" if ts else None,
            "user": context.user,
            "host": context.host,
            "session_id": record.get("sessionId"),
            "project_path": record.get("cwd"),
            "git_branch": record.get("gitBranch"),
            # The vendor's own word for how the agent was driven: a terminal, an editor
            # extension, the desktop application. It is how a case tells apart two sessions
            # that share a transcript directory.
            "client": record.get("entrypoint") or record.get("client"),
        }
        record_type = record.get("type")
        message = _mapping(record.get("message"))
        model = message.get("model")

        if record_type == "user":
            content = message.get("content")
            # A user record whose content is a tool result is the harness reporting back,
            # not the person typing. Attributing it to the user would put the output of
            # every command in the analyst's list of what the user asked for.
            results = _blocks(content, "tool_result")
            if results:
                for index, block in enumerate(results):
                    yield Event(
                        kind="tool.result",
                        provenance=context.provenance(f"{line.locator}#result{index}"),
                        agent=self.name,
                        raw=record,
                        actor="tool",
                        payload={
                            "tool_use_id": block.get("tool_use_id"),
                            "is_error": bool(block.get("is_error")),
                            "text": text_of(block.get("content")),
                        },
                        parse_problem=note,
                        **common,
                    )
                return
            mode = record.get("permissionMode")
            if mode and mode != prompt_mode:
                # A permission-mode record has no time. The prompt does, so the first one
                # under another mode is the earliest time the transcript has for the change.
                yield Event(
                    kind="permission.change",
                    provenance=context.provenance(f"{line.locator}#mode"),
                    agent=self.name,
                    raw=record,
                    actor="user",
                    payload=_mode_change(mode, prompt_mode),
                    parse_problem=note,
                    **common,
                )
            yield Event(
                kind="user.prompt",
                provenance=context.provenance(line.locator),
                agent=self.name,
                raw=record,
                actor="user",
                payload={"text": text_of(content), "uuid": record.get("uuid")},
                parse_problem=note,
                **common,
            )
            return

        if record_type == "assistant":
            yield from self._assistant(context, line, record, message, model, common, note)
            return

        if record_type == "permission-mode":
            # The agent's approval mode changing mid-session, which is the record the
            # question "were safety controls bypassed" turns on. A change to the rules, not
            # a decision made under them: the two answer different questions, and an
            # analyst needs the one that says who moved the goalposts and when.
            # Current versions write permissionMode, which is also the field user records use.
            mode = record.get("permissionMode") or record.get("mode")
            yield Event(
                kind="permission.change",
                provenance=context.provenance(line.locator),
                agent=self.name,
                raw=record,
                actor="user",
                payload=_mode_change(mode, record.get("previousMode")),
                parse_problem=note,
                **common,
            )
            return

        compaction = record_type == "system" and record.get("subtype") == "compact_boundary"
        if compaction or record_type in ("summary", "compact", "compact_boundary"):
            yield Event(
                kind="session.end",
                provenance=context.provenance(line.locator),
                agent=self.name,
                raw=record,
                actor="system",
                payload={
                    "text": text_of(
                        record.get("summary") or record.get("payload") or record.get("content")
                    )
                },
                parse_problem=note,
                **common,
            )
            return

        mapped = _metadata(context, record)
        if mapped:
            kind, actor, payload = mapped
            yield Event(
                kind=kind,
                provenance=context.provenance(line.locator),
                agent=self.name,
                raw=record,
                actor=actor,
                payload=payload,
                parse_problem=note,
                **common,
            )
            return

        # A type this parser does not know. Kept as a record rather than guessed at, and
        # with whatever timestamp and session it carried, so it still sorts into the
        # timeline in the right place and an analyst can see there was something here.
        yield unparsed(
            context.provenance(line.locator),
            self.name,
            record,
            f"record type {_type_name(record)} is not one this parser maps",
            ts_utc=ts,
            ts_precision=precision,
            ts_source="timestamp" if ts else None,
            user=context.user,
            host=context.host,
            session_id=record.get("sessionId"),
            project_path=record.get("cwd"),
            git_branch=record.get("gitBranch"),
            client=record.get("entrypoint"),
        )

    def _assistant(
        self,
        context: ParseContext,
        line: Line,
        record: dict[str, Any],
        message: dict[str, Any],
        model: str | None,
        common: dict[str, Any],
        note: str | None,
    ) -> Iterator[Event]:
        content = message.get("content")
        usage = _mapping(message.get("usage"))
        models = (
            [
                {
                    "model": model,
                    "input_tokens": usage.get("input_tokens"),
                    "output_tokens": usage.get("output_tokens"),
                }
            ]
            if model
            else []
        )
        blocks = content if isinstance(content, list) else [{"type": "text", "text": content}]
        emitted = False

        # The model declining on safety grounds. The API reports it as a stop reason on the
        # turn rather than as a content block, and it arrives as a normal 200 response, so
        # nothing else in the transcript marks the turn as refused.
        # Source: https://platform.claude.com/docs/en/api/handling-stop-reasons, which
        # documents stop_reason "refusal" as "Claude declined to respond" and says the
        # stop_details object identifies the policy category that triggered it.
        #
        # Its own event rather than a field on the turn, because the question an analyst
        # asks is "was anything refused, and what", and that has to be answerable without
        # reading every assistant turn in a case. The turn's text is emitted as well by the
        # loop below: a refusal usually carries the wording, and the wording is what tells a
        # manipulation attempt apart from an ordinary decline.
        if message.get("stop_reason") == "refusal":
            emitted = True
            details = _mapping(message.get("stop_details"))
            yield Event(
                kind="safety.refusal",
                provenance=context.provenance(f"{line.locator}#refusal"),
                agent=self.name,
                raw=record,
                actor="assistant",
                payload={
                    # The vendor's own category where the record carries one. Falling back
                    # to the bare stop reason rather than to null: an unclassified refusal
                    # is still a refusal, and a null here would read as "no refusal" to
                    # anything filtering on the field.
                    "refusal": str(details.get("type") or details.get("category") or "refusal"),
                    "stop_details": details or None,
                    "text": text_of(content),
                    "models": models,
                    "message_id": message.get("id"),
                },
                parse_problem=note,
                **common,
            )

        for index, block in enumerate(blocks):
            if not isinstance(block, dict):
                yield unparsed(
                    context.provenance(f"{line.locator}#block{index}"),
                    self.name,
                    block,
                    f"a content block that is a {type(block).__name__}, not an object",
                    ts_utc=common["ts_utc"],
                    ts_precision=common["ts_precision"],
                    ts_source=common["ts_source"],
                    user=context.user,
                    session_id=common["session_id"],
                )
                emitted = True
                continue
            block_type = block.get("type")
            if block_type == "thinking":
                emitted = True
                yield Event(
                    kind="assistant.thinking",
                    provenance=context.provenance(f"{line.locator}#think{index}"),
                    agent=self.name,
                    raw=record,
                    actor="assistant",
                    payload={"text": text_of(block), "models": models},
                    parse_problem=note,
                    **common,
                )
            elif block_type == "text":
                emitted = True
                yield Event(
                    kind="assistant.text",
                    provenance=context.provenance(f"{line.locator}#text{index}"),
                    agent=self.name,
                    raw=record,
                    actor="assistant",
                    payload={
                        "text": text_of(block),
                        "models": models,
                        "message_id": message.get("id"),
                    },
                    parse_problem=note,
                    **common,
                )
            elif block_type == "tool_use":
                emitted = True
                yield from self._tool_use(context, line, record, block, index, models, common, note)
            else:
                emitted = True
                yield unparsed(
                    context.provenance(f"{line.locator}#block{index}"),
                    self.name,
                    block,
                    f"content block type {block_type!r} is not one this parser maps",
                    ts_utc=common["ts_utc"],
                    ts_precision=common["ts_precision"],
                    ts_source=common["ts_source"],
                    user=context.user,
                    session_id=common["session_id"],
                )

        if not emitted:
            # An assistant record with no content at all. Rare, and a record all the same.
            yield unparsed(
                context.provenance(line.locator),
                self.name,
                record,
                "an assistant record with no content blocks",
                ts_utc=common["ts_utc"],
                ts_precision=common["ts_precision"],
                ts_source=common["ts_source"],
                user=context.user,
                session_id=common["session_id"],
            )

    def _tool_use(
        self,
        context: ParseContext,
        line: Line,
        record: dict[str, Any],
        block: dict[str, Any],
        index: int,
        models: list[dict[str, Any]],
        common: dict[str, Any],
        note: str | None,
    ) -> Iterator[Event]:
        """One tool call, as the call itself plus whatever it did.

        Two events rather than one where the tool had an effect, because an analyst asks
        two different questions: what did the agent try, and what got touched. The call
        keeps the input verbatim; the effect carries the facets.
        """
        name = str(block.get("name") or "")
        arguments = _mapping(block.get("input"))
        payload: dict[str, Any] = {
            "tool": name,
            "tool_use_id": block.get("id"),
            "input": arguments,
            "models": models,
        }

        # An MCP tool is named for the server it came from, which the vendor spells with
        # this prefix. Recorded as a facet so "which external servers did this agent reach"
        # is an indexed query rather than a scan over tool names.
        if name.startswith("mcp__"):
            parts = name.split("__")
            payload["mcp"] = [
                {"server": parts[1] if len(parts) > 1 else "", "tool": "__".join(parts[2:])}
            ]

        yield Event(
            kind="mcp.call" if name.startswith("mcp__") else "tool.call",
            provenance=context.provenance(f"{line.locator}#tool{index}"),
            agent=self.name,
            raw=record,
            actor="assistant",
            payload=payload,
            parse_problem=note,
            **common,
        )

        effect_kind, effect_payload = self._effect(name, arguments)
        if effect_kind:
            yield Event(
                kind=effect_kind,
                provenance=context.provenance(f"{line.locator}#effect{index}"),
                agent=self.name,
                raw=record,
                actor="assistant",
                payload={"tool": name, "tool_use_id": block.get("id"), **effect_payload},
                parse_problem=note,
                **common,
            )

    def _effect(self, name: str, arguments: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        """What a named tool did, in the model's own terms."""
        if name in _COMMAND:
            command = arguments.get("command")
            if not command:
                return None, {}
            return "command.exec", {
                "commands": [
                    {
                        "command": str(command),
                        "executable": first_word(str(command)),
                        "cwd": arguments.get("cwd"),
                    }
                ],
                "description": arguments.get("description"),
            }
        if name in _FILE_WRITE:
            path = (
                arguments.get("file_path")
                or arguments.get("path")
                or arguments.get("notebook_path")
            )
            if not path:
                return None, {}
            body = arguments.get("content") or arguments.get("new_string") or ""
            return "file.write", {
                "files": [
                    {"path": str(path), "operation": "write", "bytes": len(str(body)) or None}
                ]
            }
        if name in _FILE_READ:
            path = arguments.get("file_path") or arguments.get("path") or arguments.get("pattern")
            if not path:
                return None, {}
            return "file.read", {"files": [{"path": str(path), "operation": "read"}]}
        if name in _NETWORK:
            url = arguments.get("url") or arguments.get("query")
            if not url:
                return None, {}
            return "network.request", {
                "network": [{"host": _host_of(str(url)), "url": str(url), "method": "GET"}]
            }
        return None, {}

    # ---------------------------------------------------------- prompt history

    def _history(self, context: ParseContext) -> Iterator[Event]:
        """The arrow-up history: what the user typed, without the conversation around it.

        Worth parsing separately from the transcripts because it outlives them. A user who
        deleted a session still has its prompts here, which makes a prompt with no matching
        transcript one of the more interesting things a case can contain.
        """
        for line in iter_lines(context.local_path):
            if not line.ok:
                yield unparsed(
                    context.provenance(line.locator),
                    self.name,
                    line.text or None,
                    line.problem or "the line could not be read",
                    user=context.user,
                    host=context.host,
                )
                continue
            record = _mapping(line.value)
            ts, precision, note = normalise_ts(record.get("timestamp"))
            yield Event(
                kind="prompt.history",
                provenance=context.provenance(line.locator),
                agent=self.name,
                raw=record,
                ts_utc=ts,
                ts_precision=precision,
                ts_source="timestamp" if ts else None,
                actor="user",
                user=context.user,
                host=context.host,
                project_path=record.get("project"),
                payload={"text": text_of(record.get("display"))},
                parse_problem=note,
            )


def _mode_change(mode: Any, previous: Any) -> dict[str, Any]:
    return {
        "permissions": [{"mode": mode, "previous": previous, "scope": "session"}],
        "mode": mode,
    }


def _metadata(
    context: ParseContext, record: dict[str, Any]
) -> tuple[str, Actor, dict[str, Any]] | None:
    """Kind, actor and payload of a record that is not a turn, or None if it is not mapped."""
    # As text, because a damaged record can hold anything here, including a list.
    record_type = str(record.get("type"))

    if record_type == "queue-operation" and record.get("content"):
        # Text waiting for its turn. The queue holds messages from other agents and from the
        # harness as well as typed ones, and this record does not say which.
        return (
            "prompt.history",
            "unknown",
            {
                "text": text_of(record["content"]),
                "queue_operation": record.get("operation"),
                "reason": record.get("reason"),
            },
        )

    if record_type in SETUP_RECORDS:
        return "config.snapshot", "system", _setup(record, record_type)

    if record_type in TITLES and record.get(TITLES[record_type]):
        text = text_of(record[TITLES[record_type]])
        return "config.snapshot", "system", {"text": text, "item_type": record_type}

    if record_type != "attachment":
        return None
    body = _mapping(record.get("attachment"))
    item_type = str(body.get("type"))

    if item_type in INSTRUCTION_ATTACHMENTS:
        value = body.get(INSTRUCTION_ATTACHMENTS[item_type])
        if not value:
            return None
        text = text_of(value)
        return (
            "instruction.source",
            "system",
            {
                "text": text,
                "instructions": [
                    {
                        "path": f"{context.original_path}#attachment.{item_type}",
                        "scope": "session",
                    }
                ],
                "scope": "session",
                "file": f"attachment.{item_type}",
                "item_type": item_type,
                "hook_event": body.get("hookEvent"),
                "bytes": len(text.encode("utf-8", "surrogatepass")),
                "lines": text.count("\n") + 1,
                "hidden_characters": hidden_characters(text) or None,
            },
        )

    if item_type in SETUP_ATTACHMENTS:
        return "config.snapshot", "system", _setup(body, item_type)

    if item_type == "hook_success":
        # Not a command.exec: command holds the hook's statusMessage where it has one, so it
        # may be a label rather than a command line. No tool_use_id, because that would pair
        # this output with the tool call the hook ran beside and change that call's outcome.
        shown = [body.get("hookName"), body.get("command"), body.get("stdout"), body.get("stderr")]
        return (
            "tool.result",
            "system",
            {
                "text": "\n".join(text_of(part) for part in shown if part),
                "item_type": item_type,
                "hook": {k: v for k, v in body.items() if k != "type"},
            },
        )

    if item_type == "queued_command" and _mapping(body.get("origin")).get("kind") == "human":
        # Delivered in the middle of a turn, so no user record repeats it.
        return "user.prompt", "user", {"text": text_of(body.get("prompt")), "item_type": item_type}

    return None


def _setup(fields: dict[str, Any], item_type: str) -> dict[str, Any]:
    """A config.snapshot payload whose text holds every field, not only one called text."""
    shown = {k: v for k, v in fields.items() if k not in ("type", "sessionId", "timestamp")}
    return {
        "text": json.dumps(shown, sort_keys=True, ensure_ascii=False, default=str),
        "item_type": item_type,
    }


def _type_name(record: dict[str, Any]) -> str:
    """The record type, with the subtype that says what it is where there is one."""
    inner = (
        record.get("subtype")
        or record.get("operation")
        or _mapping(record.get("attachment")).get("type")
    )
    return f"{record.get('type')!r}" + (f" ({inner})" if inner else "")


def _mapping(value: Any) -> dict[str, Any]:
    """A field that should be an object, as one.

    Agents write null where they mean an empty object, and change a field's shape between
    versions. Coercing here keeps every call site free of the check and means a surprising
    shape costs an empty mapping rather than an exception that abandons the rest of the
    file.
    """
    return value if isinstance(value, dict) else {}


def _blocks(content: Any, block_type: str) -> list[dict[str, Any]]:
    if not isinstance(content, list):
        return []
    return [b for b in content if isinstance(b, dict) and b.get("type") == block_type]


def _host_of(url: str) -> str:
    """The host part of a URL, without importing a parser for one field.

    Deliberately simple: a value that is not a URL at all, which is what a search query is,
    comes back as itself rather than as an empty string, so the facet row still carries
    something an analyst can read.
    """
    text = url.split("://", 1)[-1]
    return text.split("/", 1)[0].split("?", 1)[0]


__all__ = ["ClaudeCodeParser"]
