# ADR 0046: A match in a reference copy is counted, not reported

- **Status:** accepted
- **Date:** 2026-12-21

## Context

The first validation run against a real Claude Code installation gave 57 findings, 54 of
them wrong. 53 of those were matches in two things Claude Code had downloaded for itself:
its own changelog, and a clone of the official plugin marketplace. Both are public text full
of the commands, endpoints and options the rules look for. Neither says anything about what
happened on the endpoint, and every Claude Code installation can hold them.

ADR 0030 asks for a way to weight such matches rather than a way to hide them.

## Decision

`REFERENCE_COPIES` in `rules/engine.py` names the artifacts this holds for, each with its
reason. Rules still run over them. A match there is counted by artifact and rule, printed in
the scan summary and in `--json`, and is not a finding. `--include-reference-copies` reports
them as findings. The findings view says how many events in the case are affected.

An entry belongs on the list only if the agent fetches the content itself and nothing runs or
is read as instructions from that path. Claude Code copies an installed plugin to
`plugins/cache` and loads it from there
([vendor documentation](https://code.claude.com/docs/en/plugins/loading.md)), so
`claude_code.plugin_cache` is not on the list and is scanned as before.

## Consequences

The findings of an ordinary Claude Code case are about that case again. The price is that
somebody who tampers with a marketplace clone, or parks a file in it, shows up as a count and
not as a finding, until the examiner uses the option. The files stay in the case and on the
timeline either way.

The counts are in the output of the scan and not in the case database, which avoids a schema
change. A case scanned before this keeps its old findings, because a scan never deletes one.
Rebuild the case from its bundles to lose them.

Revisit if the vendor starts loading plugins from the clone.

## Alternatives considered

- **Narrow each rule until the marketplace stops matching.** Seven rules matched, on text
  that is exactly what they should catch in a transcript.
- **Exclude the paths in each rule.** The same list, repeated in every rule file.
- **Do not collect or ingest them.** Which marketplace was configured, and its content on
  that day, is evidence.
- **Report them at a lower severity.** Fifty findings nobody should read are still fifty rows.
