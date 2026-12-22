# ADR 0047: The password rule only counts its matches in program files

- **Status:** accepted
- **Date:** 2026-12-22

## Context

`AFX-SECRETS-005` matches any assignment to a name such as `password`, because most
credentials have no recognisable prefix. In a transcript or a configuration file that is a
lead. In program code it is a variable name. The first validation run on Windows had plugins
synchronized from the account, and 314 of its 399 findings were this rule on their files. They
were judged by path, not one by one. Every Linux run had one such finding on a system script.

ADR 0046 does not cover this. Installed plugins are loaded and run, so the other rules have
to keep reporting what is in them.

## Decision

In the artifacts listed as `PROGRAM_FILES` in `rules/engine.py`, matches of
`AFX-SECRETS-005` are counted and set aside the way ADR 0046 describes. All other rules
report there as before, including the ones for known key formats. `--include-reference-copies`
turns these matches into findings too. Synchronized skills are not on the list, because they
are mostly instructions and not code.

## Consequences

An ordinary case is no longer buried under one rule. The price is that a real password in a
plugin's or program's file, in a form no other rule knows, is only part of a count until the
examiner uses the option. That includes a plugin's own configuration file.

Revisit if a real credential is missed this way.

## Alternatives considered

- **Narrow the pattern.** `password=password` can be a real weak password, and code and
  configuration use the same syntax.
- **A field in the rule file.** That changes the rule format for a single rule.
- **Set aside every rule there.** Plugins run, so a hook or an MCP server in one is a finding.
