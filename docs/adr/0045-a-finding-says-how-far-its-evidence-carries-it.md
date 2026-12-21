# ADR 0045: A finding says how far its evidence carries it

- **Status:** accepted
- **Date:** 2026-12-21

## Context

An external review found that the suite read as if a local transcript proved a transfer. A
transcript shows what an agent asked for and what its harness wrote back. It does not show
what arrived at the far end. Findings already said whether a call has a result, in prose,
but nothing separated "the token is in this file" from "this data was uploaded".

## Decision

Every finding is `observed`, `inferred` or `corroborated`.

A rule declares what its title asserts, in `claim`: `record`, `action` or `conclusion`. The
scan derives the first two levels from that and from the recorded outcome of each event. The
weakest event decides. A rule that declares nothing is a `conclusion`, so its findings are
inferred.

`corroborated` is never derived. An examiner records a named source with `afx corroborate`,
and withdraws it with `--withdraw`. The level the evidence has without that source stays on
the row.

## Consequences

A report can separate what was found from what was concluded, and exfiltration and endpoint
findings are inferred until somebody checks them against a log. Some findings are rated
lower than an analyst would rate them by hand, which is the error we prefer.

Existing cases have to be re-ingested (schema 4). Corroborations live only in the case
database, so a rebuilt case needs them recorded again; finding ids do not change.

## Alternatives considered

- **Corroborate automatically when two stores of one agent agree.** One product wrote both,
  and one is often a projection of the other. That is agreement, not independence.
- **A level per rule instead of per finding.** The same rule matches a command that ran and
  one the user refused.
- **A level per event.** Every event is a record that was on disk, so all would be observed.
