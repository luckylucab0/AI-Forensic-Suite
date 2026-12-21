# Validation protocol

English | [Deutsch](VALIDATION_PROTOCOL.de.md)

How a row of the [validation matrix](VALIDATION.md) is earned. One run is one agent version
on one operating system. The actions and their expected results are in
`validation/plan.yaml`, and they were written down before any run.

## Rules

- **The agent is real and the machine is a test machine.** Use a fresh user profile with no
  personal or work data and a test account.
- **The truth does not come from the suite.** Establish what happened by looking at the
  machine: does the file exist, what is its hash, what did the terminal show. The agent's
  own statement that it did something is not confirmation.
- **A deviation is a result.** If the analysis differs from the expectation, record it as it
  is. Do not change the expectation, and fix the reader in a separate change.
- **What was not performed stays open.** Leave the action out of the run file.

## Procedure

1. Note the operating system version, the agent version as the agent reports it, and the
   commit of this repository. Create an empty working folder with `git init`.
2. Pick a marker per action, for example `AFXVAL-0115-command-ok`, and use it wherever the
   plan says `<M>`. For the commands, ask for exactly that command.
3. Perform the actions from [the matrix](VALIDATION.md#actions-and-expected-results). Write
   down the UTC time, what you did and what the machine shows, before you run any analysis.
4. Close the agent and collect on the same machine:

   ```bash
   python3 collector/collect.py --out ./run-bundle
   ```

   On Windows: `powershell -ExecutionPolicy Bypass -File collector\collect.ps1 -Out .\run-bundle`.
5. Analyze:

   ```bash
   uv run afx verify ./run-bundle
   uv run afx ingest ./run-bundle --case run.db
   uv run afx scan --case run.db
   uv run afx export --case run.db --out run-export
   ```

   Search the export for each marker. `afx-tools.csv` has one row per tool call with its
   `outcome`, `afx-events.jsonl` has every event with its full text, `afx-findings.csv` has
   the rule findings.
6. Copy `validation/run-template.yaml` to `validation/runs/<date>-<target>-<os>.yaml`, fill
   it in, and run `uv run python scripts/gen_validation_docs.py`. An incomplete file is refused.

## Results

| Result | Meaning |
| --- | --- |
| `match` | The analysis says what the expectation says. |
| `wrong` | The analysis states something that did not happen, or states it differently from how it happened. |
| `missing` | The evidence is in the bundle or on the machine, and the analysis does not show it or shows it only uninterpreted. |
| `not_recorded` | The agent left no trace of it on the machine. |
| `not_applicable` | The agent has no such function. Say so under `observed`. |

Before choosing `not_recorded`, search the bundle's files and the agent's data folders for
the marker. A plain text search does not see into compressed files or some databases, so
say under `observed` what was searched. If in doubt, choose `missing`.

## What is published

Only the run file. The bundle stays with whoever did the run, and `manifest_sha256` ties the
result to it. Run files are public: no user names, host names, organization names or content
from outside the test.
