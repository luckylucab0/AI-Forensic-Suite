#!/usr/bin/env python3
"""Generate docs/VALIDATION.md and docs/VALIDATION.de.md from validation/.

The page must never make an untested combination look tested. So nothing in it is a status
somebody typed: a cell is open unless a run file exists, and a run file with a missing
version, ground truth or observation is refused rather than rendered.

Stays inside this directory's Python 3.8 lint target (see .ruff.toml).
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
VALIDATION_DIR = REPO_ROOT / "validation"
DOCS_DIR = REPO_ROOT / "docs"

OS_LABELS = {"linux": "Linux", "macos": "macOS", "windows": "Windows"}
RESULTS = ("match", "wrong", "missing", "not_recorded", "not_applicable")
RUN_FIELDS = ("os_version", "agent_version", "date", "suite_commit", "manifest_sha256")
PATTERNS = {
    "date": r"\d{4}-\d{2}-\d{2}",
    "suite_commit": r"[0-9a-f]{40}",
    "manifest_sha256": r"[0-9a-f]{64}",
}

TEXT = {
    "en": {
        "title": "# Validation matrix\n\nEnglish | [Deutsch](VALIDATION.de.md)",
        "generated": "<!-- Generated file. Do not edit. Run scripts/gen_validation_docs.py. -->",
        "intro": "Which actions were performed with a real agent on a real system, and whether the "
        "analysis described them correctly. Synthetic tests do not count here: they repeat the "
        "assumptions the readers were written with. How a run is done: "
        "[VALIDATION_PROTOCOL.md](VALIDATION_PROTOCOL.md).",
        "none": "**No real run has been recorded yet. Nothing on this page is validated.**",
        "some": "%d run(s) recorded. A result holds for that agent version on that system only.",
        "state": "## State",
        "state_head": ("Agent", "Surface"),
        "open": "open",
        "cell": "%s: %d of %d performed",
        "notes": "## Before running",
        "actions": "## Actions and expected results",
        "actions_note": "`<M>` is a marker unique to the run and the action. The expectation "
        "follows from the action, not from what a reader emits, and is the same for every agent.",
        "actions_head": ("Action", "What is done", "Expected result"),
        "runs": "## Runs",
        "run_head": (
            "Action",
            "Performed",
            "Confirmed by",
            "Expected result",
            "Result",
            "Observed",
        ),
        "run_meta": "Suite commit `%s`, manifest SHA-256 `%s`.",
    },
    "de": {
        "title": "# Validierungsmatrix\n\n[English](VALIDATION.md) | Deutsch",
        "generated": "<!-- Generierte Datei. Nicht bearbeiten. scripts/gen_validation_docs.py ausführen. -->",
        "intro": "Welche Aktionen mit einem echten Agenten auf einem echten System ausgeführt "
        "wurden und ob die Analyse sie richtig beschrieben hat. Synthetische Tests zählen hier "
        "nicht: Sie wiederholen die Annahmen, mit denen die Leser geschrieben wurden. So läuft "
        "ein Lauf ab: [VALIDATION_PROTOCOL.de.md](VALIDATION_PROTOCOL.de.md).",
        "none": "**Bisher ist kein echter Lauf erfasst. Nichts auf dieser Seite ist validiert.**",
        "some": "%d Lauf/Läufe erfasst. Ein Ergebnis gilt nur für diese Agentenversion auf diesem System.",
        "state": "## Stand",
        "state_head": ("Agent", "Oberfläche"),
        "open": "offen",
        "cell": "%s: %d von %d ausgeführt",
        "notes": "## Vor einem Lauf",
        "actions": "## Aktionen und erwartete Ergebnisse",
        "actions_note": "`<M>` ist ein Marker, der für Lauf und Aktion eindeutig ist. Die Erwartung "
        "folgt aus der Aktion, nicht aus der Ausgabe eines Lesers, und ist für alle Agenten gleich.",
        "actions_head": ("Aktion", "Was getan wird", "Erwartetes Ergebnis"),
        "runs": "## Läufe",
        "run_head": (
            "Aktion",
            "Ausgeführt",
            "Bestätigt durch",
            "Erwartetes Ergebnis",
            "Ergebnis",
            "Beobachtet",
        ),
        "run_meta": "Suite-Commit `%s`, SHA-256 des Manifests `%s`.",
    },
}


class RunError(Exception):
    """A run file that does not carry what a result needs to be believed."""


def filled(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def check_run(run: object, plan: dict, name: str) -> dict:
    """Return the run, or raise naming everything that is missing from it."""
    if not isinstance(run, dict):
        raise RunError("%s: not a mapping" % name)
    problems = []
    if run.get("target") not in plan["targets"]:
        problems.append("target is not in plan.yaml")
    if run.get("os") not in OS_LABELS:
        problems.append("os must be one of %s" % ", ".join(OS_LABELS))
    for field in RUN_FIELDS:
        value = run.get(field)
        if not filled(value):
            problems.append("%s is missing or not a quoted string" % field)
        elif field in PATTERNS and not re.fullmatch(PATTERNS[field], value):
            problems.append("%s is malformed" % field)
        elif field == "date":
            try:
                datetime.date(*map(int, value.split("-")))
            except ValueError:
                problems.append("date is malformed")
    results = run.get("results")
    if not isinstance(results, dict) or not results:
        problems.append("results is empty")
        results = {}
    for action, entry in results.items():
        if action not in plan["actions"]:
            problems.append("%s is not an action in plan.yaml" % action)
        if not isinstance(entry, dict) or entry.get("result") not in RESULTS:
            problems.append("%s: result must be one of %s" % (action, ", ".join(RESULTS)))
            continue
        needed = ["observed"]
        if entry["result"] != "not_applicable":
            needed += ["performed", "confirmed_by"]
        problems += ["%s: %s is missing" % (action, f) for f in needed if not filled(entry.get(f))]
    if problems:
        raise RunError("%s: %s" % (name, "; ".join(problems)))
    return run


def load(directory: Path) -> tuple[dict, list[dict]]:
    plan = yaml.safe_load((directory / "plan.yaml").read_text(encoding="utf-8"))
    runs = [
        check_run(yaml.safe_load(path.read_text(encoding="utf-8")), plan, path.name)
        for path in sorted((directory / "runs").glob("*.yaml"))
    ]
    return plan, sorted(runs, key=lambda run: run["date"])


def table(head: tuple[str, ...], rows: list[list[str]]) -> list[str]:
    def line(cells: object) -> str:
        return "| %s |" % " | ".join(
            " ".join(str(cell).split()).replace("|", "\\|") for cell in cells
        )

    return [line(head), line(["---"] * len(head)), *[line(row) for row in rows], ""]


def state_cell(runs: list[dict], total: int, words: dict) -> str:
    cells = []
    for run in runs:
        found = [entry["result"] for entry in run["results"].values()]
        done = len(found) - found.count("not_applicable")
        counts = ", ".join("%d `%s`" % (found.count(r), r) for r in RESULTS if r in found)
        cells.append(words["cell"] % (run["agent_version"], done, total) + " (%s)" % counts)
    return "<br>".join(cells) or words["open"]


def render(plan: dict, runs: list[dict], lang: str) -> str:
    words = TEXT[lang]
    targets, actions = plan["targets"], plan["actions"]
    out = [words["title"], "", words["generated"], "", words["intro"], ""]
    out += [words["some"] % len(runs) if runs else words["none"], "", words["state"], ""]
    out += table(
        (*words["state_head"], *OS_LABELS.values()),
        [
            [target["agent"], target["surface"][lang]]
            + [
                state_cell(
                    [r for r in runs if (r["target"], r["os"]) == (key, system)],
                    len(actions),
                    words,
                )
                for system in OS_LABELS
            ]
            for key, target in targets.items()
        ],
    )
    out += [words["notes"], ""]
    out += [
        "- **%s, %s:** %s" % (t["agent"], t["surface"][lang], t["note"][lang])
        for t in targets.values()
        if "note" in t
    ]
    out += ["", words["actions"], "", words["actions_note"], ""]
    out += table(
        words["actions_head"],
        [["`%s`" % key, a["do"][lang], a["expect"][lang]] for key, a in actions.items()],
    )
    if runs:
        out += [words["runs"], ""]
    for run in runs:
        target = targets[run["target"]]
        out += [
            "### %s %s (%s), %s %s, %s"
            % (
                target["agent"],
                run["agent_version"],
                target["surface"][lang],
                OS_LABELS[run["os"]],
                run["os_version"],
                run["date"],
            ),
            "",
            words["run_meta"] % (run["suite_commit"], run["manifest_sha256"]),
            "",
        ]
        rows = []
        for key, action in actions.items():
            entry = run["results"].get(key)
            rows.append(
                [
                    "`%s`" % key,
                    entry.get("performed", "") if entry else "",
                    entry.get("confirmed_by", "") if entry else "",
                    action["expect"][lang],
                    "`%s`" % entry["result"] if entry else words["open"],
                    entry["observed"] if entry else "",
                ]
            )
        out += table(words["run_head"], rows)
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a committed page differs")
    args = parser.parse_args(argv)
    try:
        plan, runs = load(VALIDATION_DIR)
    except (RunError, OSError, yaml.YAMLError) as exc:
        sys.stderr.write("gen-validation-docs: %s\n" % exc)
        return 2

    stale = 0
    for lang, name in (("en", "VALIDATION.md"), ("de", "VALIDATION.de.md")):
        target = DOCS_DIR / name
        text = render(plan, runs, lang)
        if not args.check:
            target.write_text(text, encoding="utf-8")
        elif not target.exists() or target.read_text(encoding="utf-8") != text:
            stale += 1
            sys.stderr.write(
                "gen-validation-docs: %s is out of date, run scripts/gen_validation_docs.py\n"
                % name
            )
    sys.stderr.write("gen-validation-docs: %d run(s)\n" % len(runs))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
