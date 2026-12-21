"""The validation page must not let an untested combination look tested."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "gen_validation_docs", REPO_ROOT / "scripts" / "gen_validation_docs.py"
)
assert SPEC and SPEC.loader
gen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen)

PLAN = yaml.safe_load((REPO_ROOT / "validation" / "plan.yaml").read_text(encoding="utf-8"))


def run_file() -> dict[str, Any]:
    return {
        "target": "codex_cli",
        "os": "linux",
        "os_version": "Example 1",
        "agent_version": "9.9.9",
        "date": "2027-01-15",
        "suite_commit": "a" * 40,
        "manifest_sha256": "b" * 64,
        "results": {
            "command-ok": {
                "performed": "ran it",
                "confirmed_by": "terminal",
                "result": "wrong",
                "observed": "said a | b",
            }
        },
    }


def test_the_committed_pages_are_current() -> None:
    assert gen.main(["--check"]) == 0


@pytest.mark.parametrize("lang", ["en", "de"])
def test_without_a_run_every_cell_is_open(lang: str) -> None:
    page = gen.render(PLAN, [], lang)
    assert gen.TEXT[lang]["none"] in page
    assert page.count(f"| {gen.TEXT[lang]['open']} ") == len(PLAN["targets"]) * 3


def test_a_run_fills_its_own_cell_and_leaves_skipped_actions_open() -> None:
    page = gen.render(PLAN, [gen.check_run(run_file(), PLAN, "r")], "en")
    state, runs = page.split("## Runs")
    assert f"| OpenAI Codex | CLI | 9.9.9: 1 of {len(PLAN["actions"])} performed" in state
    assert "(1 `wrong`) | open | open |" in state
    assert state.count("| open ") == len(PLAN["targets"]) * 3 - 1
    assert runs.count("| open |") == len(PLAN["actions"]) - 1
    assert "said a \\| b" in runs


def test_the_unfilled_template_is_refused() -> None:
    template = (REPO_ROOT / "validation" / "run-template.yaml").read_text(encoding="utf-8")
    with pytest.raises(gen.RunError):
        gen.check_run(yaml.safe_load(template), PLAN, "template")


@pytest.mark.parametrize("field", ["target", "os", *gen.RUN_FIELDS, "results"])
def test_a_run_without_a_required_field_is_refused(field: str) -> None:
    run = run_file()
    del run[field]
    with pytest.raises(gen.RunError, match=field):
        gen.check_run(run, PLAN, "r")


@pytest.mark.parametrize("field", ["performed", "confirmed_by", "result", "observed"])
def test_a_result_without_its_evidence_is_refused(field: str) -> None:
    run = run_file()
    run["results"]["command-ok"][field] = " "
    with pytest.raises(gen.RunError, match=field):
        gen.check_run(run, PLAN, "r")
