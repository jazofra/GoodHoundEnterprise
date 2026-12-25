"""The skill and agents for the other assistants match their source under .claude/."""

import importlib.util
import json
import re
import tomllib
from pathlib import Path

import pytest

from goodhound_enterprise.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("sync_assistants", ROOT / "tools" / "sync_assistants.py")
assert _spec is not None and _spec.loader is not None
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


def test_generated_files_are_up_to_date():
    stale = [str(path) for path, content in sync.generated().items() if (ROOT / path).read_text("utf-8") != content]
    assert not stale, "run: python tools/sync_assistants.py"


@pytest.mark.parametrize("name", sync.AGENTS)
def test_agents_keep_the_instructions_and_only_read(name):
    fields, body = sync.split_agent((ROOT / f".claude/agents/{name}.md").read_text("utf-8"))

    codex = tomllib.loads((ROOT / f".codex/agents/{name}.toml").read_text("utf-8"))
    assert codex == {"name": name, "description": fields["description"], "developer_instructions": body}

    _, header, copilot_body = (ROOT / f".github/agents/{name}.agent.md").read_text("utf-8").split("---\n", 2)
    tools = next(line for line in header.splitlines() if line.startswith("tools: "))
    assert json.loads(tools.removeprefix("tools: ")) == ["read", "search", "bloodhound-hunter/*"]
    assert copilot_body.strip() == body.strip()

    _, header, opencode_body = (ROOT / f".opencode/agents/{name}.md").read_text("utf-8").split("---\n", 2)
    # The last matching rule wins, so the catch-all denial has to come before what is allowed.
    rules = header.split("permission:\n", 1)[1]
    assert rules.startswith('  "*": deny\n')
    assert not any(tool in rules for tool in ("edit", "bash", "write", "webfetch", "task"))
    assert opencode_body.strip() == body.strip()


def test_the_sample_connection_has_the_name_the_agents_use():
    sample = json.loads((ROOT / ".mcp.json.example").read_text("utf-8"))
    assert list(sample["mcpServers"]) == [sync.SERVER]


SKILL = ROOT / ".claude" / sync.SKILL


def test_the_skill_folder_is_complete():
    text = (SKILL / "SKILL.md").read_text("utf-8")
    linked = set(re.findall(r"\]\((references/[^)]+)\)", text))
    assert linked == {path.relative_to(SKILL).as_posix() for path in (SKILL / "references").iterdir()}
    for path in ("SKILL.md", *linked):
        assert (ROOT / ".agents" / sync.SKILL / path).read_text("utf-8") == (SKILL / path).read_text("utf-8")


def test_the_skill_names_options_and_report_fields_that_exist():
    text = (SKILL / "SKILL.md").read_text("utf-8")
    report = json.loads((ROOT / "examples/demo-report/2-after-fix.json").read_text("utf-8"))
    for section in ("remediation_plan", "weakest_links", "busiest_paths"):
        assert f"`{section}`" in text and report[section][0]["query"]
    assert "comparable" in report["history"] and "estimate" in report["remediation_plan"][0]
    assert list(report).index("all_paths") > list(report).index("remediation_plan")

    command = re.search(r"^goodhound-enterprise (run .*)$", text, re.M)
    assert command is not None
    base = command[1].split()
    extras = (
        ["--start-from", "AD"],
        ["--platform", "AD"],
        ["--backend", "sharphound", "--data", "x.zip"],
        ["--resume"],
    )
    for extra in extras:
        assert " ".join(extra[:2]) in text
        build_parser().parse_args(base + extra)
    view = re.search(r"^goodhound-enterprise (attacker-view .*)$", text, re.M)
    assert view is not None and "_AttackerView.md" in text
    build_parser().parse_args(view[1].split())
    build_parser().parse_args(["fleet", "--backend", "demo", "--dry-run"])
