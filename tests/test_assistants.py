"""The skill and agents for the other assistants match their source under .claude/."""

import importlib.util
import json
import tomllib
from pathlib import Path

import pytest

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
