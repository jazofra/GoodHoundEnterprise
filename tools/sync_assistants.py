"""Write the skill and the two investigator agents in the format of each supported assistant.

The files under `.claude/` are the source. Every other assistant gets a generated file with the same
instructions, because each has its own folder, header fields and names for tools:

    python tools/sync_assistants.py          # rewrite the generated files
    python tools/sync_assistants.py --check  # fail if one is out of date

Models are left out of the generated agents, so they use whichever model the user picked.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = Path("skills/goodhound-enterprise")
AGENTS = ("ghe-link-investigator", "ghe-path-validator")
# The name the Hunter connection must have: the agents' tool lists refer to it.
SERVER = "bloodhound-hunter"


def split_agent(text: str) -> tuple[dict[str, str], str]:
    """The header fields (one `key: value` per line) and the instructions of a Claude Code agent."""
    _, header, body = text.split("---\n", 2)
    fields = dict(line.split(": ", 1) for line in header.splitlines())
    return fields, body.strip() + "\n"


def notice(name: str) -> str:
    return f"Generated from .claude/agents/{name}.md by tools/sync_assistants.py. Do not edit."


def copilot_agent(name: str, description: str, body: str) -> str:
    """GitHub Copilot (CLI, VS Code): only reading, searching and Hunter's tools."""
    return (
        f"---\n# {notice(name)}\nname: {name}\ndescription: {json.dumps(description)}\n"
        f'tools: ["read", "search", "{SERVER}/*"]\n---\n\n{body}'
    )


def codex_agent(name: str, description: str, body: str) -> str:
    """OpenAI Codex. An agent file cannot restrict tools: the sandbox comes from the session."""
    if "'''" in body:
        raise ValueError(f"{name}: the instructions cannot contain ''' in a TOML literal string")
    return (
        f"# {notice(name)}\nname = {json.dumps(name)}\ndescription = {json.dumps(description)}\n"
        f"developer_instructions = '''\n{body}'''\n"
    )


def opencode_agent(name: str, description: str, body: str) -> str:
    """OpenCode: everything is denied except reading, searching and Hunter's tools (the last match wins)."""
    allowed = "".join(f'  "{tool}": allow\n' for tool in ("glob", "grep", f"{SERVER}_*"))
    # OpenCode asks before reading .env files by default; a plain "read: allow" would undo that.
    read = '  "read":\n    "*": allow\n    "*.env": deny\n    "*.env.*": deny\n'
    return (
        f"---\n# {notice(name)}\ndescription: {json.dumps(description)}\nmode: subagent\n"
        f'permission:\n  "*": deny\n{read}{allowed}---\n\n{body}'
    )


def reference(name: str, body: str) -> str:
    """The instructions as part of the skill, for assistants that cannot start agents."""
    return f"<!-- {notice(name)} -->\n\n{body}"


def generated() -> dict[Path, str]:
    """Every generated file and its content, by path relative to the repository."""
    source = ROOT / ".claude" / SKILL
    written_by_hand = (Path("SKILL.md"), Path("references/by-hand.md"))
    skill = {path: (source / path).read_text(encoding="utf-8") for path in written_by_hand}
    files: dict[Path, str] = {}
    for name in AGENTS:
        fields, body = split_agent((ROOT / f".claude/agents/{name}.md").read_text(encoding="utf-8"))
        args = (name, fields["description"], body)
        files[Path(f".github/agents/{name}.agent.md")] = copilot_agent(*args)
        files[Path(f".codex/agents/{name}.toml")] = codex_agent(*args)
        files[Path(f".opencode/agents/{name}.md")] = opencode_agent(*args)
        path = Path(f"references/{name.removeprefix('ghe-')}.md")
        skill[path] = files[Path(".claude") / SKILL / path] = reference(name, body)
    files |= {Path(".agents") / SKILL / path: content for path, content in skill.items()}
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description="Write the skill and agents for each supported assistant.")
    parser.add_argument("--check", action="store_true", help="only report files that are out of date")
    check = parser.parse_args().check
    stale = []
    for path, content in generated().items():
        target = ROOT / path
        if target.is_file() and target.read_text(encoding="utf-8") == content:
            continue
        stale.append(path)
        if not check:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")
    for path in stale:
        print(f"{'out of date' if check else 'written'}: {path.as_posix()}")
    return 1 if check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
