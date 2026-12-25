# Using GoodHound Enterprise from your assistant

`goodhound-enterprise run` needs no AI and works from any terminal. This page is for the optional part: an
assistant that explains the report, investigates the top items in BloodHound and writes the remediation plan, on
whichever model you pick there. (`goodhound-enterprise fleet` is separate and only works with Claude, see
[FLEET.md](FLEET.md).)

The assistants covered are the coding assistants on
[Hunter's list of supported clients](https://bloodhound.specterops.io/integrations/hunter-mcp-beta): GitHub Copilot,
OpenAI Codex, OpenCode and Claude Code.

| Assistant | Skill | Investigator agents | Agents limited to reading and Hunter? |
|---|---|---|---|
| GitHub Copilot (CLI, VS Code) | `.agents/skills/` | `.github/agents/*.agent.md` | Yes |
| OpenAI Codex | `.agents/skills/` | `.codex/agents/*.toml` | No, set the sandbox for the session |
| OpenCode | `.agents/skills/` | `.opencode/agents/*.md` | Yes |
| Claude Code | `.claude/skills/` | `.claude/agents/*.md` | Yes |

## Try it without a tenant

Clone this repository, install the package (see [Quick start](../README.md#quick-start)), start your assistant in the
repository folder and ask:

> Use the goodhound-enterprise skill. Run a report on the demo tenant and tell me what to fix first.

This needs no BloodHound and no sign-in, and shows whether the skill loads. The demo tenant is made up, so there is
nothing for the agents to check in BloodHound.

## Before you connect a tenant

- **Access.** Hunter must be enabled for your tenant (it is in closed beta), and your BloodHound role must be User, Power
  User or Administrator.
- **Data.** The assistant sends attack-path data to the provider of the model you pick. Hunter's documentation asks
  that the assistant is approved for your BloodHound data.
- **Name.** Call the connection `bloodhound-hunter`, as in the commands below. The agents' tool lists refer to that name.
- **Two sign-ins.** The assistant and the `goodhound-enterprise` command each open a browser once, and you approve
  each of them in BloodHound. No API key is needed, and an approval lasts 90 days.

Without the Hunter connection, the assistant can still run the command and explain its report. It cannot check
whether a path still exists.

## GitHub Copilot

**Command line**

```bash
copilot mcp add --transport http bloodhound-hunter https://YOUR-TENANT.bloodhoundenterprise.io/api/v2/hunter/mcp
copilot
```

Copilot opens the browser to sign in. If it does not, run `/mcp auth bloodhound-hunter`. `/mcp list` should then show
the server as connected. `/skills list` shows the skill and `/agent` the two agents.

**VS Code.** The Copilot agent in VS Code reads the same user configuration (`~/.copilot/mcp-config.json`), so the
command above covers it. Without the command line tool, run **Chat: Open Customizations** and add the server under
**MCP Servers**, or copy `.mcp.json.example` to `.mcp.json` in the repository root and put your tenant in it. If the
server needs a sign-in, choose **Authenticate** in its `...` menu.

- **The cloud agent on GitHub.com cannot use Hunter.** GitHub's documentation says it
  [does not support remote MCP servers that use OAuth](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/configure-mcp-servers).
- **Company accounts:** your organisation's Copilot policy can block MCP servers. An administrator has to allow Hunter.

## OpenAI Codex

```bash
codex mcp add bloodhound-hunter --url https://YOUR-TENANT.bloodhoundenterprise.io/api/v2/hunter/mcp
codex --sandbox read-only
```

The first command also starts the sign-in. `codex mcp login bloodhound-hunter` repeats it, and `codex mcp list` shows
the server. The skill is under `/skills`, or type `$goodhound-enterprise`.

A Codex agent file cannot limit the agent's tools: agents inherit the session's sandbox and approvals. That is why
the command above starts a read-only session. Run `goodhound-enterprise run` in a normal terminal first, because
that session cannot write the report.

## OpenCode

```bash
opencode mcp add bloodhound-hunter --url https://YOUR-TENANT.bloodhoundenterprise.io/api/v2/hunter/mcp
opencode mcp auth bloodhound-hunter
opencode
```

`opencode mcp list` shows whether the sign-in worked. If it stays on "Waiting for authorization", check that no other
`opencode mcp auth` is still running, because both use the same local port.

## Claude Code

```bash
claude mcp add --transport http bloodhound-hunter https://YOUR-TENANT.bloodhoundenterprise.io/api/v2/hunter/mcp
claude
```

Run `/mcp` to sign in. Copying `.mcp.json.example` to `.mcp.json` works too.

## What to ask

The same requests work everywhere. Name the skill if the assistant does not pick it up by itself.

| Ask | What happens |
|---|---|
| "Use the goodhound-enterprise skill to run a report on https://YOUR-TENANT.bloodhoundenterprise.io and tell me what to fix first." | Runs the command and explains the result |
| "Explain the newest report in ghe-reports. What changed since the last run?" | Reads the report, no BloodHound needed |
| "Use the goodhound-enterprise skill. A vendor of ours was breached: what could their applications reach?" | Runs the [attacker's view](ATTACKER_VIEW.md) and explains it |
| "Check the fixes in the newest report in BloodHound and write the remediation plan." | Starts one agent for each of the first 5 plan steps and the top 3 paths, re-checks their answers and writes the plan |

- **A large tenant can take hours.** Run `goodhound-enterprise run` in your own terminal and ask about the report
  afterwards. `--resume` continues an interrupted run.
- **The last request starts up to eight agents,** which all use your model allowance. If the assistant cannot start
  agents, the skill has it check the same items one at a time.
- **Reports describe how to attack your organisation.** Git ignores `ghe-reports/` and `.mcp.json` in this repository.
  Take the same care anywhere else.

## Using it outside this repository

Copy the whole `goodhound-enterprise` skill folder, with its `references`, and the agent files to your personal
folders:

| Assistant | Skill | Agents |
|---|---|---|
| GitHub Copilot | `~/.agents/skills/` | `~/.copilot/agents/` |
| OpenAI Codex | `~/.agents/skills/` | `~/.codex/agents/` |
| OpenCode | `~/.agents/skills/` | `~/.config/opencode/agents/` |
| Claude Code | `~/.claude/skills/` | `~/.claude/agents/` |

## Other assistants

Gemini CLI also reads `.agents/skills/`, and Cursor's documentation, now part of Grok Build's, says the same. They are
not on Hunter's list of supported clients, so there are no agents or setup steps for them here. Any other assistant
with a terminal can be told to follow `.agents/skills/goodhound-enterprise/SKILL.md`.

## What has been tested

Tested in December 2026 with Copilot CLI 1.0.129, Codex CLI 0.179.0 and OpenCode 1.19.6, against a simulated Hunter
server with OAuth and a stand-in for the model:

- each one finds the skill and both agents,
- each one registers with the server, signs in through the browser flow and lists its tools,
- in Copilot and OpenCode, the link investigator is offered reading, searching and Hunter's tools, and no shell or
  editing tools.

Not tested: a real Hunter tenant, the quality of any real model's investigation or plan, the agents running in
parallel, VS Code, and the Codex and ChatGPT desktop apps. OpenCode's documentation describes version 2, whose agent file
format is new. It says version 1 files, which these are, still load.

## Changing the skill or the agents

Edit the files under `.claude/`, then run:

```bash
python tools/sync_assistants.py
```

It rewrites the copies for the other assistants. The tests fail if one is out of date. The generated agents name no
model, so they use the one you picked. The Claude Code agents ask for Sonnet.
