# GoodHound Enterprise

GoodHound Enterprise brings [GoodHound](https://github.com/idnahacks/GoodHound)'s
"busiest paths" prioritisation to **BloodHound Enterprise**. It runs through the
[BloodHound Hunter MCP server](https://bloodhound.specterops.io/integrations/hunter-mcp-beta),
with the BHE REST API as a fallback.

> **Status: exploration / prototype.** The full pipeline works against a simulated
> Hunter server, over both in-process MCP and streamable HTTP. Hunter is in closed
> beta and its tool catalogue is not public, so start with
> [docs/FEASIBILITY.md](docs/FEASIBILITY.md): it covers the analysis, the design
> decisions, and what to check on your tenant (and what long runs have settled).

It answers GoodHound's questions:

- **Busiest paths.** Which non-Tier Zero groups, teams and roles put the most people within reach of Tier
  Zero? Each start node gets its most likely path, a reach probability over all its
  visible paths, and a risk score. The risk is the expected share of users whose
  compromise reaches Tier Zero through that node.
- **Weakest links.** Which single relationships remove the most exposure when deleted?
  Every relationship on every visible route is a candidate, not only those on the most likely
  paths. This is counted with distinct users, so users who keep another route don't inflate it.
- **Remediation plan.** Which fixes, in which order? Fixes don't add up (two links on one route
  remove the same exposure; cutting one route makes the others matter more), so each step is the
  best fix once the earlier ones are done, with the exposure left after it.
- **Exposure and trend.** What share of users can reach Tier Zero, weighted by
  probability and with each user counted once, with every route they have (their group's
  and the ones everyone has through Domain Users)? What changed since the last run, and
  which paths are no longer seen, and which came back?

![The start of a report: exposure, and the busiest paths with their probabilities](docs/images/report.png)

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Try it on the built-in demo tenant, with no BloodHound needed:

```bash
goodhound-enterprise run --backend demo -o stdout -o html
```

Against a tenant with the Hunter beta enabled, first list Hunter's tools and
check the connection. This opens the browser to approve access, and the tokens
are cached under `~/.config/goodhound-enterprise/`:

```bash
goodhound-enterprise discover --url https://YOUR-TENANT.bloodhoundenterprise.io
```

Then run the analysis:

```bash
goodhound-enterprise run --url https://YOUR-TENANT.bloodhoundenterprise.io -o stdout -o html -o json
```

For unattended or scheduled runs, use a BHE API token through the REST API
instead. The queries are the same:

```bash
BHE_TOKEN_ID=... BHE_TOKEN_KEY=... goodhound-enterprise run --backend rest --url https://YOUR-TENANT.bloodhoundenterprise.io
```

On a headless host, add `--no-browser --manual-callback`. You then open the URL
yourself and paste back the address the browser was redirected to. If
auto-discovery picks the wrong Hunter tool, override it with `--cypher-tool`,
`--cypher-arg` and `--tool-arg key=value`.

## Sample reports

Sample reports from the demo tenant are in [`examples/demo-report/`](examples/demo-report/) (Active Directory only,
`--platform AD`) and [`examples/cross-platform/`](examples/cross-platform/) (every platform).
`python examples/make_demo_reports.py` regenerates them with a fixed clock, so the numbers do not drift.
`1-baseline.*` is the first run. `2-after-fix.*` is a second run after removing Domain Users'
RDP right. In the baseline, the two links behind that path top the weakest links at 15.98
points of exposure each (Rank Held 95% and 98%): that route is the only one for 239 users, and a
second chance for everyone else. After the fix, exposure drops from 38.97% to 22.99%, exactly as
predicted, and SQL01's session becomes the new top link because its users no longer have a
fallback route. Its Rank Held is only 73%: FINANCE's ESC1 template is close behind, so which of the
two comes first depends on the calibration. The baseline's remediation plan saw this coming: its
step 2 is SQL01's session at 9.73 points, although on its own it removes only 7.71, and four fixes
take exposure to 0.

The cross-platform pair shows what a search that starts in AD misses. From AD alone, 387 users are at risk and
exposure is 47.47%. Starting anywhere, it is 426 people and 51.85%: 30 outside support agents with only an Okta account
can reset an engineer whose Okta group is pushed into Server Admins, and five outside collaborators can read a leaked
owner token on GitHub. Two of the five steps of that remediation plan (the Okta help desk role and the GitHub token) are
not in the plan that starts from AD.

### SharpHound data: GOAD and a simulated estate

`--backend sharphound --data PATH` runs the analysis on SharpHound output (zips, folders or JSON files, repeatable),
with no BloodHound instance. The loader reproduces the relationships BloodHound computes after ingest that the model
needs (local admin and RDP rights, sessions, DCSync, ESC1) in a simplified form, and tags Tier Zero close to
BloodHound's default.

```bash
goodhound-enterprise run --backend sharphound --data examples/simulated-tenant/MERIDIAN.zip -o stdout -o html
```

[`examples/simulated-tenant/`](examples/simulated-tenant/) holds MERIDIAN.LOCAL, a fictional estate with 4,644 enabled
users, written by `examples/make_simulated_tenant.py`, and its reports. Every user has a path to Tier Zero, and the
probability-weighted exposure is 35.5%. GoodHound's path count ranks a domain admin's session on a jump server first;
removing it takes exposure to 32.9%. GoodHound Enterprise ranks Domain Users' RDP right to a legacy terminal server
first, although only one path uses it; removing it takes exposure to 13.3%. The same folder's README shows how to run
the public GOAD collection.

## What the numbers take into account

- **Likelihood, not only length.** Every attacker action multiplies the odds, more routes raise the reach, and each
  relationship has its own probability; old sessions count for less. [docs/RISK_MODEL.md](docs/RISK_MODEL.md) gives the
  formulas, the defaults and the assumptions. `--risk-model goodhound` keeps GoodHound's original formula.
- **Longer but likelier routes.** Three reliable ACL hops beat RDP plus session theft. When a start node's shortest
  paths use an unreliable relationship, more queries look for the shortest paths over the reliable ones only, and over
  those plus session theft (`--reliable-thresholds 0.8,0.6`; `--no-reliable-search` turns this off).
- **How sure the ranking is.** The probabilities are defaults, so every busiest path and weakest link gets a
  **Rank Held**: the share of 100 plausible calibrations (each kind's odds, detection's and session ageing's varied about
  ×1.6 either way, or by what `calibrate` found) in which it keeps its rank or a better one. The trials run in memory;
  only scoring the next few links adds a handful of counts. `--sensitivity-trials 0` turns it off.
- **Attacks that start anywhere.** Every platform found in the tenant (AD, Entra ID, Okta, GitHub, CyberArk, SQL Server
  and network shares) is traversed, and an attack can start on each one that has accounts. Someone with an AD, an Okta and
  a GitHub account is counted once. `--start-from AD` assumes the first foothold is an AD account, and `--platform AD`
  keeps the whole analysis inside AD. [docs/PLATFORMS.md](docs/PLATFORMS.md) has the start nodes, every relationship's
  probability and where it comes from.
- **Defences that several routes share.** `[shared_controls.NAME]` in the TOML file declares one event, tenant-wide or
  per host or account, such as Credential Guard deciding every session theft on a host: a second route through it is no
  longer an independent chance ([details](docs/RISK_MODEL.md#shared-controls-correlated-defences)). CyberArk dual control
  is modelled the same way, as [one approval per safe](docs/RISK_MODEL.md#dual-control-is-an-and-shared-per-safe).
- **Paths over Hunter's 10-hop limit.** A start node with no path inside the limit is joined to the groups it reaches
  that have one ([stitching](docs/RISK_MODEL.md#paths-longer-than-10-hops-stitching); `--no-stitch` turns it off). Start
  nodes whose search stopped at the limit without finding anything are counted in the report.

### Exposure of one object

GoodHound looks *outwards* from each group: how many users it puts within reach of Tier Zero. A group with few
members but powerful rights, such as one that can retrieve vaulted Tier Zero passwords, therefore scores
low. BloodHound Enterprise's exposure looks *inwards*: who can get into that group. `--target-objectid
<objectid>` answers that question. Every non-Tier Zero group (and, with `--include-users`, user) is scored
on its chance of reaching that one object, and the weakest links show which relationship to cut. The
report's grand totals list the target and the users who are already its members. History is kept
separately for each target.

## How it works with Hunter

Hunter is a remote, read-only MCP server at `https://<tenant>/api/v2/hunter/mcp`.
It authenticates with OAuth 2.0 + PKCE: no API key, and the user approves the
client in BloodHound. Its raw-Cypher fallback must end in `LIMIT` ≤ 100 and cap
traversals at 10 hops, and it allows no writes. GoodHound's queries break all of
those rules, so this tool runs many small, bounded queries instead:

1. Find the platforms in the tenant, and page through every non-Tier Zero group, team and role (100 per query).
2. Run one bounded `allShortestPaths` query per group to `Tag_Tier_Zero`. The result
   is that group's attack graph, with a success probability on every relationship.
3. Count the enabled non-Tier Zero people (nested) behind each group, once each whatever accounts they have.
4. Compute each group's most likely path, reach and risk. Then compute exposure with
   distinct-user counts, and the exposure each relationship's removal would cut.
5. Record the run in SQLite and write the reports.

Every query is checked against Hunter's rules before it is sent.

### Interrupted runs

A large tenant needs one query per group, so a run can take hours. Every answer is kept in
`goodhound-enterprise.checkpoint.db` while the run is in progress. If the run is interrupted, repeat
the same command with `--resume`: answers less than 24 hours old are reused and only the remaining
queries are sent. The file holds tenant data, so it is created with mode 0600 and removed when the
run completes. `--checkpoint PATH` moves it and `--no-checkpoint` keeps nothing on disk.

## ARTEX and other AI-driven attackers

ARTEX, an AI penetration testing framework that attackers have adopted, has gone from first targeting to privileged access
in under three hours. That leaves little time to respond, so what matters is which paths are already gone.
[docs/ARTEX.md](docs/ARTEX.md) maps the reported techniques to what this tool scores, and lists what it does not see,
mainly how attackers get in.

To see what an attacker like that could do next from one starting point, use the separate, optional attacker's view. It
ranks the most likely paths from an account, a computer or a vendor's application, and the fixes that close most of them:

```bash
goodhound-enterprise attacker-view --backend demo --from-apps
goodhound-enterprise attacker-view --backend demo --from "USER0007@CONTOSO.LOCAL"
```

It ranks paths and does not predict what ARTEX will do. [docs/ATTACKER_VIEW.md](docs/ATTACKER_VIEW.md) has the options and
assumptions, and [`examples/attacker-view/`](examples/attacker-view/vendor-applications.md) a sample.

## Calibrating the probabilities

The technique probabilities are defaults. If a pentest or red team has tried techniques in your
estate, write down the attempts and successes:

```csv
kind,attempts,successes,target_kind
HasSession,16,6,
CanRDP,6,4,
GenericAll,3,2,Domain
per_action_detection,40,6,
```

```bash
goodhound-enterprise calibrate results.csv -c config.toml -o calibrated.toml
goodhound-enterprise run -c config.toml -c calibrated.toml ...
```

Each value becomes the Beta posterior mean, with the current value worth 10 attempts
(`--prior-weight`), and a 90% credible interval is printed next to it. How uncertain each value still
is goes to `[probability_spread]`, so Rank Held varies a well-tested technique less. Later `-c` files win, so the
calibrated file layers on top of your configuration. See
[docs/RISK_MODEL.md](docs/RISK_MODEL.md#calibrating-against-your-own-results).

## When a run finds nothing, or fails

"No paths" is only reported when there was something to find: a run with no enabled account to start from (a mistyped
`--domain-sid`), or with nothing tagged as the target, stops with an error instead. The report folder and the history
file are checked before the first query, and the answers stay in the checkpoint until the reports are written. The trend
compares with the last run that had the same settings, so a run with other options in between does not break it.

## Options (mapped from GoodHound)

| GoodHound | GoodHound Enterprise |
|---|---|
| `-s/-u/-p` Neo4j connection | `--url` + OAuth (Hunter), or `--backend rest` + `BHE_TOKEN_ID`/`BHE_TOKEN_KEY` |
| `-o stdout\|csv\|md` | `-o stdout\|csv\|md\|html\|json` (repeatable) |
| `-d`, `-r`, `--sort risk\|users\|hops`, `-q/-v/--debug` | Same |
| `-sch` schema file (Cypher writes) | `-c config.toml` (repeatable, later files win): edge costs, probabilities, target label, limits (read-only) |
| `--db-skip`, `-sqlpath` | `--db-skip`, `--db` |
| — | `--risk-model probability\|goodhound`, `--detection`, `--session-half-life`, `--sort probability` |
| — | `--domain-sid`, `--max-hops` (≤10), `--target-label`, `--include-users`, `--reuse-suffixes`, `--no-stitch`, `--one-path-per-target`, `--no-reliable-search`, `--reliable-thresholds`, `--sensitivity-trials`, `--sensitivity-spread`, `--plan-candidates`, `--concurrency`, `--rate-limit` |
| — | `--platform NAME,NAME` (platforms to traverse besides AD; default: every one in the tenant), `--start-from NAME,NAME` (where attacks can start; default: anywhere) |
| — | `--dual-control-probability` (CyberArk approvals) |
| — | `--target-objectid` (who can reach one object, instead of Tier Zero) |
| — | `--resume`, `--checkpoint`, `--no-checkpoint` (continue an interrupted run) |
| — | `--backend sharphound --data PATH` (SharpHound output instead of a tenant) |
| — | `calibrate results.csv` (probabilities from pentest or red-team results), `--prior-weight` |

See [`examples/config.example.toml`](examples/config.example.toml) for the
edge-cost model.

## Agent fleet

`goodhound-enterprise fleet` runs the analysis first and then puts Claude agents to work on its results:

- one agent per top weakest link and per busiest path,
- each agent investigates through read-only tools, all of which share the tool's single Hunter connection,
- each returns a remediation card: whether the item still exists, the fix and its likely owner, what the
  fix could break, what remains afterwards, and any matching BloodHound Enterprise finding,
- the agents' claims are re-checked in code,
- a lead agent writes the prioritised remediation plan.

Preview the agent tasks without calling a model:

```bash
pip install -e ".[fleet]"
goodhound-enterprise fleet --backend demo --dry-run
```

Run the fleet against a tenant:

```bash
goodhound-enterprise fleet --url https://YOUR-TENANT.bloodhoundenterprise.io
```

The agents investigate rather than count: paths and members are still counted by the deterministic
engine, so the numbers stay reproducible. [docs/FLEET.md](docs/FLEET.md) covers the design, cost and
safety controls. The `fleet` command only works with Claude; for other models, see [Agentic mode](#agentic-mode).

## Agentic mode

A bundled skill teaches an assistant the same method, on whichever model you pick there. It works in GitHub Copilot,
OpenAI Codex, OpenCode and Claude Code. The assistant turns the CLI's report into a remediation plan, digs into
individual paths with Hunter's typed tools, and falls back to doing the analysis by hand when the CLI is not
available. Two agents, `ghe-link-investigator` and `ghe-path-validator`, let it hand out the investigation over the
session's single Hunter connection.

[docs/ASSISTANTS.md](docs/ASSISTANTS.md) has the setup for each assistant, what has been tested and what has not.
The source files are in `.claude/`; `python tools/sync_assistants.py` writes the copies for the others.

## Layout

```
goodhound_enterprise/
  cli.py          run / attacker-view / fleet / discover / calibrate / logout
  analysis.py     busiest paths, exposure, weakest links
  risk.py         attack graphs, path/reach probabilities, distinct-user exposure
  sensitivity.py  Rank Held: rankings re-checked under varied calibrations
  calibration.py  Beta-posterior probabilities from pentest / red-team results
  platforms.py    AD, Entra ID, Okta, GitHub, CyberArk, SQL Server, shares: kinds, probabilities, accounts
  people.py       counting people once across their accounts
  source.py       high-level graph questions → bounded Cypher, retries, rate limit
  cypher.py       query builders + assert_hunter_safe()
  graph.py        BloodHound unified-graph parsing, local cheapest-shortest path
  history.py      SQLite runs / paths / observations
  checkpoint.py   answers of the run in progress, for --resume
  report.py       stdout, md, csv, html, json
  attacker.py     the attacker's view: likely paths from one starting point, and the fixes (attacker_report.py writes it)
  backends/       hunter (MCP + OAuth), rest (HMAC API token), demo (synthetic tenant), sharphound (collector output)
  fleet/          gateway (agents' read-only tools), agent loop, orchestrator, prompts, plan report
tests/            unit tests + fake Hunter server (in-process and over HTTP) + scripted fake model
tools/            sync_assistants.py: the skill and agents in each assistant's format
docs/FEASIBILITY.md, docs/RISK_MODEL.md, docs/PLATFORMS.md, docs/FLEET.md, docs/ASSISTANTS.md,
docs/ARTEX.md, docs/ATTACKER_VIEW.md
```

Run the checks that CI runs (`.github/workflows/ci.yml`) with:

```bash
ruff check . && ruff format --check . && mypy && pytest
```

## Credits

The concept, cost model and risk formula come from
[GoodHound](https://github.com/idnahacks/GoodHound) by idnahacks. BloodHound and
Hunter are products of SpecterOps. This project is not affiliated with either.

## Licence

GNU General Public License v3.0, the same licence as GoodHound. See [LICENSE](LICENSE).
