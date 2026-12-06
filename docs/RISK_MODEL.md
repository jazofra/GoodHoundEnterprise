# Risk model

GoodHound Enterprise scores attack paths with a probabilistic model. Hops, alternative paths and
per-relationship likelihood all shape the score, and every user counts exactly once. GoodHound's
original formula is still available with `--risk-model goodhound`.

## Why not keep GoodHound's formula

GoodHound computes `risk = (1 − cost / max_cost) × % of users in the start group`. On the demo tenant
that formula, and the ranking built on it, have these problems:

| Problem | Effect on the demo tenant |
|---|---|
| Exploit cost barely moves the score | The multiplier only ranges from 0.68 (a 10-hop chain) to 1.0, so risk is effectively the % of users. Hops hardly matter. |
| The shown path is the one with the fewest hops | A 2-hop path through a privileged session beats a reliable 3-hop ACL path, however unlikely the session theft is. |
| One path per start node | A group with two independent routes to Tier Zero scores the same as a group with one. A choke point shared by every route isn't modelled. |
| Weakest links ranked by how many paths contain them | The two links behind the Domain Users path, which exposes **100%** of users, ranked **#7 and #8** and were missing from the top 5. A session link used by four small groups ranked #1. |
| "Users exposed" adds up group sizes | Nested groups (CONTRACTORS inside DEVELOPERS) are counted twice. Users who keep another route through a different group are counted as if fixing the link protected them. |
| Edge weights ignore context | `CanRDP` costs 0, although harvesting a session after RDP needs a local privilege escalation. A session seen months ago costs the same as one seen today. |

## The model

**1. Every relationship gets a success probability**, the chance that an attacker who controls the
source can take control of the target:

```
p(edge) = technique probability                         (table below, configurable)
        × 0.5 ^ (session age / half-life)               HasSession only, from BloodHound's lastSeen
        × (1 − per_action_detection)                    every hop except MemberOf, Contains, GPLink
```

`MemberOf`, `Contains` and `GPLink` are structural: they need no attacker action, so they cost nothing.
Every other hop is an attacker action. It multiplies the odds by its technique probability and by the
chance of not being caught (`per_action_detection`, default 5%). **Hops matter through this product:**
each extra action makes a path less likely.

**2. Path probability** = the product of its hops' probabilities. The path shown for each start node is
the **most likely** one, not the one with the fewest hops. Ties go to fewer hops, then lower cost.

**3. Reach probability** = the chance that **at least one** visible path from the start node works,
treating each relationship as an independent event:

- **Alternatives raise it.** Two independent routes of 0.49 each give 1 − (1 − 0.49)² = 0.74.
- **Shared choke points cap it.** If every route goes through one hop, reach can't exceed that hop's
  probability.
- **Exact or estimated.** With up to 12 paths it is computed exactly, by inclusion–exclusion over the
  paths. Above that, a seeded Monte Carlo estimate (4,000 samples) is used, so reruns give identical
  numbers.

The visible paths come from `allShortestPaths` (bounded to 10 hops and 100 paths by Hunter; longer
paths are [stitched](#paths-longer-than-10-hops-stitching)). If Hunter
rejects that query, the tool falls back to `shortestPath`, which returns one path per target.
When a start node's result may have been cut off at the 100-row limit, the report counts it under
"Start nodes at the query row limit": some of its paths may be missing, so its reach may be too low.
The check cannot miss a cut-off result, but it can flag one that was complete.

**Longer but more likely paths (reliable-relationship search).** The shortest path is not always the
most likely one. Three reliable ACL hops (0.855³ ≈ 0.63) beat RDP plus session theft (0.38 × 0.57 ≈
0.22), but `allShortestPaths` only ever returns the 2-hop route. So the search runs again in tiers.
For each threshold in `reliable_thresholds` (default 0.8 and 0.6) that some relationship on a start
node's shortest paths falls below, a query asks for the shortest paths over the kinds at or above that
threshold, and every answer joins the attack graph. A kind counts for a tier if its probability, or a
targeted probability for any target kind, reaches the threshold.

- **0.8, all reliable.** Leaves out CanRDP, HasSession, WriteSPN, relays, ESC9/10 and unknown kinds:
  finds paths of ACL abuse, group membership and admin rights only.
- **0.6, mixed.** Allows session theft, CoerceToTGT and ESC9/10 but not RDP, PSRemote, DCOM, WriteSPN or
  NTLM relays: finds reliable hops that end in a session theft (Domain Users → GenericWrite → a service
  account → MemberOf → a group → AdminTo → a server → HasSession → a Tier Zero admin, 0.42) where the
  shortest path is RDP plus session theft (0.22). The strict tier cannot see it (it needs the session)
  and neither can the first search (it is longer).

- **What it fixes.** Adding a 3-hop ACL detour (Domain Users → GenericWrite → a service account in a
  group with GenericAll on a Tier Zero admin) to the demo tenant takes the true exposure from 40.1% to
  83.9%. Without this search the tool reports 40.2% and ranks Domain Users' RDP route first; fixing it
  would remove 4.5 points, not the 16.5 promised. With it, the tool reports 83.9% and ranks the
  detour's GenericAll first (43.9 points), which is what removing a link over every path confirms.
- **Cost.** One query per tier and start node whose shortest paths fall below it: 9 queries for 8 of
  the demo's 11 groups (only Domain Users' RDP path is below 0.6). Start nodes whose paths are all
  reliable, or that have no path, need none, and tiers that would allow the same kinds run once.
- **Failures.** If the second query fails, the start node keeps its shortest paths and the report counts
  it under "Reliable-relationship searches that failed". If the backend rejects it, it is turned off for
  the run and the report says so.
- **Still tiers.** A longer path is found when every hop on it is in some tier the shortest paths fall
  below. One that needs RDP *and* is longer than the RDP path is still not seen; add a lower tier (0.4)
  to look for it, at one more query per start node whose shortest paths go below 0.4 (none on the demo).
- `--no-reliable-search` (or `reliable_search = false`) turns it off; `--reliable-thresholds 0.8,0.6`
  sets the tiers (an older `reliable_threshold = 0.8` in a config file means one tier). Both change the
  settings fingerprint, so the first run after a change is not compared as a trend. The GoodHound model
  never uses it.

**4. Risk of a start node** = `100 × reach × members / enabled non-Tier Zero users`. It is the expected
percentage of all users whose compromise reaches Tier Zero **through this start node**.

**5. Exposure (tenant headline)** = the expected percentage of enabled non-Tier Zero users whose
compromise leads to Tier Zero. Each user counts **once**. A user has their groups' routes *and* the
routes everyone has: every user is also in Domain Users, and in any other group that holds at least 99%
of the users (a *universal* group). So a member of FINANCE can use FINANCE's routes and Domain Users',
and their **member reach** is the probability that at least one of them works:

```
member reach(g) = P(a route of g, or of a universal group, works)
exposure = 100/N × Σ over users of  max over their groups g (nested included) of member reach(g)
         = 100/N × Σ over levels L of  |users whose best member reach ≥ L| × (L − next level)
```

When g's attack graph and the universal groups' share nothing but Tier Zero, they are independent:
`member reach = 1 − (1 − reach(g)) × (1 − reach(Domain Users))`. When they share a node, or a gate such
as a shared control or an approval, they are joined into one attack graph from a virtual member of all
of them. A route that starts in one and finishes in the other then counts too, and a relationship both
use is not counted twice. Risk (4) keeps the start node's own reach, because it is about the routes
through that start node.

The second form needs one distinct-user count per distinct reach level: a single `count(DISTINCT u)`
query over the groups at or above that level. So nested and overlapping groups are never double counted.
If there are more than 25 distinct levels, they are rounded down to a grid. The result is then a lower
bound and is flagged as an estimate.

**6. Weakest links** are ranked by **exposure removed**: exposure now minus exposure with that one
relationship deleted, recomputed with distinct users. A user who still has another route keeps it, so
fixing a link only counts for the users it actually protects.

Every relationship in every start node's attack graph is a candidate, not only those on the most likely
paths. A route that is not the most likely one still adds to the reach: when three reliable ACL hops
become Domain Users' most likely path, its RDP right still carries a second route, and removing it can
matter more than a link on any path shown. The reach without each relationship comes from the attack
graph in memory. Exact graphs recompute the union once per distinct set of paths a relationship cuts.
Monte Carlo graphs keep one working path (a *witness*) per sample that reaches Tier Zero; removing a
relationship can only change the samples whose witness uses it, so only those are searched again.

To keep the ranking cheap and exact, candidates are scored in order of an upper bound and scoring stops
once the k-th exact score beats the next candidate's bound. A user's loss, `max(before) − max(after)` over
their start nodes, is at most the sum of what each start node loses and at most the largest of those
losses. So the bound is the smaller of Σ(members × loss) and (users in an affected start node) × (largest
loss). After 60 exact scores the ranking is reported as approximate.

**Remediation plan.** Fixes do not add up. Two relationships on one route remove the same exposure, and
cutting one route makes the others matter more. The plan is therefore greedy: step 1 is the top weakest
link, step 2 is the best fix once step 1 is done, and so on, each ranked again with the earlier fixes
removed from every attack graph. Each step reports the exposure it removes and the exposure left after
it. The exposure left is exact for the fixes chosen, so the plan is a reliable statement of what those
fixes achieve together. Whether a step is the best possible depends on the search: each step after the
first scores at most `plan_candidates` fixes exactly (default 15, most promising first), and a step that
stopped there is marked `~`. The plan has as many steps as `--results` and stops early once no single
relationship removes 0.01 points. Greedy is not always optimal (two fixes that only work together are
not found), but each step is the best single move from where the previous ones leave the tenant.

**7. Rank held (calibration sensitivity).** The probabilities are calibration defaults, so a ranking is
only as good as its robustness to them. Each run re-ranks the busiest paths and the weakest links under
100 plausible calibrations. In each trial, every relationship kind's odds (and every gate family's) are
multiplied by their own random factor e^N(0, 0.5), which is typically ×1.6 either way: a 0.6 becomes
anything from about 0.48 to 0.71. Not being detected and an aged session still working are varied the
same way, as families of their own (`per_action_detection`, `session_ageing`): a stronger SOC favours
paths with fewer attacker actions, faster-ageing sessions favour paths without old sessions. To make that
possible each relationship is several independent events (its technique, not being detected, and for an
aged session its freshness) whose product is its probability, so reach is unchanged. A family's spread
comes from `[probability_spread]` when set (`calibrate` writes it), else `--sensitivity-spread`. **Rank Held** is the share of trials in which an item keeps its rank or a
better one. "Fix #1, rank held 94%" means that fix stays first unless the defaults are badly wrong for
this tenant. An item at 60% sits among near-equals, so its order says little.

- **In memory.** The trials send no queries. Everything is recomputed from the attack graphs: exactly
  where reach is exact, and by reweighting the existing samples where it is a Monte Carlo estimate (no
  new draws, so a small change of calibration moves the estimate smoothly). Scoring the extra links
  compared (below) can add a few distinct-user counts: 3 on the demo tenant.
- **Busiest paths** are re-ranked exactly with `--sort risk` (the default). With other sorts the column
  is left out: user counts and hop counts do not depend on the probabilities.
- **Weakest links** are an estimate. The exact score counts distinct users, which would take new queries
  for each calibration. Instead, each link's exact score is rescaled by how much a group-level estimate of
  it changes in the trial. That estimate uses each start node's member reach and counts the users
  with only the universal groups' routes once. On the demo tenant, rerunning the full analysis under each calibration (with
  the same technique and detection odds) gives the same Rank Held for both tables
  (`tests/test_sensitivity.py` checks it within 5 points). The links
  compared are the 2 × `--results` with an exact score.
- Each family's factor in trial *t* depends only on its name and *t*: runs repeat exactly, and a new
  kind on the tenant does not reshuffle the others.
- `--sensitivity-trials` (default 100, 0 turns it off) and `--sensitivity-spread` (default 0.5, log-odds)
  set it. Neither changes the settings fingerprint, because neither changes what a run finds.

## Worked example (demo tenant, sessions treated as fresh)

| Start node | Most likely path | Path prob. | Visible paths | Reach | Member reach | Users | Risk |
|---|---|---|---|---|---|---|---|
| DOMAIN USERS | CanRDP → HasSession | 0.38 × 0.57 = **0.217** | 1 | 0.217 | 0.217 | 386 | 21.7 |
| FINANCE | ADCSESC1 | **0.855** | 1 | 0.855 | 0.886 | 38 | 8.4 |
| IT SUPPORT | MemberOf → AdminTo → HasSession | 1 × 0.855 × 0.57 = **0.487** | 2 | 1 − (1 − 0.487)² = **0.737** | 0.794 | 40 | 7.6 |
| DEVELOPERS | GenericWrite → AdminTo → HasSession | **0.417** | 1 | 0.417 | 0.543 | 68 | 7.3 |

- **Member reach.** Every department member also has Domain Users' route, which shares nothing with
  theirs but Tier Zero: FINANCE's is 1 − (1 − 0.855) × (1 − 0.217) = 0.886.
- **Exposure** = (38 × 0.886 + 40 × 0.794 + 68 × 0.543 + 1 × 0.598 + 239 × 0.217) / 386 ≈ **40.1%**.
  239 users have only the Domain Users route. Counting each user at their best group alone would give
  36.9%: it misses that a FINANCE member whose ESC1 attempt fails can still try RDP.
- **Domain Users' links rank first** among the weakest links. Removing either one takes 239 users from
  0.217 to 0, and every department member loses what Domain Users' route added to their own: 16.6
  points of exposure.
- **SQL01's session ranks third** (7.9 points), ahead of FINANCE's ESC1 (6.6). Six start nodes' graphs
  contain it, and their 109 users lose part of their reach even though they keep Domain Users' route.
- **The remediation plan** puts SQL01's session second, at 10.1 points instead of 7.9: once the Domain
  Users route is cut, the users whose only other route runs through SQL01 lose their fallback. FINANCE's
  ESC1 and Workstation Admins' local admin right follow, and four fixes take exposure to 0.

## Default technique probabilities

These are calibration defaults that reflect common attacker tradecraft, not measurements. Tune them to
your environment, for example to Credential Guard coverage or LAPS rollout, or
[calibrate them](#calibrating-against-your-own-results) against pentest or red-team results. Rank Held
(above) shows how much a ranking depends on them.

| Probability | Relationships | Reasoning |
|---|---|---|
| 1.0 | MemberOf, Contains | Structural, automatic |
| 0.95 | GPLink, AddMember, AddSelf, ForceChangePassword, ReadLAPSPassword, ReadGMSAPassword, DCSync | Direct, reliable |
| 0.9 | GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns, AllExtendedRights, AdminTo, HasSIDHistory, SyncLAPSPassword, DumpSMSAPassword, GoldenCert, ADCSESC1 | Well-documented abuse with public tooling |
| 0.85 | AllowedToDelegate, AllowedToAct, OwnsLimitedRights, WriteOwnerLimitedRights, ADCSESC3/4/13 | Reliable, more steps |
| 0.8 | SQLAdmin, AddAllowedToAct, AddKeyCredentialLink, WriteGPLink, WriteAccountRestrictions, ADCSESC6a/6b | Need extra preconditions (PKINIT, machine account, GPO refresh…) |
| 0.7 | ADCSESC9a/9b/10a/10b; any kind not listed (`default_probability`) | Depend on mapping/registry settings |
| 0.6 | HasSession (before ageing), CoerceToTGT, CoerceAndRelayNTLMToADCS | The session must be present at the time; Credential Guard / Protected Users may block it |
| 0.5 | WriteSPN, CoerceAndRelayNTLMToSMB/LDAP/LDAPS | The hash has to crack; relay conditions vary |
| 0.4 | CanRDP, CanPSRemote, ExecuteDCOM | Non-admin access: still needs local privilege escalation to harvest sessions |

Override any of these in the TOML file (see `examples/config.example.toml`):

```toml
per_action_detection = 0.10     # stronger SOC
session_half_life_days = 7      # sessions go stale faster here

[edge_probability]
HasSession = 0.3                # Credential Guard everywhere
CanRDP = 0.6                    # unpatched hosts, privesc is easy

[targeted_edge_probability]
"GenericAll->Domain" = 0.8      # cost depends on the target kind
```

### Calibrating against your own results

A pentest or red-team exercise that tried a technique *n* times and succeeded *s* times is evidence
about it. `goodhound-enterprise calibrate results.csv` combines that evidence with the current value
and writes the result as a TOML file to layer on top of your configuration
(`run -c config.toml -c calibrated.toml`; later files win, key by key).

- **The estimate.** The current value p₀ counts as `--prior-weight` attempts (default 10): a
  Beta(w·p₀, w·(1 − p₀)) prior. The new value is the posterior mean, (w·p₀ + s) / (w + n). For
  HasSession at 0.6, 6 successes in 16 attempts give (6 + 6) / 26 = **0.46**, with a 90% credible
  interval of 0.31–0.62. A few attempts move a value a little; many let the data dominate. The
  interval is printed next to each value, so a calibration resting on three attempts is visible as such.
- **The CSV.** Columns `kind,attempts,successes` and optionally `target_kind` (which writes
  `[targeted_edge_probability]`, e.g. `GenericAll->Domain`). Repeated rows add up.
- **Detection is separate.** Count an action the SOC detected and stopped as an attempt of the
  pseudo-kind `per_action_detection` (successes = detected), not as a failure of the technique.
- **Checks.** Unknown kinds (typos), structural kinds and OpenGraph kinds whose extension is not enabled
  are refused. If a calibrated value conflicts with the configuration, for example a probability above
  its shared control's, the command fails rather than writing a file the next run would reject.
- **The spread.** The posterior's uncertainty is also written to `[probability_spread]`, as the
  standard deviation of its log-odds: ψ1(a) + ψ1(b) (trigamma) for Beta(a, b). HasSession above,
  Beta(12, 14), gets 0.40, against the default 0.5. Rank Held then varies a technique tried many times
  less than one nobody tested, and a value resting on three attempts more. Targeted values get no spread
  of their own: the trials vary relationship kinds. `[probability_spread]` can also be written by hand.
- A calibrated configuration changes the settings fingerprint, so the next run starts a new trend
  baseline. The spreads alone do not: they change what the report says about the ranking, not the
  ranking.

## Paths longer than 10 hops (stitching)

Hunter rejects traversals over 10 hops, so a start node whose shortest path is longer returns nothing,
exactly like a start node with no path at all. Deep chains are typical of real exposures: a group is
local admin on a host, a session there leads to another host, and several such steps later a user is a
member of a group that reaches Tier Zero, for example through CyberArk.

Stitching closes that gap with one extra query per start node without a path:

1. **Ask what it reaches.** The shortest paths from the start node to the non-Tier Zero groups within
   10 hops.
2. **Join.** If one of those groups has an attack graph of its own, the way to the group and the
   group's graph are merged into one attack graph for the start node. Path probability, reach and
   weakest links then work as for any other start node; the Hops column shows the real length.
3. **Repeat on the client.** A stitched group is a waypoint for the groups that were still without a
   path, until nothing changes. This needs no further queries, so chains of 20, 30 or more hops are
   followed.

With `--include-users`, a user's first hop is stitched the same way when it has no path within 9 hops.

The report counts the stitched start nodes ("Start nodes with paths over 10 hops") and lists them in the
JSON (`stitched`, and `stitched: true` on each path).

**Hop-limit warning.** A start node that still has no path, but reaches a group exactly 10 hops away,
was cut off by the limit: something lies beyond what the query could see. These are counted under
"Start nodes cut off at the hop limit" (`hop_limited` in the JSON). A longer path cannot be ruled out
for them.

Limits:

- **A group with a path must sit at least every 10 hops.** A chain of more than 10 hops that passes
  through no such group is not found. Individual users are not waypoints.
- **Only start nodes without a path are stitched.** A start node that has a path within 10 hops does
  not get longer alternatives added, so its reach stays a lower bound.
- **The warning only looks at groups.** A search that ends 10 hops away at a computer or a user, with
  no group at that distance, is not flagged.
- **Cost.** One more query per start node without a path, which is most groups: a run sends up to
  twice as many path queries. `--no-stitch` (or `stitch = false`) turns stitching and the warning off.
- **Unverified on a live tenant.** The query uses `shortestPath` to a `Group` label with a `WHERE`
  clause. If the backend rejects it, the run continues without stitching and the report says so.

## OpenGraph extensions (CyberArk, MSSQL)

AD paths often continue through other systems. An AD group is synced into a CyberArk group, that group
can retrieve a vaulted password, and the vaulted account *is* a Tier Zero AD user. With
`--opengraph CyberArk,MSSQL` (or `opengraph = ["CyberArk", "MSSQL"]` in the TOML) those relationships
are traversed too.

- **Which kinds.** The tool reads the tenant's Hunter capability catalog (`hunter://graph/capabilities`)
  and adds every relationship kind marked traversable whose name starts with the prefix (`CyberArk_`,
  `MSSQL_`, or any other extension). Hunter rejects queries that name kinds it does not know, so kinds
  are never guessed. Backends without the catalog fall back to the built-in tables.
- **Probabilities.** Identity links are structural, with probability 1 and no detection: `SyncsToUser`,
  `SyncsToGroup`, `SyncsToADUser`, `MemberOf`, `Contains` and `MSSQL_HasLogin`. Retrieving a vaulted
  password (`CyberArk_HasAccessTo`) is 0.9, and granting yourself access (`CyberArk_CanGrantAccessTo`) is
  0.8. The full table is `OPENGRAPH_EDGE_PROBABILITY` in `config.py`, and `[edge_probability]` overrides
  it. Kinds without a default use `default_probability`.

### Dual control is an AND, shared per safe

When an account's CyberArk platform has `requireDualControlPasswordAccessApproval`, access alone does
not release the password: someone else must approve it. The attacker therefore also needs an approver,
by compromising one or by talking one into approving. That chance is `dual_control_probability`
(default 0.25, `--dual-control-probability`).

Approvers are configured per safe, so every dual-control account in one safe depends on the **same**
approval event. The model adds one shared event per (safe, CyberArk instance), next to the
per-relationship events, and computes reach exactly over all of them:

- 12 dual-control accounts in one safe, each 90% accessible: reach ≈ 0.25 × (1 − 0.1¹²) ≈ 0.25, not
  1 − (1 − 0.9 × 0.25)¹² ≈ 0.95.
- Accounts in two different safes: two independent approvals, 1 − (1 − 0.9 × 0.25)².

The gate applies to `CyberArk_HasAccessTo`, `CyberArk_CanGrantAccessTo` and `CyberArk_Contains` into
a dual-control account. CCP retrieval by applications (`CyberArk_CanRetrieveViaCCP`) is not gated,
because dual control does not apply to it. The approver is not traced as a separate path: if the
attacker already controls an approver, the real chance is higher than modelled.

## Azure and Entra ID (hybrid paths)

Many AD paths to Tier Zero run through Entra ID. An AD group can reset the password of a user that is
synced to Entra ID; that user's Entra ID group is eligible for a Tier Zero role, or can reset the cloud
password of an AD admin, which password writeback carries back to AD. With `--azure` (or `azure = true`)
those relationships are traversed: every `AZ*` kind, plus `SyncedToEntraUser` (AD user → Entra ID user)
and `SyncedToADUser` (Entra ID user → AD user).

- **Which kinds.** As for OpenGraph: the traversable kinds in the tenant's capability catalog, or,
  without one, the built-in table (`AZURE_EDGE_PROBABILITY` in `config.py`, BloodHound's Azure pathfinding
  kinds). Non-traversable kinds such as `AZScopedTo` are left out.
- **Start nodes and targets.** Start nodes stay AD groups (and users with `--include-users`), and
  exposure counts AD users. The targets are every Tier Zero node, so Entra ID roles such as Global
  Administrator, and the tenant, count as Tier Zero next to AD's.
- **Probabilities.** Membership, containment and role assignment are structural (`AZMemberOf`,
  `AZContains`, `AZHasRole`, `AZRunsAs`). `SyncedToEntraUser` is 0.7: the new password syncs, but MFA or
  Conditional Access may block the sign-in. `SyncedToADUser` is 0.8: it needs password writeback.
  `AZRoleEligible` is 0.7, because PIM activation may need approval, MFA or a justification. Roles and
  permissions over the tenant or its principals are 0.8 to 0.95, and Azure resource roles 0.8 to 0.9.
  `[edge_probability]` overrides any of them, and `calibrate` accepts them once Azure is traversed.
- **Shortest paths.** A route through Entra ID is only seen when it is as short as the shortest path to
  the same target, or when a reliable search tier finds it (above). A writeback route to an admin that
  the start node already reaches more directly in AD is not counted.

## Shared controls (correlated defences)

Reach treats relationships as independent, but some defences are not per relationship: one Credential
Guard rollout decides whether *every* session theft works, and one PAM policy decides every vaulted
password. A start node with two routes that each end in a session theft then has less of a second
chance than independence suggests. Declare such a control in the TOML file:

```toml
[shared_controls.credential_guard]
kinds = ["HasSession"]
probability = 0.6      # chance the control does not stop these relationships
scope = "tenant"       # tenant (default), source or target: see below
description = "Credential Guard on Tier 1 servers"   # optional
```

Each relationship of those kinds then needs two things: the control's event (probability `q`, shared
by every such relationship in its scope), and its own event `p/q`. Its probability on its own is
unchanged (`q × p/q = p`), so single paths, path probabilities and hop probabilities stay the same.
What changes is alternatives: in the demo tenant, IT SUPPORT's two routes each end in a session theft.

| | IT SUPPORT reach |
|---|---|
| Independent (default) | 1 − (1 − 0.855 × 0.57)² = **0.737** |
| `credential_guard` at 0.6 | 0.6 × (1 − (1 − 0.855 × 0.95)²) = **0.58** |

**Scope.** A control is not always one switch for the whole tenant. `scope` says what shares one event:

| `scope` | One event per | Example | IT SUPPORT (two hosts, one admin) |
|---|---|---|---|
| `tenant` (default) | tenant | a policy that is on or off everywhere | 0.58 |
| `source` | source object of the relationship | Credential Guard, which works or not per host, for HasSession | 0.737 (two hosts: independent) |
| `target` | target object | Protected Users membership, per account, for HasSession | 0.58 (one account) |

With `source` or `target`, routes through different hosts or accounts are independent again, and only
routes through the same one are correlated.

- **Choosing `q`.** It must be at least the technique probability of every kind it covers (and of every
  targeted probability for them): the control can explain part of a relationship's chance, never more
  than all of it. `q` equal to the technique probability means all of that relationship's uncertainty is
  the control (fully correlated). `q = 1` turns the control off.
- **Rules.** A kind can be in one control only. Structural kinds (MemberOf, Contains, GPLink) cannot be
  controlled. OpenGraph kinds are accepted once their extension is enabled.
- **Paths.** A path through two hops of one control wins it once, so its probability is shown with the
  control counted once. The most likely path is still chosen hop by hop.
- **Sensitivity.** Each control is varied as a family of its own in the Rank Held trials, whatever its
  scope (every host's event moves together).
- Controls are part of the settings fingerprint: adding one starts a new trend baseline.

Controls lower reach only for start nodes with several routes through them, and exposure through
those. That different users depend on the same control does not matter for exposure: it is an expected
value, a sum over users, so correlation between users does not change it.

## Target-object mode

With `--target-objectid`, the target set is that single object instead of the Tier Zero label. Tier Zero
nodes on the way become ordinary hops, because whoever reaches Tier Zero can reach the target anyway.
Reach, risk, exposure and weakest links keep their meaning, applied to "reaching this object". The
target's current members are reported separately and are not start nodes.

## Assumptions and limits

- **Independence.** Relationships succeed or fail independently, except for the shared events the model
  knows about: CyberArk approvals per safe, and the [shared controls](#shared-controls-correlated-defences)
  you declare. Other correlated defences, such as one EDR policy covering every host, make real
  alternatives less independent than modelled.
- **Visible paths only.** Paths must be shortest per target (overall or over reliable relationships,
  above) and at most 100 per start node. Paths over 10 hops are only found by stitching (above). Other
  longer detours of a start node that already has a path are not counted, so reach is a lower bound in
  that sense.
- **Groups combined with the universal ones only.** A user's probability is the best member reach among
  their groups: that group's routes with the universal groups'. A user in two departments is counted at
  the better one; combining both would push it slightly higher, so this too is a lower bound. The less
  than 1% of users outside a universal group are credited with its routes.
- **User start nodes are estimates.** With `--include-users`, user rows are added on top of the
  group-based counts and may overlap them, so exposure is then flagged as an estimate.
- **Sampling error.** Monte Carlo reach (start nodes with more than 12 visible paths) carries about
  ±1.5 points of sampling error at the default 4,000 samples, but it is deterministic between runs.
- **Comparing runs.** Exposure is comparable between runs only with the same settings. History stores
  a fingerprint of the analysis settings next to each run (everything except concurrency, rate limit
  and page size). When it differs from the previous run's, the report shows no exposure change and
  says that the differences may come from the settings.
- **Changed routes.** A start node's most likely path can change without anything being fixed, for
  example when a session ages. History counts that as a changed route. A path is "no longer seen"
  only when its start node has no path left, and "new" only when its start node had none before.
- **Query cost.** The model adds queries: one reliable-relationship search per tier and start node whose
  shortest paths fall below it, one distinct-user count per reach level, plus a few per scored link.
  The demo tenant's sample report needs 69 queries instead of the GoodHound model's 26: 9 of them are
  reliable-relationship searches, 3 score the extra links for Rank Held, 1 is for the remediation plan,
  and 2 are for stitching (in both). On a real tenant the reliable searches can add up to two queries per
  group with a path; the counts add tens to a few hundred. The plan scores at most
  (`--results` − 1) × `plan_candidates` links: on a dense synthetic tenant with 250 groups that added
  about 360 counts; `--plan-candidates 0` turns it off.

## Legacy mode

`--risk-model goodhound` reproduces GoodHound:

- the path with the fewest hops, then the lowest cost, is shown,
- risk = `(1 − cost/31) × % users`,
- weakest links are ranked by path count,
- users exposed are summed per group.

Use it to compare with GoodHound output. The probabilities are still computed and shown in the JSON.
