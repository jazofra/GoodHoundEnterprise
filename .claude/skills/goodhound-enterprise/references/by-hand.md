# The analysis by hand, with Hunter only

Use this when the `goodhound-enterprise` command is not available, or to dig into one start node. It takes one or
more queries per group, so on anything but a small tenant limit it to the groups the user cares about and say which
ones you covered. The result is an estimate: it leaves out CyberArk dual control, shared controls and paths longer than
10 hops, and it has no Rank Held.

## Hunter's Cypher rules (queries that break them are rejected)

- End every query with a literal `LIMIT` from 1 to 100.
- Bound every variable-length pattern to at most 10 hops (`*1..10`, never `*1..`).
- Read-only: no `SET`, `CREATE`, `MERGE`, `DELETE`, `CALL`.
- No `collect()` or other collection-producing result functions.
- Tier Zero is the label `Tag_Tier_Zero`. Do not use `system_tags`.
- Names are upper case with a domain suffix (`DOMAIN USERS@CONTOSO.LOCAL`). Match
  on `objectid` when you can.
- Expect a 30 s deadline. Keep each query to one start node or one page.

## Method (GoodHound, adapted)

**Population.** Count the enabled non-Tier Zero users:

```cypher
MATCH (u:User) WHERE u.enabled = true AND NOT u:Tag_Tier_Zero RETURN count(u) AS total LIMIT 1
```

**Start nodes.** Page through the non-Tier Zero groups 100 at a time with a keyset
on `objectid`:

```cypher
MATCH (s:Group) WHERE NOT s:Tag_Tier_Zero AND s.objectid > '<last seen>' RETURN s ORDER BY s.objectid ASC LIMIT 100
```

**Shortest paths, one start node at a time.** Use these edges: MemberOf,
HasSession, AdminTo, CanRDP, CanPSRemote, ExecuteDCOM, SQLAdmin, GenericAll,
GenericWrite, WriteDacl, WriteOwner, Owns, AllExtendedRights, AddMember, AddSelf,
ForceChangePassword, ReadLAPSPassword, ReadGMSAPassword, AllowedToDelegate,
AllowedToAct, AddAllowedToAct, HasSIDHistory, WriteSPN, AddKeyCredentialLink,
DCSync, Contains, GPLink, and the ADCS ESC edges. Add the traversable kinds of every
other platform in the tenant: SyncedToEntraUser, SyncedToADUser and AZ* (Entra ID),
Okta_*, GH_* (GitHub), CyberArk_*, MSSQL_*. Only name kinds the tenant knows, or the
query is rejected.

**Other platforms are start points too.** Unless the user says attacks start in AD, also page through
Okta_Group, AZGroup, AZRole, GH_Team, GH_OrgRole and CyberArk_Group, and the accounts there that hold rights
themselves (Okta_User, GH_User, CyberArk_User, MSSQL_Login with a password of its own). The population is then people:
count someone with accounts on several platforms once (Okta_UserSync, Okta_OutboundSSO, SyncedToEntraUser,
CyberArk_SyncsToUser and GH_SyncedTo join accounts). By hand this is error-prone: prefer the CLI.

```cypher
MATCH p=allShortestPaths((s:Group {objectid: '<sid>'})-[:MemberOf|AdminTo|HasSession|...*1..10]->(t:Tag_Tier_Zero)) RETURN p LIMIT 100
```

If `allShortestPaths` is rejected, use `shortestPath` (one path per target).

If those paths use an unreliable hop (probability below 0.8: CanRDP, CanPSRemote, ExecuteDCOM,
HasSession, WriteSPN, relays, ADCS ESC9/10, CoerceToTGT, SyncedToEntraUser, AZRoleEligible), ask again with the reliable kinds only (drop
those from the list) and combine both answers. A longer path of reliable ACL hops is often more likely
than the shortest one, and `allShortestPaths` never returns it. If they use a hop below 0.6 (RDP,
PSRemote, DCOM, WriteSPN, relays except to ADCS), also ask with the kinds at or above 0.6 (session theft allowed):
reliable hops that end in one session theft can beat RDP plus a session theft.

**Probabilities** (full table and reasoning in `docs/RISK_MODEL.md`). Each hop gets a success
probability:

- MemberOf and Contains: 1.0. GPLink: 0.95.
- Direct ACL abuse, AdminTo, LAPS/gMSA reads, DCSync, ADCS ESC1: 0.9–0.95. SQLAdmin, WriteGPLink: 0.8.
- Delegation, shadow credentials, the other ADCS ESCs: 0.7–0.85.
- HasSession: 0.6, halving every 14 days since the session was last seen.
- WriteSPN and NTLM relays: 0.5 (relay to ADCS and CoerceToTGT: 0.6).
- CanRDP, CanPSRemote, ExecuteDCOM: 0.4, because a non-admin still needs local privilege escalation.
- Entra ID: AZMemberOf and AZHasRole 1.0; SyncedToEntraUser 0.7 (MFA may block the sign-in);
  SyncedToADUser 0.8 (needs password writeback); AZRoleEligible 0.7 (PIM); other roles 0.8–0.95.
- Okta, GitHub, CyberArk, SQL Server and shares: the tables in `docs/PLATFORMS.md`. Memberships, roles and
  "is the same account" links are 1.0; most administrator rights 0.8–0.95; account links that can meet MFA 0.7–0.85.

Multiply every non-structural hop by 0.95, the chance the action is not detected.

- **Path probability** = the product over its hops. Show the most likely path, not the shortest.
- **Reach** = the chance that at least one returned path works, treating hops as independent. Two
  independent routes p₁ and p₂ give 1 − (1 − p₁)(1 − p₂). A hop shared by every route caps reach at
  that hop's probability.

**Members.** For each start group, count its enabled non-Tier Zero members, including nested members:

```cypher
MATCH (u:User)-[:MemberOf*1..10]->(g:Group {objectid: '<sid>'}) WHERE u.enabled = true AND NOT u:Tag_Tier_Zero RETURN count(DISTINCT u) AS members LIMIT 1
```

**Risk** = `100 × reach × members / population`: the expected % of users who reach Tier Zero through
that start node. (Users here means people once other platforms are included.)

**Exposure** (the headline) = expected % of users who reach Tier Zero, each user counted once at their
best group. Every user is also in Domain Users, so first combine each group's reach with Domain Users'
(and any group with 99% of the users): `1 − (1 − reach(g)) × (1 − reach(Domain Users))` when their
routes share nothing but Tier Zero, else the reach over both route sets together. Then:

1. Sort the distinct combined reach values in descending order.
2. For each level, count the distinct users in all groups at or above it, using one
   `count(DISTINCT u)` over `g.objectid IN [...]`.
3. Sum `count × (level − next level)`, then divide by the population.

**Weakest links** = the relationships whose removal lowers exposure the most. Recompute each affected
group's reach without the link, then recompute exposure the same way. Users who keep another route
don't count. Consider every relationship on every route you fetched, not only the most likely path:
a second route still adds to the reach. Do not rank by how many paths contain a link: that ranks a
link behind a path to 100% of users below a session link shared by a few small groups.

**Fixes do not add up.** Two links on one route remove the same exposure, and cutting one route makes
the others matter more. For a plan, take the best fix, recompute with it removed, take the next best,
and so on. A goodhound-enterprise report gives this as its **Remediation plan**, with the exposure left
after each step: use its order and numbers.

**Robustness.** The probabilities are defaults, not measurements. When two items are within a few points
of each other, say that their order depends on the calibration. A goodhound-enterprise report gives this
as **Rank Held**: the share of 100 varied calibrations in which an item keeps its rank. Treat an order
resting on items below about 70% as uncertain.
