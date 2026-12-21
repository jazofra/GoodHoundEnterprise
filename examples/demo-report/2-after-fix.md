# GoodHound Enterprise report

## Grand totals
| Metric | Value |
|---|---|
| Tenant | demo (CONTOSO.LOCAL) |
| Generated (UTC) | 2026-11-06 18:42 |
| Domains | CONTOSO.LOCAL |
| Risk model | probability |
| Attacks can start on | Active Directory |
| Enabled non-Tier Zero users | 386 |
| Non-Tier Zero users with a path | 147 |
| % of enabled non-Tier Zero users with a path | 38.1% |
| Probability-weighted exposure | 22.99% |
| Exposure after the remediation plan | 0.0% after 3 fixes (see the plan) |
| Start nodes with a path (total paths) | 8 |
| Previous run | 2026-11-06T18:42:59+00:00 |
| New paths since last run | 0 |
| % of paths seen before | 100.0% |
| Paths no longer seen | 1 |
| Exposure at previous run | 38.97% |
| Start nodes also searched over reliable relationships | 7 (7 searches): their shortest paths use a relationship below a reliability tier (0.8 and 0.6), so longer paths over the kinds at or above it were looked for too |
| Calibration sensitivity | 100 trials, the odds of each relationship kind, of not being detected and of an aged session still working multiplied by e^N(0, 0.5) (about x1.6 either way). Rank Held = share of trials in which an item keeps its rank or a better one |
| Queries sent | 51 |

## Busiest paths
| # | Starting Node | Users | % of Users | Hops | Paths | Path Prob. | Reach Prob. | Risk | Rank Held | Path |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | FINANCE@CONTOSO.LOCAL | 38 | 9.8% | 1 | 1 | 85.5% | 85.5% | 8.42 | 77% | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL |
| 2 | IT SUPPORT@CONTOSO.LOCAL | 40 | 10.4% | 3 | 2 | 46.7% | 71.6% | 7.42 | 83% | IT SUPPORT@CONTOSO.LOCAL - MemberOf -> WORKSTATION ADMINS@CONTOSO.LOCAL - AdminTo -> WS-ADMIN01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL |
| 3 | DEVELOPERS@CONTOSO.LOCAL | 68 | 17.6% | 3 | 1 | 39.9% | 39.9% | 7.03 | 99% | DEVELOPERS@CONTOSO.LOCAL - GenericWrite -> SQL ADMINS@CONTOSO.LOCAL - AdminTo -> SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL |
| 4 | HELPDESK@CONTOSO.LOCAL | 29 | 7.5% | 4 | 2 | 46.7% | 71.6% | 5.38 | 98% | HELPDESK@CONTOSO.LOCAL - MemberOf -> IT SUPPORT@CONTOSO.LOCAL - MemberOf -> WORKSTATION ADMINS@CONTOSO.LOCAL - AdminTo -> WS-ADMIN01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL |
| 5 | SERVER ADMINS@CONTOSO.LOCAL | 40 | 10.4% | 2 | 1 | 46.7% | 46.7% | 4.84 | 100% | SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL |

_Risk = reach probability x users in the starting node / all enabled non-Tier Zero users x 100: the expected % of users whose compromise reaches Tier Zero through it. Reach = chance that at least one visible path works; each hop's probability combines technique success, session freshness and a 5% chance per attacker action of being caught. Path shown = the most likely one. See docs/RISK_MODEL.md._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1207'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1202'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1209'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1301'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1105'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1205'})-[:GenericWrite]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1204'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1302'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1105'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1201'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1202'})-[:MemberOf]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1209'})-[:AdminTo]->(n3 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1301'})-[:HasSession]->(n4 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1105'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1203'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1302'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1105'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Start Nodes | Users (distinct) | Exposure Removed | Rank Held | Suggested Action |
|---|---|---|---|---|---|---|
| 1 | SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL | 6 | 109 | 9.73 pts | 73% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 1 | 38 | 8.42 pts | 78% | Fix the vulnerable certificate template (ESC1). |
| 3 | SQL ADMINS@CONTOSO.LOCAL - AdminTo -> SQL01.CONTOSO.LOCAL | 3 | 69 | 7.16 pts | 100% | Remove local admin rights; use LAPS and least privilege. |
| 4 | DEVELOPERS@CONTOSO.LOCAL - GenericWrite -> SQL ADMINS@CONTOSO.LOCAL | 2 | 68 | 7.03 pts | 100% | Remove the write ACE. |
| 5 | SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> SQL01.CONTOSO.LOCAL | 3 | 40 | 2.58 pts | 50% | Remove local admin rights; use LAPS and least privilege. |

_Exposure removed = how far probability-weighted exposure drops if only this relationship is removed, counting each user once, with every route they still have. Users = distinct users whose risk depends on it. * = estimate._

## Remediation plan
| Step | Fix | Exposure Removed | Exposure After | Suggested Action |
|---|---|---|---|---|
| 1 | SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL | 9.73 pts | 13.26% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 8.42 pts | 4.84% | Fix the vulnerable certificate template (ESC1). |
| 3 | WORKSTATION ADMINS@CONTOSO.LOCAL - AdminTo -> WS-ADMIN01.CONTOSO.LOCAL | 4.84 pts | 0.00% | Remove local admin rights; use LAPS and least privilege. |

_Each fix is chosen once the earlier ones are done, so it can remove more or less than it does on its own (fixes on one route overlap; cutting one route makes the others matter more). Exposure after = exposure once every fix up to that step is done._

## Paths no longer seen since the previous run

- **DOMAIN USERS@CONTOSO.LOCAL**: DOMAIN USERS@CONTOSO.LOCAL - CanRDP -> APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL
