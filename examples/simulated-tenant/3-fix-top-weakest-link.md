# GoodHound Enterprise report

## Grand totals
| Metric | Value |
|---|---|
| Tenant | simulated (MERIDIAN.LOCAL) |
| Generated (UTC) | 2027-01-04 09:00 |
| Domains | MERIDIAN.LOCAL |
| Risk model | probability |
| Attacks can start on | Active Directory |
| Enabled non-Tier Zero users | 4637 |
| Non-Tier Zero users with a path | 1241 |
| % of enabled non-Tier Zero users with a path | 26.8% |
| Probability-weighted exposure | 13.27% |
| Exposure after the remediation plan | 0.0% after 8 fixes (see the plan) |
| Start nodes with a path (total paths) | 12 |
| Previous run | 2027-01-04T09:00:00+00:00 |
| New paths since last run | 0 |
| % of paths seen before | 100.0% |
| Paths no longer seen | 1 |
| Exposure at previous run | 35.54% |
| Start nodes also searched over reliable relationships | 10 (11 searches): their shortest paths use a relationship below a reliability tier (0.8 and 0.6), so longer paths over the kinds at or above it were looked for too |
| Calibration sensitivity | 100 trials, the odds of each relationship kind, of not being detected and of an aged session still working multiplied by e^N(0, 0.5) (about x1.6 either way). Rank Held = share of trials in which an item keeps its rank or a better one |
| Queries sent | 191 |

## Busiest paths
| # | Starting Node | Users | % of Users | Hops | Paths | Path Prob. | Reach Prob. | Risk | Rank Held | Path |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | ENGINEERING@MERIDIAN.LOCAL | 1001 | 21.6% | 3 | 1 | 40.7% | 40.7% | 8.79 | 100% | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 2 | CONTRACTORS@MERIDIAN.LOCAL | 515 | 11.1% | 4 | 1 | 40.7% | 40.7% | 4.52 | 100% | CONTRACTORS@MERIDIAN.LOCAL - MemberOf -> ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 3 | SERVICE DESK@MERIDIAN.LOCAL | 78 | 1.7% | 3 | 12+ | 77.2% | 99.8% | 1.68 | 100% | SERVICE DESK@MERIDIAN.LOCAL - ForceChangePassword -> SVC_BACKUP@MERIDIAN.LOCAL - MemberOf -> BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL |
| 4 | SERVER ADMINS@MERIDIAN.LOCAL | 49 | 1.1% | 2 | 10 | 47.6% | 92.4% | 0.98 | 92% | SERVER ADMINS@MERIDIAN.LOCAL - AdminTo -> SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL |
| 5 | FINANCE AP@MERIDIAN.LOCAL | 46 | 1.0% | 1 | 1 | 85.5% | 85.5% | 0.85 | 100% | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL |
| 6 | IT OPERATIONS@MERIDIAN.LOCAL | 31 | 0.7% | 2 | 10 | 47.6% | 92.4% | 0.62 | 99% | IT OPERATIONS@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |
| 7 | APP SUPPORT@MERIDIAN.LOCAL | 38 | 0.8% | 2 | 6 | 47.6% | 65.5% | 0.54 | 100% | APP SUPPORT@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |
| 8 | NETWORK TEAM@MERIDIAN.LOCAL | 13 | 0.3% | 2 | 6 | 47.6% | 65.5% | 0.18 | 100% | NETWORK TEAM@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |

_Risk = reach probability x users in the starting node / all enabled non-Tier Zero users x 100: the expected % of users whose compromise reaches Tier Zero through it. Reach = chance that at least one visible path works; each hop's probability combines technique success, session freshness and a 5% chance per attacker action of being caught. Path shown = the most likely one. See docs/RISK_MODEL.md._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1117'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1121'})-[:ForceChangePassword]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6611'})-[:MemberOf]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6612'})-[:GenericAll]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1107'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1123'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6153'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1103'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1145'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027'}) RETURN p LIMIT 1`
6. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1122'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`
7. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1124'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`
8. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1127'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Start Nodes | Users (distinct) | Exposure Removed | Rank Held | Suggested Action |
|---|---|---|---|---|---|---|
| 1 | BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL | 10 | 1194 | 8.91 pts | 100% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL | 4 | 1079 | 8.79 pts | 100% | Remove local admin rights; use LAPS and least privilege. |
| 3 | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL | 3 | 1079 | 8.79 pts | 100% | Remove the write ACE. |
| 4 | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL | 4 | 173 | 0.86 pts | 100% | Fix the vulnerable certificate template (ESC1). |
| 5 | APP SUPPORT@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL | 1 | 38 | 0.54 pts | 74% | Remove local admin rights; use LAPS and least privilege. |
| 6 | MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL | 7 | 193 | 0.42 pts | 100% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 7 | IT OPERATIONS@MERIDIAN.LOCAL - MemberOf -> SERVER ADMINS@MERIDIAN.LOCAL | 5 | 97 | 0.24 pts | 64% | Review the group nesting / membership; remove it if not required. |
| 8 | MGMT01.MERIDIAN.LOCAL - HasSession -> ZOE.SMITH4861@MERIDIAN.LOCAL | 4 | 66 | 0.24 pts | 95% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |

_Exposure removed = how far probability-weighted exposure drops if only this relationship is removed, counting each user once, with every route they still have. Users = distinct users whose risk depends on it. * = estimate._

## Remediation plan
| Step | Fix | Exposure Removed | Exposure After | Suggested Action |
|---|---|---|---|---|
| 1 | BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL | 8.91 pts | 4.36% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL | 0.88 pts | 3.49% | Fix the vulnerable certificate template (ESC1). |
| 3 | MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL | 0.57 pts | 2.91% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 4 | SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL | 0.55 pts | 2.36% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 5 | MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL | 0.77 pts | 1.59% | Review the group nesting / membership; remove it if not required. |
| 6 | BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL | 0.37 pts | 1.22% | Remove the over-permissive ACE. |
| 7 | SERVICE DESK@MERIDIAN.LOCAL - AdminTo -> WS0124.MERIDIAN.LOCAL | 0.42 pts | 0.80% | Remove local admin rights; use LAPS and least privilege. |
| 8 | SERVICE DESK@MERIDIAN.LOCAL - AdminTo -> WS0288.MERIDIAN.LOCAL | 0.80 pts | 0.00% | Remove local admin rights; use LAPS and least privilege. |

_Each fix is chosen once the earlier ones are done, so it can remove more or less than it does on its own (fixes on one route overlap; cutting one route makes the others matter more). Exposure after = exposure once every fix up to that step is done._

## Paths no longer seen since the previous run

- **DOMAIN USERS@MERIDIAN.LOCAL**: DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL - HasSession -> MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL - ForceChangePassword -> SVC_BACKUP@MERIDIAN.LOCAL - MemberOf -> BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL
