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
| Non-Tier Zero users with a path | 4637 |
| % of enabled non-Tier Zero users with a path | 100.0% |
| Probability-weighted exposure | 32.86% |
| Exposure after the remediation plan | 0.0% after 8 fixes (see the plan) |
| Start nodes with a path (total paths) | 13 |
| History | First run for this tenant: baseline recorded |
| Start nodes also searched over reliable relationships | 11 (17 searches): their shortest paths use a relationship below a reliability tier (0.8 and 0.6), so longer paths over the kinds at or above it were looked for too |
| Calibration sensitivity | 100 trials, the odds of each relationship kind, of not being detected and of an aged session still working multiplied by e^N(0, 0.5) (about x1.6 either way). Rank Held = share of trials in which an item keeps its rank or a better one |
| Queries sent | 249 |

## Busiest paths
| # | Starting Node | Users | % of Users | Hops | Paths | Path Prob. | Reach Prob. | Risk | Rank Held | Path |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | DOMAIN USERS@MERIDIAN.LOCAL | 4637 | 100.0% | 6 | 12+ | 16.3% | 22.9% | 22.93 | 97% | DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL - HasSession -> MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL - ForceChangePassword -> SVC_BACKUP@MERIDIAN.LOCAL - MemberOf -> BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL |
| 2 | ENGINEERING@MERIDIAN.LOCAL | 1001 | 21.6% | 3 | 1 | 40.7% | 40.7% | 8.79 | 100% | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 3 | CONTRACTORS@MERIDIAN.LOCAL | 515 | 11.1% | 4 | 1 | 40.7% | 40.7% | 4.52 | 100% | CONTRACTORS@MERIDIAN.LOCAL - MemberOf -> ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 4 | SERVICE DESK@MERIDIAN.LOCAL | 78 | 1.7% | 3 | 12+ | 77.2% | 99.7% | 1.68 | 100% | SERVICE DESK@MERIDIAN.LOCAL - ForceChangePassword -> SVC_BACKUP@MERIDIAN.LOCAL - MemberOf -> BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL |
| 5 | SERVER ADMINS@MERIDIAN.LOCAL | 49 | 1.1% | 2 | 9 | 47.6% | 85.5% | 0.90 | 68% | SERVER ADMINS@MERIDIAN.LOCAL - AdminTo -> SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL |
| 6 | FINANCE AP@MERIDIAN.LOCAL | 46 | 1.0% | 1 | 1 | 85.5% | 85.5% | 0.85 | 100% | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL |
| 7 | IT OPERATIONS@MERIDIAN.LOCAL | 31 | 0.7% | 3 | 9 | 47.6% | 85.5% | 0.57 | 100% | IT OPERATIONS@MERIDIAN.LOCAL - MemberOf -> SERVER ADMINS@MERIDIAN.LOCAL - AdminTo -> SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL |
| 8 | APP SUPPORT@MERIDIAN.LOCAL | 38 | 0.8% | 6 | 12+ | 22.7% | 41.6% | 0.34 | 100% | APP SUPPORT@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ZOE.SMITH4861@MERIDIAN.LOCAL - MemberOf -> IT OPERATIONS@MERIDIAN.LOCAL - MemberOf -> SERVER ADMINS@MERIDIAN.LOCAL - AdminTo -> SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL |

_Risk = reach probability x users in the starting node / all enabled non-Tier Zero users x 100: the expected % of users whose compromise reaches Tier Zero through it. Reach = chance that at least one visible path works; each hop's probability combines technique success, session freshness and a 5% chance per attacker action of being caught. Path shown = the most likely one. See docs/RISK_MODEL.md._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-513'})-[:CanRDP]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6150'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-5932'})-[:MemberOf]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1121'})-[:ForceChangePassword]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6611'})-[:MemberOf]->(n5 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6612'})-[:GenericAll]->(n6 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1107'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1117'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1121'})-[:ForceChangePassword]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6611'})-[:MemberOf]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6612'})-[:GenericAll]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1107'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1123'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6153'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1103'}) RETURN p LIMIT 1`
6. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1145'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027'}) RETURN p LIMIT 1`
7. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1122'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1123'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6153'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1103'}) RETURN p LIMIT 1`
8. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1124'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6033'})-[:MemberOf]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1122'})-[:MemberOf]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1123'})-[:AdminTo]->(n5 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6153'})-[:HasSession]->(n6 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1103'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Start Nodes | Users (distinct) | Exposure Removed | Rank Held | Suggested Action |
|---|---|---|---|---|---|---|
| 1 | DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL | 12 | 4637 | 19.77 pts | 95% | Restrict Remote Desktop Users / RDP logon rights. |
| 2 | MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL | 12 | 4637 | 16.21 pts | 90% | Review the group nesting / membership; remove it if not required. |
| 3 | TS-LEGACY01.MERIDIAN.LOCAL - HasSession -> MIA.LOPEZ4760@MERIDIAN.LOCAL | 12 | 4637 | 16.21 pts | 95% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 4 | BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL | 13 | 4637 | 8.87 pts | 97% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 5 | BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL | 9 | 1139 | 6.71 pts | 91% | Remove local admin rights; use LAPS and least privilege. |
| 6 | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL | 8 | 1139 | 6.71 pts | 92% | Remove the write ACE. |
| 7 | IT OPERATIONS@MERIDIAN.LOCAL - MemberOf -> SERVER ADMINS@MERIDIAN.LOCAL | 12 | 4637 | 2.02 pts | 50% | Review the group nesting / membership; remove it if not required. |
| 8 | MGMT01.MERIDIAN.LOCAL - HasSession -> ZOE.SMITH4861@MERIDIAN.LOCAL | 10 | 4637 | 1.99 pts | 76% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |

_Exposure removed = how far probability-weighted exposure drops if only this relationship is removed, counting each user once, with every route they still have. Users = distinct users whose risk depends on it. * = estimate._

## Remediation plan
| Step | Fix | Exposure Removed | Exposure After | Suggested Action |
|---|---|---|---|---|
| 1 | DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL | 19.77 pts | 13.09% | Restrict Remote Desktop Users / RDP logon rights. |
| 2 | BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL | 9.26 pts | 3.84% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 3 | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL | 0.92 pts | 2.92% | Fix the vulnerable certificate template (ESC1). |
| 4 | SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL | 0.55 pts | 2.37% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 5 | MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL | 0.77 pts | 1.59% | Review the group nesting / membership; remove it if not required. |
| 6 | BACKUP OPERATORS T1@MERIDIAN.LOCAL - GenericAll -> ADM.PWALSH@MERIDIAN.LOCAL | 0.39 pts | 1.21% | Remove the over-permissive ACE. |
| 7 | SERVICE DESK@MERIDIAN.LOCAL - AdminTo -> WS0288.MERIDIAN.LOCAL | 0.42 pts | 0.78% | Remove local admin rights; use LAPS and least privilege. |
| 8 | SERVICE DESK@MERIDIAN.LOCAL - AdminTo -> WS0124.MERIDIAN.LOCAL | 0.78 pts | 0.00% | Remove local admin rights; use LAPS and least privilege. |

_Each fix is chosen once the earlier ones are done, so it can remove more or less than it does on its own (fixes on one route overlap; cutting one route makes the others matter more). Exposure after = exposure once every fix up to that step is done._
