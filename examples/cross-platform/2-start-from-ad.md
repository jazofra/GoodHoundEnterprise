# GoodHound Enterprise report

## Grand totals
| Metric | Value |
|---|---|
| Tenant | demo (CONTOSO.LOCAL) |
| Generated (UTC) | 2026-11-06 18:42 |
| Domains | CONTOSO.LOCAL |
| Risk model | probability |
| Attacks can start on | Active Directory |
| Enabled non-Tier Zero users | 387 |
| Non-Tier Zero users with a path | 387 |
| % of enabled non-Tier Zero users with a path | 100.0% |
| Probability-weighted exposure | 47.47% |
| Exposure after the remediation plan | 8.76% after 5 fixes (see the plan) |
| Start nodes with a path (total paths) | 11 |
| History | First run for this tenant: baseline recorded |
| Platforms crossed besides AD | Azure (40 kinds), Okta (31 kinds), GitHub (32 kinds), CyberArk (11 kinds), MSSQL (22 kinds), ShareHound (23 kinds); 1 dual-control platforms (x0.25 per approval) |
| Start nodes also searched over reliable relationships | 8 (10 searches): their shortest paths use a relationship below a reliability tier (0.8 and 0.6), so longer paths over the kinds at or above it were looked for too |
| Calibration sensitivity | 100 trials, the odds of each relationship kind, of not being detected and of an aged session still working multiplied by e^N(0, 0.5) (about x1.6 either way). Rank Held = share of trials in which an item keeps its rank or a better one |
| Queries sent | 87 |

## Busiest paths
| # | Starting Node | Users | % of Users | Hops | Paths | Path Prob. | Reach Prob. | Risk | Rank Held | Path |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | DOMAIN USERS@CONTOSO.LOCAL | 387 | 100.0% | 2 | 1 | 20.8% | 20.8% | 20.75 | 97% | DOMAIN USERS@CONTOSO.LOCAL - CanRDP -> APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL |
| 2 | IT SUPPORT@CONTOSO.LOCAL | 40 | 10.3% | 5 | 3 | 85.5% | 95.9% | 9.91 | 99% | IT SUPPORT@CONTOSO.LOCAL - MemberOf -> SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> FS01.CONTOSO.LOCAL - HostsNetworkShare -> FS01.CONTOSO.LOCAL - HasNetworkShare -> \\\\FS01.CONTOSO.LOCAL\\IT - Contains -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX |
| 3 | SERVER ADMINS@CONTOSO.LOCAL | 40 | 10.3% | 4 | 2 | 85.5% | 92.3% | 9.54 | 98% | SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> FS01.CONTOSO.LOCAL - HostsNetworkShare -> FS01.CONTOSO.LOCAL - HasNetworkShare -> \\\\FS01.CONTOSO.LOCAL\\IT - Contains -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX |
| 4 | FINANCE@CONTOSO.LOCAL | 38 | 9.8% | 1 | 1 | 85.5% | 85.5% | 8.40 | 64% | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL |
| 5 | MARKETING@CONTOSO.LOCAL | 34 | 8.8% | 1 | 2 | 90.2% | 92.3% | 8.11 | 78% | MARKETING@CONTOSO.LOCAL - CanEffectiveRead -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX |

_Risk = reach probability x users in the starting node / all enabled non-Tier Zero users x 100: the expected % of users whose compromise reaches Tier Zero through it. Reach = chance that at least one visible path works; each hop's probability combines technique success, session freshness and a 5% chance per attacker action of being caught. Path shown = the most likely one. See docs/RISK_MODEL.md._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-513'})-[:CanRDP]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1303'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1106'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1202'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1203'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1304'})-[:HostsNetworkShare]->(n3 {objectid: 'SHAREHOST-FS01-DEMO'})-[:HasNetworkShare]->(n4 {objectid: 'SHARE-FS01-IT-DEMO'})-[:Contains]->(n5 {objectid: 'FILE-FS01-IT-ADMINS.KDBX-DEMO'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1203'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1304'})-[:HostsNetworkShare]->(n2 {objectid: 'SHAREHOST-FS01-DEMO'})-[:HasNetworkShare]->(n3 {objectid: 'SHARE-FS01-IT-DEMO'})-[:Contains]->(n4 {objectid: 'FILE-FS01-IT-ADMINS.KDBX-DEMO'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1207'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1208'})-[:CanEffectiveRead]->(n1 {objectid: 'FILE-FS01-IT-ADMINS.KDBX-DEMO'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Start Nodes | Users (distinct) | Exposure Removed | Rank Held | Suggested Action |
|---|---|---|---|---|---|---|
| 1 | APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL | 11 | 387 | 13.76 pts | 93% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | DOMAIN USERS@CONTOSO.LOCAL - CanRDP -> APP01.CONTOSO.LOCAL | 11 | 387 | 13.76 pts | 96% | Restrict Remote Desktop Users / RDP logon rights. |
| 3 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 1 | 38 | 6.65 pts | 74% | Fix the vulnerable certificate template (ESC1). |
| 4 | SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL | 6 | 109 | 5.84 pts | 67% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 5 | SQL ADMINS@CONTOSO.LOCAL - AdminTo -> SQL01.CONTOSO.LOCAL | 3 | 69 | 5.66 pts | 70% | Remove local admin rights; use LAPS and least privilege. |

_Exposure removed = how far probability-weighted exposure drops if only this relationship is removed, counting each user once, with every route they still have. Users = distinct users whose risk depends on it. * = estimate._

## Remediation plan
| Step | Fix | Exposure Removed | Exposure After | Suggested Action |
|---|---|---|---|---|
| 1 | APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL | 13.76 pts | 33.71% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 8.40 pts | 25.32% | Fix the vulnerable certificate template (ESC1). |
| 3 | SQL01.CONTOSO.LOCAL - HasSession -> ADM.JSMITH@CONTOSO.LOCAL | 7.37 pts | 17.95% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 4 | MARKETING@CONTOSO.LOCAL - CanEffectiveRead -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX | 6.23 pts | 11.71% | Remove the read permission on the share or the folder. |
| 5 | FS01.CONTOSO.LOCAL - HasNetworkShare -> \\\\FS01.CONTOSO.LOCAL\\IT | 2.95 pts | 8.76% | Move the sensitive content off this share, or stop sharing the folder. |

_Each fix is chosen once the earlier ones are done, so it can remove more or less than it does on its own (fixes on one route overlap; cutting one route makes the others matter more). Exposure after = exposure once every fix up to that step is done._
