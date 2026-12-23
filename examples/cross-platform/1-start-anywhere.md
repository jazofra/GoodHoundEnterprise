# GoodHound Enterprise report

## Grand totals
| Metric | Value |
|---|---|
| Tenant | demo (CONTOSO.LOCAL) |
| Generated (UTC) | 2026-11-06 18:42 |
| Domains | CONTOSO.LOCAL |
| Risk model | probability |
| Attacks can start on | Active Directory 387, Azure / Entra ID 2, Okta 319, GitHub 50, CyberArk 0, SQL Server 1 (people with an account there; each person is counted once below) |
| Enabled non-Tier Zero people | 426 |
| Non-Tier Zero people with a path | 425 |
| % of enabled non-Tier Zero people with a path | 99.8% |
| Probability-weighted exposure | 51.85% |
| Exposure after the remediation plan | 17.94% after 5 fixes (see the plan) |
| Start nodes with a path (total paths) | 18 |
| History | First run for this tenant: baseline recorded |
| Tier Zero people's accounts outside Tier Zero | Azure 1: the same person's main account is Tier Zero, these are not |
| Platforms crossed besides AD | Azure (40 kinds), Okta (31 kinds), GitHub (32 kinds), CyberArk (11 kinds), MSSQL (22 kinds), ShareHound (23 kinds); 1 dual-control platforms (x0.25 per approval) |
| Start nodes also searched over reliable relationships | 12 (14 searches): their shortest paths use a relationship below a reliability tier (0.8 and 0.6), so longer paths over the kinds at or above it were looked for too |
| Calibration sensitivity | 100 trials, the odds of each relationship kind, of not being detected and of an aged session still working multiplied by e^N(0, 0.5) (about x1.6 either way). Rank Held = share of trials in which an item keeps its rank or a better one |
| Queries sent | 269 |

## Busiest paths
| # | Starting Node | People | % of People | Hops | Paths | Path Prob. | Reach Prob. | Risk | Rank Held | Path |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | DOMAIN USERS@CONTOSO.LOCAL | 387 | 90.8% | 2 | 1 | 20.8% | 20.8% | 18.85 | 97% | DOMAIN USERS@CONTOSO.LOCAL - CanRDP -> APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL |
| 2 | IT SUPPORT@CONTOSO.LOCAL | 40 | 9.4% | 5 | 3 | 85.5% | 95.9% | 9.00 | 97% | IT SUPPORT@CONTOSO.LOCAL - MemberOf -> SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> FS01.CONTOSO.LOCAL - HostsNetworkShare -> FS01.CONTOSO.LOCAL - HasNetworkShare -> \\\\FS01.CONTOSO.LOCAL\\IT - Contains -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX |
| 3 | SERVER ADMINS@CONTOSO.LOCAL | 40 | 9.4% | 4 | 2 | 85.5% | 92.3% | 8.66 | 93% | SERVER ADMINS@CONTOSO.LOCAL - AdminTo -> FS01.CONTOSO.LOCAL - HostsNetworkShare -> FS01.CONTOSO.LOCAL - HasNetworkShare -> \\\\FS01.CONTOSO.LOCAL\\IT - Contains -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX |
| 4 | CONTOSO/DEVELOPERS | 45 | 10.6% | 3 | 1 | 72.9% | 72.9% | 7.70 | 32% | CONTOSO/DEVELOPERS - GH_HasRole -> CONTOSO/API/SECURITY - GH_CanReadSecretScanningAlert -> CONTOSO/API ALERT 7 - GH_ValidToken -> OCTO-OWNER |
| 5 | FINANCE@CONTOSO.LOCAL | 38 | 8.9% | 1 | 1 | 85.5% | 85.5% | 7.63 | 78% | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL |

_Risk = reach probability x people in the starting node / all enabled non-Tier Zero people x 100: the expected % of people whose compromise reaches Tier Zero through it. Reach = chance that at least one visible path works; each hop's probability combines technique success, session freshness and a 5% chance per attacker action of being caught. Path shown = the most likely one. See docs/RISK_MODEL.md._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-513'})-[:CanRDP]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1303'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1106'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1202'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1203'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1304'})-[:HostsNetworkShare]->(n3 {objectid: 'SHAREHOST-FS01-DEMO'})-[:HasNetworkShare]->(n4 {objectid: 'SHARE-FS01-IT-DEMO'})-[:Contains]->(n5 {objectid: 'FILE-FS01-IT-ADMINS.KDBX-DEMO'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1203'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1304'})-[:HostsNetworkShare]->(n2 {objectid: 'SHAREHOST-FS01-DEMO'})-[:HasNetworkShare]->(n3 {objectid: 'SHARE-FS01-IT-DEMO'})-[:Contains]->(n4 {objectid: 'FILE-FS01-IT-ADMINS.KDBX-DEMO'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'GHTEAM-DEVELOPERS-DEMO'})-[:GH_HasRole]->(n1 {objectid: 'GHROLE-API-SECURITY-DEMO'})-[:GH_CanReadSecretScanningAlert]->(n2 {objectid: 'GHALERT-API-7-DEMO'})-[:GH_ValidToken]->(n3 {objectid: 'GHUSER-OCTO-OWNER-DEMO'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1207'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-1004336348-1177238915-682003330'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Start Nodes | People (distinct) | Exposure Removed | Rank Held | Suggested Action |
|---|---|---|---|---|---|---|
| 1 | APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL | 11 | 387 | 11.19 pts | 93% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | DOMAIN USERS@CONTOSO.LOCAL - CanRDP -> APP01.CONTOSO.LOCAL | 11 | 387 | 11.19 pts | 97% | Restrict Remote Desktop Users / RDP logon rights. |
| 3 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 1 | 38 | 5.90 pts | 81% | Fix the vulnerable certificate template (ESC1). |
| 4 | EXTERNAL SUPPORT DESK@CONTOSO.OKTA.COM - Okta_HelpDeskAdmin -> USER0050@CONTOSO.COM | 1 | 30 | 5.18 pts | 76% | Scope the help desk role to groups without administrators. |
| 5 | MARKETING@CONTOSO.LOCAL - CanEffectiveRead -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX | 1 | 34 | 4.49 pts | 89% | Remove the read permission on the share or the folder. |

_Exposure removed = how far probability-weighted exposure drops if only this relationship is removed, counting each person once, with every route they still have. People = distinct people whose risk depends on it. * = estimate._

## Remediation plan
| Step | Fix | Exposure Removed | Exposure After | Suggested Action |
|---|---|---|---|---|
| 1 | APP01.CONTOSO.LOCAL - HasSession -> ADM.KLEE@CONTOSO.LOCAL | 11.19 pts | 40.66% | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | FINANCE@CONTOSO.LOCAL - ADCSESC1 -> CONTOSO.LOCAL | 7.43 pts | 33.23% | Fix the vulnerable certificate template (ESC1). |
| 3 | MARKETING@CONTOSO.LOCAL - CanEffectiveRead -> \\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX | 5.66 pts | 27.57% | Remove the read permission on the share or the folder. |
| 4 | EXTERNAL SUPPORT DESK@CONTOSO.OKTA.COM - Okta_HelpDeskAdmin -> USER0050@CONTOSO.COM | 5.18 pts | 22.39% | Scope the help desk role to groups without administrators. |
| 5 | CONTOSO/API ALERT 7 - GH_ValidToken -> OCTO-OWNER | 4.45 pts | 17.94% | Revoke the leaked token. |

_Each fix is chosen once the earlier ones are done, so it can remove more or less than it does on its own (fixes on one route overlap; cutting one route makes the others matter more). Exposure after = exposure once every fix up to that step is done._
