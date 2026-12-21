# GoodHound Enterprise report

## Grand totals
| Metric | Value |
|---|---|
| Tenant | simulated (MERIDIAN.LOCAL) |
| Generated (UTC) | 2027-01-04 09:00 |
| Domains | MERIDIAN.LOCAL |
| Risk model | goodhound |
| Attacks can start on | Active Directory |
| Enabled non-Tier Zero users | 4637 |
| Non-Tier Zero users with a path | 4637 |
| % of enabled non-Tier Zero users with a path | 100.0% |
| Start nodes with a path (total paths) | 13 |
| History | First run for this tenant: baseline recorded |
| Queries sent | 144 |

## Busiest paths
| # | Starting Node | Users | % of Users | Hops | Exploit Cost | Risk Score | Path |
|---|---|---|---|---|---|---|---|
| 1 | DOMAIN USERS@MERIDIAN.LOCAL | 4637 | 100.0% | 5 | 6 | 80.6 | DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL - HasSession -> MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL - CanRDP -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |
| 2 | ENGINEERING@MERIDIAN.LOCAL | 1001 | 21.6% | 3 | 5 | 18.1 | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 3 | CONTRACTORS@MERIDIAN.LOCAL | 515 | 11.1% | 4 | 5 | 9.3 | CONTRACTORS@MERIDIAN.LOCAL - MemberOf -> ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL |
| 4 | SERVICE DESK@MERIDIAN.LOCAL | 78 | 1.7% | 2 | 3 | 1.5 | SERVICE DESK@MERIDIAN.LOCAL - CanRDP -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |
| 5 | SERVER ADMINS@MERIDIAN.LOCAL | 49 | 1.1% | 2 | 4 | 1.0 | SERVER ADMINS@MERIDIAN.LOCAL - AdminTo -> SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL |
| 6 | FINANCE AP@MERIDIAN.LOCAL | 46 | 1.0% | 1 | 2 | 0.9 | FINANCE AP@MERIDIAN.LOCAL - ADCSESC1 -> MERIDIAN.LOCAL |
| 7 | APP SUPPORT@MERIDIAN.LOCAL | 38 | 0.8% | 2 | 4 | 0.7 | APP SUPPORT@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |
| 8 | IT OPERATIONS@MERIDIAN.LOCAL | 31 | 0.7% | 2 | 4 | 0.6 | IT OPERATIONS@MERIDIAN.LOCAL - AdminTo -> MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL |

_Risk = (1 - cost / 31) x % of enabled non-Tier Zero users who are members of the starting node (GoodHound's formula)._

### Queries to view these paths

1. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-513'})-[:CanRDP]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6150'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-5932'})-[:MemberOf]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1121'})-[:CanRDP]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n5 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1117'})-[:MemberOf]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1116'})-[:GenericWrite]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6610'})-[:AdminTo]->(n3 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6152'})-[:HasSession]->(n4 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1108'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1121'})-[:CanRDP]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`
5. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1123'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6153'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1103'}) RETURN p LIMIT 1`
6. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1145'})-[:ADCSESC1]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027'}) RETURN p LIMIT 1`
7. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1124'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`
8. `MATCH p=(n0 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1122'})-[:AdminTo]->(n1 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-6151'})-[:HasSession]->(n2 {objectid: 'S-1-5-21-2701355172-3120947018-1736470027-1106'}) RETURN p LIMIT 1`

## The weakest links
| # | Weakest Link | Paths | % of Paths | Users Exposed (sum) | Suggested Action |
|---|---|---|---|---|---|
| 1 | MGMT01.MERIDIAN.LOCAL - HasSession -> ADM.LMORALES@MERIDIAN.LOCAL | 6 | 46.2% | 4804 | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 2 | BUILD01.MERIDIAN.LOCAL - HasSession -> SVC_DEPLOY@MERIDIAN.LOCAL | 3 | 23.1% | 1516 | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 3 | BUILD ADMINS@MERIDIAN.LOCAL - AdminTo -> BUILD01.MERIDIAN.LOCAL | 3 | 23.1% | 1516 | Remove local admin rights; use LAPS and least privilege. |
| 4 | SERVICE DESK@MERIDIAN.LOCAL - CanRDP -> MGMT01.MERIDIAN.LOCAL | 2 | 15.4% | 4715 | Restrict Remote Desktop Users / RDP logon rights. |
| 5 | ENGINEERING@MERIDIAN.LOCAL - GenericWrite -> BUILD ADMINS@MERIDIAN.LOCAL | 2 | 15.4% | 1516 | Remove the write ACE. |
| 6 | SQL-ERP01.MERIDIAN.LOCAL - HasSession -> ADM.RBIANCHI@MERIDIAN.LOCAL | 2 | 15.4% | 57 | Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions). |
| 7 | DOMAIN USERS@MERIDIAN.LOCAL - CanRDP -> TS-LEGACY01.MERIDIAN.LOCAL | 1 | 7.7% | 4637 | Restrict Remote Desktop Users / RDP logon rights. |
| 8 | MIA.LOPEZ4760@MERIDIAN.LOCAL - MemberOf -> SERVICE DESK@MERIDIAN.LOCAL | 1 | 7.7% | 4637 | Review the group nesting / membership; remove it if not required. |

_Ranked by the number of paths the relationship appears in (GoodHound). Users exposed sums the members of each start group whose path uses it (users in several groups are counted more than once)._
