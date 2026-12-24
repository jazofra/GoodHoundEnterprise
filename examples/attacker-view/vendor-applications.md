# Attacker's view

**From NORTHWIND REMOTE SUPPORT@CONTOSO, an attacker who tries every visible path has a 95.1% chance of reaching Tier Zero. Close first: IDENTITY AUTOMATION@CONTOSO - AZMGGrantRole -> CONTOSO (ENTRA ID). It blocks 3 of the 5 listed paths and takes the average chance from 77.1% to 36.7%. Already Tier Zero, so no path is needed: ADATUM DIRECTORY SYNC@CONTOSO.**

| Metric | Value |
|---|---|
| Tenant | demo (CONTOSO.LOCAL) |
| Generated (UTC) | 2026-11-06 18:42 |
| The attacker starts from | Applications registered in another organization's tenant (Microsoft's own left out) |
| Platforms crossed | Active Directory, Azure / Entra ID, Okta, GitHub, CyberArk, SQL Server, Network shares (ShareHound) |
| Applications with rights of their own searched | 3 |
| Applications with rights left out | 1 (own owner): use --from-apps all to include them |
| Already Tier Zero (no path needed) | 1: ADATUM DIRECTORY SYNC@CONTOSO |
| Starting points with a path to Tier Zero | 2 |
| Average chance of reaching it | 77.1% |
| Queries sent | 18 |

## Starting points

| # | Starting Point | Kind | Chance | Visible Paths | Most Likely Path | Hops |
|---|---|---|---|---|---|---|
| 1 | NORTHWIND REMOTE SUPPORT@CONTOSO | AZServicePrincipal (vendor's) | 95.1% | 4 | 73.1% | 2 |
| 2 | FABRIKAM CLOUD BACKUP@CONTOSO | AZServicePrincipal (vendor's) | 59.0% | 1 | 59.0% | 4 |

## Paths to close first

### NORTHWIND REMOTE SUPPORT@CONTOSO

| # | Path Prob. | Chance So Far | Hops | Path |
|---|---|---|---|---|
| 1 | 73.1% | 73.1% | 2 | NORTHWIND REMOTE SUPPORT@CONTOSO - AZMGAddSecret -> IDENTITY AUTOMATION@CONTOSO - AZMGGrantRole -> CONTOSO (ENTRA ID) |
| 2 | 59.0% | 81.7% | 4 | NORTHWIND REMOTE SUPPORT@CONTOSO - AZContributor -> RG-BACKUP@CONTOSO - AZContains -> JOBS01@CONTOSO - AZManagedIdentity -> IDENTITY AUTOMATION@CONTOSO - AZMGGrantRole -> CONTOSO (ENTRA ID) |
| 3 | 56.9% | 92.1% | 2 | NORTHWIND REMOTE SUPPORT@CONTOSO - AZMGAddMember -> AZURE PLATFORM TEAM@CONTOSO - AZRoleEligible -> PRIVILEGED ROLE ADMINISTRATOR@CONTOSO |
| 4 | 49.4% | 95.1% | 3 | NORTHWIND REMOTE SUPPORT@CONTOSO - AZMGAddMember -> AZURE PLATFORM TEAM@CONTOSO - AZResetPassword -> ADM.KLEE@CONTOSO.COM - SyncedToADUser -> ADM.KLEE@CONTOSO.LOCAL |

1. `MATCH p=(n0 {objectid: 'AZSP-NORTHWIND-REMOTE-SUPPORT-DEMO'})-[:AZMGAddSecret]->(n1 {objectid: 'AZSP-IDENTITY-AUTOMATION-DEMO'})-[:AZMGGrantRole]->(n2 {objectid: 'AZTENANT-CONTOSO-DEMO'}) RETURN p LIMIT 1`
2. `MATCH p=(n0 {objectid: 'AZSP-NORTHWIND-REMOTE-SUPPORT-DEMO'})-[:AZContributor]->(n1 {objectid: 'AZRG-BACKUP-DEMO'})-[:AZContains]->(n2 {objectid: 'AZVM-JOBS01-DEMO'})-[:AZManagedIdentity]->(n3 {objectid: 'AZSP-IDENTITY-AUTOMATION-DEMO'})-[:AZMGGrantRole]->(n4 {objectid: 'AZTENANT-CONTOSO-DEMO'}) RETURN p LIMIT 1`
3. `MATCH p=(n0 {objectid: 'AZSP-NORTHWIND-REMOTE-SUPPORT-DEMO'})-[:AZMGAddMember]->(n1 {objectid: 'AZGROUP-PLATFORM-DEMO'})-[:AZRoleEligible]->(n2 {objectid: 'AZROLE-PRA-DEMO'}) RETURN p LIMIT 1`
4. `MATCH p=(n0 {objectid: 'AZSP-NORTHWIND-REMOTE-SUPPORT-DEMO'})-[:AZMGAddMember]->(n1 {objectid: 'AZGROUP-PLATFORM-DEMO'})-[:AZResetPassword]->(n2 {objectid: 'AZUSER-ADM.KLEE-DEMO'})-[:SyncedToADUser]->(n3 {objectid: 'S-1-5-21-1004336348-1177238915-682003330-1106'}) RETURN p LIMIT 1`

### FABRIKAM CLOUD BACKUP@CONTOSO

| # | Path Prob. | Chance So Far | Hops | Path |
|---|---|---|---|---|
| 1 | 59.0% | 59.0% | 4 | FABRIKAM CLOUD BACKUP@CONTOSO - AZContributor -> RG-BACKUP@CONTOSO - AZContains -> JOBS01@CONTOSO - AZManagedIdentity -> IDENTITY AUTOMATION@CONTOSO - AZMGGrantRole -> CONTOSO (ENTRA ID) |

1. `MATCH p=(n0 {objectid: 'AZSP-FABRIKAM-CLOUD-BACKUP-DEMO'})-[:AZContributor]->(n1 {objectid: 'AZRG-BACKUP-DEMO'})-[:AZContains]->(n2 {objectid: 'AZVM-JOBS01-DEMO'})-[:AZManagedIdentity]->(n3 {objectid: 'AZSP-IDENTITY-AUTOMATION-DEMO'})-[:AZMGGrantRole]->(n4 {objectid: 'AZTENANT-CONTOSO-DEMO'}) RETURN p LIMIT 1`

_Path Prob. = chance that this one path works. Chance So Far = chance that it or a path above it from the same starting point works. Each attacker action has a 5% chance of being detected and stopped._

## Fixes, in order

| Step | Fix | Listed Paths Blocked | Starts Closed | Chance After | Suggested Action |
|---|---|---|---|---|---|
| 1 | IDENTITY AUTOMATION@CONTOSO - AZMGGrantRole -> CONTOSO (ENTRA ID) | 3 of 5 | 1 of 2 | 36.7% | Remove RoleManagement.ReadWrite.Directory from the application; it can make itself an admin. |
| 2 | NORTHWIND REMOTE SUPPORT@CONTOSO - AZMGAddMember -> AZURE PLATFORM TEAM@CONTOSO | 2 of 5 | 1 of 2 | 0.0% | Replace the application's tenant-wide group write permission; make privileged groups role-assignable. |

_Each fix is chosen once the earlier ones are done: the one that lowers the chance of reaching the target most, averaged over the 2 starting points with a path (each counts the same). Starts Closed = starting points that this step leaves without a visible path. Relationships nobody can remove, such as an application running as its service principal, are not offered._

## How to read this

- This ranks the paths BloodHound sees. It does not predict what ARTEX or any other tool will do.
- Assumption: the attacker tries every visible path and keeps going when one fails. Reports describe ARTEX this way; no published source says how it orders its next steps.
- Assumption: each relationship is one chance. Repeating the same step does not raise it.
- The attacker controls the starting point from the outset. How it was lost, and how long a path takes, is not scored.
- The probabilities are this tool's calibration defaults or your configuration, not ARTEX data. Only paths to Tier Zero count: data the starting point can read directly is not in this report.
