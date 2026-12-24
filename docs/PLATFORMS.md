# Platforms

GoodHound Enterprise scores attack paths that start on, cross and end on any platform in the BloodHound graph.
This page lists what it knows about each one: where an attack can start, who counts, and how likely every
relationship is. The data is in `goodhound_enterprise/platforms.py`; the formulas are in
[RISK_MODEL.md](RISK_MODEL.md).

The probabilities are **calibration defaults**, set from what each relationship lets an attacker do according to
the collector's own documentation or source. They are not measurements. Override them under `[edge_probability]`,
or [calibrate them](RISK_MODEL.md#calibrating-against-your-own-results) against your own test results.

## Which platforms a run uses

| Option | TOML | Meaning |
|---|---|---|
| (default) | `platforms = ["auto"]` | Every known platform found in the tenant |
| `--platform Okta,GitHub` | `platforms = ["Okta", "GitHub"]` | Active Directory plus the ones named |
| `--platform AD` | `platforms = ["AD"]` | Active Directory only |
| `--platform AWS` | `platforms = ["AWS"]` | Another OpenGraph extension, by the prefix of its relationship kinds (`AWS_...`). Paths cross it at `default_probability`, but do not start there |
| (default) | `start_from = []` | Attacks can start on every one of those platforms that has accounts |
| `--start-from AD` | `start_from = ["AD"]` | The attacker's first foothold is an AD account. Paths still cross the other platforms |

With `--domain-sid`, attacks start in that AD domain unless `--start-from` says otherwise. The older options
`--opengraph` and `--azure`, and their TOML keys, still work: they set `platforms`.

Relationship kinds come from the tenant's Hunter capability catalog, so a kind the tenant does not know is never
sent (Hunter would reject the whole query). A kind the catalog has and these tables do not gets
`default_probability` (0.7). Backends without a catalog use the tables below.

## Where attacks start, and who counts

| Platform | Accounts (people) | Also start nodes | Rights accounts hold themselves |
|---|---|---|---|
| Active Directory | Enabled `User` | `Group` | with `--include-users` |
| Azure / Entra ID | Enabled `AZUser` | `AZGroup`, `AZRole` | with `--include-users` |
| Okta | Enabled `Okta_User` | `Okta_Group` | always searched |
| GitHub | `GH_User` (the collector does not record disabled ones) | `GH_Team`, `GH_OrgRole`, `GH_EnterpriseRole`, `GH_EnterpriseTeam`, `GH_RepoRole` when a user holds it without a team | always searched |
| CyberArk | `CyberArk_User`, unless disabled, suspended or a vault component | `CyberArk_Group` | always searched |
| SQL Server | Enabled `MSSQL_Login` with its own password (Windows logins are AD accounts) | none | always searched |

**One person, several accounts.** Someone with an AD, an Okta and a GitHub account is one person. Accounts are
joined through the relationships that say so (`Okta_UserSync`, `Okta_PasswordSync`, `Okta_OutboundSSO`,
`Okta_InboundSSO`, `SyncedToEntraUser`, `CyberArk_SyncsToUser`, `GH_SyncedTo`), and the person is counted at the
account the others hang from: AD first, then Okta, then Entra ID. They are found through any of their accounts, and
get the best chance among all of them.

- When an administrator's AD account is Tier Zero but their Okta or Entra ID account is not, that second account is
  counted and the report lists it ("Tier Zero people's accounts outside Tier Zero"). It is a way in that Tier Zero does
  not cover.
- If the backend rejects the account-link conditions, the run counts accounts instead and says so ("Accounts, not
  people").
- Applications, tokens, agents and other machine identities are not people. Paths cross them, but do not start there.
  The separate [attacker's view](ATTACKER_VIEW.md) can start from applications.

**Shares are an end, not a way through.** ShareHound's graph stops at the files: it does not know what is inside them.
A share or file therefore only matters when it is a target. Add the ones that hold secrets to Tier Zero, or ask about
one with `--target-objectid`. `auto` leaves ShareHound out when no share or file is a target.

## Probabilities

Each value is the chance that an attacker who controls the source takes control of the target, before the chance of
being detected. 1.0 means structural: no action is needed, so nothing can be detected either.

### Azure / Entra ID

Collected by AzureHound; BloodHound adds the hybrid links. `SyncedToEntraUser` is 0.7 because the new AD
password syncs, but MFA or Conditional Access may block the sign-in. `SyncedToADUser` is 0.8: it needs
password writeback. `AZRoleEligible` is 0.7, because PIM activation may need approval, MFA or a
justification.

| Probability | Relationships |
|---|---|
| 1.0 | AZMemberOf, AZContains, AZHasRole, AZRunsAs |
| 0.95 | AZGlobalAdmin, AZAddMembers, AZAddSecret |
| 0.9 | AZPrivilegedRoleAdmin, AZAddOwner, AZOwns, AZAppAdmin, AZCloudAppAdmin, AZMGAddMember, AZMGAddOwner, AZMGAddSecret, AZMGGrantAppRoles, AZMGGrantRole, AZOwner, AZUserAccessAdministrator, AZManagedIdentity |
| 0.85 | AZPrivilegedAuthAdmin, AZContributor, AZExecuteCommand, AZVMContributor, AZGetSecrets |
| 0.8 | SyncedToADUser, AZResetPassword, AZVMAdminLogin, AZKeyVaultContributor, AZGetKeys, AZGetCertificates, AZAKSContributor, AZAutomationContributor, AZAvereContributor, AZLogicAppContributor, AZWebsiteContributor, AZNodeResourceGroup |
| 0.7 | SyncedToEntraUser, AZRoleEligible |
| 0.6 | AZRoleApprover |

### Okta

Collected by OktaHound. Resetting only a password (0.75) or only the factors (0.6) leaves the other half of
the sign-in in place, so each scores below the help desk role, which does both (0.8). Password sync, SSO and
Org2Org links can still meet an MFA prompt. Holding an application's key or secret *is* being the application,
so those cost nothing.

| Probability | Relationships |
|---|---|
| 1.0 | Okta_MemberOf, Okta_Contains, Okta_RealmContains, Okta_MembershipSync, Okta_AgentMemberOf, Okta_AgentPoolFor, Okta_KeyOf, Okta_SecretOf |
| 0.95 | Okta_SuperAdmin, Okta_AddMember, Okta_ReadClientSecret, Okta_ApiTokenFor |
| 0.9 | Okta_OrgAdmin, Okta_GroupMembershipAdmin |
| 0.85 | Okta_AppAdmin, Okta_ManageApp, Okta_GroupAdmin, Okta_HostsAgent, Okta_InboundSSO, Okta_OutboundSSO, Okta_InboundOrgSSO, Okta_OutboundOrgSSO, Okta_IdentityProviderFor |
| 0.8 | Okta_HelpDeskAdmin, Okta_GroupPull |
| 0.75 | Okta_ResetPassword, Okta_PasswordSync |
| 0.7 | Okta_ReadPasswordUpdates, Okta_KerberosSSO |
| 0.6 | Okta_ResetFactors |
| 0.4 | Okta_MobileAdmin |

### GitHub

Collected by GitHound. Roles, teams and ownership are structural. BloodHound has already evaluated branch
protection for the `GH_CanWriteBranch` family, so those are 0.95. Everything that goes through a workflow
needs a run to start and, for secrets, a way around log masking. `GH_CanInterceptJob` is 0.5: a job has to be
scheduled on that runner. `GH_SyncedTo` is 0.7: with personal accounts, SAML comes on top of the GitHub
password.

| Probability | Relationships |
|---|---|
| 1.0 | GH_HasRole, GH_HasBaseRole, GH_MemberOf, GH_Owns, GH_InheritedFrom, GH_InstalledAs, GH_ScopedTo, GH_HasRunner |
| 0.95 | GH_AdminTo, GH_CanWriteBranch, GH_CanCreateBranch, GH_CanReadSecretScanningAlert |
| 0.9 | GH_ManageEnterpriseAdmins, GH_ManageEnterpriseOrganizationAdmins, GH_CanEditProtection, GH_CanEditEnvironment, GH_CanAccessSecret |
| 0.85 | GH_CanUseRunner, GH_CanDeployToEnvironment, GH_HasSecret, GH_HasVariable, GH_ValidToken, GH_CanRequestOIDCTokenFor, GH_CanAssumeIdentity |
| 0.8 | GH_ManageEnterpriseMembers, GH_WriteOrganizationCustomOrgRole, GH_CanCreateRepositoryWithRunnerAccess, GH_CanCreateEnvironment, GH_CanReadSecret |
| 0.75 | GH_CanPwnRequest |
| 0.7 | GH_SyncedTo |
| 0.5 | GH_CanInterceptJob |

### CyberArk

Collected by CyberArkHound. A vaulted credential that belongs to an AD user *is* that user, so the
`SyncsTo` links are structural. Retrieving it is 0.9, granting yourself access first is 0.8. Approvals are
modelled separately ([dual control](RISK_MODEL.md#dual-control-is-an-and-shared-per-safe)).

| Probability | Relationships |
|---|---|
| 1.0 | CyberArk_SyncsToUser, CyberArk_SyncsToGroup, CyberArk_MemberOf, CyberArk_Contains, CyberArk_SyncsToADUser |
| 0.9 | CyberArk_HasAccessTo |
| 0.85 | CyberArk_CanRetrieveViaCCP, CyberArk_CanConnect |
| 0.8 | CyberArk_CanGrantAccessTo, CyberArk_ManagedBy |
| 0.7 | CyberArk_CanHijackViaReconcile |

### SQL Server

Collected by MSSQLHound. A Windows login is the AD principal itself, so `MSSQL_HasLogin` is structural.
Running code on the host (`xp_cmdshell`, agent jobs) is 0.8, stored credentials are 0.6 because they may be out of
date, and coercing a server to relay is 0.5.

| Probability | Relationships |
|---|---|
| 1.0 | MSSQL_MemberOf, MSSQL_Contains, MSSQL_HasLogin |
| 0.9 | MSSQL_ControlServer, MSSQL_ControlDB, MSSQL_Owns, MSSQL_AddMember, MSSQL_ChangePassword, MSSQL_ExecuteAs, MSSQL_ServiceAccountFor |
| 0.85 | MSSQL_ExecuteAsOwner, MSSQL_GrantAnyPermission, MSSQL_GrantAnyDBPermission, MSSQL_HostFor |
| 0.8 | MSSQL_ExecuteOnHost, MSSQL_LinkedAsAdmin |
| 0.7 | MSSQL_GetAdminTGS |
| 0.6 | MSSQL_GetTGS, MSSQL_HasDBScopedCred, MSSQL_HasMappedCred, MSSQL_HasProxyCred |
| 0.5 | MSSQL_CoerceAndRelayToMSSQL |

### Network shares (ShareHound)

Collected by ShareHound. `CanEffective*` means the share and the file system both allow the access. A file
system right alone may meet a stricter share (0.85), and a share right alone often meets a stricter file system
(0.6 to 0.7). Several rights on one share or file count as **one** access, the most likely. Rights that only show names or
attributes, or only delete, are left out.

| Probability | Relationships |
|---|---|
| 1.0 | HostsNetworkShare, HasNetworkShare |
| 0.95 | CanEffectiveRead, CanEffectiveWrite |
| 0.85 | CanNTFSGenericAll, CanNTFSGenericRead, CanNTFSGenericWrite, CanNTFSReadData, CanNTFSWriteData |
| 0.8 | CanNTFSWriteDacl, CanNTFSWriteOwner |
| 0.7 | CanNTFSAppendData, CanGenericAll, CanWriteDacl, CanWriteOwner |
| 0.6 | CanGenericRead, CanGenericWrite, CanShareRead, CanShareWrite, CanDsReadProperty, CanDsWriteProperty, CanDsWriteExtendedProperties |
| 0.5 | CanDsControlAccess |

## Limits

- **Not yet run on a live tenant with these extensions.** The queries follow Hunter's documented rules and run
  against the demo tenant and a simulated Hunter server. The counting queries use pattern conditions
  (`NOT ((r)<-[:...]-(:User))`) that Hunter may refuse; the run then falls back as described above.
- **Several links for one sign-in are one chance.** `Okta_OutboundSSO` and `GH_SyncedTo` between the same two
  accounts are the same sign-in, so only the more likely one is scored and shown.
- **Conditional access is not evaluated.** Network zones, device posture and app sign-on policies are only reflected in
  the defaults.
- **A new platform** needs one `Platform` record in `platforms.py`: its kinds, accounts, groups and account links.
