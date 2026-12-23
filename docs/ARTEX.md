# ARTEX and GoodHound Enterprise

ARTEX is an open-source, multi-agent AI penetration testing framework that attackers have turned to real intrusions. This
page maps what has been reported about it to what this tool scores, and says what the tool does not see.

**In short:** ARTEX attackers move quickly from a stolen credential to privileged access, on premises and in the cloud.
GoodHound Enterprise ranks the paths they could use from an account they already hold, so the ones that matter most can be
cut beforehand. It does not detect ARTEX, does not model how it breaks in, and **none of its probabilities come from ARTEX
data**.

## What has been reported

- **Speed.** Some intrusions went from initial targeting to privileged access in under three hours. The activity is noisy
  and may trigger alerts, but leaves defenders little time to respond ([FBI][fbi], citing Microsoft).
- **Trusted applications.** In the ConnectWise campaign, stolen application credentials were tried against more than 2,250
  downstream tenants ([FBI][fbi], [Microsoft][ms]).
- **No exploit needed.** In the intrusions Unit 42 describes, public password reset pages and exposed APIs became a way
  into the cloud, sometimes in less than a day, without a software vulnerability. A downloaded credential was used within
  about a minute ([Unit 42][u42]).
- **The attacker builds a graph too.** The agents collect the assets and vulnerabilities they find in a graph as they work
  ([Microsoft][ms]).

## What the tool covers

The first column is activity in the FBI's table or recommendations. The second is what the tool scores when BloodHound has
found it in your tenant.

| Reported | Scored as |
|---|---|
| Reading LAPS passwords | `ReadLAPSPassword`, `SyncLAPSPassword` |
| DCSync to steal the krbtgt key | `DCSync` |
| Resource-based constrained delegation | `AllowedToAct`, `AddAllowedToAct`, `WriteAccountRestrictions` |
| WinRM to other hosts | `CanPSRemote`, `AdminTo` |
| Pass-the-Hash and Pass-the-Ticket | In part: the rights and logons that make them useful (`AdminTo`, `HasSession`), not the technique |
| Kerberoasting | In part: accounts an attacker can make roastable (`WriteSPN`) and SQL service accounts (`MSSQL_GetTGS`), not every account that already has an SPN |
| Relay attacks | In part: `CoerceAndRelayNTLMTo...` and `MSSQL_CoerceAndRelayToMSSQL`. Kerberos relay is not scored |
| Certificate enrolment (a recommendation) | `ADCSESC1` to `ADCSESC13`, `GoldenCert` |
| New credentials on existing applications | `AZAddSecret`, `AZOwns`, `AZAppAdmin`, `AZCloudAppAdmin`, `AZMGAddSecret` |
| Granting cloud roles | `AZMGGrantRole`, `AZMGGrantAppRoles`, `AZPrivilegedRoleAdmin` |
| Reading cloud secret stores | `AZGetSecrets`, `AZKeyVaultContributor` |
| Secrets in repositories and pipelines (a recommendation) | GitHub only: `GH_HasSecret`, `GH_CanReadSecretScanningAlert`, `GH_ValidToken`, `GH_CanAssumeIdentity` and others |

Attacks start on any platform by default, not only in Active Directory, and paths cross from one platform to another.
[PLATFORMS.md](PLATFORMS.md) has every relationship and its probability.

## What it does not cover

- **Getting in.** Web flaws, exposed APIs, password reset pages, password spraying and stolen VPN profiles come before
  the first step of every path here. The tool assumes the attacker already holds one account, and every account is
  equally likely to be that one.
- **Attacks that start from an application, in `run`.** Its figures count people, so no path starts at a service principal.
  The separate [attacker's view](ATTACKER_VIEW.md) does start there, and ranks the routes a vendor's compromised
  application has into your tenant, as with ConnectWise. It covers Entra ID and Okta applications, not GitHub Apps.
- **AWS.** There is no table for it. With `--platform auto,AWS`, paths cross the `AWS_` relationships the tenant knows, all at
  the default probability (0.7), and none start there.
- **Attacks that need no Tier Zero.** Theft of customer records or mailboxes with an ordinary account is not a path to
  Tier Zero. To measure one such object, use `--target-objectid`.
- **Detection and time.** The tool does not look for ARTEX activity, and does not say how long a path takes.

## Using it with ARTEX in mind

```bash
# Every platform, starting anywhere (the default)
goodhound-enterprise run --url https://YOUR-TENANT.bloodhoundenterprise.io

# Nobody stops the attacker in time
goodhound-enterprise run --url https://YOUR-TENANT.bloodhoundenterprise.io --detection 0

# A vendor's application is compromised: which paths to close first
goodhound-enterprise attacker-view --url https://YOUR-TENANT.bloodhoundenterprise.io --from-apps

# Who can take over a vendor's application (its service principal)
goodhound-enterprise run --url https://YOUR-TENANT.bloodhoundenterprise.io --include-users --target-objectid <objectid>
```

By default each attacker action has a 5% chance of being detected and stopped. `--detection 0` asks what is left if the
response always comes too late. On the sample data the exposure rises by about 3.5 points, and the first three fixes stay
the same:

| Sample | Exposure, 5% detection | Exposure, no detection | Remediation plan |
|---|---|---|---|
| Demo tenant, AD only | 38.97% | 42.36% | Same fixes, same order |
| Demo tenant, every platform | 51.85% | 55.31% | Same fixes, same order |
| MERIDIAN.LOCAL | 35.54% | 39.14% | Same first three |

That is a what-if on fictional data, not a measurement of ARTEX. If your red team runs an agentic framework against your
estate, `calibrate` turns its attempts and successes into probabilities of your own
([how](RISK_MODEL.md#calibrating-against-your-own-results)).

## Sources

Read on 23 December 2026. ARTEX is forked and changes quickly, so check for newer reports.

- [FBI FLASH-20261113-001][fbi], *Threat Overview of ARTEX Autonomous Penetration Testing Framework*, 13 November 2026
- [Microsoft][ms], on the ConnectWise campaign, 21 October 2026
- [Unit 42][u42], *ARTEX and AI-Powered Red Teaming Tools*, 11 November 2026
- [SpecterOps][so], on what the FBI advisory means for attack paths, 19 November 2026

[fbi]: https://www.ic3.gov/CSA/2026/261113.pdf
[ms]: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
[u42]: https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/
[so]: https://specterops.io/blog/2026/11/19/blog-fbi-artex-warning-attack-paths/
