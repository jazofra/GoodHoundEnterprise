# The attacker's view

`run` asks which paths put the most people at risk. `attacker-view` asks the opposite question: **this one account, computer
or application is lost, so which paths should be closed first?** It is a separate, optional report. It changes no score of
`run`, and writes nothing to the history.

```bash
# Applications registered in another organization's tenant, as in the ConnectWise campaign
goodhound-enterprise attacker-view --url https://YOUR-TENANT.bloodhoundenterprise.io --from-apps

# One object, by name or objectid (repeatable)
goodhound-enterprise attacker-view --url https://YOUR-TENANT.bloodhoundenterprise.io --from "JDOE@CORP.LOCAL"

# The built-in demo tenant
goodhound-enterprise attacker-view --backend demo --from-apps
```

A sample is in [`examples/attacker-view/`](../examples/attacker-view/vendor-applications.md).

## What it shows

- **Starting points**, the most dangerous first, with the chance that at least one visible path to Tier Zero works.
- **Paths to close first**: the most likely paths of each one (`--paths`, 5 by default). *Chance So Far* is the chance that
  a path or one above it works, so you see how short the list can be.
- **Fixes, in order**: the relationship whose removal lowers that chance the most, then the best one after that. With several
  starting points it is the average chance, each counting the same. The report also says how many listed paths each fix
  blocks. That number alone does not decide the order: blocking one likely path can be worth more than blocking two
  unlikely ones.
- **Already Tier Zero**: starting points that need no path at all. The summary at the top names them.

A permission or role that one holder has over many objects counts as one fix. BloodHound draws
[one relationship per admin role][grant-role] for an application that can grant roles, but the permission is removed once.
If an application holds several broad Microsoft Graph permissions and removing one changes nothing, they are offered
together.

Some relationships are never offered as a fix because nobody can remove them, such as an application running as its service
principal, or membership of Domain Users.

## Which applications

| Option | Starts from |
|---|---|
| `--from-apps` or `--from-apps vendor` | Enabled Entra ID service principals whose *App Owner Organization ID* is neither your tenant nor one of [Microsoft's][ms-apps] |
| `--from-apps all` | Every enabled service principal except managed identities, and every active Okta application |
| `--from NAME` | Any object, including an application registration (`AZApp`) |

- Only applications that hold a relationship BloodHound can traverse are searched. Those left out because of their owner are
  counted in the summary, including the ones whose owner is not recorded.
- If your organization has several Entra ID tenants, an application from one of the others counts as a vendor's.
- Okta does not record whose application it is, so Okta applications need `all`.
- GitHub Apps are not included: BloodHound's GitHub extension does not mark an installation's access as traversable, so
  no path leads out of them.

## Assumptions

It uses the same relationships and probabilities as `run` ([RISK_MODEL.md](RISK_MODEL.md)). On top of that:

- **The attacker tries every visible path.** [Microsoft][ms] describes a planner that reads a graph of what has been found and
  hands out short tasks, two or three attack chains active at once, and agents that adapt and retry until they succeed or run
  out of time. It does not say how the planner orders its next steps, and neither does any other source we found.
- **Trying the same step again does not raise its chance.** A right that is not there will not appear at the third attempt.
- **Detection is per action**, 5% by default, and one detected action does not stop the other paths. `--detection 0` shows
  the case where nobody responds in time.

So this is **not a prediction of what ARTEX will do**. An attacker only knows what it has found so far, while BloodHound sees
the whole graph, and the choice can change with the model and the operator. Read it as the paths to close first. None of the
probabilities come from ARTEX data.

It does not show what an application can read without reaching Tier Zero, such as mailboxes or files. For a vendor's
application that can matter as much.

## Limits

- Only the paths the queries return are visible: the shortest ones, and the shortest reliable ones, behind each relationship
  the starting point holds. Longer alternatives can exist.
- A starting point with more than 100 relationships of its own is cut off there, and the report says so.
- A chance marked `*` was estimated by simulation, because there are too many paths to combine exactly.
- It has been tested on synthetic data, not on a live tenant.

[ms]: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
[grant-role]: https://bloodhound.specterops.io/resources/edges/az-mg-grant-role
[ms-apps]: https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in
