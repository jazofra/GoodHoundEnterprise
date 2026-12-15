# Simulated tenant: MERIDIAN.LOCAL

`MERIDIAN.zip` is a fictional mid-size estate in SharpHound's v6 JSON format. It contains 4,986 users (4,644 enabled),
72 groups, 60 servers and 400 workstations. `make_simulated_tenant.py` writes it with a fixed seed, so it is the same
byte for byte on every run. It holds no real data.

Run it with no BloodHound needed:

```bash
goodhound-enterprise run --backend sharphound --data examples/simulated-tenant/MERIDIAN.zip -o stdout -o html
```

`python examples/make_simulated_reports.py` regenerates the reports in this folder with a fixed clock.

## What is in it

Each attack path is there to show one thing:

| Path | What it shows |
|---|---|
| Domain Users → CanRDP → TS-LEGACY01 → session of a service desk member → … → a domain admin | Every user has a path, but it is 6 hops long and unlikely (16% for the most likely route) |
| Engineering (Contractors nested in it) → GenericWrite → BUILD ADMINS → AdminTo → BUILD01 → session of a deployment account in Domain Admins | A likely path (41%) for 1,001 users |
| FINANCE AP → ADCSESC1 → the domain | The most likely path (85.5%), but for only 46 users |
| SERVICE DESK: RDP to MGMT01 plus a session (2 hops), or ForceChangePassword → svc_backup → GenericAll on a domain admin (3 hops) | The shortest path is not the most likely one: 77% for the longer one |
| Five IT teams are local admins on MGMT01, where a domain admin logs on | The link that the most paths share |

Everything else is noise that leads nowhere, as in a real estate: department, regional and resource groups, ordinary
user sessions, and server and workstation administration.

## The numbers

| | Users with any path | Probability-weighted exposure |
|---|---|---|
| Baseline | 100% | **35.54%** |
| After the fix GoodHound ranks first (most paths): MGMT01's domain admin session | 100% | 32.86% (−2.7 points) |
| After the fix GoodHound Enterprise ranks first: Domain Users' RDP right to TS-LEGACY01 | 26.8% | **13.27%** (−22.3 points) |

- **Counting paths points at the wrong fix.** GoodHound ranks MGMT01's session first: it is on 6 of 13 paths. It
  ranks Domain Users' RDP right 7th, because that is on only one path. Fixing the session removes 2.7 points. Fixing the
  RDP right removes 22.3, eight times more.
- **The prediction holds.** The baseline predicts 13.38% after the RDP fix; the re-run measures 13.27%. The two are
  within 0.11 points: the graphs with more than 12 paths use a Monte Carlo estimate.
- **Two fixes take exposure from 35.5% to 4.4%**: the RDP right, then the deployment account's session on BUILD01.
- **Likelihood alone is not the answer either.** FINANCE AP's ESC1 path is the most likely in the estate (85.5%) and
  ranks 6th, because it puts 46 users within reach. Domain Users' route is only 16% likely and ranks 1st, because it
  puts everyone within reach.

## GOAD

The same backend runs the public GOAD v2 collection ([m4lwhere/Bloodhound-CE-Sample-Data](https://github.com/m4lwhere/Bloodhound-CE-Sample-Data),
SharpHound 2.3.3, released under the Unlicense):

```bash
git clone https://github.com/m4lwhere/Bloodhound-CE-Sample-Data goad
goodhound-enterprise run --backend sharphound \
  --data goad/ESSOS_20240410083816_BloodHound-2.3.3.zip \
  --data goad/NORTH_20240410083414_BloodHound-2.3.3.zip \
  --data goad/SEVENKINGDOMS_20240410083609_BloodHound-2.3.3.zip -o stdout
```

GOAD has 30 enabled non-Tier Zero users. 66.7% of them have a path, and the probability-weighted exposure is 44.2%. The
top fix is ESSOS's ESC1 template, which Domain Users can enroll in (16.6 points). GOAD's other attacks, such as
Kerberoasting, AS-REP roasting, passwords in descriptions and NTLM relays, are not relationships in a SharpHound
collection, so they are not counted.

## Limits

- SharpHound output has no "last seen" time, so every session is treated as a day old.
- BloodHound computes some relationships after ingest. The loader reproduces AdminTo, CanRDP, CanPSRemote, ExecuteDCOM,
  HasSession, DCSync and ESC1 in a simplified form; other ADCS escalations, CoerceToTGT and NTLM relay edges are not
  computed. Tier Zero is close to BloodHound's default, not identical. See `goodhound_enterprise/backends/sharphound.py`.
- `MERIDIAN.zip` has not yet been checked by uploading it to BloodHound CE.
