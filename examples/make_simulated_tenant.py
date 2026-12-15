"""Write a simulated mid-size AD estate as a SharpHound collection.

    python examples/make_simulated_tenant.py            # -> examples/simulated-tenant/MERIDIAN.zip
    goodhound-enterprise run --backend sharphound --data examples/simulated-tenant/MERIDIAN.zip -o md

MERIDIAN.LOCAL is fictional: about 5,000 enabled users in departments, regional teams and
resource groups, 60 servers, 400 workstations, and the attack paths a typical assessment
finds. Each path is there to show one thing (see examples/simulated-tenant/README.md):

- Everyone has a path to Tier Zero through a legacy terminal server, but it is long and unlikely.
- Engineering (with Contractors nested in it) can write to a build group: a likely path for many users.
- Accounts Payable can enroll in an ESC1 certificate template: very likely, but few users.
- The Service Desk's shortest path is RDP plus a session, but three reliable ACL hops are likelier.
- Five IT teams administer one management server where a domain admin logs on: the link most
  paths share, which is not the link whose removal protects the most users.

The output is deterministic (fixed seed), uses SharpHound's v6 JSON format, and holds no real data.
"""

from __future__ import annotations

import json
import random
import zipfile
from pathlib import Path
from typing import Any

OUT = Path(__file__).parent / "simulated-tenant" / "MERIDIAN.zip"
DOMAIN = "MERIDIAN.LOCAL"
SID = "S-1-5-21-2701355172-3120947018-1736470027"
SEED = 27
METHODS = 521215  # the collection methods SharpHound records for "All"


class Estate:
    def __init__(self) -> None:
        self.rng = random.Random(SEED)
        self.next_rid = 1100
        self.users: dict[str, dict[str, Any]] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self.computers: dict[str, dict[str, Any]] = {}
        self.by_name: dict[str, str] = {}
        self.domain_aces: list[dict[str, Any]] = []
        self.ous: list[dict[str, Any]] = []
        self.templates: list[dict[str, Any]] = []
        self.cas: list[dict[str, Any]] = []

    # -- objects ---------------------------------------------------------------
    def _sid(self, rid: int | None) -> str:
        if rid is None:
            self.next_rid += 1
            rid = self.next_rid
        return f"{SID}-{rid}"

    def user(self, sam: str, *, rid: int | None = None, enabled: bool = True, description: str = "") -> str:
        sid = self._sid(rid)
        self.users[sid] = {
            "ObjectIdentifier": sid,
            "Properties": {
                "domain": DOMAIN,
                "name": f"{sam.upper()}@{DOMAIN}",
                "domainsid": SID,
                "samaccountname": sam,
                "description": description or None,
                "enabled": enabled,
                "admincount": False,
            },
            "PrimaryGroupSID": f"{SID}-513",
            "AllowedToDelegate": [],
            "HasSIDHistory": [],
            "SPNTargets": [],
            "Aces": [],
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
        self.by_name[sam.upper()] = sid
        return sid

    def group(self, name: str, *, rid: int | None = None, description: str = "") -> str:
        sid = self._sid(rid)
        self.groups[sid] = {
            "ObjectIdentifier": sid,
            "Properties": {
                "domain": DOMAIN,
                "name": f"{name}@{DOMAIN}",
                "domainsid": SID,
                "samaccountname": name,
                "description": description or None,
                "admincount": False,
            },
            "Members": [],
            "Aces": [],
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
        self.by_name[name] = sid
        return sid

    def computer(self, host: str, *, rid: int | None = None, dc: bool = False, description: str = "") -> str:
        sid = self._sid(rid)
        self.computers[sid] = {
            "ObjectIdentifier": sid,
            "Properties": {
                "domain": DOMAIN,
                "name": f"{host}.{DOMAIN}",
                "domainsid": SID,
                "samaccountname": f"{host}$",
                "description": description or None,
                "enabled": True,
                "isdc": dc,
                "operatingsystem": "Windows Server 2022 Standard"
                if not host.startswith("WS")
                else "Windows 11 Enterprise",
            },
            "PrimaryGroupSID": f"{SID}-{516 if dc else 515}",
            "AllowedToDelegate": [],
            "AllowedToAct": [],
            "HasSIDHistory": [],
            "DumpSMSAPassword": [],
            "Sessions": {"Results": [], "Collected": True, "FailureReason": None},
            "PrivilegedSessions": {"Results": [], "Collected": True, "FailureReason": None},
            "RegistrySessions": {"Results": [], "Collected": True, "FailureReason": None},
            "LocalGroups": [
                {
                    "ObjectIdentifier": f"{sid}-{rid_}",
                    "Name": f"{name}@{host}.{DOMAIN}",
                    "Results": [],
                    "LocalNames": [],
                    "Collected": True,
                    "FailureReason": None,
                }
                for rid_, name in (("544", "ADMINISTRATORS"), ("555", "REMOTE DESKTOP USERS"))
            ],
            "UserRights": [],
            "Status": None,
            "IsDC": dc,
            "DomainSID": SID,
            "Aces": [],
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
        self.by_name[host] = sid
        return sid

    # -- relationships ---------------------------------------------------------------
    def _type(self, sid: str) -> str:
        return "User" if sid in self.users else "Group" if sid in self.groups else "Computer"

    def member(self, who: str, group: str) -> None:
        self.groups[group]["Members"].append({"ObjectIdentifier": who, "ObjectType": self._type(who)})

    def ace(self, principal: str, right: str, target: str) -> None:
        obj = self.users.get(target) or self.groups.get(target) or self.computers[target]
        obj["Aces"].append(
            {
                "PrincipalSID": principal,
                "PrincipalType": self._type(principal),
                "RightName": right,
                "IsInherited": False,
            }
        )

    def local(self, principal: str, rid: str, computer: str) -> None:
        for group in self.computers[computer]["LocalGroups"]:
            if group["ObjectIdentifier"].endswith(f"-{rid}"):
                group["Results"].append({"ObjectIdentifier": principal, "ObjectType": self._type(principal)})

    def admin(self, principal: str, computer: str) -> None:
        self.local(principal, "544", computer)

    def rdp(self, principal: str, computer: str) -> None:
        self.local(principal, "555", computer)

    def session(self, computer: str, user: str) -> None:
        self.computers[computer]["Sessions"]["Results"].append({"UserSID": user, "ComputerSID": computer})

    # -- output ----------------------------------------------------------------
    def write(self, path: Path) -> None:
        domain = {
            "ObjectIdentifier": SID,
            "Properties": {
                "domain": DOMAIN,
                "name": DOMAIN,
                "domainsid": SID,
                "functionallevel": "2016",
                "collected": True,
                "description": None,
            },
            "Aces": self.domain_aces,
            "Links": [],
            "ChildObjects": [],
            "Trusts": [],
            "GPOChanges": {
                "LocalAdmins": [],
                "RemoteDesktopUsers": [],
                "DcomUsers": [],
                "PSRemoteUsers": [],
                "AffectedComputers": [],
            },
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
        files = {
            "users": list(self.users.values()),
            "groups": list(self.groups.values()),
            "computers": list(self.computers.values()),
            "domains": [domain],
            "ous": self.ous,
            "certtemplates": self.templates,
            "enterprisecas": self.cas,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = "20270101000000"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for kind, data in files.items():
                doc = {"data": data, "meta": {"methods": METHODS, "type": kind, "count": len(data), "version": 6}}
                # A fixed timestamp keeps the zip byte-for-byte reproducible.
                info = zipfile.ZipInfo(f"{stamp}_{kind}.json", date_time=(2027, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, json.dumps(doc, indent=1))


def build() -> Estate:
    e = Estate()
    rng = e.rng

    # -- Tier Zero -------------------------------------------------------------
    da = e.group("DOMAIN ADMINS", rid=512)
    e.group("ENTERPRISE ADMINS", rid=519)
    e.group("SCHEMA ADMINS", rid=518)
    dc_group = e.group("DOMAIN CONTROLLERS", rid=516)
    domain_users = e.group("DOMAIN USERS", rid=513, description="All domain users")
    e.group("DOMAIN COMPUTERS", rid=515)
    e.user("Administrator", rid=500)
    e.user("krbtgt", rid=502, enabled=False)
    for host in ("DC01", "DC02"):
        dc = e.computer(host, dc=True, description="Domain controller")
        e.member(dc, dc_group)
    admins = {}
    for sam, who in (
        ("adm.rbianchi", "Infrastructure lead"),
        ("adm.okeller", "Identity team"),
        ("adm.tnguyen", "Identity team"),
        ("adm.lmorales", "Server operations"),
        ("adm.pwalsh", "Messaging (legacy)"),
    ):
        admins[sam] = e.user(sam, description=f"Domain admin account, {who}")
        e.member(admins[sam], da)
    svc_deploy = e.user("svc_deploy", description="Release pipeline deployment account (in Domain Admins since 2019)")
    e.member(svc_deploy, da)
    for sid in (da, dc_group):
        e.domain_aces += [
            {"PrincipalSID": sid, "PrincipalType": "Group", "RightName": r, "IsInherited": False}
            for r in ("GetChanges", "GetChangesAll")
        ]

    # -- Departments and resource groups ------------------------------------------
    departments = {
        "SALES": 820,
        "OPERATIONS": 1150,
        "CUSTOMER SERVICE": 700,
        "FINANCE": 230,
        "HR": 110,
        "LEGAL": 55,
        "MARKETING": 260,
        "ENGINEERING": 520,
        "CONTRACTORS": 560,
        "PROCUREMENT": 90,
        "LOGISTICS": 240,
        "EXECUTIVES": 24,
    }
    it_teams = {
        "SERVICE DESK": 85,
        "IT OPERATIONS": 34,
        "SERVER ADMINS": 18,
        "APP SUPPORT": 40,
        "DBA TEAM": 9,
        "CITRIX ADMINS": 7,
        "NETWORK TEAM": 14,
        "SECURITY TEAM": 11,
    }
    dept = {name: e.group(name, description=f"{name.title()} department") for name in departments}
    it = {name: e.group(name, description=f"IT - {name.title()}") for name in it_teams}
    e.member(dept["CONTRACTORS"], dept["ENGINEERING"])  # "all of engineering, incl. contractors"
    regions = ["EMEA", "NA", "APAC", "LATAM"]
    regional = {}
    for name in ("SALES", "OPERATIONS", "CUSTOMER SERVICE", "LOGISTICS"):
        for region in regions:
            regional[(name, region)] = g = e.group(f"{name} {region}")
            e.member(g, dept[name])
    accounts_payable = e.group("FINANCE AP", description="Accounts payable")
    e.member(accounts_payable, dept["FINANCE"])
    resource_names = [
        "VPN USERS",
        "SHAREPOINT VISITORS",
        "SHAREPOINT MEMBERS",
        "TEAMS PILOT",
        "PRINTER FLOOR 1",
        "PRINTER FLOOR 2",
        "PRINTER FLOOR 3",
        "WIFI CORP",
        "MFA ENROLLED",
        "LICENSE E3",
        "LICENSE E5",
        "CRM USERS",
        "ERP USERS",
        "ERP POWER USERS",
        "PAYROLL VIEWERS",
        "BI REPORT READERS",
        "GIT USERS",
        "JIRA USERS",
        "CONFLUENCE USERS",
        "TRAVEL BOOKING",
        "INTRANET EDITORS",
        "FILE SHARE PROJECTS",
        "FILE SHARE HR",
        "FILE SHARE FINANCE",
        "VDI USERS",
        "MOBILE DEVICE USERS",
        "LEGACY APP USERS",
    ]
    resources = {name: e.group(name) for name in resource_names}

    # -- Users -------------------------------------------------------------------
    first = [
        "alex",
        "sam",
        "jo",
        "chris",
        "maria",
        "li",
        "ana",
        "omar",
        "eva",
        "noah",
        "mia",
        "ravi",
        "zoe",
        "ivan",
        "lea",
        "tom",
        "nina",
        "kai",
        "ida",
        "ben",
        "ines",
        "yuki",
        "paul",
        "sara",
        "leo",
        "aya",
        "max",
        "ela",
    ]
    last = [
        "smith",
        "garcia",
        "muller",
        "rossi",
        "kowalski",
        "nguyen",
        "silva",
        "jensen",
        "novak",
        "dubois",
        "tanaka",
        "okafor",
        "martin",
        "lopez",
        "berg",
        "costa",
        "fischer",
        "ward",
        "khan",
        "moreau",
    ]
    count = 0

    def new_user() -> str:
        nonlocal count
        count += 1
        sam = f"{rng.choice(first)}.{rng.choice(last)}{count:04d}"
        sid = e.user(sam, enabled=rng.random() > 0.065)
        e.member(sid, domain_users)
        return sid

    members: dict[str, list[str]] = {}
    for name, size in {**departments, **it_teams}.items():
        group = dept.get(name) or it[name]
        members[name] = []
        for _ in range(size):
            u = new_user()
            members[name].append(u)
            if name in ("SALES", "OPERATIONS", "CUSTOMER SERVICE", "LOGISTICS"):
                e.member(u, regional[(name, rng.choice(regions))])
            else:
                e.member(u, group)
    for u in rng.sample(members["FINANCE"], 48):
        e.member(u, accounts_payable)
    everyone = [u for us in members.values() for u in us]
    for group in resources.values():
        for u in rng.sample(everyone, rng.randint(40, 1400)):
            e.member(u, group)

    # -- Computers -----------------------------------------------------------------
    servers = {}
    for host, desc in [
        ("TS-LEGACY01", "Terminal server for the legacy order client (owner: Operations)"),
        ("MGMT01", "Tier 1 management jump server (owner: IT Operations)"),
        ("BUILD01", "Build and release server (owner: Engineering)"),
        ("SQL-ERP01", "ERP database server (owner: DBA team)"),
        ("CTX-01", "Citrix delivery controller"),
        ("BACKUP01", "Backup server (owner: Server admins)"),
        ("CA01", "Enterprise certification authority"),
    ]:
        servers[host] = e.computer(host, description=desc)
    for i in range(1, 54):
        servers[f"SRV{i:03d}"] = e.computer(f"SRV{i:03d}", description="Member server")
    workstations = [e.computer(f"WS{i:04d}") for i in range(1, 401)]

    # Ordinary hygiene: server admins administer servers, the service desk administers workstations.
    for host, sid in servers.items():
        if host != "CA01":
            e.admin(it["SERVER ADMINS"], sid)
    for ws in workstations:
        e.admin(it["SERVICE DESK"], ws)
    # Non-privileged sessions everywhere (noise that leads nowhere).
    for ws in workstations:
        e.session(ws, rng.choice(everyone))
    for sid in rng.sample(list(servers.values()), 25):
        e.session(sid, rng.choice(members["APP SUPPORT"] + members["IT OPERATIONS"]))

    # -- The attack surface ---------------------------------------------------------
    # 1. Everyone: RDP to the legacy terminal server, where a service desk lead's session sits; the
    #    lead administers MGMT01, where a domain admin logs on. Long and unlikely, but it is everyone's.
    lead = members["SERVICE DESK"][0]
    e.rdp(domain_users, servers["TS-LEGACY01"])
    e.session(servers["TS-LEGACY01"], lead)
    # 2. The management server: five IT teams are local admins on it, and a domain admin logs on there.
    for team in ("IT OPERATIONS", "APP SUPPORT", "DBA TEAM", "CITRIX ADMINS", "NETWORK TEAM"):
        e.admin(it[team], servers["MGMT01"])
    e.session(servers["MGMT01"], admins["adm.lmorales"])
    # 3. Engineering (incl. contractors) can write to the build admins group; build admins administer
    #    BUILD01, where the deployment account (a domain admin) is logged on.
    build_admins = e.group("BUILD ADMINS", description="Local admins on build servers")
    e.ace(dept["ENGINEERING"], "GenericWrite", build_admins)
    e.admin(build_admins, servers["BUILD01"])
    e.session(servers["BUILD01"], svc_deploy)
    # 4. Accounts payable: an ESC1 template for "invoice signing" that lets the enrollee supply the subject.
    ca_sid = servers["CA01"]
    template_id = "6E1B4A55-27C0-4D2E-9A8B-0C7D1E2F3A4B"
    e.templates.append(
        {
            "ObjectIdentifier": template_id,
            "Properties": {
                "domain": DOMAIN,
                "name": f"INVOICESIGNING@{DOMAIN}",
                "domainsid": SID,
                "displayname": "Invoice Signing",
                "enrolleesuppliessubject": True,
                "requiresmanagerapproval": False,
                "authorizedsignatures": 0,
                "ekus": ["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3"],
                "effectiveekus": ["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3"],
                "authenticationenabled": True,
                "schemaversion": 2,
            },
            "Aces": [
                {
                    "PrincipalSID": accounts_payable,
                    "PrincipalType": "Group",
                    "RightName": "Enroll",
                    "IsInherited": False,
                }
            ],
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
    )
    e.cas.append(
        {
            "ObjectIdentifier": "9F3C1D27-5B4E-4A61-8C2D-7E6F5A4B3C2D",
            "Properties": {
                "domain": DOMAIN,
                "name": f"MERIDIAN-CA@{DOMAIN}",
                "domainsid": SID,
                "caname": "MERIDIAN-CA",
                "dnshostname": f"ca01.{DOMAIN.lower()}",
            },
            "HostingComputer": ca_sid,
            "CARegistryData": {
                "CASecurity": {
                    "Data": [
                        {
                            "PrincipalSID": f"{DOMAIN}-S-1-5-11",
                            "PrincipalType": "Group",
                            "RightName": "Enroll",
                            "IsInherited": False,
                        }
                    ],
                    "Collected": True,
                    "FailureReason": None,
                }
            },
            "EnabledCertTemplates": [{"ObjectIdentifier": template_id, "ObjectType": "CertTemplate"}],
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
        }
    )
    # 5. The service desk: shortest path is RDP to the jump server plus a session, but it can also reset
    #    the password of a backup service account whose group has GenericAll on a domain admin.
    e.rdp(it["SERVICE DESK"], servers["MGMT01"])
    svc_backup = e.user("svc_backup", description="Backup agent service account")
    backup_ops = e.group("BACKUP OPERATORS T1", description="Backup operators (tier 1)")
    e.member(svc_backup, backup_ops)
    e.ace(it["SERVICE DESK"], "ForceChangePassword", svc_backup)
    e.ace(backup_ops, "GenericAll", admins["adm.pwalsh"])
    # 6. A few admins still log on to ordinary workstations, which the service desk administers.
    e.session(workstations[123], admins["adm.okeller"])
    e.session(workstations[287], admins["adm.okeller"])
    # 7. The DBA team administers the ERP database server, where a domain admin ran a maintenance job.
    e.admin(it["DBA TEAM"], servers["SQL-ERP01"])
    e.session(servers["SQL-ERP01"], admins["adm.rbianchi"])
    # Server admins log on to every server, including MGMT01: their own team is in SERVER ADMINS.
    e.member(it["IT OPERATIONS"], it["SERVER ADMINS"])
    return e


def main() -> None:
    estate = build()
    estate.write(OUT)
    enabled = sum(1 for u in estate.users.values() if u["Properties"]["enabled"])
    print(
        f"Wrote {OUT}: {len(estate.users)} users ({enabled} enabled), {len(estate.groups)} groups, "
        f"{len(estate.computers)} computers"
    )


if __name__ == "__main__":
    main()
