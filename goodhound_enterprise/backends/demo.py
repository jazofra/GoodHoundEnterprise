"""A small synthetic tenant (AD, and on request Entra ID, Okta, GitHub...) that answers the queries in ``cypher.py``.

It is *not* a Cypher engine: it recognises the handful of query shapes this
tool generates and answers them in BloodHound's unified-graph format.  It lets
you try the tool without a tenant, and the test-suite uses it (also behind a
fake Hunter MCP server) to exercise the whole pipeline end to end.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ..platforms import SHAREHOUND, canonical_name
from .base import QueryError

DOMAIN = "CONTOSO.LOCAL"
DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"
TZ = "Tag_Tier_Zero"


@dataclass
class DemoNode:
    id: int
    objectid: str
    name: str
    kind: str
    tier_zero: bool = False
    enabled: bool = True
    description: str = ""
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class DemoGraph:
    nodes: dict[int, DemoNode] = field(default_factory=dict)
    by_oid: dict[str, DemoNode] = field(default_factory=dict)
    out: dict[int, list[tuple[str, int]]] = field(default_factory=dict)
    inbound: dict[int, list[tuple[str, int]]] = field(default_factory=dict)
    edge_properties: dict[tuple[int, str, int], dict[str, Any]] = field(default_factory=dict)
    tenant: str = ""  # the data's domains, when loaded from a collection

    def add(
        self,
        rid: str,
        name: str,
        kind: str,
        *,
        tier_zero: bool = False,
        enabled: bool = True,
        description: str = "",
        properties: dict[str, Any] | None = None,
    ) -> DemoNode:
        # OpenGraph (CyberArk_Account, File, ...) and Azure (AZUser, ...) nodes keep their own ids and names.
        opengraph = "_" in kind or (kind.startswith("AZ") and kind[2:3].isupper()) or kind in SHAREHOUND.markers
        oid = rid if rid.startswith("S-1-5-21") or kind == "Domain" or opengraph else f"{DOMAIN_SID}-{rid}"
        # BloodHound names users/groups NAME@DOMAIN; computers and domains are FQDNs already.
        display = name if kind in ("Domain", "Computer") or opengraph else f"{name}@{DOMAIN}"
        node = DemoNode(
            len(self.nodes) + 1, oid, display, kind, tier_zero, enabled, description, dict(properties or {})
        )
        self.nodes[node.id] = node
        self.by_oid[oid] = node
        return node

    def link(self, src: DemoNode, kind: str, dst: DemoNode, properties: dict[str, Any] | None = None) -> None:
        if properties:
            self.edge_properties[(src.id, kind, dst.id)] = properties
        self.out.setdefault(src.id, []).append((kind, dst.id))
        self.inbound.setdefault(dst.id, []).append((kind, src.id))


def build_demo_graph(users: int = 400, *, platforms: Collection[str] = ()) -> DemoGraph:
    """The demo tenant: Active Directory, plus the data of each platform named in ``platforms``."""
    extra = {canonical_name(p) for p in platforms}
    g = DemoGraph()
    domain = g.add(DOMAIN_SID, DOMAIN, "Domain", tier_zero=True)
    da = g.add("512", "DOMAIN ADMINS", "Group", tier_zero=True)
    g.add("519", "ENTERPRISE ADMINS", "Group", tier_zero=True)
    dcs = g.add("516", "DOMAIN CONTROLLERS", "Group", tier_zero=True)
    dc01 = g.add("1000", "DC01.CONTOSO.LOCAL", "Computer", tier_zero=True)
    g.add("500", "ADMINISTRATOR", "User", tier_zero=True)
    adm_jsmith = g.add("1105", "ADM.JSMITH", "User", tier_zero=True)
    adm_klee = g.add("1106", "ADM.KLEE", "User", tier_zero=True)
    for admin in (adm_jsmith, adm_klee):
        g.link(admin, "MemberOf", da)
    g.link(dc01, "MemberOf", dcs)
    g.link(da, "GenericAll", domain)

    domain_users = g.add("513", "DOMAIN USERS", "Group")
    groups = {
        name: g.add(rid, name, "Group")
        for rid, name in [
            ("1201", "HELPDESK"),
            ("1202", "IT SUPPORT"),
            ("1203", "SERVER ADMINS"),
            ("1204", "SQL ADMINS"),
            ("1205", "DEVELOPERS"),
            ("1206", "CONTRACTORS"),
            ("1207", "FINANCE"),
            ("1208", "MARKETING"),
            ("1209", "WORKSTATION ADMINS"),
        ]
    }
    computers = {
        name: g.add(rid, name, "Computer")
        for rid, name in [
            ("1301", "WS-ADMIN01.CONTOSO.LOCAL"),
            ("1302", "SQL01.CONTOSO.LOCAL"),
            ("1303", "APP01.CONTOSO.LOCAL"),
            ("1304", "FS01.CONTOSO.LOCAL"),
        ]
    }
    svc_sql = g.add("1401", "SVC_SQL", "User")
    descriptions = {
        "APP01.CONTOSO.LOCAL": (
            "Line-of-business app server (owner: Apps team). Domain Users granted RDP for the legacy client."
        ),
        "SQL01.CONTOSO.LOCAL": "SQL Server 2019 - finance DB (owner: DBA team)",
        "WS-ADMIN01.CONTOSO.LOCAL": "Shared IT admin workstation (owner: IT Operations)",
        "SQL ADMINS": "DBA team - local admins on SQL servers",
        "DEVELOPERS": "All developers incl. contractors",
        "ADM.JSMITH": "Domain admin account of J. Smith (IT Operations)",
        "ADM.KLEE": "Domain admin account of K. Lee (Apps team)",
    }
    for node in g.nodes.values():
        node.description = descriptions.get(node.name.split("@")[0], "")

    # Regular users, spread across departments; a few are disabled.
    plan = [
        ("HELPDESK", 30),
        ("IT SUPPORT", 12),
        ("DEVELOPERS", 45),
        ("CONTRACTORS", 25),
        ("FINANCE", 40),
        ("MARKETING", 35),
    ]
    rid = 2000
    for i in range(users):
        rid += 1
        user = g.add(str(rid), f"USER{i + 1:04d}", "User", enabled=(i % 27 != 5))
        g.link(user, "MemberOf", domain_users)
        offset = 0
        for group_name, size in plan:
            if offset <= i < offset + size:
                g.link(user, "MemberOf", groups[group_name])
            offset += size
    for admin in (adm_jsmith, adm_klee, svc_sql):
        g.link(admin, "MemberOf", domain_users)

    # The attack surface.
    g.link(domain_users, "CanRDP", computers["APP01.CONTOSO.LOCAL"])
    g.link(computers["APP01.CONTOSO.LOCAL"], "HasSession", adm_klee)
    g.link(groups["HELPDESK"], "MemberOf", groups["IT SUPPORT"])
    g.link(groups["IT SUPPORT"], "MemberOf", groups["WORKSTATION ADMINS"])
    g.link(groups["IT SUPPORT"], "MemberOf", groups["SERVER ADMINS"])
    g.link(groups["WORKSTATION ADMINS"], "AdminTo", computers["WS-ADMIN01.CONTOSO.LOCAL"])
    g.link(computers["WS-ADMIN01.CONTOSO.LOCAL"], "HasSession", adm_jsmith)
    g.link(groups["SERVER ADMINS"], "AdminTo", computers["SQL01.CONTOSO.LOCAL"])
    g.link(groups["SERVER ADMINS"], "AdminTo", computers["FS01.CONTOSO.LOCAL"])
    g.link(groups["CONTRACTORS"], "MemberOf", groups["DEVELOPERS"])
    g.link(groups["DEVELOPERS"], "GenericWrite", groups["SQL ADMINS"])
    g.link(svc_sql, "MemberOf", groups["SQL ADMINS"])
    g.link(groups["SQL ADMINS"], "AdminTo", computers["SQL01.CONTOSO.LOCAL"])
    g.link(computers["SQL01.CONTOSO.LOCAL"], "HasSession", adm_jsmith)
    g.link(groups["FINANCE"], "ADCSESC1", domain)
    first_user = g.by_oid[f"{DOMAIN_SID}-2007"]
    g.link(first_user, "ForceChangePassword", svc_sql)

    if "CyberArk" in extra:
        _add_cyberark(g, groups["MARKETING"], adm_jsmith, adm_klee)
    if "Azure" in extra:
        _add_entra_id(g, groups["HELPDESK"], domain_users, adm_klee)
    staff = [g.by_oid[f"{DOMAIN_SID}-{2001 + i}"] for i in range(users)]
    if "Okta" in extra:
        _add_okta(g, staff, groups["SERVER ADMINS"])
    if "GitHub" in extra:
        _add_github(g, staff)
    if "MSSQL" in extra:
        _add_sql_server(g, computers["SQL01.CONTOSO.LOCAL"])
    if "ShareHound" in extra:
        _add_shares(g, computers["FS01.CONTOSO.LOCAL"], groups["MARKETING"])
    return g


def _add_cyberark(g: DemoGraph, marketing: DemoNode, adm_jsmith: DemoNode, adm_klee: DemoNode) -> None:
    """A vault: two AD groups are synced into it and can retrieve domain admin passwords, one of them
    only with a second person's approval."""
    pam_operators = g.add("1210", "PAM OPERATORS", "Group")
    g.add(
        "CAPLATFORM-WINDOMAINDUAL-DEMO",
        "WINDOWS DOMAIN DUAL CONTROL",
        "CyberArk_Platform",
        properties={"platformId": "WinDomainDual", "requireDualControlPasswordAccessApproval": True},
    )
    g.add(
        "CAPLATFORM-WINDOMAIN-DEMO",
        "WINDOWS DOMAIN ACCOUNT",
        "CyberArk_Platform",
        properties={"platformId": "WinDomain", "requireDualControlPasswordAccessApproval": False},
    )
    ca_marketing = g.add("CAGROUP-PAM_MARKETING-DEMO", "PAM_MARKETING", "CyberArk_Group")
    ca_operators = g.add("CAGROUP-PAM_OPERATORS-DEMO", "PAM_OPERATORS", "CyberArk_Group")
    safe = g.add("CASAFE-T0_ADMINS-DEMO", "T0_ADMINS", "CyberArk_Safe")
    dual_account = g.add(
        "CAACCOUNT-1_1-DEMO", "ADM.KLEE", "CyberArk_Account", properties={"platformId": "WinDomainDual"}
    )
    plain_account = g.add(
        "CAACCOUNT-1_2-DEMO", "ADM.JSMITH", "CyberArk_Account", properties={"platformId": "WinDomain"}
    )
    g.link(marketing, "CyberArk_SyncsToGroup", ca_marketing)
    g.link(ca_marketing, "CyberArk_HasAccessTo", dual_account)
    g.link(dual_account, "CyberArk_SyncsToADUser", adm_klee)
    g.link(pam_operators, "CyberArk_SyncsToGroup", ca_operators)
    g.link(ca_operators, "CyberArk_HasAccessTo", safe)
    g.link(safe, "CyberArk_Contains", plain_account)
    g.link(plain_account, "CyberArk_SyncsToADUser", adm_jsmith)


def _add_entra_id(g: DemoGraph, helpdesk: DemoNode, domain_users: DemoNode, adm_klee: DemoNode) -> None:
    """Hybrid identity: the helpdesk resets an Azure engineer's AD password, which syncs to Entra ID.
    From there, the engineer's team is eligible for a Tier Zero role and can reset the cloud password
    of an AD admin, which password writeback carries back to AD."""
    engineer = g.add("1403", "A.CLOUD", "User", description="Azure platform engineer (synced to Entra ID)")
    g.link(engineer, "MemberOf", domain_users)
    g.link(helpdesk, "ForceChangePassword", engineer)
    tenant = g.add("AZTENANT-CONTOSO-DEMO", "CONTOSO (ENTRA ID)", "AZTenant", tier_zero=True)
    pra = g.add("AZROLE-PRA-DEMO", "PRIVILEGED ROLE ADMINISTRATOR@CONTOSO", "AZRole", tier_zero=True)
    g.link(pra, "AZPrivilegedRoleAdmin", tenant)
    cloud_engineer = g.add("AZUSER-A.CLOUD-DEMO", "A.CLOUD@CONTOSO.COM", "AZUser")
    cloud_admin = g.add("AZUSER-ADM.KLEE-DEMO", "ADM.KLEE@CONTOSO.COM", "AZUser")
    team = g.add("AZGROUP-PLATFORM-DEMO", "AZURE PLATFORM TEAM@CONTOSO", "AZGroup")
    g.link(engineer, "SyncedToEntraUser", cloud_engineer)
    g.link(adm_klee, "SyncedToEntraUser", cloud_admin)
    g.link(cloud_engineer, "AZMemberOf", team)
    g.link(team, "AZRoleEligible", pra)
    g.link(team, "AZResetPassword", cloud_admin)
    g.link(cloud_admin, "SyncedToADUser", adm_klee)
    _add_applications(g, tenant, pra, team)


def _add_applications(g: DemoGraph, tenant: DemoNode, role: DemoNode, team: DemoNode) -> None:
    """Applications in Entra ID, for the attacker's view: two from vendors that lead to Tier Zero through
    the tenant's own automation account, one from a vendor that is Tier Zero itself, and one that leads
    nowhere. No person's path crosses them."""

    def application(name: str, home: str, *, tier_zero: bool = False) -> DemoNode:
        return g.add(
            f"AZSP-{name.replace(' ', '-')}-DEMO",
            f"{name}@CONTOSO",
            "AZServicePrincipal",
            tier_zero=tier_zero,
            properties={
                "tenantid": "AAAAAAAA-0000-4000-8000-000000000001",
                "appownerorganizationid": f"{home}-0000-4000-8000-000000000001",
                "serviceprincipaltype": "Application",
            },
        )

    support = application("NORTHWIND REMOTE SUPPORT", "bbbbbbbb")
    backup = application("FABRIKAM CLOUD BACKUP", "cccccccc")
    survey = application("TAILWIND SURVEYS", "dddddddd")
    directory = application("ADATUM DIRECTORY SYNC", "eeeeeeee", tier_zero=True)
    automation = application("IDENTITY AUTOMATION", "aaaaaaaa")
    backups = g.add("AZRG-BACKUP-DEMO", "RG-BACKUP@CONTOSO", "AZResourceGroup")
    surveys = g.add("AZRG-SURVEYS-DEMO", "RG-SURVEYS@CONTOSO", "AZResourceGroup")
    vm = g.add("AZVM-JOBS01-DEMO", "JOBS01@CONTOSO", "AZVM")
    g.link(directory, "AZHasRole", role)
    g.link(support, "AZMGAddSecret", automation)
    g.link(support, "AZMGAddMember", team)
    g.link(support, "AZContributor", backups)
    g.link(backup, "AZContributor", backups)
    g.link(backups, "AZContains", vm)
    g.link(vm, "AZManagedIdentity", automation)
    g.link(automation, "AZMGGrantRole", tenant)
    g.link(survey, "AZContributor", surveys)


def _add_okta(g: DemoGraph, staff: list[DemoNode], server_admins: DemoNode) -> None:
    """A workforce directory: most staff have an Okta account fed from AD, and 30 agents of an outside
    support desk have nothing but an Okta account. The desk can reset the credentials of an engineer,
    who is in an Okta group that is pushed into the AD group of server administrators."""
    g.add("OKTAORG-CONTOSO-DEMO", "CONTOSO.OKTA.COM", "Okta_Organization", tier_zero=True)
    everyone = g.add("OKTAGROUP-EVERYONE-DEMO", "EVERYONE@CONTOSO.OKTA.COM", "Okta_Group")
    desk = g.add("OKTAGROUP-DESK-DEMO", "EXTERNAL SUPPORT DESK@CONTOSO.OKTA.COM", "Okta_Group")
    operations = g.add("OKTAGROUP-OPERATIONS-DEMO", "PLATFORM OPERATIONS@CONTOSO.OKTA.COM", "Okta_Group")
    for i, person in enumerate(staff[:300]):
        name = person.name.partition("@")[0]
        account = g.add(
            f"OKTAUSER-{name}-DEMO", f"{name}@CONTOSO.COM", "Okta_User", enabled=person.enabled, properties={"n": i}
        )
        g.link(person, "Okta_UserSync", account)
        g.link(person, "Okta_PasswordSync", account)
        g.link(account, "Okta_MemberOf", everyone)
    for i in range(30):
        agent = g.add(f"OKTAUSER-AGENT{i + 1:02d}-DEMO", f"AGENT{i + 1:02d}@SUPPORT.EXAMPLE", "Okta_User")
        g.link(agent, "Okta_MemberOf", everyone)
        g.link(agent, "Okta_MemberOf", desk)
    engineer = g.by_oid["OKTAUSER-USER0050-DEMO"]
    g.link(engineer, "Okta_MemberOf", operations)
    g.link(desk, "Okta_HelpDeskAdmin", engineer)
    g.link(operations, "Okta_MembershipSync", server_admins)
    # A right an account holds itself, not through a group.
    g.link(g.by_oid["OKTAUSER-USER0120-DEMO"], "Okta_AddMember", operations)


def _add_github(g: DemoGraph, staff: list[DemoNode]) -> None:
    """Source code: 45 developers signed in through Okta (when there is one), and five outside
    collaborators. A repository that everyone in the developer team can read leaked an owner's token."""
    g.add("GHORG-CONTOSO-DEMO", "CONTOSO", "GH_Organization", tier_zero=True)
    owner = g.add("GHUSER-OCTO-OWNER-DEMO", "OCTO-OWNER", "GH_User", tier_zero=True)
    team = g.add("GHTEAM-DEVELOPERS-DEMO", "CONTOSO/DEVELOPERS", "GH_Team")
    team_role = g.add("GHROLE-DEVELOPERS-MEMBER-DEMO", "CONTOSO/DEVELOPERS/MEMBER", "GH_TeamRole")
    security = g.add("GHROLE-API-SECURITY-DEMO", "CONTOSO/API/SECURITY", "GH_RepoRole")
    writer = g.add("GHROLE-API-WRITE-DEMO", "CONTOSO/API/WRITE", "GH_RepoRole")
    alert = g.add("GHALERT-API-7-DEMO", "CONTOSO/API ALERT 7", "GH_SecretScanningAlert")
    g.link(team_role, "GH_MemberOf", team)
    g.link(team, "GH_HasRole", security)
    g.link(writer, "GH_HasBaseRole", security)
    g.link(security, "GH_CanReadSecretScanningAlert", alert)
    g.link(alert, "GH_ValidToken", owner)
    for person in staff[42:87]:  # the AD group DEVELOPERS
        name = person.name.partition("@")[0]
        account = g.add(f"GHUSER-{name}-DEMO", f"{name}-CONTOSO", "GH_User")
        g.link(account, "GH_HasRole", team_role)
        okta = g.by_oid.get(f"OKTAUSER-{name}-DEMO")
        if okta is not None:
            g.link(okta, "Okta_OutboundSSO", account)
            g.link(okta, "GH_SyncedTo", account)
    for i in range(5):
        outside = g.add(f"GHUSER-OUTSIDE{i + 1}-DEMO", f"OUTSIDE-COLLABORATOR-{i + 1}", "GH_User")
        g.link(outside, "GH_HasRole", writer)


def _add_sql_server(g: DemoGraph, host: DemoNode) -> None:
    """SQL Server on SQL01: an application's SQL login is sysadmin, and xp_cmdshell reaches the host."""
    server = g.add("MSSQL-SQL01-DEMO", "SQL01.CONTOSO.LOCAL:1433", "MSSQL_Server")
    sysadmin = g.add("MSSQL-SQL01-SYSADMIN-DEMO", "SYSADMIN@SQL01.CONTOSO.LOCAL:1433", "MSSQL_ServerRole")
    login = g.add(
        "MSSQL-SQL01-LEGACY_APP-DEMO",
        "LEGACY_APP@SQL01.CONTOSO.LOCAL:1433",
        "MSSQL_Login",
        properties={"isActiveDirectoryPrincipal": False, "disabled": False},
    )
    g.link(login, "MSSQL_MemberOf", sysadmin)
    g.link(sysadmin, "MSSQL_ControlServer", server)
    g.link(server, "MSSQL_ExecuteOnHost", host)
    g.link(host, "MSSQL_HostFor", server)


def _add_shares(g: DemoGraph, host: DemoNode, marketing: DemoNode) -> None:
    """A file share where a password database, tagged Tier Zero, is readable by a department."""
    file_server = g.add("SHAREHOST-FS01-DEMO", "FS01.CONTOSO.LOCAL", "NetworkShareHost")
    share = g.add("SHARE-FS01-IT-DEMO", "\\\\FS01.CONTOSO.LOCAL\\IT", "NetworkShareSMB")
    vault = g.add("FILE-FS01-IT-ADMINS.KDBX-DEMO", "\\\\FS01.CONTOSO.LOCAL\\IT\\ADMINS.KDBX", "File", tier_zero=True)
    g.link(host, "HostsNetworkShare", file_server)
    g.link(file_server, "HasNetworkShare", share)
    g.link(share, "Contains", vault)
    g.link(marketing, "CanShareRead", share)
    g.link(marketing, "CanEffectiveRead", vault)


# --------------------------------------------------------------------------


def _node_json(n: DemoNode) -> dict[str, Any]:
    kinds = [n.kind, "Base"] + ([TZ] if n.tier_zero else [])
    return {
        "label": n.name,
        "kind": n.kind,
        "kinds": kinds,
        "objectId": n.objectid,
        "isTierZero": n.tier_zero,
        "properties": _properties(n),
    }


def _properties(n: DemoNode) -> dict[str, Any]:
    return {
        "name": n.name,
        "objectid": n.objectid,
        "enabled": n.enabled,
        "domainsid": DOMAIN_SID,
        "description": n.description,
        **n.properties,
    }


def _graph(
    nodes: Sequence[DemoNode], edges: Sequence[tuple[int, str, int]] = (), literals: Sequence[tuple[str, Any]] = ()
) -> dict[str, Any]:
    return {
        "data": {
            "nodes": {str(n.id): _node_json(n) for n in nodes},
            "edges": [{"source": str(s), "target": str(t), "kind": k, "label": k} for s, k, t in edges],
            "literals": [{"key": k, "value": v} for k, v in literals],
        }
    }


_LIMIT = re.compile(r"LIMIT (\d+)\s*$")
# Target: a label (Tier Zero) or one object by objectid (--target-objectid).
_TARGET = r"->\((?:t:(\w+)|t \{objectid: '([^']+)'\})\)\)"
_ALL_SHORTEST = re.compile(r"allShortestPaths\(\(s:(\w+) \{objectid: '([^']+)'\}\)-\[:([\w|]+)\*1\.\.(\d+)\]" + _TARGET)
_SHORTEST = re.compile(r"shortestPath\(\(s:(\w+) \{objectid: '([^']+)'\}\)-\[:([\w|]+)\*1\.\.(\d+)\]" + _TARGET)
# Stitching: shortest paths from one node to the non-Tier Zero groups around it.
_TO_GROUPS = re.compile(
    r"(allShortestPaths|shortestPath)\(\(s:(\w+) \{objectid: '([^']+)'\}\)-\[:([\w|]+)\*1\.\.(\d+)\]->\(w:(\w+)\)\)"
)

_NODE = re.compile(r"MATCH \(n \{objectid: '([^']+)'\}\) RETURN n")
_BY_NAME = re.compile(r"MATCH \(n\) WHERE (\(?n\.name IN .+) RETURN n LIMIT")
_VIEW_HOP = re.compile(r"-\[:(\w+)\]->\(n\d+ \{objectid: '([^']+)'\}\)")
_INBOUND = re.compile(r"MATCH p=\(a\)-\[:([\w|]+)\]->\(n \{objectid: '([^']+)'\}\)")
_OUTBOUND = re.compile(r"MATCH p=\(n \{objectid: '([^']+)'\}\)-\[:([\w|]+)\]->\(b\)")
_FIRST_HOPS = re.compile(r"MATCH p=\(s:(\w+) \{objectid: '([^']+)'\}\)-\[:([\w|]+)\]->\(m\)")
_STARTS = re.compile(r"MATCH \(s:(\w+)\) WHERE (.+) RETURN s ORDER BY")
_DIRECT_RIGHTS = re.compile(r"MATCH p=\(s:(\w+)\)-\[:([\w|]+)\]->\(m\) WHERE (.+) RETURN p ORDER BY")
_COUNT_LINKS = re.compile(r"MATCH \(a:(\w+)\)-\[:([\w|]+)\]->\(b:(\w+)\) RETURN count\(DISTINCT b\) AS linked")
_ADMIN_ACCOUNTS = re.compile(
    r"MATCH \(h:(\w+)\)-\[:([\w|]+)\]->\(r:(\w+)\) WHERE (h:.+?) AND (NOT r:.+) RETURN DISTINCT r"
)
_PEOPLE = re.compile(
    r"MATCH \(r:(\w+)\)(?:-\[:([\w|]+)\*(\d+)\.\.(\d+)\]->\(g(?::(\w+))?\))? WHERE (.+) "
    r"RETURN count\(DISTINCT r\) AS people"
)
_HAS_NODES = re.compile(r"MATCH \(n:(\w+)\)(?: WHERE \((n:\w+(?: OR n:\w+)*)\))? RETURN n LIMIT 1$")
_ID_LIST = r"\[(?:'(?:\\.|[^'\\])*'(?:, )?)*\]"
_IN_DOMAIN = re.compile(r"u\.domainsid = '([^']+)'")
_ID = re.compile(r"'((?:\\.|[^'\\])*)'")

#: The conditions ``cypher.py`` writes on one node. ``v`` is its variable.
_CONDITION = re.compile(
    r"\((?P<v0>\w)\)<-\[:(?P<in_kinds>[\w|]+)\]-\(:(?P<in_label>\w+)(?P<in_enabled> \{enabled: true\})?\)"
    r"|\((?P<v1>\w)\)-\[:(?P<out_kinds>[\w|]+)\]->\(:(?P<out_label>\w+)\)"
    r"|(?P<v2>\w)\.objectid IN (?P<ids>" + _ID_LIST + r")"
    r"|(?P<v3>\w)\.objectid > '(?P<after>[^']+)'"
    r"|(?P<v4>\w)\.(?P<null>\w+) IS NULL"
    r"|(?P<v5>\w)\.(?P<prop>\w+) = (?:(?P<bool>true|false)|'(?P<text>[^']*)')"
    r"|(?P<v6>\w):(?P<label>\w+)"
    r"|(?P<word>AND|OR|NOT|\(|\))|\s+"
)

Test = Callable[[DemoNode], bool]


def _compile(g: DemoGraph, where: str) -> Test:
    """A WHERE clause of ``cypher.py`` about one variable, as a test on a node."""
    tokens: list[str | Test] = []
    at = 0
    while at < len(where):
        m = _CONDITION.match(where, at)
        if m is None:
            raise QueryError(f"The demo backend does not understand this condition: {where[at : at + 80]}")
        at = m.end()
        if m["word"]:
            tokens.append(m["word"])
        elif m.group().strip():
            tokens.append(_condition(g, m))

    def parse_or(i: int) -> tuple[Test, int]:
        left, i = parse_and(i)
        while i < len(tokens) and tokens[i] == "OR":
            right, i = parse_and(i + 1)
            left = (lambda a, b: lambda n: a(n) or b(n))(left, right)
        return left, i

    def parse_and(i: int) -> tuple[Test, int]:
        left, i = parse_one(i)
        while i < len(tokens) and tokens[i] == "AND":
            right, i = parse_one(i + 1)
            left = (lambda a, b: lambda n: a(n) and b(n))(left, right)
        return left, i

    def parse_one(i: int) -> tuple[Test, int]:
        token = tokens[i]
        if token == "NOT":
            inner, i = parse_one(i + 1)
            return (lambda n: not inner(n)), i
        if token == "(":
            inner, i = parse_or(i + 1)
            return inner, i + 1  # the closing parenthesis
        assert callable(token)
        return token, i + 1

    return parse_or(0)[0]


def _condition(g: DemoGraph, m: re.Match[str]) -> Test:
    if m["in_kinds"]:
        kinds, label, enabled = set(m["in_kinds"].split("|")), m["in_label"], bool(m["in_enabled"])
        return lambda n: any(
            k in kinds and g.nodes[s].kind == label and (g.nodes[s].enabled or not enabled)
            for k, s in g.inbound.get(n.id, ())
        )
    if m["out_kinds"]:
        kinds, label = set(m["out_kinds"].split("|")), m["out_label"]
        return lambda n: any(k in kinds and g.nodes[d].kind == label for k, d in g.out.get(n.id, ()))
    if m["ids"] is not None:
        ids = set(_ID.findall(m["ids"]))
        return lambda n: n.objectid in ids
    if m["after"]:
        after = m["after"]
        return lambda n: n.objectid > after
    if m["null"]:
        name = m["null"]
        return lambda n: _properties(n).get(name) is None
    if m["prop"]:
        name = m["prop"]
        value: object = m["text"] if m["bool"] is None else m["bool"] == "true"
        return lambda n: _properties(n).get(name) == value
    label = m["label"]
    return lambda n: n.tier_zero if label == TZ else n.kind == label


#: How long before a run the demo tenant's sessions were last seen. The sample reports in ``examples/`` use the
#: same age, so a run of the demo prints the numbers they show.
DEMO_SESSION_AGE = timedelta(hours=20, minutes=42, seconds=59)


class DemoExecutor:
    name = "demo"

    def __init__(self, graph: DemoGraph | None = None, *, sessions_seen: datetime | None = None) -> None:
        self.g = graph or build_demo_graph()
        self.log: list[str] = []
        # When every relationship was last seen. Sessions age (see Settings.session_half_life_days),
        # so a fixed date would make the demo's numbers drift as time passes: default to a day ago.
        seen = sessions_seen or datetime.now(UTC) - timedelta(days=1)
        self.last_seen = seen.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _target_test(self, target_oid: str | None):
        if target_oid is None:
            return lambda nid: self.g.nodes[nid].tier_zero
        target = self.g.by_oid.get(target_oid)
        return lambda nid: target is not None and nid == target.id

    def _users(self, query: str) -> set[int]:
        """Enabled users outside Tier Zero, in the domain the query asks for."""
        domain = _IN_DOMAIN.search(query)
        return {
            n.id
            for n in self.g.nodes.values()
            if n.kind == "User"
            and n.enabled
            and not n.tier_zero
            and (domain is None or _properties(n).get("domainsid") == domain.group(1))
        }

    def _members(self, group_ids: set[int], max_hops: int) -> set[int]:
        seen, users = set(group_ids), set()
        frontier = deque((gid, 0) for gid in group_ids)
        while frontier:
            gid, depth = frontier.popleft()
            if depth >= max_hops:
                continue
            for kind, src in self.g.inbound.get(gid, ()):
                if kind != "MemberOf" or src in seen:
                    continue
                seen.add(src)
                node = self.g.nodes[src]
                if node.kind == "User":
                    if node.enabled and not node.tier_zero:
                        users.add(src)
                elif node.kind == "Group":
                    frontier.append((src, depth + 1))
        return users

    def _select(self, label: str, where: str) -> list[DemoNode]:
        """The nodes of one kind that meet a WHERE clause, by objectid."""
        test = _compile(self.g, where)
        return sorted((n for n in self.g.nodes.values() if n.kind == label and test(n)), key=lambda n: n.objectid)

    def _linked(self, src: str, rels: str, dst: str) -> list[tuple[int, int]]:
        nodes, kinds = self.g.nodes, set(rels.split("|"))
        return [
            (s, d)
            for s, out in self.g.out.items()
            if nodes[s].kind == src
            for k, d in out
            if k in kinds and nodes[d].kind == dst
        ]

    def _people(self, root: str, via: str | None, low: str, high: str, label: str | None, where: str) -> int:
        """Accounts of one kind that meet ``where`` and get to a node of kind ``label`` / in the id list."""
        named = re.search(r" AND (?:\()?g\.objectid IN .*$", where)
        roots = {n.id for n in self._select(root, where[: named.start()] if named else where)}
        if via is None:
            return len(roots)
        g, kinds = self.g, set(via.split("|"))
        if named:
            ends = {g.by_oid[oid].id for oid in _ID.findall(named.group()) if oid in g.by_oid}
        else:
            ends = {n.id for n in g.nodes.values() if n.kind == label}
        seen, frontier = set(ends), set(ends)
        found = set(ends) if int(low) == 0 else set()
        for _ in range(int(high)):
            frontier = {s for d in frontier for k, s in g.inbound.get(d, ()) if k in kinds}
            found |= frontier
            frontier -= seen
            seen |= frontier
        return len(found & roots)

    async def run(self, query: str) -> Any:
        self.log.append(query)
        result = self._answer(query)
        for edge in result["data"]["edges"]:
            edge["lastSeen"] = self.last_seen
            held = self.g.edge_properties.get((int(edge["source"]), edge["kind"], int(edge["target"])))
            if held:
                edge["properties"] = held
        return result

    def _answer(self, query: str) -> dict[str, Any]:
        limit_match = _LIMIT.search(query)
        limit = int(limit_match.group(1)) if limit_match else 1000
        g = self.g

        if "RETURN count(u) AS total" in query:
            return _graph([], literals=[("total", len(self._users(query)))])

        if query.startswith("MATCH (d:Domain)"):
            return _graph([n for n in g.nodes.values() if n.kind == "Domain"][:limit])

        if m := _STARTS.match(query):
            return _graph(self._select(m.group(1), m.group(2))[:limit])

        if m := _HAS_NODES.match(query):
            label, others = m.groups()
            if label == TZ and not others:
                return _graph([n for n in g.nodes.values() if n.tier_zero][:1])
            wanted = {o.removeprefix("n:") for o in others.split(" OR ")} if others else {label}
            return _graph([n for n in g.nodes.values() if n.kind in wanted and (n.tier_zero or not others)][:1])

        if m := _DIRECT_RIGHTS.match(query):
            label, rels, where = m.groups()
            allowed = set(rels.split("|"))
            holders = self._select(label, where)
            held = [(n.id, k, dst) for n in holders for k, dst in g.out.get(n.id, ()) if k in allowed][:limit]
            return _graph([g.nodes[i] for i in dict.fromkeys(i for s, _, d in held for i in (s, d))], held)

        if m := _COUNT_LINKS.match(query):
            src, rels, dst_label = m.groups()
            linked = self._linked(src, rels, dst_label)
            return _graph([], literals=[("linked", len({d for _, d in linked}))])

        if m := _ADMIN_ACCOUNTS.match(query):
            src, rels, dst_label, owner, account = m.groups()
            is_owner, is_account = _compile(g, owner), _compile(g, account)
            own = {d for s, d in self._linked(src, rels, dst_label) if is_owner(g.nodes[s]) and is_account(g.nodes[d])}
            return _graph(sorted((g.nodes[i] for i in own), key=lambda n: n.objectid)[:limit])

        if m := _PEOPLE.match(query):
            return _graph([], literals=[("people", self._people(*m.groups()))])

        if m := re.match(r"MATCH \(n:(\w+)\)(?: WHERE n\.objectid > '([^']+)')? RETURN n ORDER BY", query):
            label, after_oid = m.groups()
            nodes = sorted(
                (n for n in g.nodes.values() if n.kind == label and (after_oid is None or n.objectid > after_oid)),
                key=lambda n: n.objectid,
            )
            return _graph(nodes[:limit])

        if m := _BY_NAME.match(query):
            names = set(_ID.findall(m.group(1)))
            return _graph([n for n in g.nodes.values() if n.name in names][:limit])

        if m := _NODE.match(query):
            node = g.by_oid.get(m.group(1))
            return _graph([node] if node else [])

        if query.startswith("MATCH p=(n0 {objectid: "):
            hops = _VIEW_HOP.findall(query)
            first_match = re.match(r"MATCH p=\(n0 \{objectid: '([^']+)'\}\)", query)
            first = g.by_oid.get(first_match.group(1)) if first_match else None
            if first is None:
                return _graph([])
            hop_nodes, hop_edges, at = [first], [], first
            for kind, oid in hops:
                nxt_node = g.by_oid.get(oid)
                if nxt_node is None or (kind, nxt_node.id) not in g.out.get(at.id, []):
                    return _graph([])
                hop_nodes.append(nxt_node)
                hop_edges.append((at.id, kind, nxt_node.id))
                at = nxt_node
            return _graph(hop_nodes, hop_edges)

        if m := _INBOUND.match(query):
            rels, oid = m.groups()
            node = g.by_oid.get(oid)
            if node is None:
                return _graph([])
            allowed = set(rels.split("|"))
            edges = [(src, k, node.id) for k, src in g.inbound.get(node.id, ()) if k in allowed][:limit]
            return _graph([node, *(g.nodes[s] for s, _, _ in edges)], edges)

        if m := _OUTBOUND.match(query):
            oid, rels = m.groups()
            node = g.by_oid.get(oid)
            if node is None:
                return _graph([])
            allowed = set(rels.split("|"))
            edges = [(node.id, k, dst) for k, dst in g.out.get(node.id, ()) if k in allowed][:limit]
            return _graph([node, *(g.nodes[d] for _, _, d in edges)], edges)

        if m := _FIRST_HOPS.match(query):
            _, oid, rels = m.groups()
            start = g.by_oid.get(oid)
            if start is None:
                return _graph([])
            allowed = set(rels.split("|"))
            edges = [(start.id, kind, dst) for kind, dst in g.out.get(start.id, ()) if kind in allowed][:limit]
            return _graph([start, *(g.nodes[d] for _, _, d in edges)], edges)

        if m := _TO_GROUPS.search(query):
            fn, label, oid, rels, max_hops, waypoint = m.groups()
            start = g.by_oid.get(oid)
            if start is None or start.kind != label:
                return _graph([])
            allowed, depth = set(rels.split("|")), {start.id: 0}
            way: dict[int, list[tuple[int, str]]] = {}
            frontier = [start.id]
            while frontier and depth[frontier[0]] < int(max_hops):
                nxt_frontier = []
                for cur in frontier:
                    for kind, nxt in g.out.get(cur, ()):
                        if kind not in allowed:
                            continue
                        if nxt not in depth:
                            depth[nxt] = depth[cur] + 1
                            nxt_frontier.append(nxt)
                        if depth[nxt] == depth[cur] + 1:
                            way.setdefault(nxt, []).append((cur, kind))
                frontier = nxt_frontier
            if fn == "shortestPath":  # one path per group
                way = {n: p[:1] for n, p in way.items()}
            group_nodes = {start.id: start}
            group_edges = set()
            groups = sorted(
                n for n in depth if n != start.id and g.nodes[n].kind == waypoint and not g.nodes[n].tier_zero
            )
            for gid in groups[:limit]:
                stack = [gid]
                while stack:
                    cur = stack.pop()
                    group_nodes[cur] = g.nodes[cur]
                    for prev, kind in way.get(cur, ()):
                        if (prev, kind, cur) not in group_edges:
                            group_edges.add((prev, kind, cur))
                            stack.append(prev)
            return _graph(list(group_nodes.values()), sorted(group_edges))

        if m := _ALL_SHORTEST.search(query):
            label, oid, rels, max_hops, _label, target_oid = m.groups()
            is_target = self._target_test(target_oid)
            start = g.by_oid.get(oid)
            if start is None or start.kind != label:
                return _graph([])
            allowed, depth = set(rels.split("|")), {start.id: 0}
            parents: dict[int, list[tuple[int, str]]] = {}
            frontier = [start.id]
            while frontier and depth[frontier[0]] < int(max_hops):
                nxt_frontier = []
                for cur in frontier:
                    if is_target(cur) and cur != start.id:
                        continue  # shortest paths stop at their target
                    for kind, nxt in g.out.get(cur, ()):
                        if kind not in allowed:
                            continue
                        if nxt not in depth:
                            depth[nxt] = depth[cur] + 1
                            nxt_frontier.append(nxt)
                        if depth[nxt] == depth[cur] + 1:
                            parents.setdefault(nxt, []).append((cur, kind))
                frontier = nxt_frontier
            found: dict[int, DemoNode] = {start.id: start}
            found_edges: set[tuple[int, str, int]] = set()
            budget = limit
            for target in sorted(n for n in depth if n != start.id and is_target(n)):
                stack = [target]
                while stack and budget > 0:
                    cur = stack.pop()
                    found[cur] = g.nodes[cur]
                    for prev, kind in parents.get(cur, ()):
                        if (prev, kind, cur) not in found_edges:
                            found_edges.add((prev, kind, cur))
                            stack.append(prev)
                budget -= 1
            return _graph(list(found.values()), sorted(found_edges))

        if m := _SHORTEST.search(query):
            label, oid, rels, max_hops, _label, target_oid = m.groups()
            is_target = self._target_test(target_oid)
            start = g.by_oid.get(oid)
            if start is None or start.kind != label:
                return _graph([])
            allowed = set(rels.split("|"))
            parent: dict[int, tuple[int, str]] = {}
            depth = {start.id: 0}
            queue = deque([start.id])
            while queue:
                cur = queue.popleft()
                if depth[cur] >= int(max_hops):
                    continue
                for kind, nxt in g.out.get(cur, ()):
                    if kind in allowed and nxt not in depth:
                        depth[nxt] = depth[cur] + 1
                        parent[nxt] = (cur, kind)
                        queue.append(nxt)
            targets = sorted((n for n in depth if n != start.id and is_target(n)), key=lambda n: depth[n])
            on_path: dict[int, DemoNode] = {start.id: start}
            path_edges: set[tuple[int, str, int]] = set()
            for t in targets[:limit]:
                cur = t
                while cur != start.id:
                    prev, kind = parent[cur]
                    path_edges.add((prev, kind, cur))
                    on_path[cur] = g.nodes[cur]
                    cur = prev
            return _graph(list(on_path.values()), sorted(path_edges))

        if "AS users" in query:
            ids = [i for lst in re.findall(r"IN \[(.*?)\]", query) for i in re.findall(r"'([^']+)'", lst)]
            group_ids = {g.by_oid[i].id for i in ids if i in g.by_oid}
            return _graph([], literals=[("users", len(self._members(group_ids, 10) & self._users(query)))])

        raise QueryError(f"The demo backend does not understand this query: {query}")

    async def aclose(self) -> None:
        pass
