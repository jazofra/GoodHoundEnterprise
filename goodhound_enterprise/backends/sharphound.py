"""Load a SharpHound collection (zip, folder or JSON files) into the demo backend's graph.

This lets the whole pipeline run on real collector output with no BloodHound
instance: a lab such as GOAD, or a simulated estate written in SharpHound's
format (``examples/make_simulated_tenant.py``).

BloodHound computes some relationships after ingest. This loader reproduces the
ones the risk model uses, in a simplified form:

- ``AdminTo``, ``CanRDP``, ``CanPSRemote``, ``ExecuteDCOM`` from each computer's local
  groups, and from the local group changes that GPOs push to computers.
- ``HasSession`` from sessions, privileged sessions and registry sessions.
- ``DCSync`` for a principal with both ``GetChanges`` and ``GetChangesAll`` on a domain.
- ``ADCSESC1`` for a principal that can enroll in a template that lets the enrollee
  supply the subject, allows client authentication and needs no approval or
  signature, published by an enterprise CA it can also enroll on.
- Every user is a member of Authenticated Users and Everyone (through Domain Users), and
  every computer through Domain Computers.

Tier Zero is the domains, the well-known Tier Zero groups and everything nested in
them, domain controllers, the built-in Administrator and krbtgt, and enterprise CA
hosts. It is close to BloodHound's default, not identical: a tenant's own Tier Zero
can differ.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import IO, Any

from .demo import DemoGraph, DemoNode

#: SharpHound file type -> node kind.
KINDS = {
    "users": "User",
    "groups": "Group",
    "computers": "Computer",
    "domains": "Domain",
    "ous": "OU",
    "containers": "Container",
    "gpos": "GPO",
}

#: ACE rights that are relationships an attacker can traverse, kept as they are.
ACE_EDGES = frozenset(
    {
        "GenericAll",
        "GenericWrite",
        "WriteDacl",
        "WriteOwner",
        "Owns",
        "AllExtendedRights",
        "AddKeyCredentialLink",
        "ForceChangePassword",
        "AddMember",
        "AddSelf",
        "ReadLAPSPassword",
        "ReadGMSAPassword",
        "SyncLAPSPassword",
        "WriteSPN",
        "AddAllowedToAct",
        "WriteAccountRestrictions",
        "WriteGPLink",
        "OwnsLimitedRights",
        "WriteOwnerLimitedRights",
    }
)

#: Local group RID -> relationship from its members to the computer.
LOCAL_GROUPS = {"544": "AdminTo", "555": "CanRDP", "562": "ExecuteDCOM", "580": "CanPSRemote"}
GPO_LOCAL_GROUPS = {
    "LocalAdmins": "AdminTo",
    "RemoteDesktopUsers": "CanRDP",
    "DcomUsers": "ExecuteDCOM",
    "PSRemoteUsers": "CanPSRemote",
}

#: Domain-relative RIDs of Tier Zero groups and accounts.
TIER_ZERO_RIDS = frozenset({"512", "516", "518", "519", "526", "527", "500", "502"})
#: Well-known SIDs (prefixed with the domain name by SharpHound) that are Tier Zero.
TIER_ZERO_WELL_KNOWN = frozenset(
    {"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-5-9"}
)
WELL_KNOWN_NAMES = {
    "S-1-1-0": "EVERYONE",
    "S-1-5-11": "AUTHENTICATED USERS",
    "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS",
    "S-1-5-32-544": "ADMINISTRATORS",
    "S-1-5-32-548": "ACCOUNT OPERATORS",
    "S-1-5-32-549": "SERVER OPERATORS",
    "S-1-5-32-550": "PRINT OPERATORS",
    "S-1-5-32-551": "BACKUP OPERATORS",
}
CLIENT_AUTH_EKUS = frozenset(
    {
        "1.3.6.1.5.5.7.3.2",  # client authentication
        "1.3.6.1.5.2.3.4",  # PKINIT client authentication
        "1.3.6.1.4.1.311.20.2.2",  # smart card logon
        "2.5.29.37.0",  # any purpose
    }
)


def _parse(fh: IO[str], name: str) -> dict[str, Any]:
    try:
        doc = json.load(fh)
    except ValueError as exc:  # not JSON, or not text
        raise ValueError(f"{name} is not a SharpHound JSON file: {exc}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{name} is not a SharpHound JSON file")
    return doc


def _documents(paths: Iterable[str | Path]) -> Iterator[dict[str, Any]]:
    """Every SharpHound JSON document in the given zips, folders and files."""
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"No SharpHound data at {path}")
        if path.is_dir():
            yield from _documents(sorted(p for p in path.iterdir() if p.suffix.lower() in (".json", ".zip")))
        elif path.suffix.lower() == ".zip":
            if not zipfile.is_zipfile(path):
                raise ValueError(f"{path} is not a zip file")
            with zipfile.ZipFile(path) as archive:
                for name in sorted(archive.namelist()):
                    if name.lower().endswith(".json"):
                        with archive.open(name) as raw_fh:
                            yield _parse(io.TextIOWrapper(raw_fh, encoding="utf-8-sig"), f"{path}: {name}")
        else:
            with path.open(encoding="utf-8-sig") as fh:
                yield _parse(fh, str(path))


def _merge(old: Any, new: Any) -> Any:
    """One object seen in two collections, such as repeated session loops: lists are joined, and the
    later value wins elsewhere, unless that collection did not gather it."""
    if isinstance(old, dict) and isinstance(new, dict):
        return {**old, **{k: _merge(old[k], v) if k in old else v for k, v in new.items()}}
    if isinstance(old, list) and isinstance(new, list):
        return old + [item for item in new if item not in old]
    return old if new is None else new


def _rid(sid: str) -> str:
    return sid.rsplit("-", 1)[-1]


def _well_known(sid: str) -> str | None:
    """'ESSOS.LOCAL-S-1-5-11' -> 'S-1-5-11'; None for an ordinary SID."""
    if sid.startswith("S-1-"):
        return None
    _, _, tail = sid.partition("-S-")
    return f"S-{tail}" if tail else None


class _Loader:
    def __init__(self) -> None:
        self.g = DemoGraph()
        self.objects: dict[str, tuple[str, dict[str, Any]]] = {}  # objectid -> (type, record)
        self.templates: dict[str, dict[str, Any]] = {}
        self.cas: list[dict[str, Any]] = []
        self.edges: set[tuple[str, str, str]] = set()
        self.domain_names: dict[str, str] = {}  # domain SID -> name

    # -- reading ----------------------------------------------------------
    def read(self, documents: Iterable[dict[str, Any]]) -> None:
        for doc in documents:
            kind = (doc.get("meta") or {}).get("type", "")
            for record in doc.get("data") or []:
                oid = record.get("ObjectIdentifier")
                if not oid:
                    continue
                if kind in KINDS:
                    if oid in self.objects:
                        record = _merge(self.objects[oid][1], record)
                    self.objects[oid] = (kind, record)
                    if kind == "domains":
                        self.domain_names[oid] = record.get("Properties", {}).get("name", oid)
                elif kind == "certtemplates":
                    self.templates[oid] = record
                elif kind == "enterprisecas":
                    self.cas.append(record)

    # -- nodes ------------------------------------------------------------
    def node(self, oid: str, *, name: str | None = None, kind: str | None = None) -> DemoNode:
        existing = self.g.by_oid.get(oid)
        if existing is not None:
            return existing
        props: dict[str, Any] = {}
        enabled = True
        if oid in self.objects:
            file_kind, record = self.objects[oid]
            props = dict(record.get("Properties") or {})
            kind = KINDS[file_kind]
            name = props.get("name") or oid
            enabled = bool(props.get("enabled", True))
        elif (wk := _well_known(oid)) is not None:
            domain = oid.split("-S-", 1)[0]
            name = f"{WELL_KNOWN_NAMES.get(wk, wk)}@{domain}"
            kind = kind or "Group"
            props["domainsid"] = next((sid for sid, known in self.domain_names.items() if known == domain), None)
        node = DemoNode(
            len(self.g.nodes) + 1,
            oid,
            str(name or oid),
            kind or "Base",
            enabled=enabled,
            description=str(props.get("description") or ""),
            properties={k: v for k, v in props.items() if k in ("domainsid", "domain", "samaccountname")},
        )
        self.g.nodes[node.id] = node
        self.g.by_oid[oid] = node
        return node

    def link(self, src: str, kind: str, dst: str) -> None:
        if src == dst or (src, kind, dst) in self.edges:
            return
        self.edges.add((src, kind, dst))

    # -- relationships -----------------------------------------------------
    def build(self) -> DemoGraph:
        for oid in self.objects:
            self.node(oid)
        for oid, (file_kind, record) in self.objects.items():
            for ace in record.get("Aces") or []:
                if ace.get("RightName") in ACE_EDGES and ace.get("PrincipalSID"):
                    self.link(ace["PrincipalSID"], ace["RightName"], oid)
            if file_kind == "groups":
                for member in record.get("Members") or []:
                    self.link(member["ObjectIdentifier"], "MemberOf", oid)
            if file_kind in ("users", "computers"):
                for target in record.get("AllowedToDelegate") or []:
                    self.link(oid, "AllowedToDelegate", target["ObjectIdentifier"])
                for target in record.get("HasSIDHistory") or []:
                    self.link(oid, "HasSIDHistory", target["ObjectIdentifier"])
                primary = record.get("PrimaryGroupSID")
                if primary:
                    self.link(oid, "MemberOf", primary)
            if file_kind == "computers":
                self._computer(oid, record)
            if file_kind in ("domains", "ous", "containers"):
                for child in record.get("ChildObjects") or []:
                    self.link(oid, "Contains", child["ObjectIdentifier"])
            if file_kind in ("domains", "ous"):
                for gpo_link in record.get("Links") or []:
                    self.link(gpo_link["GUID"], "GPLink", oid)
                self._gpo_changes(record.get("GPOChanges") or {})
            if file_kind == "domains":
                self._dcsync(oid, record)
                self._implicit_groups(oid, (record.get("Properties") or {}).get("name", oid))
        self._esc1()
        self._tier_zero()
        for src, kind, dst in sorted(self.edges):
            if src in self.g.by_oid or src in self.objects or _well_known(src):
                self.g.link(self.node(src), kind, self.node(dst))
        return self.g

    def _computer(self, oid: str, record: dict[str, Any]) -> None:
        for group in record.get("LocalGroups") or []:
            kind = LOCAL_GROUPS.get(_rid(group.get("ObjectIdentifier", "")))
            if kind:
                for member in group.get("Results") or []:
                    self.link(member["ObjectIdentifier"], kind, oid)
        for key, kind in GPO_LOCAL_GROUPS.items():  # older SharpHound versions
            block = record.get(key)
            if isinstance(block, dict):
                for member in block.get("Results") or []:
                    self.link(member["ObjectIdentifier"], kind, oid)
        for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
            for session in (record.get(key) or {}).get("Results") or []:
                self.link(oid, "HasSession", session["UserSID"])
        for principal in record.get("AllowedToAct") or []:
            self.link(principal["ObjectIdentifier"], "AllowedToAct", oid)

    def _gpo_changes(self, changes: dict[str, Any]) -> None:
        computers = [c["ObjectIdentifier"] for c in changes.get("AffectedComputers") or []]
        for key, kind in GPO_LOCAL_GROUPS.items():
            for principal in changes.get(key) or []:
                for computer in computers:
                    self.link(principal["ObjectIdentifier"], kind, computer)

    def _dcsync(self, oid: str, record: dict[str, Any]) -> None:
        rights: dict[str, set[str]] = {}
        for ace in record.get("Aces") or []:
            rights.setdefault(ace.get("PrincipalSID", ""), set()).add(ace.get("RightName", ""))
        for principal, held in rights.items():
            if {"GetChanges", "GetChangesAll"} <= held:
                self.link(principal, "DCSync", oid)

    def _implicit_groups(self, domain_sid: str, domain_name: str) -> None:
        everyone, authenticated = f"{domain_name}-S-1-1-0", f"{domain_name}-S-1-5-11"
        for rid in ("513", "515"):  # Domain Users, Domain Computers
            self.link(f"{domain_sid}-{rid}", "MemberOf", authenticated)
        self.link(authenticated, "MemberOf", everyone)

    @staticmethod
    def _groups_of(oid: str, parents: dict[str, list[str]]) -> set[str]:
        """oid and every group it is nested in."""
        seen, stack = {oid}, [oid]
        while stack:
            for group in parents.get(stack.pop(), ()):
                if group not in seen:
                    seen.add(group)
                    stack.append(group)
        return seen

    def _esc1(self) -> None:
        parents: dict[str, list[str]] = {}
        for src, kind, dst in self.edges:
            if kind == "MemberOf":
                parents.setdefault(src, []).append(dst)
        for ca in self.cas:
            ca_enroll = {
                ace["PrincipalSID"]
                for ace in ((ca.get("CARegistryData") or {}).get("CASecurity") or {}).get("Data") or []
                if ace.get("RightName") == "Enroll"
            }
            # Authenticated Users and Everyone hold every principal, whatever its groups.
            everyone = any(_well_known(sid) in ("S-1-5-11", "S-1-1-0") for sid in ca_enroll)
            domain = (ca.get("Properties") or {}).get("domainsid")
            if not domain or not ca_enroll:
                continue
            for ref in ca.get("EnabledCertTemplates") or []:
                template = self.templates.get(ref.get("ObjectIdentifier", ""))
                if template is None:
                    continue
                props = template.get("Properties") or {}
                ekus = set(props.get("effectiveekus") or props.get("ekus") or [])
                vulnerable = (
                    props.get("enrolleesuppliessubject")
                    and not props.get("requiresmanagerapproval")
                    and not props.get("authorizedsignatures")
                    and (not ekus or ekus & CLIENT_AUTH_EKUS)
                )
                if not vulnerable:
                    continue
                for ace in template.get("Aces") or []:
                    if ace.get("RightName") in ("Enroll", "AllExtendedRights", "GenericAll"):
                        principal = ace["PrincipalSID"]
                        if everyone or self._groups_of(principal, parents) & ca_enroll:
                            self.link(principal, "ADCSESC1", domain)

    def _tier_zero(self) -> None:
        zero: set[str] = set(self.domain_names)
        for oid, (file_kind, record) in self.objects.items():
            wk = _well_known(oid)
            if (oid.startswith("S-1-5-21-") and _rid(oid) in TIER_ZERO_RIDS) or wk in TIER_ZERO_WELL_KNOWN:
                zero.add(oid)
            if file_kind == "computers" and (record.get("IsDC") or (record.get("Properties") or {}).get("isdc")):
                zero.add(oid)
        for ca in self.cas:
            if ca.get("HostingComputer"):
                zero.add(ca["HostingComputer"])
        # Everything nested in a Tier Zero group is Tier Zero.
        members: dict[str, list[str]] = {}
        for src, kind, dst in self.edges:
            if kind == "MemberOf":
                members.setdefault(dst, []).append(src)
        stack = [z for z in zero]
        while stack:
            for member in members.get(stack.pop(), ()):
                if member not in zero:
                    zero.add(member)
                    stack.append(member)
        for oid in zero:
            if oid in self.objects or _well_known(oid):
                self.node(oid).tier_zero = True


def load_sharphound(paths: Iterable[str | Path]) -> DemoGraph:
    """A graph the demo backend can answer queries on, from SharpHound output."""
    loader = _Loader()
    loader.read(_documents(paths))
    if not loader.objects:
        raise ValueError("No SharpHound users, groups, computers or domains found in the given data")
    graph = loader.build()
    graph.tenant = ", ".join(sorted(loader.domain_names.values())) or "SharpHound data"
    return graph
