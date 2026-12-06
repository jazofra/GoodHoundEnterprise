"""Settings, traversable edge kinds and the exploit-cost model.

GoodHound wrote an ``r.cost`` property onto every relationship in Neo4j before
querying.  Hunter MCP is read-only, so the same cost model is applied on the
client instead.  The defaults reproduce GoodHound's weights for the edges it
knew about and add weights for edges BloodHound Enterprise has introduced since
(ADCS, DCSync post-processing, NTLM relay, ...).  Every value can be overridden
from a TOML file (see ``examples/config.example.toml``).
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: Hunter rejects variable-length traversals longer than this.
HUNTER_MAX_HOPS = 10
#: Hunter requires a terminal literal ``LIMIT`` between 1 and this value.
HUNTER_MAX_LIMIT = 100
#: Hunter rejects list literals with more items than this ("can materialize an unbounded collection").
HUNTER_MAX_LIST = 100

# Cost per edge kind.  0 = "free" (structural), 1 = direct abuse,
# 2 = needs extra tooling or tradecraft, 3 = needs to wait for / steal a session.
DEFAULT_EDGE_COSTS: dict[str, int] = {
    # --- GoodHound's original model -------------------------------------
    "MemberOf": 0,
    "Contains": 0,
    "GPLink": 0,
    "CanRDP": 0,
    "HasSession": 3,
    "AdminTo": 1,
    "ForceChangePassword": 1,
    "AllowedToDelegate": 1,
    "AllowedToAct": 1,
    "AddAllowedToAct": 1,
    "ReadLAPSPassword": 1,
    "ReadGMSAPassword": 1,
    "HasSIDHistory": 1,
    "CanPSRemote": 1,
    "ExecuteDCOM": 1,
    "SQLAdmin": 1,
    "AddMember": 1,
    "AddSelf": 1,
    "GenericAll": 1,
    "GenericWrite": 1,
    "WriteDacl": 1,
    "WriteOwner": 1,
    "Owns": 1,
    "AllExtendedRights": 1,
    "WriteSPN": 1,
    "AddKeyCredentialLink": 2,
    # --- BloodHound Enterprise additions ---------------------------------
    "DCSync": 2,
    "SyncLAPSPassword": 1,
    "DumpSMSAPassword": 1,
    "WriteAccountRestrictions": 1,
    "WriteGPLink": 1,
    "OwnsLimitedRights": 1,
    "WriteOwnerLimitedRights": 1,
    "CoerceToTGT": 2,
    "GoldenCert": 2,
    "ADCSESC1": 2,
    "ADCSESC3": 2,
    "ADCSESC4": 2,
    "ADCSESC6a": 2,
    "ADCSESC6b": 2,
    "ADCSESC9a": 2,
    "ADCSESC9b": 2,
    "ADCSESC10a": 2,
    "ADCSESC10b": 2,
    "ADCSESC13": 2,
    "CoerceAndRelayNTLMToSMB": 3,
    "CoerceAndRelayNTLMToADCS": 3,
    "CoerceAndRelayNTLMToLDAP": 3,
    "CoerceAndRelayNTLMToLDAPS": 3,
}

# --------------------------------------------------------------------------
# Probability model
# --------------------------------------------------------------------------
# Chance that an attacker who controls the source of a relationship can use it
# to take control of the target, with public tooling and without special luck.
# These are calibration defaults (see docs/RISK_MODEL.md), not measurements:
# override them per environment in the TOML file under [edge_probability].
DEFAULT_EDGE_PROBABILITY: dict[str, float] = {
    # Structural: no attacker action needed.
    "MemberOf": 1.0,
    "Contains": 1.0,
    "GPLink": 0.95,  # the modified GPO still has to apply (refresh, filtering)
    # Direct control: reliable, well-documented abuse.
    "GenericAll": 0.9,
    "GenericWrite": 0.9,
    "WriteDacl": 0.9,
    "WriteOwner": 0.9,
    "Owns": 0.9,
    "AllExtendedRights": 0.9,
    "AddMember": 0.95,
    "AddSelf": 0.95,
    "ForceChangePassword": 0.95,
    "ReadLAPSPassword": 0.95,
    "ReadGMSAPassword": 0.95,
    "SyncLAPSPassword": 0.9,
    "DumpSMSAPassword": 0.9,
    "DCSync": 0.95,
    "HasSIDHistory": 0.9,
    "AdminTo": 0.9,
    "SQLAdmin": 0.8,
    "OwnsLimitedRights": 0.85,
    "WriteOwnerLimitedRights": 0.85,
    "WriteGPLink": 0.8,
    "WriteAccountRestrictions": 0.8,
    # Need extra conditions or tooling.
    "AllowedToDelegate": 0.85,
    "AllowedToAct": 0.85,
    "AddAllowedToAct": 0.8,
    "AddKeyCredentialLink": 0.8,  # needs PKINIT support on a DC
    "WriteSPN": 0.5,  # targeted Kerberoast: the password still has to crack
    "GoldenCert": 0.9,
    "ADCSESC1": 0.9,
    "ADCSESC3": 0.85,
    "ADCSESC4": 0.85,
    "ADCSESC6a": 0.8,
    "ADCSESC6b": 0.8,
    "ADCSESC9a": 0.7,
    "ADCSESC9b": 0.7,
    "ADCSESC10a": 0.7,
    "ADCSESC10b": 0.7,
    "ADCSESC13": 0.85,
    "CoerceToTGT": 0.6,
    # Non-admin interactive access: harvesting a session still needs local
    # privilege escalation on the host.
    "CanRDP": 0.4,
    "CanPSRemote": 0.4,
    "ExecuteDCOM": 0.4,
    # The privileged session must be present when the attacker acts, and
    # Credential Guard / Protected Users may stop the theft. Decays with age.
    "HasSession": 0.6,
    "CoerceAndRelayNTLMToSMB": 0.5,
    "CoerceAndRelayNTLMToADCS": 0.6,
    "CoerceAndRelayNTLMToLDAP": 0.5,
    "CoerceAndRelayNTLMToLDAPS": 0.5,
}

DEFAULT_TARGETED_PROBABILITY: dict[str, float] = {}

#: Relationships that need no attacker action; they never count as an action
#: hop and are not exposed to per-action detection.
STRUCTURAL_EDGES = frozenset({"MemberOf", "Contains", "GPLink"})

# --------------------------------------------------------------------------
# OpenGraph extensions (opt-in with ``opengraph = ["CyberArk", "MSSQL"]``)
# --------------------------------------------------------------------------
# Which relationship kinds are traversable comes from the tenant at run time
# (Hunter's graph capability catalog); these tables only supply calibration
# defaults. Kinds without an entry use ``default_probability``.
OPENGRAPH_EDGE_PROBABILITY: dict[str, float] = {
    # CyberArk (CyberArkHound): identity sync and containment are structural.
    "CyberArk_SyncsToUser": 1.0,
    "CyberArk_SyncsToGroup": 1.0,
    "CyberArk_MemberOf": 1.0,
    "CyberArk_Contains": 1.0,
    "CyberArk_SyncsToADUser": 1.0,  # holding the vaulted credential is being that AD user
    "CyberArk_HasAccessTo": 0.9,  # retrieve/use the password; OTP or exclusive access may slow it down
    "CyberArk_CanRetrieveViaCCP": 0.85,  # needs code execution on an allowed application host
    "CyberArk_CanGrantAccessTo": 0.8,  # grant yourself access first; audited
    "CyberArk_ManagedBy": 0.8,
    "CyberArk_CanHijackViaReconcile": 0.7,
    "CyberArk_CanConnect": 0.6,  # PSM session: isolated and monitored, no password disclosed
    # MSSQL (MSSQLHound)
    "MSSQL_MemberOf": 1.0,
    "MSSQL_Contains": 1.0,
    "MSSQL_HasLogin": 1.0,  # an AD principal acting through its own login
    "MSSQL_ControlServer": 0.9,
    "MSSQL_ControlDB": 0.9,
    "MSSQL_Owns": 0.9,
    "MSSQL_AddMember": 0.9,
    "MSSQL_ChangePassword": 0.9,
    "MSSQL_ExecuteAs": 0.9,
    "MSSQL_ExecuteAsOwner": 0.85,
    "MSSQL_GrantAnyPermission": 0.85,
    "MSSQL_GrantAnyDBPermission": 0.85,
    "MSSQL_ServiceAccountFor": 0.9,
    "MSSQL_HostFor": 0.85,
    "MSSQL_ExecuteOnHost": 0.8,
    "MSSQL_LinkedAsAdmin": 0.8,
    "MSSQL_GetAdminTGS": 0.7,
    "MSSQL_GetTGS": 0.6,
    "MSSQL_HasDBScopedCred": 0.6,  # the stored credential may not be usable
    "MSSQL_HasMappedCred": 0.6,
    "MSSQL_HasProxyCred": 0.6,
    "MSSQL_CoerceAndRelayToMSSQL": 0.5,
}

OPENGRAPH_STRUCTURAL_EDGES = frozenset(
    {
        "CyberArk_SyncsToUser",
        "CyberArk_SyncsToGroup",
        "CyberArk_MemberOf",
        "CyberArk_Contains",
        "CyberArk_SyncsToADUser",
        "MSSQL_MemberOf",
        "MSSQL_Contains",
        "MSSQL_HasLogin",
    }
)

# --------------------------------------------------------------------------
# Azure / Entra ID (opt-in with ``azure = true`` or ``--azure``)
# --------------------------------------------------------------------------
# Hybrid paths: an AD user synced to Entra ID (SyncedToEntraUser), Entra roles and Azure RBAC
# (AZ* kinds), and back to AD through password writeback (SyncedToADUser). Start nodes stay AD
# groups (and users), and the targets are every Tier Zero node, Azure's included. As with
# OpenGraph, the traversable kinds come from the tenant's capability catalog when it has one; this
# table supplies calibration defaults and the kinds to use without a catalog (BloodHound's Azure
# pathfinding kinds). Kinds without an entry use ``default_probability``.
AZURE_EDGE_PROBABILITY: dict[str, float] = {
    # Hybrid identity.
    "SyncedToEntraUser": 0.7,  # the new AD password syncs, but MFA / Conditional Access may block sign-in
    "SyncedToADUser": 0.8,  # a cloud password reset reaches AD only through password writeback
    # Structural: membership, containment and role assignment.
    "AZMemberOf": 1.0,
    "AZContains": 1.0,
    "AZHasRole": 1.0,
    "AZRunsAs": 1.0,  # an app runs as its service principal
    # Entra ID roles and Graph permissions over the tenant or its principals.
    "AZGlobalAdmin": 0.95,
    "AZPrivilegedRoleAdmin": 0.9,  # assigns itself any role
    "AZPrivilegedAuthAdmin": 0.85,  # resets credentials and MFA of admins
    "AZResetPassword": 0.8,  # the target's MFA may still block the sign-in
    "AZAddMembers": 0.95,
    "AZAddOwner": 0.9,
    "AZAddSecret": 0.95,  # a new client secret on an app or service principal
    "AZOwns": 0.9,
    "AZAppAdmin": 0.9,
    "AZCloudAppAdmin": 0.9,
    "AZMGAddMember": 0.9,
    "AZMGAddOwner": 0.9,
    "AZMGAddSecret": 0.9,
    "AZMGGrantAppRoles": 0.9,
    "AZMGGrantRole": 0.9,
    "AZRoleEligible": 0.7,  # PIM activation may need approval, MFA or a justification
    "AZRoleApprover": 0.6,  # needs someone else's activation request to approve
    # Azure resource manager (RBAC on subscriptions, resource groups and resources).
    "AZOwner": 0.9,
    "AZUserAccessAdministrator": 0.9,
    "AZContributor": 0.85,
    "AZExecuteCommand": 0.85,  # run command on a VM
    "AZVMContributor": 0.85,
    "AZVMAdminLogin": 0.8,
    "AZManagedIdentity": 0.9,  # code on the resource can request the identity's tokens
    "AZKeyVaultContributor": 0.8,  # grant itself an access policy first
    "AZGetSecrets": 0.85,
    "AZGetKeys": 0.8,
    "AZGetCertificates": 0.8,
    "AZAKSContributor": 0.8,
    "AZAutomationContributor": 0.8,
    "AZAvereContributor": 0.8,
    "AZLogicAppContributor": 0.8,
    "AZWebsiteContributor": 0.8,
    "AZNodeResourceGroup": 0.8,
}

AZURE_STRUCTURAL_EDGES = frozenset({"AZMemberOf", "AZContains", "AZHasRole", "AZRunsAs"})

#: Relationship kinds outside the AZ prefix that only exist in hybrid (AD + Entra ID) tenants.
AZURE_HYBRID_EDGES = frozenset({"SyncedToEntraUser", "SyncedToADUser"})


def is_azure_kind(kind: str) -> bool:
    """An Azure / Entra ID relationship kind (``--azure``): AZ* or a hybrid sync kind."""
    return (kind.startswith("AZ") and kind[2:3].isupper()) or kind in AZURE_HYBRID_EDGES


#: Calibration defaults of every opt-in kind (OpenGraph and Azure).
EXTENSION_EDGE_PROBABILITY: dict[str, float] = {**OPENGRAPH_EDGE_PROBABILITY, **AZURE_EDGE_PROBABILITY}

#: Relationships into a CyberArk account that are gated by the account platform's
#: dual-control setting (CCP retrieval by applications is not).
DUAL_CONTROL_GATED_EDGES = frozenset({"CyberArk_HasAccessTo", "CyberArk_CanGrantAccessTo", "CyberArk_Contains"})

RISK_MODELS = ("probability", "goodhound")

#: Factors of a relationship's probability that are varied on their own by the sensitivity check, as
#: per-relationship events: not being detected (every attacker action) and a session still being
#: usable (HasSession seen some time ago). Also keys of [probability_spread].
DETECTION_FAMILY = "per_action_detection"
AGEING_FAMILY = "session_ageing"

#: How far one shared control reaches: one event for the whole tenant, one per source object of the
#: relationships it covers (a host, for session theft), or one per target object (an account).
CONTROL_SCOPES = ("tenant", "source", "target")
CONTROL_SCOPE_TEXT = {"tenant": "tenant-wide", "source": "per source object", "target": "per target object"}


@dataclass(frozen=True)
class SharedControl:
    """A correlated defence (``[shared_controls.NAME]``): see ``Settings.shared_controls``."""

    name: str
    probability: float  # chance the control does not stop the relationships it covers
    scope: str = "tenant"

    @property
    def family(self) -> str:
        """Gate family: the name of the tenant-wide event, and what the sensitivity check varies."""
        return f"shared-control-{self.name}"

    def gate(self, source_objectid: str, target_objectid: str) -> str:
        """The event one relationship needs: shared by every relationship in the same scope."""
        if self.scope == "source":
            return f"{self.family}:{source_objectid}"
        if self.scope == "target":
            return f"{self.family}:{target_objectid}"
        return self.family

    @property
    def scope_text(self) -> str:
        return CONTROL_SCOPE_TEXT[self.scope]


# Simple settings by type, so a wrong type in the TOML file is reported by name.
_INT_SETTINGS = (
    "default_cost",
    "max_hops",
    "page_size",
    "paths_per_start",
    "concurrency",
    "exact_path_limit",
    "monte_carlo_samples",
    "exposure_levels",
    "sensitivity_trials",
    "plan_candidates",
)
_NUMBER_SETTINGS = (
    "rate_limit",
    "default_probability",
    "per_action_detection",
    "session_half_life_days",
    "dual_control_probability",
    "sensitivity_spread",
)
_BOOL_SETTINGS = ("include_users", "all_shortest_paths", "reuse_suffixes", "stitch", "reliable_search", "azure")
_TEXT_SETTINGS = ("target_label", "target_objectid", "domain_sid", "risk_model")
#: Settings that change how fast a run goes, or what the report adds, but not what it finds:
#: left out of the fingerprint, so changing them does not break the trend.
_NOT_FINGERPRINTED = frozenset(
    {
        "concurrency",
        "rate_limit",
        "page_size",
        "sensitivity_trials",
        "sensitivity_spread",
        "probability_spread",
        "plan_candidates",
    }
)

# GoodHound priced some rights higher when the target is a Domain object.
# Keys are "EdgeKind->TargetKind".
DEFAULT_TARGETED_COSTS: dict[str, int] = {
    "GenericAll->Domain": 2,
    "WriteDacl->Domain": 2,
    "WriteOwner->Domain": 2,
    "Owns->Domain": 2,
    "AllExtendedRights->Domain": 2,
}

# Short, generic remediation pointers for the weakest-links table.  The
# authoritative remediation text lives in BloodHound Enterprise findings.
REMEDIATION_HINTS: dict[str, str] = {
    "MemberOf": "Review the group nesting / membership; remove it if not required.",
    "HasSession": "Stop privileged accounts logging on to this host (tiering, PAWs, logon restrictions).",
    "AdminTo": "Remove local admin rights; use LAPS and least privilege.",
    "CanRDP": "Restrict Remote Desktop Users / RDP logon rights.",
    "CanPSRemote": "Restrict Remote Management Users / WinRM access.",
    "ExecuteDCOM": "Restrict Distributed COM Users membership.",
    "GenericAll": "Remove the over-permissive ACE.",
    "GenericWrite": "Remove the write ACE.",
    "WriteDacl": "Remove the WriteDacl ACE.",
    "WriteOwner": "Remove the WriteOwner ACE.",
    "Owns": "Change the object owner to a Tier Zero principal.",
    "AllExtendedRights": "Remove the AllExtendedRights ACE.",
    "ForceChangePassword": "Remove the reset-password right.",
    "AddMember": "Remove the right to modify group membership.",
    "AddSelf": "Remove the self-membership right.",
    "AddKeyCredentialLink": "Remove write access to msDS-KeyCredentialLink.",
    "ReadLAPSPassword": "Restrict who can read LAPS passwords.",
    "ReadGMSAPassword": "Restrict PrincipalsAllowedToRetrieveManagedPassword.",
    "AllowedToDelegate": "Remove or constrain the delegation configuration.",
    "AllowedToAct": "Clear msDS-AllowedToActOnBehalfOfOtherIdentity.",
    "DCSync": "Remove replication rights from non-Tier Zero principals.",
    "GPLink": "Review who can edit the linked GPO.",
    "Contains": "Review who controls the parent OU/container.",
    "ADCSESC1": "Fix the vulnerable certificate template (ESC1).",
    "CyberArk_HasAccessTo": "Remove the safe/account permission, or move the account to a dual-control platform.",
    "CyberArk_CanGrantAccessTo": "Remove Manage Safe Members from non-Tier Zero identities.",
    "CyberArk_SyncsToGroup": "Review which AD group is mapped to this CyberArk group.",
    "CyberArk_SyncsToADUser": "Keep Tier Zero credentials in dedicated, dual-control safes.",
    "MSSQL_HasLogin": "Remove the SQL login or reduce its server privileges.",
    "SyncedToEntraUser": "Do not sync privileged cloud identities from AD: use cloud-only admin accounts.",
    "SyncedToADUser": "Keep Tier Zero AD accounts out of Entra ID sync, or turn off password writeback for them.",
    "AZMemberOf": "Review the Entra ID group membership; use PIM for privileged groups.",
    "AZHasRole": "Remove the Entra ID role assignment, or make it eligible (PIM) instead of active.",
    "AZResetPassword": "Scope the password reset role with administrative units; protect admins with MFA.",
    "AZAddSecret": "Remove the application administrator right or the app ownership.",
    "AZOwns": "Remove the ownership; owners of privileged apps and groups control them.",
    "AZOwner": "Remove the Owner role assignment, or move it to a narrower scope.",
    "AZUserAccessAdministrator": "Remove the User Access Administrator role assignment.",
    "AZExecuteCommand": "Restrict who can run commands on VMs that hold privileged identities.",
    "AZManagedIdentity": "Reduce the managed identity's roles to what the workload needs.",
    "MSSQL_ExecuteOnHost": "Disable xp_cmdshell/agent jobs or run SQL Server as a low-privilege account.",
}


@dataclass
class Settings:
    """Run-time options for the analysis."""

    edge_costs: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_EDGE_COSTS))
    targeted_costs: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_TARGETED_COSTS))
    default_cost: int = 1
    max_hops: int = HUNTER_MAX_HOPS
    #: Node label that marks the targets (BloodHound Enterprise Tier Zero).
    target_label: str = "Tag_Tier_Zero"
    #: Measure who can reach this one object instead of the Tier Zero label (its
    #: inbound exposure), e.g. a sensitive group that is not Tier Zero itself.
    target_objectid: str | None = None
    #: Restrict start nodes to one domain (``domainsid`` property).
    domain_sid: str | None = None
    #: Also compute paths that start from individual users (GoodHound only did
    #: this when no group had a path).
    include_users: bool = False
    page_size: int = HUNTER_MAX_LIMIT
    #: Max shortest paths fetched per start node (one per reachable target).
    paths_per_start: int = HUNTER_MAX_LIMIT
    concurrency: int = 4
    #: Client-side request rate cap.  Hunter's documented shared limit is
    #: 55 req/s per client IP, so stay well below it.
    rate_limit: float = 10.0

    # --- risk model -------------------------------------------------------
    #: "probability" (default) or "goodhound" (the original cost formula).
    risk_model: str = "probability"
    edge_probability: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_EDGE_PROBABILITY))
    targeted_probability: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_TARGETED_PROBABILITY))
    default_probability: float = 0.7
    #: Chance that each attacker *action* (non-structural hop) is detected and
    #: stopped. Makes every extra action hop cost something.
    per_action_detection: float = 0.05
    #: HasSession probability halves every N days since the session was last
    #: seen (0 disables the decay).
    session_half_life_days: float = 14.0
    #: Paths enumerated per start node for the exact reach probability; above
    #: this a seeded Monte Carlo estimate is used.
    exact_path_limit: int = 12
    monte_carlo_samples: int = 4000
    #: Distinct probability levels used for distinct-user exposure queries.
    exposure_levels: int = 25
    #: Fetch every equally short path (allShortestPaths) rather than one per target,
    #: so alternative routes count in the reach probability. Falls back automatically.
    all_shortest_paths: bool = True
    #: Reuse an intermediate group's suffix of another group's path instead of
    #: querying it (fewer queries, but its reach can be underestimated).
    reuse_suffixes: bool = False
    #: Join paths longer than ``max_hops``: a start node with no path inside the limit is
    #: connected to the groups it reaches that have a path of their own. Costs one extra
    #: query per start node without a path.
    stitch: bool = True
    #: OpenGraph extensions to traverse, by relationship-kind prefix (e.g. "CyberArk",
    #: "MSSQL"). The traversable kinds are resolved from the tenant when the run starts.
    opengraph: list[str] = field(default_factory=list)
    #: Also traverse Azure / Entra ID: AZ* kinds and the AD <-> Entra ID sync kinds. Start nodes stay
    #: AD; Tier Zero targets include Azure's. The kinds are resolved from the tenant when the run starts.
    azure: bool = False
    #: Chance of getting a password release approved when the account's CyberArk platform
    #: requires dual control: the attacker must also compromise or deceive an approver.
    dual_control_probability: float = 0.25
    #: The shortest path is not always the most likely one: three reliable ACL hops beat RDP plus
    #: session theft. For each threshold (a tier) below which a start node's shortest paths use a
    #: relationship kind, search again over the kinds at or above it and merge the answers. The
    #: second tier finds mixed paths: reliable hops plus one session theft can beat RDP plus that
    #: theft. One query per tier and such start node (tiers allowing the same kinds run once).
    #: Probability model only.
    reliable_search: bool = True
    reliable_thresholds: list[float] = field(default_factory=lambda: [0.8, 0.6])
    #: Calibration sensitivity: re-rank the busiest paths and weakest links this many times with
    #: every relationship kind's odds multiplied by a random factor ``exp(N(0, sensitivity_spread))``,
    #: and report how often each item keeps its rank. The trials run in memory; scoring twice as many
    #: weakest links for the comparison can add a few distinct-user counts. 0 turns it off.
    sensitivity_trials: int = 100
    sensitivity_spread: float = 0.5
    #: Per-kind spreads (log-odds) for those trials, overriding ``sensitivity_spread``: relationship
    #: kinds, ``per_action_detection``, ``session_ageing`` or a gate family. ``calibrate`` writes them
    #: from what the pentest results leave uncertain.
    probability_spread: dict[str, float] = field(default_factory=dict)
    #: Remediation plan: after the first fix (the top weakest link), each step scores at most this
    #: many candidate fixes exactly, the most promising first, and takes the best. Scoring takes
    #: distinct-user counts, so this caps the plan's queries. 0 turns the plan off.
    plan_candidates: int = 15
    #: Correlated defences: name -> {"kinds": [...], "probability": q, "scope": ...}. One control (for
    #: example Credential Guard for HasSession) decides every relationship of those kinds in its scope
    #: at once (the tenant, each source object or each target object): q is the chance it does not stop
    #: them. Each such relationship keeps its probability p (it becomes q x p/q), but alternative routes
    #: through the same control event are no longer independent.
    shared_controls: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _check_types(self) -> None:
        def is_number(value: object) -> bool:
            return isinstance(value, (int, float)) and not isinstance(value, bool)

        for name in _INT_SETTINGS:
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be a whole number, got {value!r}")
        for name in _NUMBER_SETTINGS:
            if not is_number(getattr(self, name)):
                raise ValueError(f"{name} must be a number, got {getattr(self, name)!r}")
        for name in _BOOL_SETTINGS:
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be true or false, got {getattr(self, name)!r}")
        for name in _TEXT_SETTINGS:
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"{name} must be text, got {value!r}")
        if not isinstance(self.opengraph, list) or not all(isinstance(p, str) for p in self.opengraph):
            raise ValueError(f"opengraph must be a list of names, got {self.opengraph!r}")
        if not isinstance(self.reliable_thresholds, list) or not all(map(is_number, self.reliable_thresholds)):
            raise ValueError(f"reliable_thresholds must be a list of probabilities, got {self.reliable_thresholds!r}")
        if not isinstance(self.shared_controls, dict):
            raise ValueError("[shared_controls] must be a table of [shared_controls.NAME] tables")
        for name, control in self.shared_controls.items():
            where = f"[shared_controls.{name}]"
            if not isinstance(control, dict):
                raise ValueError(f"{where} must be a table with kinds and probability")
            unknown = set(control) - {"kinds", "probability", "description", "scope"}
            if unknown:
                raise ValueError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")
            kinds = control.get("kinds")
            if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) for k in kinds):
                raise ValueError(f"{where} kinds must be a non-empty list of relationship kinds")
            if not is_number(control.get("probability")):
                raise ValueError(f"{where} probability must be a number, got {control.get('probability')!r}")
            if not isinstance(control.get("description", ""), str):
                raise ValueError(f"{where} description must be text")
            if control.get("scope", "tenant") not in CONTROL_SCOPES:
                raise ValueError(
                    f"{where} scope must be one of {', '.join(CONTROL_SCOPES)}, got {control.get('scope')!r}"
                )
        tables = {
            "edges": self.edge_costs,
            "targeted_edges": self.targeted_costs,
            "edge_probability": self.edge_probability,
            "targeted_edge_probability": self.targeted_probability,
            "probability_spread": self.probability_spread,
        }
        for table, values in tables.items():
            if not isinstance(values, dict):
                raise ValueError(f"[{table}] must be a table of relationship kind = value")
            whole = table in ("edges", "targeted_edges")  # costs
            for kind, value in values.items():
                if not is_number(value) or (whole and not isinstance(value, int)):
                    kind_of = "a whole number" if whole else "a number"
                    raise ValueError(f"[{table}] {kind} must be {kind_of}, got {value!r}")

    def __post_init__(self) -> None:
        self._check_types()
        if not 1 <= self.max_hops <= HUNTER_MAX_HOPS:
            raise ValueError(f"max_hops must be between 1 and {HUNTER_MAX_HOPS} (Hunter limit)")
        for name in ("page_size", "paths_per_start"):
            value = getattr(self, name)
            if not 1 <= value <= HUNTER_MAX_LIMIT:
                raise ValueError(f"{name} must be between 1 and {HUNTER_MAX_LIMIT} (Hunter limit)")
        if self.risk_model not in RISK_MODELS:
            raise ValueError(f"risk_model must be one of {', '.join(RISK_MODELS)}")
        probabilities = {
            **self.edge_probability,
            **self.targeted_probability,
            "default_probability": self.default_probability,
            "per_action_detection": self.per_action_detection,
            "dual_control_probability": self.dual_control_probability,
        }
        for name, value in probabilities.items():
            if not 0.0 <= float(value) <= 1.0:
                raise ValueError(f"Probability for {name} must be between 0 and 1, got {value}")
        if self.session_half_life_days < 0:
            raise ValueError("session_half_life_days must be >= 0")
        if not 0 <= self.plan_candidates <= 1000:
            raise ValueError("plan_candidates must be between 0 (no remediation plan) and 1000")
        if not 0 <= self.sensitivity_trials <= 10_000:
            raise ValueError("sensitivity_trials must be between 0 (off) and 10000")
        if not 0.0 <= self.sensitivity_spread <= 3.0:
            raise ValueError("sensitivity_spread must be between 0 and 3 (log-odds)")
        self._control_by_kind = self._check_shared_controls()
        self._check_spreads()
        for threshold in self.reliable_thresholds:
            if not 0.0 < threshold <= 1.0:
                raise ValueError(f"reliable_thresholds must be above 0 and at most 1, got {threshold}")
        # Strictest tier first; a tier given twice runs once.
        self.reliable_thresholds = sorted({float(t) for t in self.reliable_thresholds}, reverse=True)
        if not 1 <= self.exact_path_limit <= 16:
            raise ValueError("exact_path_limit must be between 1 and 16")
        if self.concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if self.rate_limit < 0:
            raise ValueError("rate_limit must be 0 (no limit) or more")
        for name in ("monte_carlo_samples", "exposure_levels"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")

    def _check_shared_controls(self) -> dict[str, SharedControl]:
        by_kind: dict[str, SharedControl] = {}
        for name, control in self.shared_controls.items():
            where = f"[shared_controls.{name}]"
            if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
                raise ValueError(f"{where}: use letters, digits, '-' and '_' in the name")
            q = float(control["probability"])
            if not 0.0 < q <= 1.0:
                raise ValueError(f"{where} probability must be above 0 and at most 1, got {q}")
            for kind in control["kinds"]:
                if kind in by_kind:
                    raise ValueError(f"{kind} is in two shared controls ({by_kind[kind].name} and {name})")
                if kind in self.structural_edges:
                    raise ValueError(f"{where}: {kind} is structural (no attacker action), so no control applies")
                if not self.may_traverse(kind):
                    raise ValueError(f"{where}: {kind} is not a relationship kind this run traverses")
                technique = self.technique_probability(kind)
                if q < technique:
                    raise ValueError(
                        f"{where} probability {q} is below {kind}'s technique probability {technique}: the control "
                        "can only explain part of a relationship's chance, so it must be at least that"
                    )
                by_kind[kind] = SharedControl(name, q, str(control.get("scope", "tenant")))
        return by_kind

    def _check_spreads(self) -> None:
        varied = {
            DETECTION_FAMILY,
            AGEING_FAMILY,
            "cyberark-approval",
            *(f"shared-control-{n}" for n in self.shared_controls),
        }
        for key, value in self.probability_spread.items():
            if not 0.0 <= float(value) <= 3.0:
                raise ValueError(f"[probability_spread] {key} must be between 0 and 3 (log-odds), got {value}")
            if key in self.structural_edges:
                raise ValueError(f"[probability_spread] {key} is structural (no attacker action): nothing to vary")
            if key not in varied and not self.may_traverse(key):
                raise ValueError(
                    f"[probability_spread] {key} is not a relationship kind this run traverses, nor one of "
                    f"{DETECTION_FAMILY}, {AGEING_FAMILY}, cyberark-approval or shared-control-NAME"
                )

    def may_traverse(self, kind: str) -> bool:
        """Whether a run with these settings can traverse ``kind``: configured, or an opt-in kind
        (OpenGraph, Azure) that is resolved from the tenant when the run starts."""
        if kind in self.traversable_edges or kind in EXTENSION_EDGE_PROBABILITY:
            return True
        if self.azure and is_azure_kind(kind):
            return True
        return any(kind.startswith(f"{prefix.rstrip('_')}_") for prefix in self.opengraph if prefix)

    def spread(self, family: str) -> float:
        """Log-odds spread of one family in the sensitivity trials."""
        return float(self.probability_spread.get(family, self.sensitivity_spread))

    def shared_control(self, edge_kind: str) -> SharedControl | None:
        """The shared control that also decides this relationship kind, if any."""
        return self._control_by_kind.get(edge_kind)

    def fingerprint(self) -> str:
        """Hash of every setting that changes what a run finds or how it is scored.

        Two runs are only comparable (trend, new and resolved paths) when it matches.
        """
        relevant = {
            name: getattr(self, name) for name in sorted(self.__dataclass_fields__) if name not in _NOT_FINGERPRINTED
        }
        return hashlib.sha256(json.dumps(relevant, sort_keys=True, default=str).encode()).hexdigest()[:16]

    @property
    def traversable_edges(self) -> list[str]:
        return list(dict.fromkeys([*self.edge_costs, *self.edge_probability]))

    @property
    def target_description(self) -> str:
        return f"object {self.target_objectid}" if self.target_objectid else self.target_label

    @property
    def structural_edges(self) -> frozenset[str]:
        return STRUCTURAL_EDGES | OPENGRAPH_STRUCTURAL_EDGES | AZURE_STRUCTURAL_EDGES

    def add_edges(self, kinds: Iterable[str]) -> list[str]:
        """Make extra (OpenGraph, Azure) relationship kinds traversable; values already set (TOML) win."""
        added = []
        for kind in kinds:
            if kind not in self.edge_probability:
                self.edge_probability[kind] = EXTENSION_EDGE_PROBABILITY.get(kind, self.default_probability)
            if kind not in self.edge_costs:
                self.edge_costs[kind] = 0 if kind in self.structural_edges else self.default_cost
            added.append(kind)
        return added

    def probability(
        self,
        edge_kind: str,
        target_kind: str | None = None,
        last_seen: str | None = None,
        now: datetime | None = None,
    ) -> float:
        """Effective chance that an attacker gets across one relationship.

        technique probability x session freshness (HasSession only)
        x (1 - per-action detection) for every non-structural hop.
        """
        p = self.base_probability(edge_kind, target_kind) * self.session_decay(edge_kind, last_seen, now)
        if self.detects(edge_kind):
            p *= 1.0 - self.per_action_detection
        return max(0.0, min(1.0, p))

    def base_probability(self, edge_kind: str, target_kind: str | None = None) -> float:
        """The technique probability for this target kind (before session ageing and detection)."""
        p = None
        if target_kind:
            p = self.targeted_probability.get(f"{edge_kind}->{target_kind}")
        if p is None:
            p = self.edge_probability.get(edge_kind, self.default_probability)
        return float(p)

    def session_decay(self, edge_kind: str, last_seen: str | None = None, now: datetime | None = None) -> float:
        """Chance that a session last seen at ``last_seen`` is still usable (1 for other kinds)."""
        if edge_kind == "HasSession" and self.session_half_life_days and last_seen and now:
            age = _age_days(last_seen, now)
            if age is not None and age > 0:
                return float(0.5 ** (age / self.session_half_life_days))
        return 1.0

    def detects(self, edge_kind: str) -> bool:
        """Whether per-action detection applies (every attacker action, not structural hops)."""
        return edge_kind not in self.structural_edges and self.per_action_detection > 0

    def technique_probability(self, edge_kind: str) -> float:
        """The best technique probability a relationship kind has, over any target kind.

        An opt-in kind not resolved yet counts with the default it will get (see ``add_edges``).
        """
        targeted = [p for key, p in self.targeted_probability.items() if key.partition("->")[0] == edge_kind]
        base = self.edge_probability.get(edge_kind, EXTENSION_EDGE_PROBABILITY.get(edge_kind, self.default_probability))
        return max([base, *targeted])

    def reliable_kinds(self, threshold: float) -> list[str]:
        """Traversable kinds a search of this tier may use (see ``reliable_search``)."""
        return [kind for kind in self.traversable_edges if self.technique_probability(kind) >= threshold]

    def cost(self, edge_kind: str, target_kind: str | None = None) -> int:
        if target_kind:
            targeted = self.targeted_costs.get(f"{edge_kind}->{target_kind}")
            if targeted is not None:
                return targeted
        return self.edge_costs.get(edge_kind, self.default_cost)

    @property
    def max_path_cost(self) -> int:
        """Upper bound used to normalise the risk score.

        GoodHound used ``max(hops_in_this_dataset) * 3 + 1``, which makes
        scores incomparable between runs.  Hunter caps traversals at a fixed
        hop count, so a fixed ceiling is used instead.
        """
        worst_edge = max([self.default_cost, *self.edge_costs.values(), *self.targeted_costs.values()])
        return self.max_hops * worst_edge + 1


#: Tables that a later config file extends key by key instead of replacing.
_MERGED_TABLES = (
    "edges",
    "targeted_edges",
    "edge_probability",
    "targeted_edge_probability",
    "probability_spread",
    "shared_controls",
)


def _read_config(path: str | Path) -> dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    except OSError as exc:
        raise ValueError(f"Cannot read the config file {path}: {exc.strerror or exc}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"The config file {path} is not valid TOML: {exc}") from None
    for table in _MERGED_TABLES[:5]:
        if table in raw and not isinstance(raw[table], dict):
            raise ValueError(f"[{table}] must be a table of relationship kind = value")
    return raw


def load_settings(path: str | Path | Iterable[str | Path] | None, **overrides: object) -> Settings:
    """Build settings from optional TOML files plus CLI overrides (non-None only).

    With several files, later ones win: a top-level setting replaces the earlier value, and the
    tables of relationship kinds (and of shared controls) are extended key by key. So a file written
    by ``calibrate`` can be layered on top of the main configuration.
    """
    data: dict[str, object] = {}
    paths = [] if not path else [path] if isinstance(path, (str, Path)) else list(path)
    raw: dict[str, Any] = {}
    for layer in map(_read_config, paths):
        for key, value in layer.items():
            if key in _MERGED_TABLES and isinstance(value, dict) and isinstance(raw.get(key), dict):
                raw[key] = {**raw[key], **value}
            else:
                raw[key] = value
    if "reliable_threshold" in raw:  # older configurations: one tier
        legacy = raw.pop("reliable_threshold")
        raw.setdefault("reliable_thresholds", [legacy])
    if paths:
        edges = raw.pop("edges", None)
        targeted = raw.pop("targeted_edges", None)
        replace = bool(raw.pop("replace_default_edges", False))
        probabilities = raw.pop("edge_probability", None)
        targeted_p = raw.pop("targeted_edge_probability", None)
        data.update(raw)
        if probabilities is not None:
            base_p = {} if replace else dict(DEFAULT_EDGE_PROBABILITY)
            base_p.update({str(k): v for k, v in probabilities.items()})
            data["edge_probability"] = base_p
        elif replace:
            data["edge_probability"] = {}
        if targeted_p is not None:
            base_tp = dict(DEFAULT_TARGETED_PROBABILITY)
            base_tp.update({str(k): v for k, v in targeted_p.items()})
            data["targeted_probability"] = base_tp
        if edges is not None:
            base = {} if replace else dict(DEFAULT_EDGE_COSTS)
            base.update({str(k): v for k, v in edges.items()})
            data["edge_costs"] = base
        if targeted is not None:
            base_t = dict(DEFAULT_TARGETED_COSTS)
            base_t.update({str(k): v for k, v in targeted.items()})
            data["targeted_costs"] = base_t
    data.update({k: v for k, v in overrides.items() if v is not None})
    known = set(Settings.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"Unknown setting(s): {', '.join(sorted(unknown))}")
    return Settings(**data)  # type: ignore[arg-type]


def _age_days(last_seen: str, now: datetime) -> float | None:
    try:
        seen = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
    except ValueError:
        return None
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=UTC)
    return (now - seen).total_seconds() / 86400
