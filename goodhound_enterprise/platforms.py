"""The platforms an attack path can start on or cross, described as data.

BloodHound Enterprise keeps every platform in one graph: Active Directory, Entra ID and
Azure, and OpenGraph extensions such as Okta, GitHub, CyberArk (CyberArkHound), SQL
Server (MSSQLHound) and network shares (ShareHound). The engine treats them alike. All it
needs to know about each one is in a ``Platform`` record:

* which relationship kinds belong to it, and the probability of each (calibration
  defaults, see docs/RISK_MODEL.md),
* which of them are structural (membership, containment, "is the same account"),
* which nodes are *identities* (accounts a person signs in with: what an attacker
  phishes first), and which are *containers* (groups, teams and roles that hold them),
* how an identity gets into a container.

``ACCOUNT_LINKS`` says which relationships join two accounts of the same person, so a
person with an AD, an Okta and a GitHub account is counted once.

Edge names and directions follow the collectors' own schemas: the Okta (v2.8) and GitHub
(v1.4) extension references on bloodhound.specterops.io, and the source of CyberArkHound
(schema 2.3.0), MSSQLHound and ShareHound.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

AUTO = "auto"


@dataclass(frozen=True)
class Container:
    """A node kind that holds identities (a group, a team, a role). Each one is a start node."""

    label: str
    #: Extra Cypher condition on ``s``: which of them are worth a search of their own.
    where: str = ""


@dataclass(frozen=True)
class Identity:
    """The accounts of one platform that count as (part of) a person."""

    label: str
    #: Cypher conditions, with ``{v}`` for the variable. Nothing here means "every one of them".
    where: tuple[str, ...] = ()
    #: The same conditions on a node's properties.
    active: Callable[[Mapping[str, Any]], bool] = field(default=lambda props: True, compare=False)
    #: Inline property map for a pattern predicate (which cannot hold a WHERE of its own).
    inline: str = ""

    def conditions(self, var: str) -> list[str]:
        return [w.format(v=var) for w in self.where]


@dataclass(frozen=True)
class Application:
    """A node kind that stands for software with an account of its own. Nobody is counted there, so
    ``run`` does not start from it; the attacker's view does (see ``attacker``)."""

    label: str
    #: Cypher conditions, with ``{v}`` for the variable.
    where: tuple[str, ...] = ()
    #: Whether an attacker could use this one, from its properties.
    usable: Callable[[Mapping[str, Any]], bool] = field(default=lambda props: True, compare=False)
    #: Whose it is, from its properties: one of the ``OWNER_`` values.
    owner: Callable[[Mapping[str, Any]], str] = field(default=lambda props: OWNER_UNKNOWN, compare=False)

    def conditions(self, var: str) -> list[str]:
        return [w.format(v=var) for w in self.where]


OWNER_VENDOR = "vendor"  # registered in somebody else's tenant: a breach there reaches this one
OWNER_OWN = "own"
OWNER_MICROSOFT = "Microsoft"
OWNER_UNKNOWN = "unknown"

#: The tenants that own Microsoft's first-party applications (Microsoft Learn, "Verify first-party
#: Microsoft applications in sign-in reports").
MICROSOFT_TENANTS = frozenset({"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"})


@dataclass(frozen=True)
class Platform:
    name: str
    title: str
    #: Technique probability per relationship kind. Active Directory's are in ``config``.
    probabilities: Mapping[str, float] = field(default_factory=dict)
    structural: frozenset[str] = frozenset()
    aliases: tuple[str, ...] = ()
    #: Relationship kinds are recognised by this prefix, or, without one, by name (``probabilities``).
    prefix: str = ""
    identity: Identity | None = None
    containers: tuple[Container, ...] = ()
    #: Relationship kinds that put an identity, or a nested container, into a container.
    membership: tuple[str, ...] = ()
    #: Rights are commonly given to accounts directly here, so those are searched by default.
    #: Elsewhere ``include_users`` turns that search on.
    direct_rights: bool = False
    #: Node kinds that show the platform is in the tenant (for backends without a catalog).
    markers: tuple[str, ...] = ()
    #: Nothing leads out of this platform: its nodes only matter when one of them is a target.
    sink: bool = False
    #: Applications that hold rights here (start nodes of the attacker's view only).
    applications: tuple[Application, ...] = ()

    def owns_kind(self, kind: str) -> bool:
        """Whether a relationship kind belongs to this platform."""
        if kind in self.probabilities:
            return True
        return bool(self.prefix) and kind.startswith(self.prefix) and kind[len(self.prefix) :][:1].isupper()

    @property
    def labels(self) -> tuple[str, ...]:
        """Node kinds a path can start from."""
        own = (self.identity.label,) if self.identity else ()
        return (*own, *(c.label for c in self.containers))


def _enabled(props: Mapping[str, Any]) -> bool:
    return props.get("enabled") is not False


def _entra_owner(props: Mapping[str, Any]) -> str:
    """A service principal names the tenant its application is registered in."""
    home, tenant = (str(props.get(k) or "").lower() for k in ("appownerorganizationid", "tenantid"))
    if "-" not in home:  # not recorded, as for legacy service principals
        return OWNER_UNKNOWN
    if home in MICROSOFT_TENANTS and home != tenant:
        return OWNER_MICROSOFT
    if not tenant:
        return OWNER_UNKNOWN
    return OWNER_OWN if home == tenant else OWNER_VENDOR


def _entra_application(props: Mapping[str, Any]) -> bool:
    # A managed identity is a resource's account: it has no credentials that could be stolen elsewhere.
    return _enabled(props) and str(props.get("serviceprincipaltype") or "").lower() != "managedidentity"


def _okta_application(props: Mapping[str, Any]) -> bool:
    return str(props.get("status") or "ACTIVE").upper() == "ACTIVE"


def _vault_user(props: Mapping[str, Any]) -> bool:
    return _enabled(props) and props.get("suspended") is not True and props.get("componentUser") is not True


def _sql_login(props: Mapping[str, Any]) -> bool:
    return props.get("isActiveDirectoryPrincipal") is False and props.get("disabled") is False


ACTIVE_DIRECTORY = Platform(
    name="AD",
    title="Active Directory",
    aliases=("ActiveDirectory", "Active Directory"),
    identity=Identity("User", ("{v}.enabled = true",), _enabled, "{enabled: true}"),
    containers=(Container("Group"),),
    membership=("MemberOf",),
)

AZURE = Platform(
    name="Azure",
    title="Azure / Entra ID",
    aliases=("AZ", "Entra", "EntraID", "Entra ID", "AzureHound"),
    prefix="AZ",
    probabilities={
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
    },
    structural=frozenset({"AZMemberOf", "AZContains", "AZHasRole", "AZRunsAs"}),
    identity=Identity("AZUser", ("{v}.enabled = true",), _enabled, "{enabled: true}"),
    containers=(Container("AZGroup"), Container("AZRole")),
    membership=("AZMemberOf", "AZHasRole"),
    markers=("AZTenant",),
    applications=(
        Application(
            "AZServicePrincipal", ("({v}.enabled IS NULL OR {v}.enabled = true)",), _entra_application, _entra_owner
        ),
    ),
)

OKTA = Platform(
    name="Okta",
    title="Okta",
    aliases=("OktaHound",),
    prefix="Okta_",
    probabilities={
        # Structural: membership, containment, and an object that is part of, or proves, another one.
        "Okta_MemberOf": 1.0,
        "Okta_Contains": 1.0,  # the organization holds every object in it
        "Okta_RealmContains": 1.0,
        "Okta_MembershipSync": 1.0,  # members of one group are pushed to the other
        "Okta_AgentMemberOf": 1.0,
        "Okta_AgentPoolFor": 1.0,
        "Okta_KeyOf": 1.0,  # holding the key or secret is being the application
        "Okta_SecretOf": 1.0,
        # Administrator roles.
        "Okta_SuperAdmin": 0.95,  # every right; admin console sign-in may ask for MFA again
        "Okta_OrgAdmin": 0.9,
        "Okta_AppAdmin": 0.85,  # changes an app's sign-on, or signs in to it as someone else
        "Okta_ManageApp": 0.85,
        "Okta_GroupAdmin": 0.85,
        "Okta_GroupMembershipAdmin": 0.9,
        "Okta_AddMember": 0.95,
        "Okta_HelpDeskAdmin": 0.8,  # resets password and factors; the user is told by email
        "Okta_ResetPassword": 0.75,  # on its own it leaves the target's MFA in place
        "Okta_ResetFactors": 0.6,  # on its own it leaves the target's password in place
        "Okta_MobileAdmin": 0.4,  # device management, not account control
        # Credentials and agents.
        "Okta_ReadClientSecret": 0.95,
        "Okta_ApiTokenFor": 0.95,  # a token acts with its owner's roles; network zones may limit it
        "Okta_HostsAgent": 0.85,  # admin on the AD agent's host: take the agent's token or hook its sign-ins
        "Okta_ReadPasswordUpdates": 0.7,  # the app only sees passwords that change after it is controlled
        # Accounts and organizations linked to each other.
        "Okta_PasswordSync": 0.75,  # MFA may still block sign-in, and Okta may push a random value instead
        "Okta_InboundSSO": 0.85,  # the identity provider vouches for the user; Okta policy may add MFA
        "Okta_OutboundSSO": 0.85,  # one more click from the Okta dashboard; the app policy may add MFA
        "Okta_KerberosSSO": 0.7,  # forge tickets with the service account's key; limited to network zones
        "Okta_InboundOrgSSO": 0.85,
        "Okta_OutboundOrgSSO": 0.85,
        "Okta_IdentityProviderFor": 0.85,  # whoever runs the provider can assert any of its users
        "Okta_GroupPull": 0.8,  # the external app decides who is in the group
    },
    structural=frozenset(
        {
            "Okta_MemberOf",
            "Okta_Contains",
            "Okta_RealmContains",
            "Okta_MembershipSync",
            "Okta_AgentMemberOf",
            "Okta_AgentPoolFor",
            "Okta_KeyOf",
            "Okta_SecretOf",
        }
    ),
    identity=Identity("Okta_User", ("{v}.enabled = true",), _enabled, "{enabled: true}"),
    containers=(Container("Okta_Group"),),
    membership=("Okta_MemberOf",),
    direct_rights=True,
    markers=("Okta_Organization",),
    applications=(Application("Okta_Application", (), _okta_application),),
)

GITHUB = Platform(
    name="GitHub",
    title="GitHub",
    aliases=("GH", "GitHound"),
    prefix="GH_",
    probabilities={
        # Structural: roles, teams, ownership and scopes.
        "GH_HasRole": 1.0,
        "GH_HasBaseRole": 1.0,
        "GH_MemberOf": 1.0,
        "GH_Owns": 1.0,
        "GH_InheritedFrom": 1.0,
        "GH_InstalledAs": 1.0,
        "GH_ScopedTo": 1.0,
        "GH_HasRunner": 1.0,
        # Roles over an enterprise, an organization or a repository.
        "GH_AdminTo": 0.95,
        "GH_ManageEnterpriseAdmins": 0.9,
        "GH_ManageEnterpriseOrganizationAdmins": 0.9,
        "GH_ManageEnterpriseMembers": 0.8,
        "GH_WriteOrganizationCustomOrgRole": 0.8,  # widen a role you hold; audited
        # Code. BloodHound has already evaluated branch protection for these.
        "GH_CanWriteBranch": 0.95,
        "GH_CanCreateBranch": 0.95,
        "GH_CanEditProtection": 0.9,
        # Workflows, runners and deployments: push a workflow, then have it run.
        "GH_CanPwnRequest": 0.75,
        "GH_CanUseRunner": 0.85,
        "GH_CanCreateRepositoryWithRunnerAccess": 0.8,
        "GH_CanInterceptJob": 0.5,  # the job has to be scheduled on that runner
        "GH_CanDeployToEnvironment": 0.85,
        "GH_CanEditEnvironment": 0.9,
        "GH_CanCreateEnvironment": 0.8,
        # Secrets and the cloud identities a workflow can become.
        "GH_CanAccessSecret": 0.9,
        "GH_HasSecret": 0.85,  # a workflow has to read it out of the masked log
        "GH_HasVariable": 0.85,
        "GH_CanReadSecret": 0.8,
        "GH_CanReadSecretScanningAlert": 0.95,
        "GH_ValidToken": 0.85,  # the token was active when it was checked; its scopes may be narrow
        "GH_CanRequestOIDCTokenFor": 0.85,
        "GH_CanAssumeIdentity": 0.85,
        # The identity provider's account signs in to the GitHub one. With personal accounts (not
        # managed users) SAML comes on top of the GitHub password, so it is not enough on its own.
        "GH_SyncedTo": 0.7,
    },
    structural=frozenset(
        {
            "GH_HasRole",
            "GH_HasBaseRole",
            "GH_MemberOf",
            "GH_Owns",
            "GH_InheritedFrom",
            "GH_InstalledAs",
            "GH_ScopedTo",
            "GH_HasRunner",
        }
    ),
    identity=Identity("GH_User"),  # the collector records no "enabled" for them
    containers=(
        Container("GH_Team"),
        Container("GH_OrgRole"),
        Container("GH_EnterpriseRole"),
        Container("GH_EnterpriseTeam"),
        # Several per repository: only those a user holds without a team are worth a search.
        Container("GH_RepoRole", "((s)<-[:GH_HasRole]-(:GH_User))"),
    ),
    membership=("GH_HasRole", "GH_HasBaseRole", "GH_MemberOf"),
    direct_rights=True,
    markers=("GH_Organization",),
)

CYBERARK = Platform(
    name="CyberArk",
    title="CyberArk",
    aliases=("CyberArkHound",),
    prefix="CyberArk_",
    probabilities={
        "CyberArk_SyncsToUser": 1.0,
        "CyberArk_SyncsToGroup": 1.0,
        "CyberArk_MemberOf": 1.0,
        "CyberArk_Contains": 1.0,
        "CyberArk_SyncsToADUser": 1.0,  # holding the vaulted credential is being that AD user
        "CyberArk_HasAccessTo": 0.9,  # retrieve/use the password; OTP or exclusive access may slow it down
        "CyberArk_CanRetrieveViaCCP": 0.85,  # needs code execution on an allowed application host
        # The vaulted credential signs in to that host, often as an administrator. The host is matched
        # by address, not tested.
        "CyberArk_CanConnect": 0.85,
        "CyberArk_CanGrantAccessTo": 0.8,  # grant yourself access first; audited
        "CyberArk_ManagedBy": 0.8,
        "CyberArk_CanHijackViaReconcile": 0.7,
    },
    structural=frozenset(
        {
            "CyberArk_SyncsToUser",
            "CyberArk_SyncsToGroup",
            "CyberArk_MemberOf",
            "CyberArk_Contains",
            "CyberArk_SyncsToADUser",
        }
    ),
    # enabled and suspended are only there when the vault reported them; component users are the
    # vault's own services (CPM, PVWA, PSM).
    identity=Identity(
        "CyberArk_User",
        (
            "({v}.enabled IS NULL OR {v}.enabled = true)",
            "({v}.suspended IS NULL OR {v}.suspended = false)",
            "({v}.componentUser IS NULL OR {v}.componentUser = false)",
        ),
        _vault_user,
    ),
    containers=(Container("CyberArk_Group"),),
    membership=("CyberArk_MemberOf",),
    direct_rights=True,
    markers=("CyberArk_Safe",),
)

MSSQL = Platform(
    name="MSSQL",
    title="SQL Server",
    aliases=("MSSQLHound", "SQL", "SQLServer", "SQL Server"),
    prefix="MSSQL_",
    probabilities={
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
        "MSSQL_HasDBScopedCred": 0.6,  # the stored credential may no longer be valid
        "MSSQL_HasMappedCred": 0.6,
        "MSSQL_HasProxyCred": 0.6,
        "MSSQL_CoerceAndRelayToMSSQL": 0.5,
    },
    structural=frozenset({"MSSQL_MemberOf", "MSSQL_Contains", "MSSQL_HasLogin"}),
    # Logins with a password of their own. Windows logins are AD principals, counted there. Server
    # roles are not start nodes, so a login's role membership is searched like a right it holds.
    identity=Identity("MSSQL_Login", ("{v}.isActiveDirectoryPrincipal = false", "{v}.disabled = false"), _sql_login),
    direct_rights=True,
    markers=("MSSQL_Server",),
)

SHAREHOUND = Platform(
    name="ShareHound",
    title="Network shares (ShareHound)",
    aliases=("Shares", "Share"),
    # Its kinds have no common prefix, and it ships no schema that marks them traversable. Only kinds
    # that give control of, or access to, the content are listed: reading attributes, listing a folder
    # or deleting a file does not get an attacker further.
    probabilities={
        # Structural: a host's administrator reads every share on it.
        "HostsNetworkShare": 1.0,
        "HasNetworkShare": 1.0,
        # Share and file permissions both allow it: what SMB really grants.
        "CanEffectiveRead": 0.95,
        "CanEffectiveWrite": 0.95,
        # File system permissions. The share's own may still be stricter.
        "CanNTFSGenericAll": 0.85,
        "CanNTFSGenericRead": 0.85,
        "CanNTFSGenericWrite": 0.85,
        "CanNTFSReadData": 0.85,
        "CanNTFSWriteData": 0.85,
        "CanNTFSAppendData": 0.7,
        "CanNTFSWriteDacl": 0.8,
        "CanNTFSWriteOwner": 0.8,
        # Share permissions. They are often left wide open while the file system refuses.
        "CanGenericAll": 0.7,
        "CanWriteDacl": 0.7,
        "CanWriteOwner": 0.7,
        "CanGenericRead": 0.6,
        "CanGenericWrite": 0.6,
        "CanShareRead": 0.6,
        "CanShareWrite": 0.6,
        "CanDsReadProperty": 0.6,
        "CanDsWriteProperty": 0.6,
        "CanDsWriteExtendedProperties": 0.6,
        "CanDsControlAccess": 0.5,
    },
    structural=frozenset({"HostsNetworkShare", "HasNetworkShare"}),
    markers=("NetworkShareSMB", "NetworkShareDFS", "NetworkShareHost", "Directory", "File"),
    sink=True,
)

#: In the order people are attributed: whoever has an AD account is counted there.
PLATFORMS: tuple[Platform, ...] = (ACTIVE_DIRECTORY, AZURE, OKTA, GITHUB, CYBERARK, MSSQL, SHAREHOUND)
BY_NAME: dict[str, Platform] = {p.name: p for p in PLATFORMS}
#: Every platform besides AD, whose relationships are always traversed.
EXTENSIONS: tuple[Platform, ...] = tuple(p for p in PLATFORMS if p is not ACTIVE_DIRECTORY)

_ALIASES = {alias.lower().rstrip("_"): p.name for p in PLATFORMS for alias in (p.name, *p.aliases)}

#: Calibration defaults of every kind outside AD's own tables.
EXTENSION_EDGE_PROBABILITY: dict[str, float] = {k: v for p in EXTENSIONS for k, v in p.probabilities.items()}
EXTENSION_STRUCTURAL_EDGES: frozenset[str] = frozenset().union(*(p.structural for p in EXTENSIONS))

#: Relationships into a CyberArk account that dual control can gate (CCP retrieval by applications is not).
DUAL_CONTROL_GATED_EDGES = frozenset({"CyberArk_HasAccessTo", "CyberArk_CanGrantAccessTo", "CyberArk_Contains"})


#: Kinds that describe the same step when they join the same two objects, so they are one chance, not
#: several: one sign-in recorded by both the Okta and the GitHub collector, or one access to a share or
#: file, which ShareHound writes down per permission (and once more as the effective result).
_SAME_STEP: dict[str, str] = {
    **dict.fromkeys(("Okta_OutboundSSO", "GH_SyncedTo"), "sign-in"),
    **dict.fromkeys(SHAREHOUND.probabilities, "share access"),
}


def same_step(kind: str) -> str:
    """The step a relationship kind describes: its own name, unless other kinds describe it too."""
    return _SAME_STEP.get(kind, kind)


def canonical_name(name: str) -> str:
    """``github``, ``GH`` and ``GitHound`` -> ``GitHub``. Unknown names are OpenGraph prefixes: kept as they are."""
    cleaned = name.strip().rstrip("_")
    return AUTO if cleaned.lower() == AUTO else _ALIASES.get(cleaned.lower(), cleaned)


def platform(name: str) -> Platform:
    """The record for ``name``; an extension this tool does not know is one that only paths cross."""
    known = BY_NAME.get(name)
    return known if known is not None else Platform(name=name, title=name, prefix=f"{name}_")


def platform_of_label(label: str) -> Platform | None:
    """The platform whose paths can start from this node kind."""
    return next((p for p in PLATFORMS if label in p.labels), None)


def application_of_label(label: str) -> Application | None:
    """The kind of application this node kind is, if it is one."""
    return next((a for p in PLATFORMS for a in p.applications if a.label == label), None)


#: Relationships that say what an object is or where it lives. They carry an attacker onwards, but nobody
#: can take them away without removing the object, so they are not a fix.
NOT_REMOVABLE: frozenset[str] = frozenset(
    {
        "Contains",
        "AZContains",
        "AZRunsAs",
        "Okta_Contains",
        "Okta_RealmContains",
        "Okta_AgentMemberOf",
        "Okta_AgentPoolFor",
        "Okta_KeyOf",
        "Okta_SecretOf",
        "GH_Owns",
        "GH_InheritedFrom",
        "GH_InstalledAs",
        "CyberArk_Contains",
        "MSSQL_Contains",
        "MSSQL_HostFor",
        "HostsNetworkShare",
        "HasNetworkShare",
    }
)

#: Microsoft Graph permissions of an application. BloodHound draws one relationship per object they reach
#: (``AZMGGrantRole`` points at every admin role), but the permission is granted, and removed, once.
GRAPH_PERMISSIONS: frozenset[str] = frozenset(
    {"AZMGAddMember", "AZMGAddOwner", "AZMGAddSecret", "AZMGGrantAppRoles", "AZMGGrantRole"}
)

#: Relationships that one holder gets from a single grant, whatever the number of targets: one change
#: removes them all.
ONE_GRANT: frozenset[str] = GRAPH_PERMISSIONS | {
    "Okta_SuperAdmin",
    "Okta_OrgAdmin",
    "Okta_AppAdmin",
    "Okta_GroupAdmin",
    "Okta_GroupMembershipAdmin",
    "Okta_HelpDeskAdmin",
    "Okta_MobileAdmin",
}

# --------------------------------------------------------------------------
# One person, several accounts
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class AccountLink:
    """Relationships from one account of a person (``source``) to another one (``target``).

    The person is counted at the source. Two platforms can point at each other (Okta signs in to
    Entra ID, and Entra ID to Okta): the ``reverse`` direction only counts when the other is absent.
    """

    source: str  # platform name
    target: str
    kinds: tuple[str, ...]
    reverse: bool = False


#: ``Okta_UserSync`` is not traversable (it gives no access), but it does say who owns both accounts.
ACCOUNT_LINKS: tuple[AccountLink, ...] = (
    AccountLink("AD", "Azure", ("SyncedToEntraUser",)),
    AccountLink("AD", "Okta", ("Okta_UserSync", "Okta_PasswordSync")),
    AccountLink("AD", "CyberArk", ("CyberArk_SyncsToUser",)),
    AccountLink("Okta", "Azure", ("Okta_OutboundSSO", "Okta_UserSync")),
    AccountLink("Okta", "Okta", ("Okta_OutboundSSO", "Okta_UserSync", "Okta_PasswordSync")),  # Org2Org
    AccountLink("Okta", "GitHub", ("Okta_OutboundSSO", "GH_SyncedTo")),
    AccountLink("Azure", "GitHub", ("GH_SyncedTo",)),
    AccountLink("Azure", "Okta", ("Okta_InboundSSO",), reverse=True),
    AccountLink("Okta", "AD", ("Okta_UserSync", "Okta_PasswordSync"), reverse=True),
)

#: Every relationship kind that joins two accounts of one person.
LINK_KINDS: frozenset[str] = frozenset(k for link in ACCOUNT_LINKS for k in link.kinds) | {"SyncedToADUser"}

# --------------------------------------------------------------------------
# Remediation pointers
# --------------------------------------------------------------------------

EXTENSION_HINTS: dict[str, str] = {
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
    "AZMGGrantRole": "Remove RoleManagement.ReadWrite.Directory from the application; it can make itself an admin.",
    "AZMGGrantAppRoles": "Remove AppRoleAssignment.ReadWrite.All from the application.",
    "AZMGAddMember": "Replace the application's tenant-wide group write permission; make privileged groups "
    "role-assignable.",
    "AZMGAddOwner": "Remove the application's tenant-wide write permission; let it own only what it manages.",
    "AZMGAddSecret": "Replace Application.ReadWrite.All with Application.ReadWrite.OwnedBy.",
    "AZContributor": "Remove the Contributor role assignment, or move it to a narrower scope.",
    "AZVMContributor": "Remove the role assignment, or move VMs with privileged identities out of its scope.",
    "AZManagedIdentity": "Reduce the managed identity's roles to what the workload needs.",
    "CyberArk_HasAccessTo": "Remove the safe/account permission, or move the account to a dual-control platform.",
    "CyberArk_CanGrantAccessTo": "Remove Manage Safe Members from non-Tier Zero identities.",
    "CyberArk_CanConnect": "Rotate the vaulted credential after each use, and limit which hosts it can sign in to.",
    "CyberArk_CanRetrieveViaCCP": "Restrict the application's allowed machines, OS users and certificates.",
    "CyberArk_SyncsToGroup": "Review which AD group is mapped to this CyberArk group.",
    "CyberArk_SyncsToADUser": "Keep Tier Zero credentials in dedicated, dual-control safes.",
    "MSSQL_HasLogin": "Remove the SQL login or reduce its server privileges.",
    "MSSQL_ControlServer": "Remove CONTROL SERVER / sysadmin; grant only what the application needs.",
    "MSSQL_ExecuteOnHost": "Disable xp_cmdshell/agent jobs or run SQL Server as a low-privilege account.",
    "MSSQL_LinkedAsAdmin": "Map the linked server to a low-privilege login instead of an administrator.",
    "MSSQL_HasMappedCred": "Delete the stored credential, or replace it with a low-privilege account.",
    "MSSQL_HasProxyCred": "Delete the agent proxy's credential, or replace it with a low-privilege account.",
    "MSSQL_HasDBScopedCred": "Delete the database scoped credential, or replace it with a low-privilege account.",
    "MSSQL_CoerceAndRelayToMSSQL": "Require Extended Protection and encryption on the SQL Server.",
    "Okta_MemberOf": "Review the Okta group membership, and which rule or app assigns it.",
    "Okta_MembershipSync": "Do not push groups that grant privileged access from a less protected directory.",
    "Okta_SuperAdmin": "Remove the Super Administrator role; use a custom role with only the rights needed.",
    "Okta_OrgAdmin": "Replace the Organization Administrator role with a scoped custom role.",
    "Okta_AppAdmin": "Scope the application administrator role to apps that do not lead to Tier Zero.",
    "Okta_ManageApp": "Scope the application administrator role to apps that do not lead to Tier Zero.",
    "Okta_GroupAdmin": "Scope the group administrator role to groups without privileged access.",
    "Okta_GroupMembershipAdmin": "Scope the role to groups without privileged access.",
    "Okta_AddMember": "Scope the role to groups without privileged access.",
    "Okta_HelpDeskAdmin": "Scope the help desk role to groups without administrators.",
    "Okta_ResetPassword": "Scope the role to groups without administrators.",
    "Okta_ResetFactors": "Scope the role to groups without administrators.",
    "Okta_ApiTokenFor": "Revoke the API token, or move it to a service account with a scoped role.",
    "Okta_ReadClientSecret": "Use private key JWT instead of client secrets, and limit who manages the app.",
    "Okta_HostsAgent": "Treat hosts that run an Okta agent as Tier Zero.",
    "Okta_PasswordSync": "Keep privileged Okta accounts out of the directory integration, and require phishing-"
    "resistant MFA.",
    "Okta_InboundSSO": "Require MFA in Okta too for privileged accounts that sign in through another provider.",
    "Okta_OutboundSSO": "Require phishing-resistant MFA in the app's sign-on policy.",
    "Okta_KerberosSSO": "Rotate the agentless SSO service account, use AES keys and limit its network zone.",
    "GH_HasRole": "Remove the role assignment, or give it through a team with fewer rights.",
    "GH_HasBaseRole": "Lower the base role, such as the organization's default repository permission.",
    "GH_MemberOf": "Review the team nesting: a child team inherits its parent's access.",
    "GH_AdminTo": "Lower the repository role from admin to write or maintain.",
    "GH_CanWriteBranch": "Protect the branch: require reviews, and do not let roles bypass them.",
    "GH_CanCreateBranch": "Limit secrets and cloud identities to protected branches or environments.",
    "GH_CanEditProtection": "Move branch protection to an organization ruleset the repository cannot edit.",
    "GH_CanPwnRequest": "Do not check out pull request code in pull_request_target workflows.",
    "GH_CanUseRunner": "Limit the runner group to the repositories that need it; use ephemeral runners.",
    "GH_CanInterceptJob": "Use ephemeral runners, and do not share them between trust levels.",
    "GH_CanDeployToEnvironment": "Require reviewers and a protected branch on the deployment environment.",
    "GH_HasSecret": "Replace the long-lived secret with OIDC, or move it to a protected environment.",
    "GH_CanAccessSecret": "Replace the long-lived secret with OIDC, or move it to a protected environment.",
    "GH_CanReadSecretScanningAlert": "Revoke the leaked secret, and limit who can read alerts.",
    "GH_ValidToken": "Revoke the leaked token.",
    "GH_CanAssumeIdentity": "Restrict the federated credential's subject to a protected branch or environment.",
    "GH_SyncedTo": "Require phishing-resistant MFA at the identity provider for GitHub administrators.",
    "HostsNetworkShare": "Move the sensitive share to a server with tighter administration.",
    "HasNetworkShare": "Move the sensitive content off this share, or stop sharing the folder.",
    "CanEffectiveRead": "Remove the read permission on the share or the folder.",
    "CanEffectiveWrite": "Remove the write permission on the share or the folder.",
}
