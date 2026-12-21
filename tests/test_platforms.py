"""Paths that start on, and cross, every platform: detection, start nodes, scores and settings."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from goodhound_enterprise import cli, cypher, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.base import QueryError
from goodhound_enterprise.backends.demo import DOMAIN_SID, DemoExecutor, build_demo_graph
from goodhound_enterprise.config import DEFAULT_EDGE_PROBABILITY, Settings, load_settings
from goodhound_enterprise.graph import Edge, Node
from goodhound_enterprise.platforms import (
    ACCOUNT_LINKS,
    BY_NAME,
    DUAL_CONTROL_GATED_EDGES,
    EXTENSION_EDGE_PROBABILITY,
    EXTENSION_HINTS,
    EXTENSIONS,
    PLATFORMS,
    canonical_name,
    platform_of_label,
)
from goodhound_enterprise.risk import RiskContext
from goodhound_enterprise.source import CypherGraphSource

ALL = [p.name for p in PLATFORMS]


def settings(**kw):
    kw.setdefault("sensitivity_trials", 0)
    return Settings(rate_limit=0, session_half_life_days=0, per_action_detection=0, **kw)


async def run(platforms=ALL, executor=None, **kw):
    executor = executor or DemoExecutor(build_demo_graph(platforms=platforms))
    result = await analyse(CypherGraphSource(executor, settings(**kw)), tenant="demo")
    return result, executor


def by_start(result):
    return {re.split("@", r.path.start.name)[0]: r for r in result.all_paths}


# ---------------------------------------------------------------- the tables


def test_tables_are_consistent():
    seen: set[str] = set(DEFAULT_EDGE_PROBABILITY)
    for p in EXTENSIONS:
        assert p.structural <= set(p.probabilities), p.name
        for kind, value in p.probabilities.items():
            assert (value == 1.0) == (kind in p.structural), kind  # certain exactly when it takes no action
            assert 0 < value <= 1 and p.owns_kind(kind)
        assert not seen & set(p.probabilities), "a kind belongs to one platform"
        seen |= set(p.probabilities)
        assert set(p.membership) <= p.structural
    assert set(EXTENSION_HINTS) <= seen and seen >= DUAL_CONTROL_GATED_EDGES
    for p in PLATFORMS:
        for label in p.labels:
            assert platform_of_label(label) is p
    for link in ACCOUNT_LINKS:
        assert BY_NAME[link.source].identity and BY_NAME[link.target].identity


def test_names_and_aliases():
    names = ["github", "GH", "GH_", "GitHound", "okta", "Entra ID", "AZ", "cyberarkhound", "MSSQLHound", "shares"]
    assert [canonical_name(n) for n in names] == [
        *["GitHub"] * 4,
        "Okta",
        *["Azure"] * 2,
        "CyberArk",
        "MSSQL",
        "ShareHound",
    ]
    assert canonical_name("AWS_") == "AWS" and canonical_name("Auto") == "auto"
    assert BY_NAME["Okta"].owns_kind("Okta_SomethingNew") and not BY_NAME["Okta"].owns_kind("Okta_")


def test_settings():
    assert Settings().platforms == ["auto"] and Settings().start_from == []
    s = Settings(platforms=["GH", "ad", "github"], start_from=["GitHub"])
    assert s.platforms == ["AD", "GitHub"] and s.start_from == ["GitHub"]
    assert s.may_start_on("GitHub") and not s.may_start_on("AD")
    assert all(Settings().may_start_on(n) for n in ALL)
    # A domain filter is about AD, so attacks then start there unless told otherwise.
    assert not Settings(domain_sid="S-1").may_start_on("Okta")
    assert Settings(domain_sid="S-1", start_from=["Okta"]).may_start_on("Okta")
    prints = {Settings(**kw).fingerprint() for kw in ({}, {"platforms": ["AD"]}, {"start_from": ["AD"]})}
    assert len(prints) == 3  # an interrupted run is only resumed with the same scope


def test_command_line_and_config_file(tmp_path):
    def parsed(*args):
        return cli._settings(cli.build_parser().parse_args(["run", "--backend", "demo", *args]))

    assert parsed().platforms == ["auto"] and parsed().start_from == []
    assert parsed("--platform", "okta,github", "--platform", "SQL").platforms == ["Okta", "GitHub", "MSSQL"]
    assert parsed("--start-from", "AD").start_from == ["AD"]
    assert parsed("--opengraph", "CyberArk", "--azure").platforms == ["Azure", "CyberArk"]  # the older names

    config = tmp_path / "c.toml"
    config.write_text('platforms = ["Okta"]\nstart_from = ["okta"]\n')
    assert load_settings(config).platforms == ["Okta"] and load_settings(config).start_from == ["Okta"]
    config.write_text('opengraph = ["CyberArk"]\nazure = true\n')
    assert load_settings(config).platforms == ["Azure", "CyberArk"]
    for text, message in (('azure = "yes"', "azure must be"), ('opengraph = "CyberArk"', "opengraph must be")):
        config.write_text(text)
        with pytest.raises(ValueError, match=message):
            load_settings(config)


# ---------------------------------------------------------------- where attacks start


async def test_attacks_start_on_every_platform_by_default():
    result, executor = await run()
    assert set(result.platforms) == {"Azure", "Okta", "GitHub", "CyberArk", "MSSQL", "ShareHound"}
    assert {"AD", "Azure", "Okta", "GitHub", "MSSQL"} <= {r.platform for r in result.all_paths}
    rows = by_start(result)
    # Outside support agents have no AD account: only a search that starts in Okta sees them.
    desk = rows["EXTERNAL SUPPORT DESK"]
    assert (desk.platform, desk.start_label, desk.members) == ("Okta", "Okta_Group", 30)
    assert [h.kind for h in desk.path.hops][:4] == [
        "Okta_HelpDeskAdmin",
        "Okta_MemberOf",
        "Okta_MembershipSync",
        "AdminTo",
    ]
    server_admins = rows["SERVER ADMINS"].reach
    # Membership and group push cost nothing. The engineer they reset is also a developer on GitHub, a
    # second route: one sign-in (0.85), though both Okta and GitHub have a relationship for it.
    github = 0.85 * 0.95 * 0.85
    assert desk.reach == pytest.approx(0.8 * (1 - (1 - server_admins) * (1 - github)))
    # A right held by one account, and a login with a password of its own.
    assert rows["USER0120"].is_account and rows["USER0120"].reach == pytest.approx(0.95 * server_admins)
    assert rows["LEGACY_APP"].reach == pytest.approx(0.9 * 0.8 * 0.6)  # ControlServer, ExecuteOnHost, HasSession
    # GitHub: roles are free, reading the alert and using the token are not.
    assert rows["CONTOSO/DEVELOPERS"].reach == rows["CONTOSO/API/WRITE"].reach == pytest.approx(0.95 * 0.85)
    for q in executor.log:
        cypher.assert_hunter_safe(q)
    json.loads(report.to_json(result))


async def test_start_from_ad_only():
    result, executor = await run(start_from=["AD"])
    assert {r.platform for r in result.all_paths} == {"AD"} and result.population == "users"
    assert list(result.starts) == ["AD"] and result.total_enabled_users == 387
    assert len(result.platforms) == 6  # the other platforms are still crossed
    assert not any(re.search(r"\(s:(Okta|GH|AZ|MSSQL)", q) for q in executor.log)
    summary = dict(report._summary(result))
    assert summary["Attacks can start on"] == "Active Directory"
    assert summary["Enabled non-Tier Zero users"] == "387"


async def test_start_from_a_platform_other_than_ad():
    result, _ = await run(start_from=["GitHub"])
    assert set(by_start(result)) == {"CONTOSO/DEVELOPERS", "CONTOSO/API/WRITE"}
    assert result.total_enabled_users == 50 and result.population == "people"
    with pytest.raises(QueryError, match="Okta, which this tenant does not have"):
        await run(platforms=(), start_from=["Okta"])


async def test_ad_figures_do_not_depend_on_the_redesign():
    """The figures published for the AD demo tenant, with the ageing and detection defaults."""
    for kw in ({"platforms": ["AD"]}, {}):  # naming AD, or finding nothing else
        executor = DemoExecutor(sessions_seen=datetime(2026, 11, 5, 22, tzinfo=UTC))
        source = CypherGraphSource(executor, Settings(rate_limit=0, sensitivity_trials=0, **kw))
        result = await analyse(source, tenant="demo", now=datetime(2026, 11, 6, 18, 42, 59, tzinfo=UTC))
        assert result.population == "users" and result.platforms == {} and result.total_enabled_users == 386
        assert result.exposure == pytest.approx(38.97)
        assert result.plan[0].exposure_after == pytest.approx(22.99)


# ---------------------------------------------------------------- finding the platforms


async def test_only_platforms_in_the_tenant_are_queried():
    result, executor = await run(platforms=["Okta"])
    assert list(result.platforms) == ["Okta"]
    path_queries = [q for q in executor.log if "hortestPath" in q]
    assert path_queries and not any(re.search(r"GH_|AZ|MSSQL_|CyberArk_|CanEffective", q) for q in path_queries)


async def test_a_configured_probability_does_not_send_an_absent_platforms_kind():
    probabilities = {**DEFAULT_EDGE_PROBABILITY, "GH_CanWriteBranch": 0.5, "CustomEdge": 0.4}
    _, executor = await run(platforms=["Okta"], edge_probability=probabilities)
    assert not any("GH_CanWriteBranch" in q for q in executor.log)
    assert any("CustomEdge" in q for q in executor.log)  # the user's own kind, on no known platform


async def test_shares_only_matter_when_one_is_a_target():
    with_vault = build_demo_graph(platforms=["ShareHound"])
    result, _ = await run(executor=DemoExecutor(with_vault))
    assert by_start(result)["MARKETING"].path.hops[-1].kind == "CanEffectiveRead"
    vault = with_vault.by_oid["FILE-FS01-IT-ADMINS.KDBX-DEMO"]
    vault.tier_zero = False
    result, _ = await run(executor=DemoExecutor(with_vault))
    assert result.platforms == {} and "MARKETING" not in by_start(result)
    # ... or the object asked about.
    result, _ = await run(executor=DemoExecutor(with_vault), target_objectid=vault.objectid)
    assert "ShareHound" in result.platforms and by_start(result)["MARKETING"].reach == pytest.approx(0.95)
    # Several permissions on one file are one access, not several chances.
    with_vault.link(with_vault.by_oid[f"{DOMAIN_SID}-1208"], "CanNTFSGenericRead", vault)
    result, _ = await run(executor=DemoExecutor(with_vault), target_objectid=vault.objectid)
    assert by_start(result)["MARKETING"].reach == pytest.approx(0.95)


async def test_the_catalog_decides_which_kinds_are_sent():
    class WithCatalog(DemoExecutor):
        async def relationship_catalog(self):
            return {
                "Okta_MemberOf": True,
                "Okta_HelpDeskAdmin": True,
                "Okta_NewTechnique": True,
                "Okta_MembershipSync": True,
                "Okta_UserSync": False,  # not traversable, but it still says who owns both accounts
                "Okta_AppAdmin": False,
            }

    executor = WithCatalog(build_demo_graph(platforms=["Okta"]))
    result, _ = await run(executor=executor)
    assert result.platforms["Okta"] == [
        "Okta_HelpDeskAdmin",
        "Okta_MemberOf",
        "Okta_MembershipSync",
        "Okta_NewTechnique",
    ]
    assert not any("Okta_AppAdmin" in q or "Okta_PasswordSync" in q for q in executor.log)
    assert any("Okta_UserSync" in q for q in executor.log)
    assert not any("Okta_UserSync" in q for q in executor.log if "hortestPath" in q)
    assert result.total_enabled_users == 386 + 30  # still one person each


async def test_a_refused_start_kind_is_reported_not_fatal():
    class NoTeams(DemoExecutor):
        async def run(self, query):
            if query.startswith("MATCH (s:GH_RepoRole)"):
                raise QueryError("pattern predicates are not supported")
            return await super().run(query)

    result, _ = await run(executor=NoTeams(build_demo_graph(platforms=["GitHub"])))
    assert result.unlisted_starts == ["GH_RepoRole"] and "CONTOSO/DEVELOPERS" in by_start(result)
    assert dict(report._summary(result))["Start nodes the backend refused to list"] == "GH_RepoRole"


async def test_direct_rights_are_paged(monkeypatch):
    """Every holder is found, whole, also when their relationships straddle two pages."""
    g = build_demo_graph(platforms=["Okta"])
    operations = g.by_oid["OKTAGROUP-OPERATIONS-DEMO"]
    accounts = [n for n in g.nodes.values() if n.kind == "Okta_User" and n.enabled][:90]
    for n in accounts:
        for kind in ("Okta_AddMember", "Okta_GroupAdmin", "Okta_GroupMembershipAdmin"):
            if (kind, operations.id) not in g.out.get(n.id, []):
                g.link(n, kind, operations)
    result, executor = await run(executor=DemoExecutor(g))
    held = {r.path.start.objectid: r for r in result.all_paths if r.start_label == "Okta_User"}
    assert {n.objectid for n in accounts} <= set(held)
    assert {len([e for e in held[n.objectid].graph.keys if e[0] == n.objectid]) for n in accounts} == {3}
    listings = [q for q in executor.log if q.startswith("MATCH p=(s:Okta_User)-[")]
    assert 3 <= len(listings) <= 5  # not one per account


# ---------------------------------------------------------------- approval per access (CyberArk)


def test_an_access_permission_states_whether_it_needs_approval():
    ctx = RiskContext(Settings(), datetime.now(UTC), frozenset({("windual", "V1")}))
    account = Node("1", "CAACCOUNT-1_1-V1", "ADM", "CyberArk_Account", properties={"platformId": "WinDual"})
    other = Node("2", "CAACCOUNT-1_2-V1", "ADM", "CyberArk_Account", properties={"platformId": "Plain"})

    def gate(target, **props):
        return ctx.approval_gate(Edge("0", target.id, "CyberArk_HasAccessTo", properties=props), target)

    assert gate(account) and not gate(other)  # by platform
    assert gate(account, requiresApproval=False) is None  # may access without confirmation
    assert gate(other, requiresApproval=True) is not None
    assert ctx.approval_gate(Edge("0", "1", "CyberArk_CanRetrieveViaCCP"), account) is None


async def test_targeting_an_object_on_another_platform():
    result, _ = await run(target_objectid="OKTAGROUP-OPERATIONS-DEMO")
    rows = by_start(result)
    assert result.target_members == 1  # the engineer, counted at their AD account
    assert rows["EXTERNAL SUPPORT DESK"].reach == pytest.approx(0.8)
    assert rows["USER0120"].reach == pytest.approx(0.95)
    assert f"{DOMAIN_SID}-513" not in {r.path.start.objectid for r in result.all_paths}


async def test_everyone_on_a_platform_has_its_universal_groups_routes():
    """Okta's Everyone is to Okta what Domain Users is to AD: its routes add to every other Okta group's."""
    g = build_demo_graph(platforms=["Okta"])
    plain, _ = await run(executor=DemoExecutor(g))
    g.link(g.by_oid["OKTAGROUP-EVERYONE-DEMO"], "Okta_AddMember", g.by_oid["OKTAGROUP-OPERATIONS-DEMO"])
    result, _ = await run(executor=DemoExecutor(g))
    rows = by_start(result)
    assert rows["EVERYONE"].members == 319
    desk = rows["EXTERNAL SUPPORT DESK"]
    assert desk.exposure_reach > desk.reach == by_start(plain)["EXTERNAL SUPPORT DESK"].reach
    # Not to AD's groups: people there are not all in Okta.
    assert rows["FINANCE"].exposure_reach == by_start(plain)["FINANCE"].exposure_reach


def test_the_documented_tables_are_the_ones_in_use():
    doc = (Path(__file__).parent.parent / "docs" / "PLATFORMS.md").read_text()
    documented = {
        kind: float(value)
        for value, kinds in re.findall(r"^\| ([\d.]+) \| (.+) \|$", doc, re.MULTILINE)
        for kind in kinds.split(", ")
    }
    assert documented == EXTENSION_EDGE_PROBABILITY
