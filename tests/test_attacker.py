"""The attacker's view: starting points, the order of paths and fixes, and what its report may claim."""

import itertools
import json
import random

import pytest

from goodhound_enterprise import attacker_report, cli
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.attacker import attacker_view
from goodhound_enterprise.backends.base import QueryError, RetryableQueryError
from goodhound_enterprise.backends.demo import DemoExecutor, DemoGraph, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.graph import Node
from goodhound_enterprise.platforms import AZURE, NOT_REMOVABLE, OWNER_MICROSOFT, OWNER_OWN, OWNER_UNKNOWN, OWNER_VENDOR
from goodhound_enterprise.risk import AttackGraph, GEdge, _union_probability
from goodhound_enterprise.source import CypherGraphSource

TENANT_ID = "AAAAAAAA-0000-4000-8000-000000000001"
VENDOR_ID = "bbbbbbbb-0000-4000-8000-000000000001"


def settings(**kw):
    kw.setdefault("per_action_detection", 0)
    return Settings(rate_limit=0, session_half_life_days=0, **kw)


async def view(graph=None, *, executor=None, config=None, **kw):
    executor = executor or DemoExecutor(graph or build_demo_graph(platforms=["Azure", "Okta"]))
    source = CypherGraphSource(executor, config or settings(), retries=1)
    return await attacker_view(source, tenant="demo", **kw)


def tenant():
    g = DemoGraph()
    return g, g.add("T", "CORP", "AZTenant", tier_zero=True)


def app(g, name, home=VENDOR_ID, kind="Application", **kw):
    properties = {"tenantid": TENANT_ID, "appownerorganizationid": home, "serviceprincipaltype": kind}
    return g.add(name, name, "AZServicePrincipal", properties=properties, **kw)


# ---------------------------------------------------------------- the order of the paths


def random_graph(rng):
    ids = ["s", *"abcde", "t", "u"]
    nodes = {i: Node(i, i, i, "Group", ("Group",), i in "tu") for i in ids}
    edges = []
    for src, dst in itertools.permutations(ids, 2):
        if src not in "tu" and dst != "s" and rng.random() < 0.4:
            gates = (("shared-control-x", 0.5),) if rng.random() < 0.4 else ()
            edges.append(GEdge(src, dst, "GenericAll", rng.uniform(0.2, 1.0), 1, None, gates))
    return AttackGraph.from_edges(nodes["s"], nodes, edges)


def test_likeliest_paths_match_enumerating_every_path_also_with_a_shared_control():
    rng, checked = random.Random(7), 0
    for _ in range(60):
        graph = random_graph(rng)
        if graph is None:
            continue
        graph._enumerate(10_000)
        every = sorted((_union_probability([ev], graph._event_p) for ev in graph._path_events), reverse=True)
        ranked, complete = graph.likeliest_paths(8)
        assert complete
        assert [r.path.probability for r in ranked] == pytest.approx(every[:8])
        assert len({r.path.uid for r in ranked}) == len(ranked)
        assert ranked[-1].so_far == pytest.approx(_union_probability([r.events for r in ranked], graph._event_p))
        checked += len(ranked) > 3
    assert checked > 20


def test_a_search_that_is_cut_short_says_so():
    graph = next(g for g in map(random_graph, map(random.Random, range(50))) if g and len(g.edges) > 12)
    assert graph.likeliest_paths(8, max_steps=1)[1] is False


# ---------------------------------------------------------------- applications


@pytest.mark.parametrize(
    ("home", "owner"),
    [
        (VENDOR_ID, OWNER_VENDOR),
        (TENANT_ID.lower(), OWNER_OWN),
        ("f8cdef31-a31e-4b4a-93e4-5f571e91255a", OWNER_MICROSOFT),
        ("", OWNER_UNKNOWN),
        (None, OWNER_UNKNOWN),
    ],
)
def test_the_owner_of_an_application(home, owner):
    assert AZURE.applications[0].owner({"tenantid": TENANT_ID, "appownerorganizationid": home}) == owner


async def test_vendor_applications_of_the_demo():
    v = await view(apps="vendor")
    assert [s.node.name.partition("@")[0] for s in v.starts] == ["NORTHWIND REMOTE SUPPORT", "FABRIKAM CLOUD BACKUP"]
    assert [s.node.name for s in v.targets] == ["ADATUM DIRECTORY SYNC@CONTOSO"]
    assert v.apps_searched == 3 and dict(v.apps_skipped) == {OWNER_OWN: 1}
    first = v.starts[0]
    assert [r.so_far for r in first.routes] == sorted(r.so_far for r in first.routes)
    assert first.routes[-1].so_far == pytest.approx(first.chance)  # all four paths are listed
    assert v.fixes[0].kinds == ["AZMGGrantRole"] and v.fixes[0].routes_blocked == 3
    assert v.fixes[-1].left == 0


async def test_only_applications_an_attacker_could_use():
    g, target = tenant()
    for node in (
        app(g, "VENDOR"),
        app(g, "DISABLED", enabled=False),
        app(g, "MANAGED", kind="ManagedIdentity"),
        app(g, "GRAPH", "f8cdef31-a31e-4b4a-93e4-5f571e91255a"),
    ):
        g.link(node, "AZMGGrantRole", target)
    assert [s.node.name for s in (await view(g, apps="vendor")).starts] == ["VENDOR"]
    assert {s.node.name for s in (await view(g, apps="all")).starts} == {"VENDOR", "GRAPH"}


async def test_okta_applications():
    g = DemoGraph()
    org = g.add("ORG", "OKTA", "Okta_Organization", tier_zero=True)
    for name, status in (("LIVE", "ACTIVE"), ("OLD", "INACTIVE")):
        g.link(g.add(name, name, "Okta_Application", properties={"status": status}), "Okta_SuperAdmin", org)
    v = await view(g, apps="all")
    assert [s.node.name for s in v.starts] == ["LIVE"]


async def test_no_applications_is_an_error_not_good_news():
    with pytest.raises(QueryError, match="No application.*Platforms searched: Active Directory"):
        await view(build_demo_graph(), apps="vendor")


async def test_a_domain_in_the_configuration_does_not_hide_applications():
    v = await view(apps="vendor", config=settings(domain_sid="S-1-5-21-1-2-3"))
    assert len(v.starts) == 2


# ---------------------------------------------------------------- named starting points


async def test_an_object_by_name_or_objectid():
    by_name = await view(start_from=["user0007@contoso.local"])
    by_id = await view(start_from=[by_name.starts[0].node.objectid])
    assert by_name.starts[0].node.name == "USER0007@CONTOSO.LOCAL"
    assert by_id.starts[0].chance == by_name.starts[0].chance
    with pytest.raises(QueryError, match="No object"):
        await view(start_from=["NOBODY"])


async def test_an_ambiguous_name_lists_the_candidates():
    g, _ = tenant()
    g.add("ONE", "SAME", "AZGroup")
    g.add("TWO", "SAME", "AZGroup")
    with pytest.raises(QueryError, match="ONE.*TWO"):
        await view(g, start_from=["SAME"])


async def test_a_tier_zero_object_needs_no_path():
    v = await view(start_from=["ADATUM DIRECTORY SYNC@CONTOSO"])
    assert not v.starts and len(v.targets) == 1
    assert "needs no path" in attacker_report.to_stdout(v)


async def test_the_chance_from_a_group_is_the_reach_run_reports():
    graph = build_demo_graph(platforms=["Azure", "Okta"])
    result = await analyse(CypherGraphSource(DemoExecutor(graph), settings(sensitivity_trials=0)), tenant="demo")
    row = next(r for r in result.all_paths if r.path.start.name.startswith("SQL ADMINS"))
    v = await view(graph, start_from=["SQL ADMINS@CONTOSO.LOCAL"])
    assert v.starts[0].chance == pytest.approx(row.reach)
    assert v.starts[0].routes[0].path.uid == row.path.uid


async def test_named_starting_points_are_always_listed():
    v = await view(start_from=["FABRIKAM CLOUD BACKUP@CONTOSO"], apps="vendor", results=1)
    assert [s.node.name.partition("@")[0] for s in v.listed] == ["NORTHWIND REMOTE SUPPORT", "FABRIKAM CLOUD BACKUP"]


# ---------------------------------------------------------------- fixes


async def test_fixes_nobody_can_make_are_not_offered():
    v = await view(start_from=["USER0200@CONTOSO.LOCAL"])  # nothing but Domain Users
    assert v.starts[0].routes[0].path.hops[0].kind == "MemberOf"
    assert v.fixes and all("DOMAIN USERS" not in f.target for f in v.fixes)
    g, target = tenant()
    registration = g.add("REG", "REG", "AZApp")
    principal = app(g, "SP")
    g.link(registration, "AZRunsAs", principal)
    g.link(principal, "AZMGGrantRole", target)
    fixes = (await view(g, start_from=["REG"])).fixes
    assert [f.kinds for f in fixes] == [["AZMGGrantRole"]]
    assert "AZRunsAs" in NOT_REMOVABLE


async def test_the_first_fix_is_the_best_single_removal():
    v = await view(apps="all")
    best = min(
        sum(s.graph.reach(v.settings, [key]).probability for s in v.starts) / len(v.starts)
        for s in v.starts
        for key in s.graph.keys
        if key[1] not in NOT_REMOVABLE
    )
    assert v.fixes[0].left == pytest.approx(best)


def broad_application(g, *kinds, count=6):
    """An application with tenant-wide permissions: BloodHound draws one relationship per object."""
    vendor = app(g, "VENDOR")
    for kind in kinds:
        for i in range(count):
            role = g.add(f"{kind}-{i}", f"{kind} {i}", "AZRole", tier_zero=True)
            g.link(vendor, kind, role)
    return vendor


async def test_a_permission_over_every_admin_role_is_one_fix():
    g, _ = tenant()
    broad_application(g, "AZMGGrantRole")
    v = await view(g, apps="vendor")
    assert [(len(f.hops), f.left) for f in v.fixes] == [(6, 0.0)]
    assert v.fixes[0].text == "VENDOR - AZMGGrantRole -> AZMGGrantRole 0 and 5 more"
    assert v.fixes[0].routes_blocked == len(v.routes) == 5
    doc = json.loads(attacker_report.to_json(v))["fixes"][0]
    assert doc["kinds"] == ["AZMGGrantRole"] and len(doc["targets"]) == 6 and doc["query"].endswith("LIMIT 100")
    assert "is one fix" in attacker_report.to_markdown(v) and "and 5 more" in attacker_report.to_html(v)


async def test_several_broad_permissions_go_together_when_no_single_one_helps():
    g, _ = tenant()
    broad_application(g, "AZMGGrantRole", "AZMGAddMember")
    fixes = (await view(g, apps="vendor")).fixes
    assert [f.kinds for f in fixes] == [["AZMGAddMember", "AZMGGrantRole"]] and fixes[0].left == 0


async def test_the_headline_says_when_no_single_change_helps():
    g, target = tenant()
    vendor = app(g, "VENDOR")
    for i in range(6):
        group = g.add(f"G{i}", f"G{i}", "AZGroup")
        g.link(vendor, "AZMemberOf", group)
        g.link(group, "AZGlobalAdmin", target)
    v = await view(g, apps="vendor")
    assert not v.fixes and "No single change" in attacker_report.to_stdout(v)


# ---------------------------------------------------------------- incomplete searches


class Rejecting(DemoExecutor):
    """Refuses the queries that ``refuse`` picks, for good or as a timeout."""

    def __init__(self, graph, refuse, error=QueryError):
        super().__init__(graph)
        self.refuse, self.error = refuse, error

    async def run(self, query):
        if self.refuse(query):
            raise self.error("refused")
        return await super().run(query)


async def test_applications_without_rights_are_not_counted_when_asked_one_by_one():
    g, target = tenant()
    g.link(app(g, "VENDOR"), "AZMGGrantRole", target)
    app(g, "IDLE")
    app(g, "GRAPH", "f8cdef31-a31e-4b4a-93e4-5f571e91255a")
    refusing = Rejecting(g, lambda q: "ORDER BY s.objectid" in q and "RETURN p" in q)
    v = await view(executor=refusing, apps="vendor")
    assert len(v.starts) == v.apps_searched == 1 and not v.apps_skipped


async def test_a_failed_search_for_likelier_paths_is_reported():
    graph = build_demo_graph()
    refusing = Rejecting(graph, lambda q: "hortestPath" in q and "HasSession" not in q, RetryableQueryError)
    v = await view(executor=refusing, start_from=["DOMAIN USERS@CONTOSO.LOCAL"])
    assert v.starts[0].incomplete and "paths may be missing" in attacker_report.to_stdout(v)


async def test_no_path_is_not_an_all_clear_when_longer_ones_cannot_be_searched():
    g, target = tenant()
    at = app(g, "VENDOR")
    for i in range(5):
        group = g.add(f"G{i}", f"G{i}", "AZGroup")
        g.link(at, "AZMemberOf", group)
        at = group
    g.link(at, "AZGlobalAdmin", target)
    refusing = Rejecting(g, lambda q: "hortestPath" in q and "Tag_Tier_Zero))" not in q)
    v = await view(executor=refusing, start_from=["VENDOR"], config=settings(max_hops=3))
    assert v.without[0].incomplete and "not an all-clear" in attacker_report.to_stdout(v)


async def test_a_tier_zero_object_does_not_hide_what_happened_to_the_others():
    v = await view(start_from=["ADATUM DIRECTORY SYNC@CONTOSO", "TAILWIND SURVEYS@CONTOSO"])
    assert "From TAILWIND SURVEYS@CONTOSO: no path to Tier Zero was found" in attacker_report.to_stdout(v)


class Failing(DemoExecutor):
    def __init__(self, graph, text):
        super().__init__(graph)
        self.text = text

    async def run(self, query):
        if self.text in query and "hortestPath" in query:
            raise RetryableQueryError("query_timed_out")
        return await super().run(query)


async def test_a_failed_query_is_not_an_all_clear():
    g, target = tenant()
    vendor, group = app(g, "VENDOR"), g.add("GROUP", "GROUP", "AZGroup")
    g.link(vendor, "AZMemberOf", group)
    g.link(group, "AZGlobalAdmin", target)
    v = await view(executor=Failing(g, "'GROUP'"), start_from=["VENDOR"])
    assert not v.starts and v.without[0].incomplete
    assert "not an all-clear" in attacker_report.to_stdout(v)


async def test_a_path_beyond_the_hop_limit_is_joined():
    g, target = tenant()
    at = app(g, "VENDOR")
    for i in range(5):
        group = g.add(f"G{i}", f"G{i}", "AZGroup")
        g.link(at, "AZMemberOf", group)
        at = group
    g.link(at, "AZGlobalAdmin", target)
    joined = await view(g, start_from=["VENDOR"], config=settings(max_hops=3))
    assert joined.starts[0].routes[0].path.length == 6
    cut = await view(g, start_from=["VENDOR"], config=settings(max_hops=2))
    assert not cut.starts and cut.without[0].hop_limited
    assert "not an all-clear" in attacker_report.to_stdout(cut)


# ---------------------------------------------------------------- reports and the command


async def test_reports_state_the_assumptions_and_escape_names():
    g, target = tenant()
    g.link(app(g, "<b>|EVIL"), "AZMGGrantRole", target)
    v = await view(g, apps="vendor")
    html, md = attacker_report.to_html(v), attacker_report.to_markdown(v)
    assert "<b>|EVIL" not in html and "&lt;b&gt;|EVIL" in html
    assert "\\<b>\\|EVIL" in md
    doc = json.loads(attacker_report.to_json(v))
    assert doc["starting_points"][0]["application_owner"] == "vendor"
    for text in (html, md, attacker_report.to_stdout(v)):
        assert "does not predict" in text and "Assumption" in text


def test_the_command_writes_its_own_files_and_no_history(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = cli.main(["attacker-view", "--backend", "demo", "--from-apps", "-d", "out", *"-o stdout -o json".split()])
    assert code == 0 and "PATHS TO CLOSE FIRST" in capsys.readouterr().out
    assert [p.name.endswith("_AttackerView.json") for p in (tmp_path / "out").iterdir()] == [True]
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


@pytest.mark.parametrize("options", [[], ["--from-apps", "--paths", "13"], ["--from", " "]])
def test_the_command_refuses_what_it_cannot_do(options, tmp_path, capsys):
    assert cli.main(["attacker-view", "--backend", "demo", "-d", str(tmp_path), *options]) == 2
    assert "error:" in capsys.readouterr().err
