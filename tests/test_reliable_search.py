"""The reliable-relationship search: the shortest path to Tier Zero is not always the most likely one."""

import asyncio
import json

import pytest

import goodhound_enterprise.source as src
from goodhound_enterprise import cli, cypher, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.base import QueryError, RetryableQueryError
from goodhound_enterprise.backends.demo import DOMAIN_SID, DemoExecutor, DemoGraph, build_demo_graph
from goodhound_enterprise.config import Settings, load_settings
from goodhound_enterprise.fleet.gateway import Gateway
from goodhound_enterprise.source import CypherGraphSource

D = 0.95
RDP, SESSION, WRITE, GENERIC_ALL = 0.4 * D, 0.6 * D, 0.9 * D, 0.9 * D
DOMAIN_USERS, APP01, KLEE = f"{DOMAIN_SID}-513", f"{DOMAIN_SID}-1303", f"{DOMAIN_SID}-1106"
#: Domain Users' reach when both its 2-hop RDP + session route and the 3-hop ACL detour count.
BOTH_ROUTES = 1 - (1 - RDP * SESSION) * (1 - WRITE * GENERIC_ALL)


def acl_detour(g: DemoGraph | None = None) -> DemoGraph:
    """Domain Users can write a service account that sits in a group with GenericAll on a Tier Zero admin.

    Three reliable hops, one longer than Domain Users' existing CanRDP -> HasSession path, so
    allShortestPaths never returns them.
    """
    g = g or build_demo_graph()
    svc = g.add("1402", "SVC_BACKUP", "User")
    ops = g.add("1211", "BACKUP OPERATORS", "Group")
    g.link(g.by_oid[DOMAIN_USERS], "GenericWrite", svc)
    g.link(svc, "MemberOf", ops)
    g.link(ops, "GenericAll", g.by_oid[KLEE])
    return g


def is_reliable_query(query: str) -> bool:
    """A path query that leaves out the unreliable kinds (the first search includes every kind)."""
    return "shortestpath" in query.lower() and "(w:Group)" not in query and "CanRDP" not in query


async def run(graph=None, executor=None, **settings_kw):
    settings_kw.setdefault("session_half_life_days", 0)
    executor = executor or DemoExecutor(graph)
    source = CypherGraphSource(executor, Settings(rate_limit=0, **settings_kw))
    return await analyse(source, tenant="demo", results=5), executor


def by_start(result):
    return {r.path.start.name.split("@")[0]: r for r in result.all_paths}


async def test_a_longer_reliable_path_is_found_and_counted():
    result, executor = await run(acl_detour())
    du = by_start(result)["DOMAIN USERS"]
    assert du.reach == pytest.approx(BOTH_ROUTES) and du.paths == 2
    # The most likely path is the longer one.
    assert [h.kind for h in du.path.hops] == ["GenericWrite", "MemberOf", "GenericAll"]
    assert du.path.probability == pytest.approx(WRITE * GENERIC_ALL)
    # The fix that matters is on the detour, not the RDP route the shortest path shows.
    top = result.weakest[0]
    assert (top.hop.source.name, top.hop.kind) == ("BACKUP OPERATORS@CONTOSO.LOCAL", "GenericAll")
    assert result.reliable_searches > 0 and not result.reliable_search_failed
    assert sum(map(is_reliable_query, executor.log)) == result.reliable_searches
    for q in executor.log:
        cypher.assert_hunter_safe(q)


ADMIN = 0.9 * D
#: Reliable hops that end in a session theft: needs HasSession (0.6), so the strictest tier misses it.
MIXED = WRITE * ADMIN * SESSION


def mixed_detour(g: DemoGraph | None = None) -> DemoGraph:
    """Domain Users can write a web service account whose group is local admin on a server where a Tier
    Zero admin is logged on. Four hops, one of them a session theft: more likely than RDP + session."""
    g = g or build_demo_graph()
    svc = g.add("1403", "SVC_WEB", "User")
    web = g.add("1212", "WEB ADMINS", "Group")
    srv = g.add("1309", "SRV09.CONTOSO.LOCAL", "Computer")
    g.link(g.by_oid[DOMAIN_USERS], "GenericWrite", svc)
    g.link(svc, "MemberOf", web)
    g.link(web, "AdminTo", srv)
    g.link(srv, "HasSession", g.by_oid[KLEE])
    return g


def searches_for(executor, objectid):
    return sum(1 for q in executor.log if is_reliable_query(q) and f"'{objectid}'" in q)


async def test_a_mixed_path_is_found_by_the_second_tier():
    result, executor = await run(mixed_detour())
    du = by_start(result)["DOMAIN USERS"]
    assert du.reach == pytest.approx(1 - (1 - RDP * SESSION) * (1 - MIXED)) and du.paths == 2
    assert [h.kind for h in du.path.hops] == ["GenericWrite", "MemberOf", "AdminTo", "HasSession"]
    # Domain Users' shortest paths use CanRDP (0.4): both tiers run. IT SUPPORT's weakest is a
    # session theft (0.6): only the strict tier can add anything.
    it_support = by_start(result)["IT SUPPORT"].path.start.objectid
    assert searches_for(executor, DOMAIN_USERS) == 2 and searches_for(executor, it_support) == 1
    assert result.reliable_search_starts < result.reliable_searches
    # One tier (the former behaviour) is blind to it.
    strict, _ = await run(mixed_detour(), reliable_thresholds=[0.8])
    assert by_start(strict)["DOMAIN USERS"].reach == pytest.approx(RDP * SESSION)
    assert result.exposure > strict.exposure
    summary = dict(report._summary(result))["Start nodes also searched over reliable relationships"]
    assert summary.startswith(f"{result.reliable_search_starts} ({result.reliable_searches} searches)")
    assert "(0.8 and 0.6)" in summary
    doc = json.loads(report.to_json(result))
    assert doc["settings"]["reliable_thresholds"] == [0.8, 0.6] and doc["reliable_search_start_nodes"]


async def test_tiers_that_allow_the_same_kinds_run_once():
    # No default kind has a probability in [0.75, 0.8): both tiers allow the same kinds.
    result, executor = await run(mixed_detour(), reliable_thresholds=[0.8, 0.75])
    assert searches_for(executor, DOMAIN_USERS) == 1


async def test_turning_it_off_restores_the_shortest_paths_only():
    result, executor = await run(acl_detour(), reliable_search=False)
    du = by_start(result)["DOMAIN USERS"]
    assert du.reach == pytest.approx(RDP * SESSION) and du.paths == 1  # the blind spot
    assert result.reliable_searches == 0 and not any(map(is_reliable_query, executor.log))
    on, _ = await run(acl_detour())
    assert on.exposure > result.exposure


async def test_runs_only_where_the_shortest_paths_use_an_unreliable_relationship():
    graph = build_demo_graph()
    finance = next(n.objectid for n in graph.nodes.values() if n.name.startswith("FINANCE@"))
    result, executor = await run(graph)
    reliable = [q for q in executor.log if is_reliable_query(q)]
    assert reliable and not any(finance in q for q in reliable)  # ADCSESC1 only: nothing to add
    assert any(DOMAIN_USERS in q for q in reliable)  # CanRDP + HasSession
    # The demo has no longer reliable path, so nothing else changes.
    off, _ = await run(build_demo_graph(), reliable_search=False)
    assert result.exposure == off.exposure
    assert [(r.path.text, r.reach) for r in result.all_paths] == [(r.path.text, r.reach) for r in off.all_paths]
    # A threshold below every probability makes every relationship reliable: no second search.
    low, executor = await run(build_demo_graph(), reliable_thresholds=[0.3])
    assert low.reliable_searches == 0 and not any(map(is_reliable_query, executor.log))


async def test_not_used_by_the_goodhound_model():
    result, executor = await run(acl_detour(), risk_model="goodhound")
    assert result.reliable_searches == 0 and not any(map(is_reliable_query, executor.log))


async def test_a_failed_reliable_search_keeps_the_shortest_paths(monkeypatch):
    class Flaky(DemoExecutor):
        async def run(self, query):
            if is_reliable_query(query) and DOMAIN_USERS in query:
                raise RetryableQueryError("query_timed_out")
            return await super().run(query)

    real_sleep = asyncio.sleep
    monkeypatch.setattr(src.asyncio, "sleep", lambda _: real_sleep(0))
    result, _ = await run(executor=Flaky(acl_detour()))
    rows = by_start(result)
    assert rows["DOMAIN USERS"].reach == pytest.approx(RDP * SESSION)  # what the first search found
    assert rows["BACKUP OPERATORS"].reach == pytest.approx(GENERIC_ALL)  # everyone else unaffected
    assert result.reliable_search_failed == [DOMAIN_USERS] and not result.skipped_start_nodes
    summary = dict(report._summary(result))
    assert summary["Reliable-relationship searches that failed"].startswith("1:")
    assert json.loads(report.to_json(result))["reliable_search_failed"] == [DOMAIN_USERS]


async def test_a_rejected_reliable_search_is_turned_off():
    refused = []

    class Refuses(DemoExecutor):
        async def run(self, query):
            if is_reliable_query(query):
                refused.append(query)
                raise QueryError("unsupported")
            return await super().run(query)

    result, _ = await run(executor=Refuses(acl_detour()), concurrency=1)
    assert result.reliable_search_unavailable and not result.reliable_search_failed
    assert len(refused) == 1  # asked once, then off for the run
    assert by_start(result)["DOMAIN USERS"].reach == pytest.approx(RDP * SESSION)
    assert "rejected" in dict(report._summary(result))["Reliable-relationship search"]


async def test_falls_back_to_one_path_per_target_with_the_first_search():
    class NoAllShortest(DemoExecutor):
        async def run(self, query):
            if "allShortestPaths" in query:
                raise QueryError("unsupported")
            return await super().run(query)

    executor = NoAllShortest(acl_detour())
    result, _ = await run(executor=executor)
    assert by_start(result)["DOMAIN USERS"].reach == pytest.approx(BOTH_ROUTES)
    assert not result.reliable_search_unavailable
    assert any(is_reliable_query(q) and "shortestPath(" in q for q in executor.log)


async def test_path_without_link_uses_the_same_search():
    source = CypherGraphSource(DemoExecutor(acl_detour()), Settings(rate_limit=0, session_half_life_days=0))
    gateway = Gateway(source, await analyse(source, tenant="demo"))
    text, is_error = await gateway.call(
        "test",
        "path_without_link",
        {"start_objectid": DOMAIN_USERS, "source_objectid": DOMAIN_USERS, "kind": "CanRDP", "target_objectid": APP01},
    )
    out = json.loads(text)
    assert not is_error and out["reach_probability_before"] == pytest.approx(BOTH_ROUTES, abs=1e-4)
    assert "BACKUP OPERATORS" in out["remaining_most_likely_path"] and out["hops"] == 3
    assert out["reach_probability_after"] == pytest.approx(WRITE * GENERIC_ALL, abs=1e-4)


def test_settings_validation_and_reliable_kinds(tmp_path):
    settings = Settings()
    assert settings.reliable_thresholds == [0.8, 0.6]
    assert {"MemberOf", "GenericAll", "AdminTo", "ADCSESC1"} <= set(settings.reliable_kinds(0.8))
    assert not {"CanRDP", "HasSession", "WriteSPN"} & set(settings.reliable_kinds(0.8))
    assert "HasSession" in settings.reliable_kinds(0.6) and "CanRDP" not in settings.reliable_kinds(0.6)
    # A targeted probability that makes a kind reliable for some targets keeps it in the search.
    assert "WriteSPN" in Settings(targeted_probability={"WriteSPN->User": 0.9}).reliable_kinds(0.8)
    for bad in ([0.0], [0.8, 1.5]):
        with pytest.raises(ValueError, match="reliable_thresholds must be above 0"):
            Settings(reliable_thresholds=bad)
    with pytest.raises(ValueError, match="list of probabilities"):
        Settings(reliable_thresholds="0.8")
    assert Settings(reliable_thresholds=[0.6, 0.9, 0.6]).reliable_thresholds == [0.9, 0.6]  # strictest first
    config = tmp_path / "c.toml"
    config.write_text("reliable_search = false\nreliable_thresholds = [0.7, 0.5]\n")
    loaded = load_settings(config)
    assert loaded.reliable_search is False and loaded.reliable_thresholds == [0.7, 0.5]
    config.write_text("reliable_threshold = 0.7\n")  # older configurations: one tier
    assert load_settings(config).reliable_thresholds == [0.7]
    config.write_text('reliable_search = "yes"\n')
    with pytest.raises(ValueError, match="reliable_search must be true or false"):
        load_settings(config)
    # Results depend on it, so runs with and without it are not compared as a trend.
    assert Settings().fingerprint() != Settings(reliable_search=False).fingerprint()


def test_query_builders_narrow_the_relationship_kinds():
    settings = Settings()
    q = cypher.all_shortest_paths_from(settings, "Group", DOMAIN_USERS, kinds=["MemberOf", "GenericAll"])
    assert "-[:MemberOf|GenericAll*1..10]->" in q
    q = cypher.shortest_paths_from(settings, "Group", DOMAIN_USERS, 9, kinds=["GenericWrite"])
    assert "-[:GenericWrite*1..9]->" in q
    with pytest.raises(cypher.UnsafeQueryError):
        cypher.all_shortest_paths_from(settings, "Group", DOMAIN_USERS, kinds=[])


def test_cli_flags(tmp_path):
    args = cli.build_parser().parse_args(["run", "--backend", "demo", "--no-reliable-search"])
    assert cli._settings(args).reliable_search is False
    args = cli.build_parser().parse_args(["run", "--backend", "demo", "--reliable-thresholds", "0.6,0.9"])
    settings = cli._settings(args)
    assert settings.reliable_search is True and settings.reliable_thresholds == [0.9, 0.6]
    for bad in ("high", "0.8,0", "1.2"):
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(["run", "--backend", "demo", "--reliable-thresholds", bad])
