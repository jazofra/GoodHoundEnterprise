import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from goodhound_enterprise import cypher, history, report
from goodhound_enterprise.analysis import analyse, risk_score
from goodhound_enterprise.backends.demo import DOMAIN_SID, DemoExecutor, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.source import CypherGraphSource

# Effective hop probabilities with the defaults (5% detection per action) and no session decay.
D = 0.95
RDP, SESSION, ADMIN, WRITE, ESC1, RESET = 0.4 * D, 0.6 * D, 0.9 * D, 0.9 * D, 0.9 * D, 0.95 * D
N = 386  # enabled non-Tier Zero users in the demo


async def run_demo(graph=None, **settings_kw):
    settings_kw.setdefault("session_half_life_days", 0)  # no session ageing: expected probabilities are exact constants
    executor = DemoExecutor(graph)
    source = CypherGraphSource(executor, Settings(rate_limit=0, **settings_kw))
    result = await analyse(source, tenant="demo", results=5)
    return result, executor


def by_start(result):
    return {r.path.start.name.split("@")[0]: r for r in result.all_paths}


async def test_reach_risk_and_most_likely_paths():
    result, executor = await run_demo()
    rows = by_start(result)
    assert result.total_enabled_users == N and "MARKETING" not in rows

    du = rows["DOMAIN USERS"]
    assert [h.kind for h in du.path.hops] == ["CanRDP", "HasSession"]
    assert du.path.probability == pytest.approx(RDP * SESSION)
    assert du.risk == pytest.approx(100 * RDP * SESSION * 386 / N, abs=0.01)

    # Two independent equally short routes (via WS-ADMIN01 and via SQL01): reach = 1 - (1 - p)^2.
    route = ADMIN * SESSION
    it = rows["IT SUPPORT"]
    assert it.paths == 2 and it.path.probability == pytest.approx(route)
    assert it.reach == pytest.approx(1 - (1 - route) ** 2)
    assert rows["HELPDESK"].reach == pytest.approx(it.reach)  # MemberOf hops are free

    # Hops matter: every extra action multiplies by a probability below 1.
    assert rows["DEVELOPERS"].reach == pytest.approx(WRITE * ADMIN * SESSION)
    assert rows["DEVELOPERS"].reach < rows["SERVER ADMINS"].reach
    assert rows["FINANCE"].reach == pytest.approx(ESC1)

    # Busiest = highest expected exposure, not just most users.
    assert [r.path.start.name.split("@")[0] for r in result.busiest[:3]] == ["DOMAIN USERS", "FINANCE", "IT SUPPORT"]
    for q in executor.log:
        cypher.assert_hunter_safe(q)


async def test_exposure_counts_each_user_once_with_every_route_they_have():
    result, _ = await run_demo()
    rows = by_start(result)
    du = rows["DOMAIN USERS"].reach
    # Departments are disjoint and everyone is in Domain Users, whose routes share nothing with
    # theirs: a member has both, independently, and each user counts once, at their best group.
    own = {
        "FINANCE": rows["FINANCE"].reach,
        "IT SUPPORT": rows["IT SUPPORT"].reach,  # includes nested HELPDESK
        "DEVELOPERS": rows["DEVELOPERS"].reach,  # includes nested CONTRACTORS
        "SQL ADMINS": rows["SQL ADMINS"].reach,
    }
    members = {"FINANCE": 38, "IT SUPPORT": 40, "DEVELOPERS": 68, "SQL ADMINS": 1}
    rest = N - sum(members.values())
    combined = {g: 1 - (1 - r) * (1 - du) for g, r in own.items()}
    assert {g: rows[g].exposure_reach for g in own} == pytest.approx(combined)
    assert rows["FINANCE"].reach == own["FINANCE"]  # risk (busiest paths) keeps the start node's own reach
    expected = 100 * (sum(combined[g] * members[g] for g in own) + rest * du) / N
    assert result.exposure == pytest.approx(expected, abs=0.02)
    assert not result.exposure_is_estimate
    # Counting each user at their best group only (the earlier model) undercounts.
    best_only = 100 * (sum(max(own[g], du) * members[g] for g in own) + rest * du) / N
    assert result.exposure > best_only + 2


async def test_demo_results_do_not_depend_on_the_date():
    """The demo's sessions are stamped relative to the clock, so they never age out of the ranking."""

    async def exposure_at(when: datetime):
        executor = DemoExecutor(sessions_seen=when - timedelta(days=1))
        result = await analyse(CypherGraphSource(executor, Settings(rate_limit=0)), tenant="demo", now=when)
        assert result.generated_at == when
        return result.exposure, [r.path.start.name for r in result.busiest]

    assert await exposure_at(datetime(2026, 11, 6, tzinfo=UTC)) == await exposure_at(datetime(2031, 3, 1, tzinfo=UTC))

    seen = datetime.fromisoformat(DemoExecutor().last_seen.replace("Z", "+00:00"))
    assert timedelta(hours=23) < datetime.now(UTC) - seen < timedelta(hours=25)


async def test_weakest_links_rank_by_exposure_removed():
    result, _ = await run_demo()
    links = [(w.hop.source.name.split("@")[0].split(".")[0], w.hop.kind) for w in result.weakest]
    # The Domain Users path's two links remove the most exposure, even though only one path uses them.
    assert set(links[:2]) == {("APP01", "HasSession"), ("DOMAIN USERS", "CanRDP")}
    rows = by_start(result)
    du = RDP * SESSION
    du_only = N - (38 + 40 + 68 + 1)  # users with Domain Users' path only
    # Everyone loses Domain Users' route: all of it, or what it added to their department's.
    departments = {"FINANCE": 38, "IT SUPPORT": 40, "DEVELOPERS": 68, "SQL ADMINS": 1}
    lost = du_only * du + sum(m * du * (1 - rows[g].reach) for g, m in departments.items())
    assert result.weakest[0].risk_reduction == pytest.approx(100 * lost / N, abs=0.02)
    assert result.weakest[0].users_exposed == N and result.weakest[0].paths == len(result.all_paths)
    # SQL01's session sits on 6 start nodes' graphs, and its distinct users are counted once
    # (CONTRACTORS are inside DEVELOPERS, HELPDESK inside IT SUPPORT). Its users keep Domain Users'
    # route, but that does not make SQL01 free to ignore: it removes their own routes' share.
    assert links[2:4] == [("SQL01", "HasSession"), ("FINANCE", "ADCSESC1")]
    sql = result.weakest[2]
    assert sql.paths == 6 and sql.users_exposed == 68 + 40 + 1
    assert result.weakest[3].risk_reduction == pytest.approx(100 * 38 * ESC1 * (1 - du) / N, abs=0.02)


async def test_detection_and_session_age_lower_probabilities():
    base, _ = await run_demo(per_action_detection=0)
    careful, _ = await run_demo(per_action_detection=0.2)
    assert by_start(careful)["DEVELOPERS"].reach == pytest.approx(by_start(base)["DEVELOPERS"].reach * 0.8**3)
    assert by_start(careful)["HELPDESK"].reach < by_start(base)["HELPDESK"].reach
    fresh, _ = await run_demo(session_half_life_days=1e9)
    stale, _ = await run_demo(session_half_life_days=0.5)  # demo sessions were seen days ago
    assert by_start(stale)["DOMAIN USERS"].reach < by_start(fresh)["DOMAIN USERS"].reach
    assert stale.exposure < fresh.exposure


async def test_goodhound_model_reproduces_the_original_numbers():
    result, _ = await run_demo(risk_model="goodhound")
    rows = by_start(result)
    assert rows["DOMAIN USERS"].risk == risk_score(3, 100.0, 31) == 90.3
    assert rows["DEVELOPERS"].risk == 14.8 and rows["FINANCE"].risk == 9.2
    assert result.exposure is None
    top = result.weakest[0]
    assert (top.hop.source.name, top.hop.kind) == ("SQL01.CONTOSO.LOCAL", "HasSession")
    # Same as GoodHound's original output for this graph: 4 paths, 134 users (summed, with double counting).
    assert top.risk_reduction is None and top.paths == 4 and top.users_exposed == 134


async def test_suffix_reuse_saves_queries_only_when_enabled():
    def path_queries(executor):  # the first search per start node (the reliable-only one leaves out CanRDP)
        return sum("ShortestPaths(" in q and "(w:Group)" not in q and "CanRDP" in q for q in executor.log)

    _, executor = await run_demo(concurrency=1)
    assert path_queries(executor) == 10  # every non-Tier Zero group
    result, executor = await run_demo(concurrency=1, reuse_suffixes=True)
    assert path_queries(executor) < 10
    assert len(result.all_paths) == 9


async def test_falls_back_to_shortest_path_when_all_shortest_is_rejected():
    from goodhound_enterprise.backends.base import QueryError

    class NoAllShortest(DemoExecutor):
        async def run(self, query):
            if "allShortestPaths" in query:
                raise QueryError("unsupported")
            return await super().run(query)

    executor = NoAllShortest()
    source = CypherGraphSource(executor, Settings(rate_limit=0, session_half_life_days=0))
    result = await analyse(source, tenant="demo")
    assert sum("allShortestPaths" in q for q in executor.log) == 0  # QueryError is raised before logging
    assert by_start(result)["IT SUPPORT"].paths == 1  # one path per target: the alternative is not visible


async def test_timeouts_affect_only_the_slow_start_node(monkeypatch):
    import asyncio

    import goodhound_enterprise.source as src
    from goodhound_enterprise.backends.base import RetryableQueryError

    nodes = build_demo_graph().nodes.values()
    it_support = next(n for n in nodes if n.name.startswith("IT SUPPORT@")).objectid
    developers = next(n for n in nodes if n.name.startswith("DEVELOPERS@")).objectid

    class Slow(DemoExecutor):
        async def run(self, query):
            if it_support in query and "allShortestPaths" in query:
                raise RetryableQueryError("query_timed_out")
            if developers in query and "shortest" in query.lower():
                raise RetryableQueryError("query_timed_out")
            return await super().run(query)

    real_sleep = asyncio.sleep
    monkeypatch.setattr(src.asyncio, "sleep", lambda _: real_sleep(0))
    executor = Slow()
    source = CypherGraphSource(executor, Settings(rate_limit=0, session_half_life_days=0), retries=2)
    result = await analyse(source, tenant="demo")
    rows = by_start(result)
    # The slow group fell back to one path per target; everyone else kept allShortestPaths.
    assert result.single_path_fallbacks == [it_support]
    assert rows["IT SUPPORT"].paths == 1 and rows["SERVER ADMINS"].reach > 0
    assert sum("allShortestPaths" in q for q in executor.log) > 1
    # The group whose every query timed out is skipped and reported, not fatal.
    assert developers in result.skipped_start_nodes and "DEVELOPERS" not in rows
    summary = dict(report._summary(result))
    assert summary["Start nodes skipped (query failed)"].startswith("1:")


async def test_include_users_finds_direct_user_paths_but_not_inherited_ones():
    result, _ = await run_demo(include_users=True)
    user_rows = [r for r in result.all_paths if r.start_label == "User"]
    assert [r.path.start.name for r in user_rows] == ["USER0007@CONTOSO.LOCAL"]
    assert user_rows[0].path.hops[0].kind == "ForceChangePassword"
    # After resetting SVC_SQL's password the attacker has both of SVC_SQL's routes: via SQL ADMINS -> SQL01,
    # and via its own Domain Users membership -> APP01.
    assert user_rows[0].path.probability == pytest.approx(RESET * ADMIN * SESSION)
    assert user_rows[0].reach == pytest.approx(RESET * (1 - (1 - ADMIN * SESSION) * (1 - RDP * SESSION)))
    # That user is counted once, not once more on top of Domain Users: exact.
    assert not result.users_with_path_is_estimate and not result.exposure_is_estimate
    assert result.users_with_path == 386


async def test_fixed_path_shows_as_resolved_in_history(tmp_path):
    db = tmp_path / "h.db"
    first, _ = await run_demo()
    d1 = history.record(first, db)
    assert d1.new_paths == 9 and d1.seen_before == 0 and d1.previous_run_at is None

    # Remediate: remove the RDP right that exposes Domain Users.
    graph = build_demo_graph()
    du = graph.by_oid[f"{DOMAIN_SID}-513"]
    graph.out[du.id] = [e for e in graph.out[du.id] if e[0] != "CanRDP"]
    second, _ = await run_demo(graph)
    d2 = history.record(second, db)
    assert d2.new_paths == 0 and d2.seen_before == 8
    assert [start for start, _ in d2.resolved] == ["DOMAIN USERS@CONTOSO.LOCAL"]
    assert d2.previous_exposure == first.exposure and second.exposure < first.exposure
    assert second.users_with_path < first.users_with_path


async def test_skipped_start_node_is_not_reported_as_resolved(tmp_path):
    db = tmp_path / "h.db"
    first, _ = await run_demo()
    history.record(first, db)
    du = f"{DOMAIN_SID}-513"
    second, _ = await run_demo()
    # Pretend Domain Users' query failed this run: its path is missing but was not re-checked.
    second.all_paths = [r for r in second.all_paths if r.path.start.objectid != du]
    second.skipped_start_nodes = [du]
    d2 = history.record(second, db)
    assert d2.resolved == []


async def test_rejected_path_query_aborts_instead_of_skipping():
    from goodhound_enterprise.backends.base import QueryError

    class Rejecting(DemoExecutor):
        async def run(self, query):
            if f"{DOMAIN_SID}-513" in query and "shortest" in query.lower():
                raise QueryError("rejected by the validator")
            return await super().run(query)

    source = CypherGraphSource(Rejecting(), Settings(rate_limit=0, session_half_life_days=0))
    with pytest.raises(QueryError, match="rejected"):
        await analyse(source, tenant="demo")


async def test_many_failing_start_nodes_abort_the_run(monkeypatch):
    import goodhound_enterprise.analysis as analysis_mod
    from goodhound_enterprise.backends.base import QueryError, RetryableQueryError

    class Down(DemoExecutor):
        async def run(self, query):
            if "shortest" in query.lower():
                raise RetryableQueryError("query_timed_out")
            return await super().run(query)

    monkeypatch.setattr(analysis_mod, "MAX_SKIPPED_START_NODES", 2)
    source = CypherGraphSource(Down(), Settings(rate_limit=0, session_half_life_days=0), retries=1)
    with pytest.raises(QueryError, match="aborting"):
        await analyse(source, tenant="demo")


async def test_history_upgrades_an_old_database(tmp_path):
    db = tmp_path / "old.db"
    old = sqlite3.connect(db)
    old.executescript(
        """CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, generated_at TEXT NOT NULL,
               total_enabled_users INTEGER NOT NULL, users_with_path INTEGER, total_paths INTEGER NOT NULL);
           CREATE TABLE observations (run_id INTEGER NOT NULL, uid TEXT NOT NULL, members INTEGER NOT NULL,
               percentage REAL NOT NULL, hops INTEGER NOT NULL, cost INTEGER NOT NULL, risk REAL NOT NULL,
               PRIMARY KEY (run_id, uid));
           INSERT INTO runs (tenant, generated_at, total_enabled_users, users_with_path, total_paths)
               VALUES ('demo', '2026-01-01T00:00:00+00:00', 386, 386, 9);"""
    )
    old.commit()
    old.close()
    result, _ = await run_demo()
    delta = history.record(result, db)
    assert delta.previous_run_at == "2026-01-01T00:00:00+00:00" and delta.previous_exposure is None
    with closing(sqlite3.connect(db)) as con:
        cols = {r[1] for r in con.execute("PRAGMA table_info(observations)")}
    assert {"path_probability", "reach", "paths"} <= cols


async def test_unparseable_count_is_an_error_not_zero():
    from goodhound_enterprise.backends.base import QueryError

    class Broken(DemoExecutor):
        async def run(self, query):
            if "AS total" in query:
                return {"data": {"nodes": {}, "edges": []}}
            return await super().run(query)

    with pytest.raises(QueryError, match="Expected a number"):
        await analyse(CypherGraphSource(Broken(), Settings(rate_limit=0)), tenant="demo")


@pytest.mark.parametrize("model", ["probability", "goodhound"])
@pytest.mark.parametrize("fmt", report.FORMATS)
async def test_reports_render(tmp_path, fmt, model, capsys):
    result, _ = await run_demo(risk_model=model)
    result.history = {
        "previous_run_at": "2026-01-01T00:00:00",
        "previous_exposure": 40.0,
        "new_paths": 1,
        "pct_seen_before": 50.0,
        "resolved_paths": 1,
        "resolved": [("<script>X</script>", "a - b -> c")],
    }
    written = report.emit(result, [fmt], tmp_path)
    if fmt == "stdout":
        out = capsys.readouterr().out
        assert "BUSIEST PATHS" in out and ("Reach Prob." in out) == (model == "probability")
        return
    assert written
    text = "".join(f.read_text() for f in written)
    assert "DOMAIN USERS@CONTOSO.LOCAL" in text
    if fmt == "html":
        assert "<script>X</script>" not in text and "&lt;script&gt;" in text
        if model == "probability":
            assert "exposure change since last run" in text


async def test_weakest_link_early_stop_matches_exhaustive_ranking():
    async def run(results):
        source = CypherGraphSource(DemoExecutor(), Settings(rate_limit=0, session_half_life_days=0))
        return await analyse(source, tenant="demo", results=results)

    top3, everything = await run(3), await run(100)
    key = lambda w: (w.hop.source.objectid, w.hop.kind, w.hop.target.objectid, w.risk_reduction)  # noqa: E731
    assert [key(w) for w in top3.weakest] == [key(w) for w in everything.weakest[:3]]
    assert top3.queries_sent < everything.queries_sent  # the bound skipped exact scoring of the tail


async def test_ad_only_runs_ignore_other_platforms():
    result, executor = await run_demo(build_demo_graph(platforms=["CyberArk"]), platforms=["AD"])
    assert "PAM OPERATORS" not in by_start(result) and "MARKETING" not in by_start(result)
    assert not any("CyberArk" in q for q in executor.log)
    assert result.platforms == {} and list(result.starts) == ["AD"]


async def test_cyberark_paths_and_dual_control():
    result, executor = await run_demo(build_demo_graph(platforms=["CyberArk"]), platforms=["CyberArk"])
    rows = by_start(result)
    access = 0.9 * D  # HasAccessTo is an attacker action; the sync and containment hops are structural
    # PAM OPERATORS -> CyberArk group -> safe -> vaulted ADM.JSMITH -> AD user (Tier Zero): no approval needed.
    ops = rows["PAM OPERATORS"]
    assert [h.kind for h in ops.path.hops] == [
        "CyberArk_SyncsToGroup",
        "CyberArk_HasAccessTo",
        "CyberArk_Contains",
        "CyberArk_SyncsToADUser",
    ]
    assert ops.reach == pytest.approx(access)
    # MARKETING reaches ADM.KLEE through a dual-control platform: an approver must be won too (AND).
    marketing = rows["MARKETING"]
    assert marketing.path.hops[-1].target.name == "ADM.KLEE@CONTOSO.LOCAL"
    assert marketing.reach == pytest.approx(access * 0.25)
    assert result.platforms["CyberArk"] and result.dual_control_platforms == 1
    assert "Platforms crossed besides AD" in dict(report._summary(result))
    for q in executor.log:
        cypher.assert_hunter_safe(q)

    # A softer approval process raises the chance accordingly.
    lenient, _ = await run_demo(
        build_demo_graph(platforms=["CyberArk"]), platforms=["CyberArk"], dual_control_probability=0.5
    )
    assert by_start(lenient)["MARKETING"].reach == pytest.approx(access * 0.5)


async def test_toml_probabilities_override_opengraph_defaults(tmp_path):
    from goodhound_enterprise.config import load_settings

    cfg = tmp_path / "c.toml"
    cfg.write_text('opengraph = ["CyberArk"]\n[edge_probability]\nCyberArk_HasAccessTo = 0.5\n')
    settings = load_settings(cfg, rate_limit=0, session_half_life_days=0)
    added = settings.add_edges(["CyberArk_HasAccessTo", "CyberArk_SyncsToADUser", "CyberArk_SomethingNew"])
    assert added and settings.edge_probability["CyberArk_HasAccessTo"] == 0.5
    assert settings.edge_probability["CyberArk_SomethingNew"] == settings.default_probability
    assert settings.cost("CyberArk_SyncsToADUser") == 0 and settings.probability("CyberArk_SyncsToADUser") == 1.0


async def test_target_object_mode_measures_who_can_reach_one_object():
    sql_admins = f"{DOMAIN_SID}-1204"
    result, executor = await run_demo(target_objectid=sql_admins, include_users=True)
    rows = by_start(result)
    assert result.target.name == "SQL ADMINS@CONTOSO.LOCAL" and result.target_members == 1  # SVC_SQL
    # DEVELOPERS hold GenericWrite on the group; CONTRACTORS get it through nesting.
    assert [h.kind for h in rows["DEVELOPERS"].path.hops] == ["GenericWrite"]
    assert rows["DEVELOPERS"].reach == pytest.approx(WRITE)
    assert [h.kind for h in rows["CONTRACTORS"].path.hops] == ["MemberOf", "GenericWrite"]
    # A user who can reset a member's password gets in too.
    assert [h.kind for h in rows["USER0007"].path.hops] == ["ForceChangePassword", "MemberOf"]
    assert "SQL ADMINS" not in rows  # the target is not its own start node
    path_queries = [q for q in executor.log if "hortestPath" in q and "(w:Group)" not in q]
    assert all(f"(t {{objectid: '{sql_admins}'}})" in q for q in path_queries)
    assert dict(report._summary(result))["Enabled users already in the target (not counted below)"] == "1"
    # The report names the target, not Tier Zero.
    assert "reaches SQL ADMINS@CONTOSO.LOCAL through it" in report.to_stdout(result)
    assert "who reach SQL ADMINS@CONTOSO.LOCAL)" in report.to_html(result)
