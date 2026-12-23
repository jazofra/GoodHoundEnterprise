"""Failures that must be reported before or after a long run, and the trend across mixed runs."""

import json
import re
import sqlite3
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from goodhound_enterprise import cli, history, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.base import QueryError
from goodhound_enterprise.backends.demo import DEMO_SESSION_AGE, DOMAIN_SID, DemoExecutor, build_demo_graph
from goodhound_enterprise.backends.rest import RestExecutor
from goodhound_enterprise.backends.sharphound import load_sharphound
from goodhound_enterprise.config import DEFAULT_EDGE_PROBABILITY, Settings
from goodhound_enterprise.platforms import EXTENSION_EDGE_PROBABILITY, EXTENSIONS
from goodhound_enterprise.source import CypherGraphSource

EXAMPLES, DOCS = (Path(__file__).parents[1] / name for name in ("examples", "docs"))
DOMAIN_USERS = f"{DOMAIN_SID}-513"


async def run_demo(graph=None, **settings):
    settings.setdefault("platforms", ["AD"])
    source = CypherGraphSource(DemoExecutor(graph or build_demo_graph()), Settings(rate_limit=0, **settings))
    return await analyse(source, tenant="demo")


def fixed_graph():
    graph = build_demo_graph()
    node = graph.by_oid[DOMAIN_USERS]
    graph.out[node.id] = [e for e in graph.out[node.id] if e[0] != "CanRDP"]
    return graph


# ---------------------------------------------------------------- the command line


@pytest.fixture
def base(tmp_path):
    return ["run", "-b", "demo", "--platform", "AD", "-q", "-o", "json", "-d", str(tmp_path / "out")]


def test_unusable_outputs_stop_the_run_before_it_starts(tmp_path, base, capsys, monkeypatch):
    async def never(*args, **kwargs):
        raise AssertionError("the analysis must not start")

    monkeypatch.setattr(cli, "analyse", never)
    (tmp_path / "file").write_text("not a database, and not a folder")
    for extra, message in (
        (["--db", str(tmp_path / "missing" / "h.db")], "no folder"),
        (["--db", str(tmp_path / "file")], "not a database"),
        (["--db-skip", "-d", str(tmp_path / "file" / "sub")], "Not a directory"),
    ):
        assert cli.main([*base, *extra]) == 2
        assert message in capsys.readouterr().err


def test_a_history_failure_does_not_lose_the_reports(tmp_path, base, capsys, monkeypatch):
    def locked(*args):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(history, "record", locked)
    assert cli.main([*base, "--db", str(tmp_path / "h.db")]) == 0
    assert "database is locked" in capsys.readouterr().err
    assert len(list((tmp_path / "out").glob("*.json"))) == 1


def test_answers_are_kept_until_the_reports_are_written(tmp_path, base, capsys, monkeypatch):
    def full(*args):
        raise OSError("No space left on device")

    checkpoint = tmp_path / "cp.db"
    args = [*base, "--db-skip", "--checkpoint", str(checkpoint)]
    with monkeypatch.context() as patched:
        patched.setattr(report, "emit", full)
        assert cli.main(args) == 2
    assert "No space left" in capsys.readouterr().err and checkpoint.exists()
    assert cli.main([*args, "--resume"]) == 0
    doc = json.loads(next((tmp_path / "out").glob("*.json")).read_text())
    assert doc["resumed_queries"] > 0 and not checkpoint.exists()


def test_two_runs_in_one_minute_keep_both_reports(tmp_path):
    first = report.free_stem(tmp_path, "2026-01-01_0900_GoodHoundEnterprise")
    (tmp_path / f"{first}.html").touch()
    second = report.free_stem(tmp_path, first)
    (tmp_path / f"{second}_summary.csv").touch()
    assert (second, report.free_stem(tmp_path, first)) == (f"{first}-2", f"{first}-3")


async def test_the_fleet_checks_its_credentials_first(monkeypatch, capsys):
    import httpx2
    from anthropic import AsyncAnthropic

    def client(status):
        def answer(request):
            return httpx2.Response(status, json={"type": "error", "error": {"type": "x", "message": "no"}})

        http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer))
        return AsyncAnthropic(api_key="test", max_retries=0, http_client=http)

    with pytest.raises(ValueError, match="credentials"):
        await cli._check_claude(client(401), ["m"])
    await cli._check_claude(client(404), ["m"])
    await cli._check_claude(client(500), ["m"])
    err = capsys.readouterr().err
    assert "does not list the model m" in err and "could not check the model m" in err


# ---------------------------------------------------------------- no path is not always good news


async def test_an_empty_scope_is_an_error_not_a_clean_result():
    with pytest.raises(QueryError, match="No enabled account .* in domain S-1-5-21-0-0-0"):
        await run_demo(domain_sid="S-1-5-21-0-0-0")
    untagged = build_demo_graph()
    for node in untagged.nodes.values():
        node.tier_zero = False
    with pytest.raises(QueryError, match="Nothing in the tenant is tagged Tag_Tier_Zero"):
        await run_demo(untagged)


def test_data_without_a_tenant_has_one_target_label(base, capsys):
    assert cli.main([*base, "--db-skip", "--target-label", "Tag_Owned"]) == 2
    assert "only knows the target label Tag_Tier_Zero" in capsys.readouterr().err


async def test_a_tenant_whose_paths_are_all_fixed_is_a_clean_result():
    graph = build_demo_graph()
    for node in graph.nodes.values():
        if not node.tier_zero:
            graph.out[node.id] = []
    result = await run_demo(graph)
    assert result.all_paths == [] and result.exposure == 0.0 and result.total_enabled_users > 0
    assert "No paths to Tier Zero." in report.to_html(result)


async def test_the_domain_filter_counts_only_that_domains_users():
    graph = build_demo_graph()
    marked = [n for n in graph.nodes.values() if n.kind == "User" and n.enabled and not n.tier_zero][:7]
    for node in marked:
        node.properties["domainsid"] = "S-1-5-21-9"
    result = await run_demo(graph, domain_sid="S-1-5-21-9")
    assert result.total_enabled_users == 7


async def test_rest_only_takes_a_bloodhound_404_as_an_empty_answer():
    import httpx2

    def refuse(request):
        raise httpx2.ConnectError("refused", request=request)

    async def ask(handler):
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        return await RestExecutor("tenant.example", "id", "key", http_client=http).run("MATCH (n) RETURN n LIMIT 1")

    empty = await ask(lambda r: httpx2.Response(404, json={"http_status": 404, "errors": [{"message": "not found"}]}))
    assert empty["data"]["edges"] == []
    for response in (httpx2.Response(404, text="nginx"), httpx2.Response(200, text="<html>"), httpx2.Response(302)):
        with pytest.raises(QueryError):
            await ask(lambda r, response=response: response)
    for handler in (refuse, lambda r: httpx2.Response(503)):  # retried by the source
        with pytest.raises(ConnectionError):
            await ask(handler)


# ---------------------------------------------------------------- history


async def test_runs_with_other_settings_do_not_break_the_trend(tmp_path):
    db = tmp_path / "h.db"
    baseline = await run_demo()
    history.record(baseline, db)
    history.record(await run_demo(per_action_detection=0.5), db)
    delta = history.record(await run_demo(fixed_graph()), db)
    assert delta.comparable and delta.previous_exposure == baseline.exposure
    assert [name for name, _ in delta.resolved] == ["DOMAIN USERS@CONTOSO.LOCAL"]


async def test_a_path_that_comes_back_is_reported(tmp_path):
    db = tmp_path / "h.db"
    history.record(await run_demo(), db)
    assert history.record(await run_demo(fixed_graph()), db).returned == 0
    again = await run_demo()
    delta = history.record(again, db)
    assert (delta.returned, delta.new_paths, delta.rerouted) == (1, 0, 0)
    again.history = delta.as_dict(again.total_paths)
    assert dict(report._summary(again))["Paths that came back (gone at the previous run)"] == "1"
    assert "paths that came back" in report.to_html(again)


async def test_a_start_node_skipped_last_time_did_not_come_back(tmp_path):
    db = tmp_path / "h.db"
    history.record(await run_demo(), db)
    partial = await run_demo()
    partial.all_paths = [r for r in partial.all_paths if r.path.start.objectid != DOMAIN_USERS]
    partial.skipped_start_nodes = [DOMAIN_USERS]
    history.record(partial, db)
    delta = history.record(await run_demo(), db)
    assert (delta.returned, delta.new_paths) == (0, 0)


# ---------------------------------------------------------------- reports and SharpHound data


def test_markdown_keeps_backslashes_and_brackets():
    assert report._md_escape(r"\\FS01\IT [x](http://e)") == r"\\\\FS01\\IT \[x](http://e)"


async def test_the_plan_chart_shows_every_step():
    result = await run_demo()
    page = report.to_html(result)
    assert page.count("class='bar'") == len(result.plan) + 1
    result.plan = []
    assert "class='bar'" not in report.to_html(result)


def _computer(*sessions, **extra):
    results = [{"UserSID": s, "ComputerSID": "S-1-5-21-1-1000"} for s in sessions]
    record = {"ObjectIdentifier": "S-1-5-21-1-1000", "Sessions": {"Results": results, "Collected": True}, **extra}
    return {"meta": {"type": "computers"}, "data": [record]}


def test_repeated_collections_are_joined(tmp_path):
    (tmp_path / "1.json").write_text(json.dumps(_computer("S-1-5-21-1-1", Properties={"name": "PC", "enabled": True})))
    (tmp_path / "2.json").write_text(json.dumps(_computer("S-1-5-21-1-1", "S-1-5-21-1-2", Properties={"name": None})))
    users = [{"ObjectIdentifier": f"S-1-5-21-1-{i}", "Properties": {"name": f"U{i}"}} for i in (1, 2)]
    (tmp_path / "3.json").write_text(json.dumps({"meta": {"type": "users"}, "data": users}))
    graph = load_sharphound([tmp_path / "2.json", tmp_path / "1.json", tmp_path / "3.json"])
    computer = graph.by_oid["S-1-5-21-1-1000"]
    assert computer.name == "PC"
    assert sorted(graph.nodes[dst].name for kind, dst in graph.out[computer.id] if kind == "HasSession") == ["U1", "U2"]


def test_broken_sharphound_files_are_named(tmp_path):
    (tmp_path / "bad.zip").write_text("x")
    (tmp_path / "bad.json").write_text("{")
    (tmp_path / "list.json").write_text("[]")
    with zipfile.ZipFile(tmp_path / "inner.zip", "w") as archive:
        archive.writestr("users.json", "nope")
    for name, message in (
        ("bad.zip", "bad.zip is not a zip"),
        ("bad.json", "bad.json is not a SharpHound"),
        ("list.json", "list.json is not a SharpHound"),
        ("inner.zip", "inner.zip: users.json is not a SharpHound"),
    ):
        with pytest.raises(ValueError, match=message):
            load_sharphound([tmp_path / name])
    with pytest.raises(FileNotFoundError, match="No SharpHound data"):
        load_sharphound([tmp_path / "missing.zip"])


# ---------------------------------------------------------------- numbers people quote


def test_the_live_demo_prints_the_sample_reports_numbers(tmp_path, base):
    assert cli.main([*base, "--db-skip"]) == 0
    live = json.loads(next((tmp_path / "out").glob("*.json")).read_text())
    sample = json.loads((EXAMPLES / "demo-report" / "1-baseline.json").read_text())
    for key in ("exposure", "weakest_links", "remediation_plan"):
        assert live[key] == sample[key]


@pytest.mark.parametrize(
    ("platforms", "sample", "exposure"),
    [(["AD"], "demo-report/1-baseline.json", 42.36), (["auto"], "cross-platform/1-start-anywhere.json", 55.31)],
)
async def test_the_artex_page_quotes_what_no_detection_gives(platforms, sample, exposure):
    graph = build_demo_graph(platforms=() if platforms == ["AD"] else [p.name for p in EXTENSIONS])
    now = datetime(2026, 11, 6, tzinfo=UTC)
    source = CypherGraphSource(
        DemoExecutor(graph, sessions_seen=now - DEMO_SESSION_AGE),
        Settings(rate_limit=0, platforms=platforms, per_action_detection=0, sensitivity_trials=0),
    )
    result = await analyse(source, tenant="demo", now=now)
    assert result.exposure == exposure and f"{exposure}%" in (DOCS / "ARTEX.md").read_text()
    baseline = json.loads((EXAMPLES / sample).read_text())
    assert [s.link.text for s in result.plan] == [s["link"] for s in baseline["remediation_plan"]]


def test_the_artex_page_only_names_relationships_the_tool_scores():
    table = (DOCS / "ARTEX.md").read_text().split("## What the tool covers")[1].split("## What it does not")[0]
    kinds = {k for k in re.findall(r"`(\w+)`", table)}
    assert len(kinds) > 25 and kinds <= {*DEFAULT_EDGE_PROBABILITY, *EXTENSION_EDGE_PROBABILITY}
