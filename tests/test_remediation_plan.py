"""Weakest links from every route, and the remediation plan (fixes scored one after the other)."""

import csv
import json
import random

import pytest

from goodhound_enterprise import cli, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.demo import DOMAIN_SID, DemoExecutor, DemoGraph, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.graph import Node
from goodhound_enterprise.risk import AttackGraph, GEdge
from goodhound_enterprise.source import CypherGraphSource


async def run(graph=None, **settings_kw):
    settings_kw.setdefault("session_half_life_days", 0)
    settings_kw.setdefault("sensitivity_trials", 0)
    graph = graph or build_demo_graph()
    return await analyse(CypherGraphSource(DemoExecutor(graph), Settings(rate_limit=0, **settings_kw)), tenant="demo")


def without(graph: DemoGraph, *links) -> DemoGraph:
    """The graph with these relationships (source objectid, kind, target objectid) deleted."""
    for src, kind, dst in links:
        s, d = graph.by_oid[src], graph.by_oid[dst]
        graph.out[s.id] = [e for e in graph.out[s.id] if e != (kind, d.id)]
        graph.inbound[d.id] = [e for e in graph.inbound[d.id] if e != (kind, s.id)]
    return graph


def key(link):
    return (link.hop.source.objectid, link.hop.kind, link.hop.target.objectid)


def short(link):
    return (link.hop.source.name.split("@")[0].split(".")[0], link.hop.kind)


def with_acl_detour() -> DemoGraph:
    """Domain Users can write a service account in a group with GenericAll on a Tier Zero admin: a
    longer, more likely route than RDP + session theft, which becomes Domain Users' best path."""
    g = build_demo_graph()
    svc = g.add("1402", "SVC_BACKUP", "User")
    ops = g.add("1211", "BACKUP OPERATORS", "Group")
    g.link(g.by_oid[f"{DOMAIN_SID}-513"], "GenericWrite", svc)
    g.link(svc, "MemberOf", ops)
    g.link(ops, "GenericAll", g.by_oid[f"{DOMAIN_SID}-1106"])
    return g


async def test_a_link_off_the_most_likely_path_is_ranked():
    result = await run(with_acl_detour())
    domain_users = next(r for r in result.all_paths if r.path.start.name.startswith("DOMAIN USERS@"))
    assert "CanRDP" not in [h.kind for h in domain_users.path.hops]  # the shown path is the ACL detour
    links = {short(w): w for w in result.weakest}
    assert ("DOMAIN USERS", "CanRDP") in links
    rdp = key(links[("DOMAIN USERS", "CanRDP")])
    fixed = await run(without(with_acl_detour(), rdp))
    assert links[("DOMAIN USERS", "CanRDP")].risk_reduction == pytest.approx(result.exposure - fixed.exposure, abs=0.01)


async def test_each_step_matches_a_rerun_with_the_earlier_fixes_done():
    result = await run()
    plan = result.plan
    assert len(plan) >= 3 and plan[0].link.text == result.weakest[0].text
    assert plan[0].link.risk_reduction == result.weakest[0].risk_reduction
    done, before = [], result.exposure
    for step in plan:
        done.append(key(step.link))
        rerun = await run(without(build_demo_graph(), *done))
        assert step.exposure_after == pytest.approx(rerun.exposure, abs=0.01)
        assert step.link.risk_reduction == pytest.approx(before - rerun.exposure, abs=0.02)
        before = rerun.exposure
    # Fixes do not add up: once APP01's session is gone, SQL01's matters more than it does on its own.
    sql = next(w for w in result.weakest if short(w) == ("SQL01", "HasSession"))
    sql_step = next(s for s in plan if short(s.link) == ("SQL01", "HasSession"))
    assert sql_step.link.risk_reduction > sql.risk_reduction + 2
    assert plan[-1].exposure_after == 0.0  # the demo is fully fixed in a few steps
    assert all(s.complete for s in plan)


async def test_a_capped_search_still_reports_the_exact_exposure():
    result = await run(plan_candidates=1)
    assert any(not s.complete for s in result.plan)
    done = []
    for step in result.plan:
        done.append(key(step.link))
        assert step.exposure_after == pytest.approx((await run(without(build_demo_graph(), *done))).exposure, abs=0.01)
    assert "~ = the best of the 1 most promising" in report.to_markdown(result)


async def test_turned_off_or_not_applicable():
    assert (await run(plan_candidates=0)).plan == []
    assert (await run(risk_model="goodhound")).plan == []
    assert Settings().fingerprint() == Settings(plan_candidates=3).fingerprint()  # report-only
    with pytest.raises(ValueError, match="plan_candidates"):
        Settings(plan_candidates=-1)
    args = cli.build_parser().parse_args(["run", "--backend", "demo", "--plan-candidates", "4"])
    assert cli._settings(args).plan_candidates == 4


async def test_reports(tmp_path):
    result = await run()
    md = report.to_markdown(result)
    assert "## Remediation plan" in md and "| Step | Fix |" in md
    assert dict(report._summary(result))["Exposure after the remediation plan"].startswith(
        f"{result.plan[-1].exposure_after}% after {len(result.plan)} fixes"
    )
    doc = json.loads(report.to_json(result))
    assert [s["exposure_after"] for s in doc["remediation_plan"]] == [s.exposure_after for s in result.plan]
    assert doc["remediation_plan"][0]["kind"] == result.plan[0].link.hop.kind and doc["settings"]["plan_candidates"]
    assert "Remediation plan" in report.to_html(result) and "REMEDIATION PLAN" in report.to_stdout(result)
    files = {p.name.rsplit("_", 1)[1]: p for p in report.write_csv(result, tmp_path, "x")}
    with files["remediationplan.csv"].open() as fh:
        rows = list(csv.reader(fh))
    assert rows[0][:4] == ["Step", "Fix", "Exposure Removed", "Exposure After"] and len(rows) == len(result.plan) + 1
    none = await run(plan_candidates=0)
    assert (
        "Remediation plan" not in report.to_markdown(none)
        and json.loads(report.to_json(none))["remediation_plan"] == []
    )


def node(oid, tier_zero=False):
    return Node(oid, oid, oid, "Group", ("Group",), tier_zero, {})


@pytest.mark.parametrize("exact_path_limit", [16, 2])
def test_removal_effects_match_removing_each_relationship(exact_path_limit):
    """Exact graphs and Monte Carlo graphs (witness search) give what reach() gives key by key."""
    settings = Settings(exact_path_limit=exact_path_limit, monte_carlo_samples=1500)
    for seed in range(12):
        rng = random.Random(seed)
        n = rng.randint(6, 10)
        nodes = {f"n{i}": node(f"n{i}", tier_zero=i >= n - 2) for i in range(n)}
        edges = []
        while len(edges) < 18:
            a, b = rng.sample(range(n), 2)
            gates = (("shared-control-cg", 0.6),) if rng.random() < 0.2 else ()
            edges.append(
                GEdge(f"n{a}", f"n{b}", rng.choice(["AdminTo", "HasSession"]), rng.uniform(0.3, 0.95), 1, None, gates)
            )
        fast, slow = (AttackGraph.from_edges(nodes["n0"], nodes, edges) for _ in range(2))
        if fast is None:
            continue
        removed = [sorted(fast.keys)[0]] if seed % 3 == 0 else []
        now, effects = fast.removal_effects(settings, removed)
        assert now == slow.reach(settings, removed).probability
        for k in slow.keys - set(removed):
            reach = slow.reach(settings, [*removed, k]).probability
            assert effects.get(k, now) == pytest.approx(reach, abs=1e-12)
        assert all(fast.hop(k).kind == k[1] for k in effects)
