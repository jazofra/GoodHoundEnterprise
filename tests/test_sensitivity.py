"""Calibration sensitivity: how often each busiest path and weakest link keeps its rank."""

import json
import random

import pytest

from goodhound_enterprise import cli, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.demo import DemoExecutor, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.graph import Node
from goodhound_enterprise.risk import AttackGraph, GEdge, shift_odds
from goodhound_enterprise.sensitivity import trial_shifts
from goodhound_enterprise.source import CypherGraphSource


async def run(results=5, sort="risk", **settings_kw):
    settings_kw.setdefault("session_half_life_days", 0)
    source = CypherGraphSource(DemoExecutor(build_demo_graph()), Settings(rate_limit=0, **settings_kw))
    return await analyse(source, tenant="demo", results=results, sort=sort)


def held(result):
    return [p.rank_held for p in result.busiest], [w.rank_held for w in result.weakest]


async def test_every_shown_item_gets_a_rank_held_and_runs_repeat_exactly():
    result = await run()
    busiest, weakest = held(result)
    assert all(v is not None and 0 <= v <= 100 for v in busiest + weakest)
    assert result.sensitivity_trials == 100 and result.sensitivity_spread == 0.5
    assert held(await run()) == (busiest, weakest)
    # Domain Users' path is far ahead: it stays first in almost every calibration.
    assert busiest[0] >= 90
    # The ranking itself does not depend on the check.
    off = await run(sensitivity_trials=0)
    assert [p.path.text for p in off.busiest] == [p.path.text for p in result.busiest]
    assert [(w.text, w.risk_reduction) for w in off.weakest] == [(w.text, w.risk_reduction) for w in result.weakest]


async def test_no_spread_means_every_rank_holds():
    assert held(await run(sensitivity_spread=0.0)) == ([100.0] * 5, [100.0] * 5)
    # Also for start nodes whose reach is a Monte Carlo estimate (samples are reweighted, not redrawn).
    mc = await run(sensitivity_spread=0.0, exact_path_limit=1)
    assert any(not p.exact for p in mc.all_paths)
    assert held(mc) == ([100.0] * 5, [100.0] * 5)
    assert all(v is not None and v < 100 for v in held(await run(exact_path_limit=1))[0][1:3])


async def test_turned_off_or_not_applicable():
    result = await run(sensitivity_trials=0)
    assert held(result) == ([None] * 5, [None] * 5) and result.sensitivity_trials == 0
    assert "Rank Held" not in report.to_markdown(result)
    assert json.loads(report.to_json(result))["sensitivity"] is None
    legacy = await run(risk_model="goodhound")
    assert held(legacy) == ([None] * 5, [None] * 5)
    # Only risk ranks can move with the probabilities; links are still checked.
    by_users = await run(sort="users")
    assert all(p.rank_held is None for p in by_users.busiest) and all(w.rank_held for w in by_users.weakest)


async def test_agrees_with_rerunning_the_analysis_under_each_calibration():
    """Brute force: rerun the whole analysis (exact distinct-user scoring) with every kind's odds shifted.

    The check shifts the modelled probability (after detection); the rerun shifts the technique
    probability (before it), so small differences are expected.
    """
    trials = 30
    result = await run(sensitivity_trials=trials)
    families = sorted({f for r in result.all_paths for f in r.graph.event_families})
    busy_held, link_held = [0] * 5, [0] * 5
    for shift in trial_shifts(families, trials, 0.5):
        probs = {k: shift_odds(p, shift.get(k, 0.0)) for k, p in Settings().edge_probability.items()}
        rerun = await run(results=12, edge_probability=probs, sensitivity_trials=0)
        risk = {r.path.start.objectid: r.risk for r in rerun.all_paths}
        for rank, row in enumerate(result.busiest, 1):
            busy_held[rank - 1] += sum(v > risk[row.path.start.objectid] for v in risk.values()) < rank
        removed = {w.text: w.risk_reduction for w in rerun.weakest}
        for rank, link in enumerate(result.weakest, 1):
            mine = removed.get(link.text, 0.0)
            link_held[rank - 1] += sum(v > mine for k, v in removed.items() if k != link.text) < rank
    estimate_busy, estimate_links = held(result)
    for estimated, brute in ((estimate_busy, busy_held), (estimate_links, link_held)):
        assert max(abs(e - 100 * b / trials) for e, b in zip(estimated, brute, strict=True)) <= 15


def test_trial_shifts_are_stable_per_kind():
    a = trial_shifts(["AdminTo", "HasSession"], 50, 0.5)
    b = trial_shifts(["AdminTo", "CanRDP", "HasSession"], 50, 0.5)
    assert [t["HasSession"] for t in a] == [t["HasSession"] for t in b]  # a new kind reshuffles nothing
    values = [t["AdminTo"] for t in a]
    assert len(set(values)) == 50 and abs(sum(values) / 50) < 0.25
    assert all(v == 0.0 for t in trial_shifts(["AdminTo"], 5, 0.0) for v in t.values())


def test_shift_odds():
    assert shift_odds(0.6, 0.0) == 0.6 and shift_odds(1.0, 2.0) == 1.0 and shift_odds(0.0, -2.0) == 0.0
    assert shift_odds(0.5, 1.0) == pytest.approx(1 / (1 + 2.718281828**-1))
    assert shift_odds(0.3, 0.5) > 0.3 > shift_odds(0.3, -0.5)


def node(oid, tier_zero=False):
    return Node(oid, oid, oid, "Group", ("Group",), tier_zero, {})


def test_reweighted_monte_carlo_tracks_the_exact_shifted_reach():
    rng = random.Random(11)
    nodes = {f"n{i}": node(f"n{i}", tier_zero=i >= 7) for i in range(9)}
    kinds = ["AdminTo", "HasSession", "GenericAll", "CanRDP"]
    edges = []
    while len(edges) < 14:
        a, b = rng.sample(range(9), 2)
        edges.append(GEdge(f"n{a}", f"n{b}", rng.choice(kinds), rng.uniform(0.3, 0.9), 1))
    exact_settings, mc_settings = Settings(exact_path_limit=16), Settings(exact_path_limit=1, monte_carlo_samples=4000)
    exact, mc = (AttackGraph.from_edges(nodes["n0"], nodes, edges) for _ in range(2))
    assert exact.reach(exact_settings).exact and not mc.reach(mc_settings).exact
    assert mc.shifted_reach(mc_settings, {}) == mc.reach(mc_settings).probability
    key = sorted(mc.keys)[0]
    for shift in trial_shifts(kinds, 5, 0.7):
        for exclude in ([], [key]):
            assert mc.shifted_reach(mc_settings, shift, exclude) == pytest.approx(
                exact.shifted_reach(exact_settings, shift, exclude), abs=0.04
            )


async def test_report_and_settings(tmp_path):
    result = await run()
    md = report.to_markdown(result)
    assert "| Rank Held |" in md and "Calibration sensitivity" in md and "e^N(0, 0.5)" in md
    doc = json.loads(report.to_json(result))
    assert doc["sensitivity"] == {"trials": 100, "spread": 0.5}
    assert doc["busiest_paths"][0]["rank_held"] == result.busiest[0].rank_held
    assert doc["weakest_links"][0]["rank_held"] == result.weakest[0].rank_held
    # Report-only settings: changing them keeps runs comparable.
    assert Settings().fingerprint() == Settings(sensitivity_trials=0, sensitivity_spread=1.0).fingerprint()
    for bad in ({"sensitivity_trials": -1}, {"sensitivity_trials": 20_000}, {"sensitivity_spread": -0.1}):
        with pytest.raises(ValueError, match="sensitivity"):
            Settings(**bad)
    args = cli.build_parser().parse_args(
        ["run", "--backend", "demo", "--sensitivity-trials", "0", "--sensitivity-spread", "1.0"]
    )
    settings = cli._settings(args)
    assert settings.sensitivity_trials == 0 and settings.sensitivity_spread == 1.0
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "--backend", "demo", "--sensitivity-trials", "-1"])
