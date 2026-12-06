"""Shared controls: one tenant-wide defence decides every relationship of some kinds at once."""

import json

import pytest

from goodhound_enterprise import report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.demo import DemoExecutor, build_demo_graph
from goodhound_enterprise.config import Settings, load_settings
from goodhound_enterprise.graph import Node
from goodhound_enterprise.risk import AttackGraph, GEdge
from goodhound_enterprise.source import CypherGraphSource

D = 0.95
RDP, SESSION, ADMIN, WRITE, ESC1 = 0.4 * D, 0.6 * D, 0.9 * D, 0.9 * D, 0.9 * D
CREDENTIAL_GUARD = {"credential_guard": {"kinds": ["HasSession"], "probability": 0.6}}


async def run(**settings_kw):
    settings_kw.setdefault("session_half_life_days", 0)
    source = CypherGraphSource(DemoExecutor(build_demo_graph()), Settings(rate_limit=0, **settings_kw))
    return await analyse(source, tenant="demo", results=5)


def by_start(result):
    return {r.path.start.name.split("@")[0]: r for r in result.all_paths}


async def test_alternatives_through_one_control_are_not_independent():
    independent = by_start(await run())
    result = await run(shared_controls=CREDENTIAL_GUARD)
    rows = by_start(result)
    # IT SUPPORT has two routes, each ending in a session theft. With Credential Guard deciding every
    # theft, the second route only helps when the control has already failed.
    own_session = SESSION / 0.6  # what is left of a theft once the control has failed (detection)
    it = rows["IT SUPPORT"]
    assert it.reach == pytest.approx(0.6 * (1 - (1 - ADMIN * own_session) ** 2))
    assert independent["IT SUPPORT"].reach == pytest.approx(1 - (1 - ADMIN * SESSION) ** 2)
    assert it.reach < independent["IT SUPPORT"].reach
    # One route: nothing to correlate, nothing changes. Each relationship keeps its probability.
    assert rows["DOMAIN USERS"].reach == pytest.approx(RDP * SESSION)
    assert rows["DEVELOPERS"].reach == pytest.approx(WRITE * ADMIN * SESSION)
    assert rows["FINANCE"].reach == pytest.approx(ESC1)
    assert it.path.probability == pytest.approx(ADMIN * SESSION)
    assert [round(h.probability, 6) for h in it.path.hops] == [1.0, round(ADMIN, 6), round(SESSION, 6)]
    with_control, without = result.exposure, (await run()).exposure
    assert with_control < without


async def test_monte_carlo_agrees():
    exact = by_start(await run(shared_controls=CREDENTIAL_GUARD))["IT SUPPORT"]
    sampled = by_start(await run(shared_controls=CREDENTIAL_GUARD, exact_path_limit=1, monte_carlo_samples=20000))
    assert not sampled["IT SUPPORT"].exact
    assert sampled["IT SUPPORT"].reach == pytest.approx(exact.reach, abs=0.015)


def node(oid, tier_zero=False):
    return Node(oid, oid, oid, "Computer", ("Computer",), tier_zero, {})


def test_a_control_shared_by_two_hops_of_one_path_is_won_once():
    nodes = {"S": node("S"), "A": node("A"), "T": node("T", tier_zero=True)}
    control = (("shared-control-cg", 0.5),)
    edges = [GEdge("S", "A", "HasSession", 0.9, 1, None, control), GEdge("A", "T", "HasSession", 0.8, 1, None, control)]
    graph = AttackGraph.from_edges(nodes["S"], nodes, edges)
    path = graph.best_path()
    assert [h.probability for h in path.hops] == pytest.approx([0.45, 0.4])  # each hop on its own
    assert path.probability == pytest.approx(0.5 * 0.9 * 0.8)  # not 0.45 x 0.4
    assert graph.reach(Settings()).probability == pytest.approx(path.probability)
    assert "shared-control-cg" in graph.event_families  # varied as one family by the sensitivity check


def test_an_approval_and_a_control_on_the_same_relationship():
    nodes = {"S": node("S"), "A1": node("A1"), "A2": node("A2"), "T": node("T", tier_zero=True)}
    gates = (("approval:safe1", 0.25), ("shared-control-pam", 0.5))
    edges = [
        GEdge("S", "A1", "CyberArk_HasAccessTo", 0.9, 1, None, gates),
        GEdge("S", "A2", "CyberArk_HasAccessTo", 0.9, 1, None, gates),
        GEdge("A1", "T", "CyberArk_SyncsToADUser", 1.0, 0),
        GEdge("A2", "T", "CyberArk_SyncsToADUser", 1.0, 0),
    ]
    graph = AttackGraph.from_edges(nodes["S"], nodes, edges)
    assert graph.edges[0].p_eff == pytest.approx(0.9 * 0.25 * 0.5)
    assert graph.reach(Settings()).probability == pytest.approx(0.25 * 0.5 * (1 - 0.1**2))


def test_validation(tmp_path):
    def control(**fields):
        return {"c": {"kinds": ["HasSession"], "probability": 0.6, **fields}}

    cases = [
        (control(probability=0.5), "below HasSession's technique probability 0.6"),
        (control(kinds=["MemberOf"]), "structural"),
        (control(kinds=["NotAKind"]), "not a relationship kind"),
        (control(kinds=[]), "non-empty list"),
        (control(probability="high"), "must be a number"),
        (control(probability=1.5), "at most 1"),
        (control(owner="secops"), "unknown key"),
        ({"bad name": {"kinds": ["HasSession"], "probability": 0.6}}, "in the name"),
        ({**control(), "d": {"kinds": ["HasSession"], "probability": 0.7}}, "in two shared controls"),
        ({"c": ["HasSession"]}, "must be a table"),
    ]
    for controls, message in cases:
        with pytest.raises(ValueError, match=message):
            Settings(shared_controls=controls)
    # A targeted probability above the control's is caught too.
    with pytest.raises(ValueError, match="technique probability 0.9"):
        Settings(shared_controls=control(), targeted_probability={"HasSession->User": 0.9})

    # OpenGraph kinds are resolved at run time: allowed once their extension is on, with their defaults.
    def pam(q):
        controls = {"pam": {"kinds": ["CyberArk_HasAccessTo"], "probability": q}}
        return Settings(opengraph=["CyberArk"], shared_controls=controls)

    assert pam(0.9).shared_control("CyberArk_HasAccessTo") == ("pam", 0.9)
    with pytest.raises(ValueError, match="technique probability 0.9"):
        pam(0.8)

    config = tmp_path / "c.toml"
    config.write_text(
        '[shared_controls.credential_guard]\nkinds = ["HasSession"]\nprobability = 0.6\n'
        'description = "Credential Guard on every server"\n'
    )
    loaded = load_settings(config)
    assert loaded.shared_control("HasSession") == ("credential_guard", 0.6) and loaded.shared_control("AdminTo") is None
    assert loaded.fingerprint() != Settings().fingerprint()


async def test_report_shows_the_controls():
    result = await run(shared_controls=CREDENTIAL_GUARD)
    summary = dict(report._summary(result))
    assert summary["Shared controls (one tenant-wide event each)"] == "credential_guard (HasSession): 0.6"
    assert json.loads(report.to_json(result))["settings"]["shared_controls"] == CREDENTIAL_GUARD
    assert "Shared controls" not in dict(report._summary(await run()))
