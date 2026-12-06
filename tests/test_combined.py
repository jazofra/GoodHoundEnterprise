"""A member's exposure view: their start node's routes with the universal groups' (risk.Combined)."""

import itertools
import random

import pytest

from goodhound_enterprise.config import Settings
from goodhound_enterprise.graph import Node
from goodhound_enterprise.risk import AttackGraph, Combined, GEdge

SETTINGS = Settings()


def node(oid, tier_zero=False):
    return Node(oid, oid, oid, "Group", ("Group",), tier_zero, {})


def edge(src, dst, p, gates=()):
    return GEdge(src, dst, "AdminTo", p, 1, None, tuple(gates))


def graph(start, nodes, edges):
    g = AttackGraph.from_edges(nodes[start], nodes, edges)
    assert g is not None
    return g


def brute_force(starts, nodes, edges, exclude=()):
    """P(some start reaches Tier Zero), by enumerating every outcome of every event."""
    edges = [e for e in {e.key: e for e in edges}.values() if e.key not in set(exclude)]
    gates = sorted({g: p for e in edges for g, p in e.gates}.items())
    events = [e.p for e in edges] + [p for _, p in gates]
    total = 0.0
    for state in itertools.product((True, False), repeat=len(events)):
        weight = 1.0
        for up, p in zip(state, events, strict=True):
            weight *= p if up else 1 - p
        gate_up = {g: state[len(edges) + i] for i, (g, _) in enumerate(gates)}
        live = [e for e, up in zip(edges, state, strict=False) if up and all(gate_up[g] for g, _ in e.gates)]
        reached, stack = set(starts), list(starts)
        while stack:
            here = stack.pop()
            if nodes[here].tier_zero:
                continue
            for e in live:
                if e.src == here and e.dst not in reached:
                    reached.add(e.dst)
                    stack.append(e.dst)
        if any(nodes[oid].tier_zero for oid in reached):
            total += weight
    return total


NODES = {oid: node(oid, tier_zero=oid.startswith("T0")) for oid in ["own", "du", "x", "y", "z", "T0a", "T0b"]}


def test_graphs_that_share_nothing_are_independent():
    own = graph("own", NODES, [edge("own", "x", 0.5), edge("x", "T0a", 0.6)])
    du = graph("du", NODES, [edge("du", "y", 0.4), edge("y", "T0a", 0.7)])  # Tier Zero may be shared
    view = Combined(own, [du])
    assert view.components == [own, du]  # the same objects: their caches serve every start node
    expected = 1 - (1 - 0.5 * 0.6) * (1 - 0.4 * 0.7)
    assert view.reach(SETTINGS) == pytest.approx(expected)
    assert view.reach(SETTINGS) == pytest.approx(brute_force(["own", "du"], NODES, [*own.edges, *du.edges]))
    assert view.keys == own.keys | du.keys
    assert Combined(du, [du]).components == [du]  # a universal group is not combined with itself


def test_graphs_that_share_a_node_are_joined_with_their_mixed_routes():
    # Both graphs go through y, but only Domain Users' search found y -> T0b: own -> x -> y -> T0b is
    # a route neither graph has alone.
    own_edges = [edge("own", "x", 0.5), edge("x", "T0a", 0.3), edge("x", "y", 0.8), edge("y", "T0a", 0.1)]
    du_edges = [edge("du", "y", 0.4), edge("y", "T0b", 0.7)]
    own, du = graph("own", NODES, own_edges), graph("du", NODES, du_edges)
    view = Combined(own, [du])
    assert len(view.components) == 1 and view.components[0].start.objectid == "member-of:own"
    everything = [*own_edges, *du_edges]
    nodes = NODES
    assert view.reach(SETTINGS) == pytest.approx(brute_force(["own", "du"], nodes, everything))
    assert view.reach(SETTINGS) > 1 - (1 - own.reach(SETTINGS).probability) * (1 - du.reach(SETTINGS).probability)
    # The virtual member's memberships are not relationships anyone can fix.
    assert view.keys == own.keys | du.keys
    _, effects = view.removal_effects(SETTINGS)
    assert all(not k[0].startswith("member-of:") for k in effects)
    for key in view.keys:
        assert effects.get(key, view.reach(SETTINGS)) == pytest.approx(
            brute_force(["own", "du"], nodes, everything, exclude=[key])
        )


def test_graphs_that_share_a_control_are_joined():
    """Two routes behind the same shared control fail together, even with no node in common."""
    control = ("shared-control:credential-guard", 0.5)
    own = graph("own", NODES, [edge("own", "x", 0.9, [control]), edge("x", "T0a", 0.9)])
    du = graph("du", NODES, [edge("du", "y", 0.9, [control]), edge("y", "T0a", 0.9)])
    view = Combined(own, [du])
    assert len(view.components) == 1
    expected = brute_force(["own", "du"], NODES, [*own.edges, *du.edges])
    assert view.reach(SETTINGS) == pytest.approx(expected)
    assert expected < 1 - (1 - own.reach(SETTINGS).probability) * (1 - du.reach(SETTINGS).probability)


@pytest.mark.parametrize("exact_path_limit", [16, 2])
def test_removal_effects_and_shifts_match_reach(exact_path_limit):
    """Exact and Monte Carlo components: removal effects match reach() key by key, and an empty
    shift (through the per-trial cache or not) gives reach()."""
    settings = Settings(exact_path_limit=exact_path_limit, monte_carlo_samples=1500)
    checked = joined = 0
    for seed in range(80):
        rng = random.Random(seed)
        names = ["own", "du", "a", "b", "c", "d", "T0a", "T0b"]
        nodes = {oid: node(oid, tier_zero=oid.startswith("T0")) for oid in names}
        inner = names[2:6]
        own_edges = [edge("own", rng.choice(inner), rng.uniform(0.3, 0.9)) for _ in range(2)]
        du_edges = [edge("du", rng.choice(inner), rng.uniform(0.3, 0.9))]
        rest = [edge(*rng.sample(inner, 2), rng.uniform(0.3, 0.9)) for _ in range(3)]
        rest += [edge(rng.choice(inner), rng.choice(["T0a", "T0b"]), rng.uniform(0.3, 0.9)) for _ in range(3)]
        own = AttackGraph.from_edges(nodes["own"], nodes, [*own_edges, *rest[: rng.randint(2, 6)]])
        du = AttackGraph.from_edges(nodes["du"], nodes, [*du_edges, *rest[rng.randint(0, 4) :]])
        if own is None or du is None:
            continue
        fast, slow = Combined(own, [du]), Combined(own, [du])
        checked += 1
        joined += len(fast.components) == 1
        now, effects = fast.removal_effects(settings)
        assert now == slow.reach(settings)
        for key in slow.keys:
            assert effects.get(key, now) == pytest.approx(slow.reach(settings, [key]), abs=1e-12)
            assert fast.hop(key).kind == key[1]
        cache: dict = {}
        for key in [None, *sorted(slow.keys)[:3]]:
            exclude = () if key is None else (key,)
            for c in (cache, None, cache):
                assert fast.shifted_reach(settings, {}, exclude, cache=c) == pytest.approx(
                    slow.reach(settings, exclude), abs=1e-12
                )
    assert checked >= 15 and 3 <= joined < checked - 3  # both kinds were tried
