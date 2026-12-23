"""Probabilistic attack-path risk.

Every relationship gets a success probability (``Settings.probability``). From
there:

* **Path probability** = product of its hops' probabilities. Hops therefore
  matter: every attacker action multiplies the chance of success by something
  below 1, while structural hops (``MemberOf``, ``Contains``) cost nothing.
* **Reach probability** of a start node = chance that *at least one* of the
  visible attack paths works, treating each relationship as an independent
  coin flip. Alternative paths raise it; a choke point shared by every path
  caps it. It is computed exactly (inclusion-exclusion over the paths) when
  there are few paths, and with a seeded Monte Carlo estimate otherwise.
* **Exposure** = expected share of the population (people with an enabled,
  non-Tier Zero account) whose compromise leads to Tier Zero. Everyone counts
  once, at the best reach probability among the start nodes any of their
  accounts belongs to, using distinct counts from BloodHound (no double
  counting of overlapping groups, or of accounts on several platforms).

Only relationships the backend returned are visible: Hunter returns shortest
paths (at most 10 hops per query), so longer alternatives are not counted and
reach probabilities are lower bounds in that sense. Start nodes with no path
inside that limit are stitched to groups that have one (see ``analysis``).
"""

from __future__ import annotations

import heapq
import math
import operator
import random
import zlib
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable, KeysView, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from .config import AGEING_FAMILY, DETECTION_FAMILY, Settings
from .graph import AttackPath, Edge, Graph, Hop, Node
from .platforms import DUAL_CONTROL_GATED_EDGES, same_step

EdgeKey = tuple[str, str, str]  # (source objectid, kind, target objectid)


@dataclass(frozen=True)
class GEdge:
    src: str  # objectid
    dst: str  # objectid
    kind: str
    p: float
    cost: int
    last_seen: str | None = None
    #: Conditions this edge also needs, as (name, probability): a CyberArk dual-control approval
    #: for a safe, a shared control such as Credential Guard (tenant-wide, per host or per
    #: account), or its own detection and session-ageing events. Every edge
    #: with the same gate depends on the *same* event, so parallel routes through it are not
    #: independent: one approver won, or one control that fails, decides them all.
    gates: tuple[tuple[str, float], ...] = ()

    @property
    def key(self) -> EdgeKey:
        return (self.src, self.kind, self.dst)

    @property
    def p_eff(self) -> float:
        """Probability of crossing this edge on its own, gates included."""
        return self.p * math.prod(p for _, p in self.gates)


@dataclass(frozen=True)
class Reach:
    probability: float
    paths: int  # distinct simple paths seen (capped at exact_path_limit + 1)
    exact: bool


@dataclass(frozen=True)
class RankedPath:
    """One of the most likely paths of an attack graph (``AttackGraph.likeliest_paths``)."""

    path: AttackPath
    events: int  # bitmask over the graph's events: everything that has to go right
    so_far: float  # chance that this path or a more likely one works


class AttackGraph:
    """Attack paths visible from one start node, keyed by objectid, with per-edge probabilities."""

    def __init__(self, start: Node, nodes: Mapping[str, Node], edges: Iterable[GEdge]) -> None:
        self.start = start
        self.nodes = dict(nodes)
        self.edges = list(edges)
        self.out: dict[str, list[int]] = {}
        for i, e in enumerate(self.edges):
            self.out.setdefault(e.src, []).append(i)
        for ids in self.out.values():
            ids.sort(key=lambda i: (self.edges[i].dst, self.edges[i].kind))
        self.terminals = {oid for oid, n in self.nodes.items() if n.tier_zero and oid != start.objectid}
        self._paths: list[int] | None = None  # bitmasks over edge indices
        self._path_events: list[int] = []  # the same paths as bitmasks over events
        self._paths_overflow = False
        # Independent events: one per edge, plus one per distinct gate shared by its edges.
        self._event_p = [e.p for e in self.edges]
        #: What each event's probability is calibrated by: the edge's relationship kind, or the
        #: gate's family (the part of its name before ":"). Used by the sensitivity check.
        self.event_families = [e.kind for e in self.edges]
        gates: dict[str, int] = {}
        self._edge_events: list[int] = []
        for i, e in enumerate(self.edges):
            mask = 1 << i
            for gate, gate_p in e.gates:
                if gate not in gates:
                    gates[gate] = len(self._event_p)
                    self._event_p.append(gate_p)
                    self.event_families.append(gate.partition(":")[0])
                mask |= 1 << gates[gate]
            self._edge_events.append(mask)
        # Monte Carlo: the drawn samples (bitmasks over events) and, per excluded edge set, which
        # samples reach Tier Zero (a bitmask over samples). Removal deltas and the sensitivity
        # check reuse them, so every estimate for this graph comes from the same draws.
        self._samples: list[int] | None = None
        self._hits: dict[int, int] = {}
        #: Samples grouped by their event count in each family of ``_group_families`` (in that order).
        self._sample_groups: list[tuple[tuple[int, ...], int]] | None = None
        self._group_families: tuple[str, ...] = ()
        self._weight_cache: tuple[Mapping[str, float], int, list[float], float] | None = None
        self._effects: dict[tuple[int, int, int], tuple[float, dict[EdgeKey, float]]] = {}
        #: Edge indices of each relationship (one, unless the same key was passed twice).
        self._by_key: dict[EdgeKey, int] = {}
        for i, e in enumerate(self.edges):
            self._by_key[e.key] = self._by_key.get(e.key, 0) | 1 << i

    # ------------------------------------------------------------------ construction

    @classmethod
    def from_edges(cls, start: Node, nodes: Mapping[str, Node], edges: Iterable[GEdge]) -> AttackGraph | None:
        """Keep only edges on some route from ``start`` to a Tier Zero node (Tier Zero is terminal)."""
        if start.tier_zero:
            return None
        unique: dict[EdgeKey, GEdge] = {}
        for e in edges:
            if e.p_eff > 0 and e.src in nodes and e.dst in nodes:
                step = (e.src, same_step(e.kind), e.dst)
                known = unique.get(step)
                # Several kinds for one step are one chance: the most likely of them.
                if known is None or (e.kind != known.kind and (e.p_eff, e.kind) > (known.p_eff, known.kind)):
                    unique[step] = e
        out: dict[str, list[GEdge]] = {}
        for e in unique.values():
            out.setdefault(e.src, []).append(e)
        reached, stack, kept = {start.objectid}, [start.objectid], []
        while stack:
            oid = stack.pop()
            if oid != start.objectid and nodes[oid].tier_zero:
                continue
            for e in out.get(oid, ()):
                kept.append(e)
                if e.dst not in reached:
                    reached.add(e.dst)
                    stack.append(e.dst)
        incoming: dict[str, list[GEdge]] = {}
        for e in kept:
            incoming.setdefault(e.dst, []).append(e)
        useful = {oid for oid in reached if oid != start.objectid and nodes[oid].tier_zero}
        if not useful:
            return None
        stack = list(useful)
        while stack:
            for e in incoming.get(stack.pop(), ()):
                if e.src not in useful:
                    useful.add(e.src)
                    stack.append(e.src)
        edges_kept = [e for e in kept if e.src in useful and e.dst in useful]
        return cls(start, {oid: nodes[oid] for oid in useful}, edges_kept)

    @classmethod
    def from_graph(
        cls, graph: Graph, start_objectid: str, make: EdgeFactory, allowed: Iterable[str]
    ) -> AttackGraph | None:
        start = graph.by_objectid(start_objectid)
        if start is None:
            return None
        return cls.from_edges(start, *graph_edges(graph, make, allowed))

    def sub(self, objectid: str) -> AttackGraph | None:
        node = self.nodes.get(objectid)
        return None if node is None else AttackGraph.from_edges(node, self.nodes, self.edges)

    @property
    def keys(self) -> KeysView[EdgeKey]:
        return self._by_key.keys()

    @property
    def shared_gates(self) -> set[str]:
        """Gates more than one relationship can share (controls, approvals), not detection or ageing."""
        private = (f"{DETECTION_FAMILY}:", f"{AGEING_FAMILY}:")
        return {g for e in self.edges for g, _ in e.gates if not g.startswith(private)}

    def hop(self, key: EdgeKey) -> Hop:
        """One relationship of this graph as a hop (its probability on its own, gates included)."""
        return self._hop(self.edges[(self._by_key[key] & -self._by_key[key]).bit_length() - 1])

    def _hop(self, e: GEdge) -> Hop:
        return Hop(self.nodes[e.src], e.kind, self.nodes[e.dst], e.p_eff, e.last_seen)

    # ------------------------------------------------------------------ paths

    def best_path(self, objective: str = "probability") -> AttackPath:
        """Most likely path ("probability") or GoodHound's fewest hops then lowest cost ("hops")."""

        def weight(nlp: float, hops: int, cost: int) -> tuple:
            return (round(nlp, 12), hops, cost) if objective == "probability" else (hops, cost, round(nlp, 12))

        start = self.start.objectid
        best: dict[str, tuple] = {start: weight(0.0, 0, 0)}
        parent: dict[str, int] = {}
        heap: list[tuple] = [(*best[start], start, 0.0, 0, 0)]
        while heap:
            *w, oid, nlp, hops, cost = heapq.heappop(heap)
            if tuple(w) != best.get(oid):
                continue
            if oid in self.terminals:
                return self._rebuild(oid, parent)
            for i in self.out.get(oid, ()):
                e = self.edges[i]
                cand = (nlp - math.log(e.p_eff), hops + 1, cost + e.cost)
                cw = weight(*cand)
                if e.dst not in best or cw < best[e.dst]:
                    best[e.dst] = cw
                    parent[e.dst] = i
                    heapq.heappush(heap, (*cw, e.dst, *cand))
        raise ValueError("attack graph has no path to Tier Zero")  # from_edges guarantees one

    def _rebuild(self, end: str, parent: dict[str, int]) -> AttackPath:
        hops: list[Hop] = []
        cost, oid, events = 0, end, 0
        while oid != self.start.objectid:
            e = self.edges[parent[oid]]
            hops.append(self._hop(e))
            cost += e.cost
            events |= self._edge_events[parent[oid]]
            oid = e.src
        hops.reverse()
        # A gate shared by several hops (one approver, one control) is won once, not once per hop.
        joint = math.prod(self._event_p[j] for j in range(len(self._event_p)) if events >> j & 1)
        return AttackPath(self.start, tuple(hops), cost, joint)

    def likeliest_paths(self, limit: int, max_steps: int = 50_000) -> tuple[list[RankedPath], bool]:
        """The ``limit`` most likely simple paths, best first, and whether the search was complete.

        Best-first search on partial paths. The bound of a partial path is its own probability times the
        best that could follow, with shared gates left out of what follows (they may already be won), so
        it is never too low and paths come out in exact order. ``False``: stopped after ``max_steps``.
        """
        ahead = self._best_ahead()
        start = self.start.objectid
        heap: list[tuple] = [(-round(ahead[start], 12), 0, (), start, 0, 1.0)]
        found: list[RankedPath] = []
        steps = 0
        while heap and len(found) < limit:
            _, hops, taken, oid, events, p = heapq.heappop(heap)
            if oid in self.terminals:
                ranked = [self.edges[i] for i in taken]
                path = AttackPath(self.start, tuple(map(self._hop, ranked)), sum(e.cost for e in ranked), p)
                chances = [r.events for r in found] + [events]
                found.append(RankedPath(path, events, _union_probability(chances, self._event_p)))
                continue
            steps += 1
            if steps > max_steps:
                return found, False
            seen = {start, *(self.edges[i].dst for i in taken)}
            for i in self.out.get(oid, ()):
                e = self.edges[i]
                if e.dst in seen or e.dst not in ahead:
                    continue
                new = self._edge_events[i] & ~events
                q = p * math.prod(self._event_p[j] for j in _bits(new))
                bound = -round(q * ahead[e.dst], 12)
                heapq.heappush(heap, (bound, hops + 1, (*taken, i), e.dst, events | new, q))
        return found, True

    def _best_ahead(self) -> dict[str, float]:
        """For every node, the best chance of getting from it to a target if every shared gate were won."""
        shared = self.shared_gates
        into: dict[str, list[tuple[str, float]]] = {}
        for e in self.edges:
            p = e.p * math.prod(q for gate, q in e.gates if gate not in shared)
            into.setdefault(e.dst, []).append((e.src, p))
        best = dict.fromkeys(self.terminals, 1.0)
        heap = [(-1.0, oid) for oid in sorted(self.terminals)]
        while heap:
            negative, oid = heapq.heappop(heap)
            if -negative < best[oid]:
                continue
            for src, p in into.get(oid, ()):
                if src not in self.terminals and best[oid] * p > best.get(src, 0.0):
                    best[src] = best[oid] * p
                    heapq.heappush(heap, (-best[src], src))
        return best

    def _enumerate(self, cap: int) -> None:
        paths: list[int] = []
        stack: list[tuple[str, int, frozenset[str]]] = [(self.start.objectid, 0, frozenset({self.start.objectid}))]
        while stack:
            oid, mask, seen = stack.pop()
            for i in reversed(self.out.get(oid, ())):
                e = self.edges[i]
                if e.dst in seen:
                    continue
                m = mask | (1 << i)
                if e.dst in self.terminals:
                    paths.append(m)
                    if len(paths) > cap:
                        self._paths, self._paths_overflow = paths, True
                        return
                else:
                    stack.append((e.dst, m, seen | {e.dst}))
        self._paths, self._paths_overflow = paths, False
        self._path_events = [self._events_of(m) for m in paths]

    def _excluded_mask(self, exclude: Iterable[EdgeKey]) -> int:
        mask = 0
        for key in exclude:
            mask |= self._by_key.get(key, 0)
        return mask

    def reach(self, settings: Settings, exclude: Iterable[EdgeKey] = ()) -> Reach:
        """Probability that at least one visible path to Tier Zero works."""
        if self._paths is None:
            self._enumerate(settings.exact_path_limit)
        assert self._paths is not None
        excluded = self._excluded_mask(exclude)
        if not self._paths_overflow:
            events = [ev for m, ev in zip(self._paths, self._path_events, strict=True) if not m & excluded]
            return Reach(_union_probability(events, self._event_p), len(events), True)
        hits = self._sample_hits(excluded, settings.monte_carlo_samples)
        return Reach(hits.bit_count() / settings.monte_carlo_samples, len(self._paths), False)

    def shifted_reach(self, settings: Settings, shift: Mapping[str, float], exclude: Iterable[EdgeKey] = ()) -> float:
        """Reach with the odds of every event multiplied by ``exp(shift[family])`` (sensitivity check).

        An empty shift gives ``reach(...).probability``. Exact graphs are recomputed with the
        shifted probabilities. Monte Carlo graphs reweight the samples already drawn (self-normalised
        importance sampling): shifting the odds of an event by e^d multiplies a sample's likelihood
        by e^d for every event of that family it contains, up to a constant. So no new draws are
        needed, and a small shift moves the estimate smoothly.
        """
        if self._paths is None:
            self._enumerate(settings.exact_path_limit)
        assert self._paths is not None
        excluded = self._excluded_mask(exclude)
        if not self._paths_overflow:
            probs = [shift_odds(p, shift.get(f, 0.0)) for p, f in zip(self._event_p, self.event_families, strict=True)]
            events = [ev for m, ev in zip(self._paths, self._path_events, strict=True) if not m & excluded]
            return _union_probability(events, probs)
        samples = settings.monte_carlo_samples
        hits = self._sample_hits(excluded, samples)
        weights, den = self._weights(samples, shift)
        num = sum(
            w * (hits & members).bit_count() for w, (_, members) in zip(weights, self._groups(samples), strict=True)
        )
        return num / den if den else 0.0

    def _weights(self, samples: int, shift: Mapping[str, float]) -> tuple[list[float], float]:
        """Importance weight of each sample group for one trial, and their total. They do not depend on
        which relationships are removed, so they are kept for the last trial seen (the same mapping)."""
        cached = self._weight_cache
        if cached is not None and cached[0] is shift and cached[1] == samples:
            return cached[2], cached[3]
        groups = self._groups(samples)
        shifts = [shift.get(f, 0.0) for f in self._group_families]
        weights = [math.exp(sum(map(operator.mul, shifts, counts))) for counts, _ in groups]
        den = sum(w * members.bit_count() for w, (_, members) in zip(weights, groups, strict=True))
        self._weight_cache = (shift, samples, weights, den)
        return weights, den

    def removal_effects(
        self, settings: Settings, exclude: Iterable[EdgeKey] = ()
    ) -> tuple[float, dict[EdgeKey, float]]:
        """Reach without ``exclude``, and the reach once each further relationship is removed too.

        Only relationships whose removal lowers the reach are returned, so every relationship of the
        graph is a candidate fix, not only those on the most likely path. Exact graphs recompute the
        union once per distinct set of paths a relationship cuts. Monte Carlo graphs only search again
        the samples whose *witness* (the one working path found for them) uses the relationship: any
        other sample keeps its witness, so it still reaches Tier Zero. The results are the same as
        calling ``reach(exclude=[*exclude, key])`` for every key, and are cached the same way.
        """
        if self._paths is None:
            self._enumerate(settings.exact_path_limit)
        assert self._paths is not None
        excluded = self._excluded_mask(exclude)
        memo = (excluded, settings.exact_path_limit, settings.monte_carlo_samples)
        if memo not in self._effects:  # the remediation plan asks again for graphs a fix does not touch
            self._effects[memo] = self._removal_effects(settings, excluded)
        now, effects = self._effects[memo]
        return now, dict(effects)

    def _removal_effects(self, settings: Settings, excluded: int) -> tuple[float, dict[EdgeKey, float]]:
        assert self._paths is not None
        candidates = {key: mask for key, mask in self._by_key.items() if not mask & excluded}
        effects: dict[EdgeKey, float] = {}
        if not self._paths_overflow:
            live = [(m, ev) for m, ev in zip(self._paths, self._path_events, strict=True) if not m & excluded]
            now = _union_probability([ev for _, ev in live], self._event_p)
            by_cut: dict[int, list[EdgeKey]] = defaultdict(list)
            for key, mask in candidates.items():
                cut = sum(1 << j for j, (m, _) in enumerate(live) if m & mask)
                if cut:
                    by_cut[cut].append(key)
            for cut, keys in by_cut.items():
                left = _union_probability([ev for j, (_, ev) in enumerate(live) if not cut >> j & 1], self._event_p)
                if left < now - 1e-12:
                    effects.update(dict.fromkeys(keys, left))
            return now, effects
        samples = settings.monte_carlo_samples
        draws = self._draws(samples)
        hits = self._sample_hits(excluded, samples)
        witnessed: dict[int, int] = defaultdict(int)  # edge index -> samples whose witness uses it
        for s in _bits(hits):
            witness = self._witness(draws[s], excluded)
            assert witness is not None
            for i in _bits(witness):
                witnessed[i] |= 1 << s
        for key, mask in candidates.items():
            exposed = 0
            for i in _bits(mask):
                exposed |= witnessed.get(i, 0)
            if not exposed:
                continue
            removed = excluded | mask
            kept = self._hits.get(removed)
            if kept is None:
                lost = sum(1 << s for s in _bits(exposed) if self._witness(draws[s], removed) is None)
                kept = self._hits[removed] = hits & ~lost
            if kept != hits:
                effects[key] = kept.bit_count() / samples
        return hits.bit_count() / samples, effects

    def _events_of(self, edge_mask: int) -> int:
        events = 0
        while edge_mask:
            low = edge_mask & -edge_mask
            events |= self._edge_events[low.bit_length() - 1]
            edge_mask ^= low
        return events

    def _draws(self, samples: int) -> list[int]:
        """The Monte Carlo samples: which events happened, one bitmask per sample (seeded per start node)."""
        if self._samples is None or len(self._samples) != samples:
            rng = random.Random(zlib.crc32(self.start.objectid.encode()))
            draws = []
            for _ in range(samples):
                mask = 0
                for j, p in enumerate(self._event_p):
                    if rng.random() < p:
                        mask |= 1 << j
                draws.append(mask)
            self._samples, self._hits, self._sample_groups = draws, {}, None
        return self._samples

    def _sample_hits(self, excluded: int, samples: int) -> int:
        """Bitmask over the samples in which some path to Tier Zero works without the excluded edges.

        Every removal uses the same draws (common random numbers), so removal deltas are not noise.
        """
        draws = self._draws(samples)
        if excluded in self._hits:
            return self._hits[excluded]
        hits = sum(1 << s for s, events in enumerate(draws) if self._witness(events, excluded) is not None)
        self._hits[excluded] = hits
        return hits

    def _witness(self, events: int, excluded: int) -> int | None:
        """Edges (bitmask) of one path to Tier Zero that works in this sample, or None."""
        start = self.start.objectid
        stack, via = [start], {start: -1}
        while stack:
            oid = stack.pop()
            if oid in self.terminals:
                path = 0
                while via[oid] >= 0:
                    path |= 1 << via[oid]
                    oid = self.edges[via[oid]].src
                return path
            for i in self.out.get(oid, ()):
                ev = self._edge_events[i]
                if events & ev == ev and not excluded >> i & 1 and self.edges[i].dst not in via:
                    via[self.edges[i].dst] = i
                    stack.append(self.edges[i].dst)
        return None

    def _groups(self, samples: int) -> list[tuple[tuple[int, ...], int]]:
        """Samples grouped by how many events of each family happened in them (importance weights)."""
        draws = self._draws(samples)
        if self._sample_groups is None:
            family_masks: dict[str, int] = defaultdict(int)
            for j, family in enumerate(self.event_families):
                family_masks[family] |= 1 << j
            self._group_families = tuple(sorted(family_masks))
            masks = [family_masks[f] for f in self._group_families]
            grouped: dict[tuple[int, ...], int] = defaultdict(int)
            for s, events in enumerate(draws):
                grouped[tuple((events & m).bit_count() for m in masks)] |= 1 << s
            self._sample_groups = list(grouped.items())
        return self._sample_groups


#: What the reach of each exposure view is cached by in a sensitivity trial: (graph id, removed key).
ShiftCache = dict[tuple[int, EdgeKey | None], float]


class Combined:
    """What a member of a start node can use: its own attack graph and the universal groups' graphs.

    Every user is also in Domain Users (and any other group nearly everyone is in), so a member of a
    group has that group's routes *and* those. Graphs that share a node other than Tier Zero, or a
    gate (a shared control, an approval), are joined into one attack graph from a virtual member, which
    also follows mixed routes through the shared node. Graphs that share nothing are independent:
    reach = 1 - prod(1 - reach of each). Independent graphs stay the same objects, so their caches
    (Monte Carlo draws, removal effects) serve every start node that combines them.

    It answers ``reach``, ``removal_effects``, ``shifted_reach`` and ``hop`` like an ``AttackGraph``.
    """

    def __init__(self, own: AttackGraph, universal: Sequence[AttackGraph]) -> None:
        self.own = own
        parts: list[list[AttackGraph]] = []
        for graph in [own, *(u for u in universal if u is not own)]:
            touching = [part for part in parts if any(_overlap(graph, other) for other in part)]
            parts = [part for part in parts if all(part is not t for t in touching)]
            parts.append([graph, *(g for part in touching for g in part)])
        self.components = [part[0] if len(part) == 1 else _join(own, part) for part in parts]
        self._virtual = {c.start.objectid for c in self.components if c.start.objectid.startswith(_MEMBER)}
        self._keys = frozenset(k for c in self.components for k in c.keys if k[0] not in self._virtual)

    @property
    def keys(self) -> frozenset[EdgeKey]:
        return self._keys

    @property
    def event_families(self) -> list[str]:
        return [f for c in self.components for f in c.event_families]

    def hop(self, key: EdgeKey) -> Hop:
        return next(c.hop(key) for c in self.components if key in c.keys)

    def reach(self, settings: Settings, exclude: Iterable[EdgeKey] = ()) -> float:
        exclude = list(exclude)
        return _any_of(c.reach(settings, exclude).probability for c in self.components)

    def removal_effects(
        self, settings: Settings, exclude: Iterable[EdgeKey] = ()
    ) -> tuple[float, dict[EdgeKey, float]]:
        exclude = list(exclude)
        results = [c.removal_effects(settings, exclude) for c in self.components]
        now = _any_of(r for r, _ in results)
        effects: dict[EdgeKey, float] = {}
        for i, (_, part) in enumerate(results):
            rest = _any_of(r for j, (r, _) in enumerate(results) if j != i)
            for key, reduced in part.items():
                if key[0] not in self._virtual:
                    effects[key] = 1.0 - (1.0 - reduced) * (1.0 - rest)
        return now, effects

    def shifted_reach(
        self,
        settings: Settings,
        shift: Mapping[str, float],
        exclude: Iterable[EdgeKey] = (),
        cache: ShiftCache | None = None,
    ) -> float:
        """``AttackGraph.shifted_reach`` of the combination; ``cache`` keeps each graph's value for one
        trial, so a universal group's graph is computed once for every start node that combines it."""
        exclude = list(exclude)
        removed = exclude[0] if len(exclude) == 1 else None
        values = []
        for c in self.components:
            key = (id(c), removed if removed is None or removed in c.keys else None)
            if cache is not None and len(exclude) <= 1 and key in cache:
                values.append(cache[key])
                continue
            value = c.shifted_reach(settings, shift, exclude)
            if cache is not None and len(exclude) <= 1:
                cache[key] = value
            values.append(value)
        return _any_of(values)


_MEMBER = "member-of:"


def _any_of(probabilities: Iterable[float]) -> float:
    """P(at least one of independent events)."""
    none = 1.0
    for p in probabilities:
        none *= 1.0 - p
    return 1.0 - none


def _overlap(a: AttackGraph, b: AttackGraph) -> bool:
    shared = a.nodes.keys() & b.nodes.keys()
    if any(not a.nodes[oid].tier_zero for oid in shared):
        return True
    return bool(a.shared_gates & b.shared_gates)


def _join(own: AttackGraph, graphs: Sequence[AttackGraph]) -> AttackGraph:
    """One attack graph from a virtual member of every graph's start node."""
    oid = f"{_MEMBER}{own.start.objectid}"
    member = Node(oid, oid, f"a member of {own.start.display}", "User", ("User",), False, {})
    nodes: dict[str, Node] = {oid: member}
    edges = [GEdge(oid, g.start.objectid, "MemberOf", 1.0, 0) for g in graphs]
    for g in graphs:
        nodes.update(g.nodes)
        edges.extend(g.edges)
    joined = AttackGraph.from_edges(member, nodes, edges)
    assert joined is not None  # every part reaches Tier Zero
    return joined


#: Turns one relationship (source objectid, edge, target node) into a scored ``GEdge``.
EdgeFactory = Callable[[str, Edge, Node], GEdge]


def graph_edges(graph: Graph, make: EdgeFactory, allowed: Iterable[str]) -> tuple[dict[str, Node], list[GEdge]]:
    """A query result as objectid-keyed nodes and scored edges (traversable kinds only)."""
    allowed_set = set(allowed)
    nodes = {n.objectid: n for n in graph.nodes.values() if n.objectid}
    edges = []
    for e in graph.edges:
        src, dst = graph.nodes.get(e.source), graph.nodes.get(e.target)
        if src is None or dst is None or not src.objectid or not dst.objectid or e.kind not in allowed_set:
            continue
        edges.append(make(src.objectid, e, dst))
    return nodes, edges


def _bits(mask: int) -> Iterable[int]:
    """Indices of the set bits, lowest first."""
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


def shift_odds(p: float, shift: float) -> float:
    """``p`` with its odds multiplied by ``exp(shift)``. Certain (1) and impossible (0) events stay so."""
    if shift == 0.0 or p <= 0.0 or p >= 1.0:
        return p
    odds = p / (1.0 - p) * math.exp(shift)
    return odds / (1.0 + odds)


def _union_probability(paths: list[int], probs: list[float]) -> float:
    """P(at least one path has all its edges present), exact, by inclusion-exclusion.

    Events that belong to exactly the same paths always enter a term together, so they are merged
    first: a relationship and its own gates (detection, session ageing), or the edges of a stretch
    every path shares. That leaves far fewer factors per term.
    """
    if not paths:
        return 0.0
    merged: dict[int, float] = {}
    every = 0
    for m in paths:
        every |= m
    for j in _bits(every):
        signature = 0
        for i, m in enumerate(paths):
            if m >> j & 1:
                signature |= 1 << i
        merged[signature] = merged.get(signature, 1.0) * probs[j]
    signatures = list(merged)
    probs = [merged[sig] for sig in signatures]
    paths = [sum(1 << k for k, sig in enumerate(signatures) if sig >> i & 1) for i in range(len(paths))]
    total = 0.0

    def rec(start: int, mask: int, prob: float, size: int) -> None:
        nonlocal total
        for i in range(start, len(paths)):
            added, p = paths[i] & ~mask, prob
            while added:
                low = added & -added
                p *= probs[low.bit_length() - 1]
                added ^= low
            total += p if size % 2 == 0 else -p
            rec(i + 1, mask | paths[i], p, size + 1)

    rec(0, 0, 1.0, 0)
    return max(0.0, min(1.0, total))


# --------------------------------------------------------------------------
# Context and exposure
# --------------------------------------------------------------------------


def cyberark_platform_key(platform_id: object, objectid: str) -> tuple[str, str] | None:
    """Join key between a CyberArk account and its platform.

    Accounts carry the platform's ``platformId``; platform ids are unique per CyberArk
    instance, and CyberArkHound suffixes every objectid with the instance name.
    """
    if not platform_id or not objectid or "-" not in objectid:
        return None
    return str(platform_id).lower(), objectid.rsplit("-", 1)[1].upper()


class RiskContext:
    """Settings + the analysis time, turned into the functions the model needs."""

    def __init__(
        self, settings: Settings, now: datetime, dual_control_platforms: frozenset[tuple[str, str]] = frozenset()
    ) -> None:
        self.settings = settings
        self.now = now
        self.dual_control_platforms = dual_control_platforms

    @property
    def objective(self) -> str:
        return "probability" if self.settings.risk_model == "probability" else "hops"

    def requires_dual_control(self, account: Node) -> bool:
        key = cyberark_platform_key(account.properties.get("platformId"), account.objectid)
        return key is not None and key in self.dual_control_platforms

    def edge_probability(self, edge: Edge, target: Node) -> float:
        return self.settings.probability(edge.kind, target.kind, edge.last_seen, self.now)

    def approval_gate(self, edge: Edge, target: Node) -> tuple[str, float] | None:
        """Dual control is an AND: access to the account is not enough, someone else must approve
        the release. Approvers are set per safe, so every account in one safe shares the event.

        CyberArkHound works out on each access permission whether it needs an approval
        (``requiresApproval``): a member who may access without confirmation does not, and neither
        does anyone in a safe without approvers. Where that is missing, the account's platform decides.
        """
        if edge.kind not in DUAL_CONTROL_GATED_EDGES or not target.is_a("CyberArk_Account"):
            return None
        stated = edge.properties.get("requiresApproval")
        if not (stated if isinstance(stated, bool) else self.requires_dual_control(target)):
            return None
        instance = target.objectid.rsplit("-", 1)[-1].upper()
        safe = str(target.properties.get("safeName") or target.objectid).lower()
        return f"cyberark-approval:{safe}@{instance}", self.settings.dual_control_probability

    def gedge(self, source_objectid: str, edge: Edge, target: Node) -> GEdge:
        """One relationship as an attack-graph edge: its own probability and the gates it also needs.

        The edge's own event is the technique. Not being detected and, for a session seen some time
        ago, the session still being usable are gates of their own (one per relationship, so still
        independent), which lets the sensitivity check vary them apart from the technique. A shared
        control takes its probability ``q`` out of the technique's (``p / q`` is left), so every single
        edge keeps its probability; only routes that share the control become correlated. The product
        of all of them is ``Settings.probability``.
        """
        settings = self.settings
        p = settings.base_probability(edge.kind, target.kind)
        gates: list[tuple[str, float]] = []
        approval = self.approval_gate(edge, target)
        if approval is not None:
            gates.append(approval)
        control = settings.shared_control(edge.kind)
        if control is not None:
            p = min(1.0, p / control.probability)
            gates.append((control.gate(source_objectid, target.objectid), control.probability))
        here = f"{source_objectid}|{edge.kind}|{target.objectid}"
        decay = settings.session_decay(edge.kind, edge.last_seen, self.now)
        if decay < 1.0:
            gates.append((f"{AGEING_FAMILY}:{here}", decay))
        if settings.detects(edge.kind):
            gates.append((f"{DETECTION_FAMILY}:{here}", 1.0 - settings.per_action_detection))
        cost = settings.cost(edge.kind, target.kind)
        return GEdge(source_objectid, target.objectid, edge.kind, p, cost, edge.last_seen, tuple(gates))

    def edges(self, graph: Graph) -> tuple[dict[str, Node], list[GEdge]]:
        return graph_edges(graph, self.gedge, self.settings.traversable_edges)

    def build(self, graph: Graph, start_objectid: str) -> AttackGraph | None:
        return AttackGraph.from_graph(graph, start_objectid, self.gedge, self.settings.traversable_edges)


#: People behind a set of start nodes, each once (see ``people.People.count``).
CountPeople = Callable[[frozenset[str]], Awaitable[int | None]]


async def distinct_exposure(
    reach: Mapping[str, float], total: int, count_people: CountPeople, max_levels: int
) -> tuple[float | None, bool]:
    """Expected % of people whose compromise reaches Tier Zero (each person once, at the best reach of
    the start nodes they are in: the member reach, with the universal groups' routes, when the caller
    passes that).

    Uses E = sum over levels L of |people with best probability >= L| x (L - next level), with one
    distinct count per level. Returns (exposure %, is_estimate); None when counting failed.
    """
    if total <= 0:
        return 0.0, False
    values = [p for p in reach.values() if p > 0]
    if not values:
        return 0.0, False
    levels = sorted({round(p, 4) for p in values}, reverse=True)
    estimate = False

    def q(p: float) -> float:
        return round(p, 4)

    if len(levels) > max_levels:  # coarsen down to a grid: a lower bound
        grid = 1.0 / max_levels
        q = lambda p: round(math.floor(round(p, 4) / grid) * grid, 4)  # noqa: E731
        levels = sorted({q(p) for p in values if q(p) > 0}, reverse=True)
        estimate = True
    acc = 0.0
    for i, level in enumerate(levels):
        n = await count_people(frozenset(oid for oid, p in reach.items() if q(p) >= level))
        if n is None:
            return None, True
        nxt = levels[i + 1] if i + 1 < len(levels) else 0.0
        acc += min(n, total) * (level - nxt)
    return 100.0 * acc / total, estimate
