"""GoodHound's prioritisation, re-implemented on BloodHound Enterprise with a probabilistic risk model.

Pipeline:

1. Count enabled, non-Tier Zero users (the population at risk).
2. Page through every non-Tier Zero group and fetch the shortest paths from
   each one to Tier Zero (one bounded query per group). When those use an
   unreliable relationship (RDP, session theft...), a second query adds the
   shortest paths over reliable relationships only, which are often longer but
   more likely. Together they form that group's *attack graph*: every visible
   path, each relationship with a success probability.
3. Optionally find paths users hold in their own right (first hop is not
   ``MemberOf``): each user's first hops joined to the neighbour's attack graph.
4. Count the enabled non-Tier Zero members (nested) of every start group.
5. Per start node: the most likely path (shown), the reach probability over
   all visible paths, and risk = reach x share of users ("busiest paths").
6. Exposure for the whole tenant, counting each user once at their best group,
   whose routes are combined with the ones everyone has (Domain Users').
7. Weakest links: the single relationships, anywhere in the attack graphs,
   whose removal lowers that exposure the most, computed with distinct users.
   Then a remediation plan: the best fix, the best fix once that one is done,
   and so on (fixes on one route overlap, so they do not add up).
8. Calibration sensitivity: how often each busiest path and weakest link keeps
   its rank when every relationship kind's probability is varied (see
   ``sensitivity``). The trials send no queries.

Stitching (step 2b). Hunter bounds every traversal to 10 hops, so a longer path
returns nothing at all. A start node without a path is therefore asked a second
question: which non-Tier Zero groups does it reach within the limit? If one of
them has a path of its own, the two are joined into one attack graph. Joined
groups serve as waypoints in turn, so chains of any length are followed as long
as a group with a path sits at least every 10 hops. Start nodes that stay
without a path although their search ran into the limit are reported.

``risk_model = "goodhound"`` restores GoodHound's original formula
(fewest-hop path, ``(1 - cost/max_cost) x % users``, links ranked by path count).
See docs/RISK_MODEL.md.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from . import cypher
from .backends.base import QueryError, RetryableQueryError
from .config import DUAL_CONTROL_GATED_EDGES, REMEDIATION_HINTS, Settings
from .graph import AttackPath, Graph, Hop, Node
from .risk import AttackGraph, Combined, CountUsers, EdgeKey, GEdge, Reach, RiskContext, distinct_exposure
from .sensitivity import rank_stability, universal_groups
from .source import CypherGraphSource

log = logging.getLogger(__name__)

# Abort the group scan when more start nodes than this fail (absolute floor, fraction of scanned).
MAX_SKIPPED_START_NODES = 25
MAX_SKIPPED_FRACTION = 0.02

ProgressFn = Callable[[str], None]

#: Weakest links scored exactly (distinct users) before the ranking is reported as approximate.
MAX_EXACT_LINKS = 60


def _check_skipped(skipped: list[str], scanned: int) -> None:
    """A few slow start nodes are expected; many failures mean an outage, and a run that
    silently dropped most of them would record a misleading baseline."""
    if len(skipped) > max(MAX_SKIPPED_START_NODES, scanned * MAX_SKIPPED_FRACTION):
        raise QueryError(
            f"{len(skipped)} of {scanned} start nodes failed; aborting rather than reporting partial results"
        )


@dataclass
class PathResult:
    path: AttackPath  # the most likely path (GoodHound model: fewest hops, then cheapest)
    start_label: str
    members: int
    percentage: float
    risk: float
    reach: float = 1.0  # probability that at least one visible path works
    paths: int = 1  # visible paths (capped at exact_path_limit + 1)
    exact: bool = True  # reach computed exactly (False: Monte Carlo)
    graph: AttackGraph | None = field(default=None, repr=False, compare=False)
    stitched: bool = False  # every path is longer than the hop limit: joined from two or more queries
    rank_held: float | None = None  # % of calibration trials that keep it at this rank or better
    #: What a member can use, for exposure: this start node's routes together with the universal
    #: groups' (every user is also in Domain Users). None: no universal group, or the GoodHound model.
    exposed: Combined | None = field(default=None, repr=False, compare=False)
    exposed_reach: float | None = None

    @property
    def exposure_reach(self) -> float:
        """Reach of a member, with the routes everyone has (risk uses ``reach``, this start node's own)."""
        return self.reach if self.exposed_reach is None else self.exposed_reach

    @property
    def exposure_view(self) -> AttackGraph | Combined | None:
        return self.exposed if self.exposed is not None else self.graph

    def exposure_reach_without(self, settings: Settings, removed: tuple[EdgeKey, ...]) -> float:
        if self.exposed is not None:
            return self.exposed.reach(settings, removed)
        if self.graph is not None:
            return self.graph.reach(settings, removed).probability
        return self.reach

    @property
    def query(self) -> str:
        return cypher.view_path([(h.source.objectid, h.kind, h.target.objectid) for h in self.path.hops])

    @property
    def paths_label(self) -> str:
        return str(self.paths) if self.exact else f"{self.paths - 1}+"


@dataclass
class WeakLink:
    hop: Hop
    paths: int  # start nodes whose members depend on it (their own routes or the universal groups')
    percentage: float  # ... as a share of all start nodes with a path
    users_exposed: int  # distinct users in those start nodes
    risk_reduction: float | None = None  # exposure points removed by deleting it (probability model)
    estimate: bool = False
    rank_held: float | None = None  # % of calibration trials that keep it at this rank or better

    @property
    def text(self) -> str:
        return f"{self.hop.source.display} - {self.hop.kind} -> {self.hop.target.display}"

    @property
    def hint(self) -> str:
        return REMEDIATION_HINTS.get(self.hop.kind, "Review and remove this relationship if it is not required.")

    @property
    def query(self) -> str:
        return cypher.view_path([(self.hop.source.objectid, self.hop.kind, self.hop.target.objectid)])


@dataclass
class PlanStep:
    """One fix of the remediation plan, scored once every earlier fix is done."""

    link: WeakLink  # risk_reduction: exposure points this fix removes after the earlier ones
    exposure_after: float  # exposure once this fix and every earlier one is done (exact for these fixes)
    #: Every fix that could beat this one was scored. False: it is the best of the
    #: ``plan_candidates`` most promising ones, and a slightly better fix may exist.
    complete: bool = True

    @property
    def estimate(self) -> bool:
        return self.link.estimate


@dataclass
class AnalysisResult:
    tenant: str
    generated_at: datetime
    domains: list[Node]
    total_enabled_users: int
    users_with_path: int | None
    users_with_path_is_estimate: bool
    all_paths: list[PathResult]
    busiest: list[PathResult]
    weakest: list[WeakLink]
    queries_sent: int
    settings: Settings
    exposure: float | None = None  # expected % of users whose compromise reaches Tier Zero
    exposure_is_estimate: bool = False
    history: dict[str, Any] = field(default_factory=dict)
    # Start nodes whose path query failed after retries: results are a lower bound.
    skipped_start_nodes: list[str] = field(default_factory=list)
    # Start nodes analysed with shortestPath because allShortestPaths timed out: reach may be low.
    single_path_fallbacks: list[str] = field(default_factory=list)
    # OpenGraph extension prefix -> relationship kinds traversed in this run.
    opengraph: dict[str, list[str]] = field(default_factory=dict)
    # Azure / Entra ID relationship kinds traversed in this run (--azure).
    azure_kinds: list[str] = field(default_factory=list)
    dual_control_platforms: int = 0
    #: The (platformId, instance) keys behind that count, for code that rebuilds attack graphs.
    dual_control_keys: frozenset[tuple[str, str]] = field(default_factory=frozenset, repr=False)
    # Start nodes whose result reached Hunter's row limit: paths may be missing, reach may be low.
    possibly_truncated: list[str] = field(default_factory=list)
    # Start nodes whose paths are all longer than the hop limit, found by stitching.
    stitched: list[str] = field(default_factory=list)
    # Start nodes without a path whose search ran into the hop limit: a longer path cannot be ruled out.
    hop_limited: list[str] = field(default_factory=list)
    # The backend rejected the stitching query, so paths beyond the hop limit were not joined.
    stitch_unavailable: bool = False
    # Queries answered from the checkpoint of an interrupted run (--resume).
    resumed_queries: int = 0
    # Second searches over reliable relationship kinds only (start nodes whose shortest paths
    # use an unreliable relationship), those that failed, and whether the backend rejected them.
    reliable_searches: int = 0
    reliable_search_starts: int = 0
    reliable_search_failed: list[str] = field(default_factory=list)
    reliable_search_unavailable: bool = False
    # Calibration sensitivity: trials run (0: not computed) and the log-odds spread used.
    sensitivity_trials: int = 0
    sensitivity_spread: float = 0.0
    # Remediation plan: the best combination of fixes, one at a time (probability model only).
    plan: list[PlanStep] = field(default_factory=list)
    # Target-object mode: the target and how many enabled users already hold it as members.
    target: Node | None = None
    target_members: int | None = None

    @property
    def total_paths(self) -> int:
        return len(self.all_paths)

    @property
    def percentage_with_path(self) -> float:
        if not self.total_enabled_users or self.users_with_path is None:
            return 0.0
        return round(self.users_with_path / self.total_enabled_users * 100, 1)


def risk_score(cost: int, percentage: float, max_cost: int) -> float:
    """GoodHound's formula: share of users exposed, discounted by exploit cost."""
    return round(max(0.0, (max_cost - cost) / max_cost) * percentage, 1)


def probability_risk(reach: float, members: int, total_users: int) -> float:
    """Expected % of all enabled non-Tier Zero users who reach Tier Zero through this start node."""
    return round(100.0 * reach * members / total_users, 2) if total_users else 0.0


SORT_KEYS: dict[str, Callable[[PathResult], tuple]] = {
    "risk": lambda r: (-r.risk, -r.reach, r.path.length, r.path.cost, r.path.start.display),
    "users": lambda r: (-r.members, -r.risk, r.path.start.display),
    "hops": lambda r: (r.path.length, -r.risk, r.path.start.display),
    "probability": lambda r: (-r.reach, -r.risk, r.path.start.display),
}


def _in_scope(node: Node, label: str, settings: Settings) -> bool:
    if node.kind != label or node.tier_zero or not node.objectid:
        return False
    if settings.domain_sid and node.properties.get("domainsid") not in (None, settings.domain_sid):
        return False
    return not (label == "User" and node.properties.get("enabled") is False)


@dataclass
class _Prefix:
    """What a node without a visible path reaches inside the hop limit: the groups around it."""

    start: Node
    nodes: dict[str, Node]
    edges: list[GEdge]
    groups: frozenset[str]  # non-Tier Zero groups reached: possible waypoints
    at_limit: bool  # something is exactly ``hops`` away, so the search was cut off there


@dataclass
class _Deep:
    """Start nodes whose paths are longer than the hop limit: joined, or still unknown."""

    stitched: list[str] = field(default_factory=list)
    hop_limited: list[str] = field(default_factory=list)


def _prefix(ctx: RiskContext, graph: Graph, start: Node, hops: int) -> _Prefix | None:
    nodes, edges = ctx.edges(graph)
    groups = frozenset(
        oid for oid, n in nodes.items() if n.kind == "Group" and not n.tier_zero and oid != start.objectid
    )
    if not groups:
        return None
    out: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        out[e.src].append(e.dst)
    depth, frontier = {start.objectid: 0}, [start.objectid]
    while frontier:
        nxt = [dst for oid in frontier for dst in out[oid] if dst not in depth]
        for dst in nxt:
            depth[dst] = depth[frontier[0]] + 1
        frontier = list(dict.fromkeys(nxt))
    return _Prefix(start, nodes, edges, groups, max(depth.values()) >= hops)


def _stitch(prefix: _Prefix, known: Mapping[str, AttackGraph]) -> AttackGraph | None:
    """Join a node's way to nearby groups with the attack graphs those groups already have."""
    waypoints = [known[oid] for oid in sorted(prefix.groups) if oid in known]
    if not waypoints:
        return None
    nodes, edges = dict(prefix.nodes), list(prefix.edges)
    for graph in waypoints:
        nodes.update(graph.nodes)
        edges.extend(graph.edges)
    return AttackGraph.from_edges(prefix.start, nodes, edges)


async def _fetch_prefix(
    source: CypherGraphSource, ctx: RiskContext, node: Node, label: str, hops: int
) -> _Prefix | None:
    graph = await source.paths_to_groups(node, label, hops)
    return None if graph is None else _prefix(ctx, graph, node, hops)


async def _discover_groups(
    source: CypherGraphSource, ctx: RiskContext, progress: ProgressFn, skipped: list[str], deep: _Deep
) -> dict[str, AttackGraph]:
    """Attack graph to Tier Zero for every non-Tier Zero group that has one.

    Groups whose path query still fails after retries are appended to ``skipped``
    instead of aborting the run.
    """
    settings = source.settings
    found: dict[str, AttackGraph] = {}
    no_path: set[str] = set()
    pending: dict[str, _Prefix] = {}  # groups without a path, and what they reach (stitching)
    sem = asyncio.Semaphore(settings.concurrency)
    scanned = 0

    async def resolve(node: Node) -> None:
        async with sem:
            # Checked after acquiring the slot so suffixes found meanwhile are reused.
            if node.objectid in found or node.objectid in no_path:
                return
            try:
                graph = await source.shortest_paths(node, "Group")
            except QueryError as exc:
                if not isinstance(exc, RetryableQueryError):
                    raise  # a rejected query is a bug or a policy change, not a slow group
                skipped.append(node.objectid)
                log.warning("Skipping %s: its path query failed (%s)", node.name or node.objectid, str(exc)[:200])
                return
            except Exception as exc:  # transport failures that outlived retries and reconnects
                skipped.append(node.objectid)
                log.warning("Skipping %s: its path query failed (%s)", node.name or node.objectid, str(exc)[:200])
                return
        attack_graph = ctx.build(graph, node.objectid)
        if attack_graph is None:
            no_path.add(node.objectid)
            if settings.stitch:
                try:
                    prefix = await _fetch_prefix(source, ctx, node, "Group", settings.max_hops)
                except Exception as exc:  # the path query worked; only the longer paths are unknown
                    skipped.append(node.objectid)
                    log.warning("Skipping %s: its stitching query failed (%s)", node.name or node.objectid, exc)
                    return
                if prefix is not None:
                    pending[node.objectid] = prefix
            return
        found.setdefault(node.objectid, attack_graph)
        if settings.reuse_suffixes:
            # An intermediate group's part of this graph is a subset of its own: fewer queries,
            # but its reach may be underestimated. Off by default.
            for hop in attack_graph.best_path(ctx.objective).hops[1:]:
                if _in_scope(hop.source, "Group", settings) and hop.source.objectid not in found:
                    sub = attack_graph.sub(hop.source.objectid)
                    if sub is not None:
                        found[hop.source.objectid] = sub

    async for page in source.iter_start_pages("Group"):
        await asyncio.gather(*(resolve(n) for n in page))
        scanned += len(page)
        _check_skipped(skipped, scanned)
        progress(f"Groups scanned: {scanned}, with a path to {settings.target_description}: {len(found)}")

    # Stitching: a group joined in one round is a waypoint in the next, until nothing changes.
    # Each round only uses the groups known when it starts, so the result does not depend on order.
    while pending:
        joined = {oid: g for oid in sorted(pending) if (g := _stitch(pending[oid], found)) is not None}
        if not joined:
            break
        found.update(joined)
        deep.stitched.extend(joined)
        for oid in joined:
            del pending[oid]
    deep.hop_limited.extend(oid for oid, prefix in pending.items() if prefix.at_limit)
    if deep.stitched:
        progress(f"Groups with a path only beyond {settings.max_hops} hops (stitched): {len(deep.stitched)}")
    return found


async def _discover_users(
    source: CypherGraphSource,
    ctx: RiskContext,
    known: dict[str, AttackGraph],
    progress: ProgressFn,
    skipped: list[str],
    deep: _Deep,
) -> dict[str, AttackGraph]:
    """Attack graphs for paths users hold *in their own right* (first hop is not MemberOf).

    GoodHound dropped MemberOf from user searches entirely, which hid paths such as
    user -ForceChangePassword-> svc -MemberOf-> admins. Here each user's first
    non-membership hops are joined to the neighbour's attack graph, which is memoised
    (many users share neighbours).
    """
    settings = source.settings
    sem = asyncio.Semaphore(settings.concurrency)
    tails: dict[str, asyncio.Future[AttackGraph | None]] = {}
    found: dict[str, AttackGraph] = {}
    skipped_users: list[str] = []
    cut_off: set[str] = set()  # neighbours without a path whose search ran into the hop limit
    scanned = 0

    async def fetch_tail(node: Node) -> AttackGraph | None:
        if node.objectid in known:
            return known[node.objectid]
        hops = settings.max_hops - 1
        graph = await source.shortest_paths(node, node.kind, max_hops=hops)
        built = ctx.build(graph, node.objectid)
        if built is None and settings.stitch:
            prefix = await _fetch_prefix(source, ctx, node, node.kind, hops)
            if prefix is not None:
                built = _stitch(prefix, known)
                if built is None and prefix.at_limit:
                    cut_off.add(node.objectid)
        return built

    def tail(node: Node) -> asyncio.Future[AttackGraph | None]:
        if node.objectid not in tails:
            tails[node.objectid] = asyncio.ensure_future(fetch_tail(node))
        return tails[node.objectid]

    async def resolve(user: Node) -> None:
        # Like groups: a user whose queries keep failing is skipped, not fatal for the run.
        try:
            await explore(user)
        except QueryError as exc:
            if not isinstance(exc, RetryableQueryError):
                raise  # a rejected query is a bug or a policy change, not a slow user
            skip(user, exc)
        except Exception as exc:  # transport failures that outlived retries and reconnects
            skip(user, exc)

    def skip(user: Node, exc: BaseException) -> None:
        skipped_users.append(user.objectid)
        skipped.append(user.objectid)
        log.warning("Skipping %s: its path query failed (%s)", user.name or user.objectid, str(exc)[:200])

    async def explore(user: Node) -> None:
        async with sem:
            first = await source.first_hops(user)
        nodes: dict[str, Node] = {user.objectid: user}
        edges: list[GEdge] = []
        limited = False
        for edge, neighbour in first:
            if not neighbour.objectid or not neighbour.kind:
                continue
            nodes[neighbour.objectid] = neighbour
            edges.append(dataclasses.replace(ctx.gedge(user.objectid, edge, neighbour), last_seen=None))
            if neighbour.tier_zero or settings.max_hops <= 1:
                continue
            rest = await tail(neighbour)
            if rest is None:
                limited = limited or neighbour.objectid in cut_off
                continue
            nodes.update(rest.nodes)
            # Drop anything that loops back through the user (its own memberships belong to the groups).
            edges.extend(e for e in rest.edges if user.objectid not in (e.src, e.dst))
        attack_graph = AttackGraph.from_edges(user, nodes, edges)
        if attack_graph is not None:
            found[user.objectid] = attack_graph
            if attack_graph.best_path("hops").length > settings.max_hops:
                deep.stitched.append(user.objectid)
        elif limited:
            deep.hop_limited.append(user.objectid)

    async for page in source.iter_start_pages("User"):
        await asyncio.gather(*(resolve(n) for n in page))
        scanned += len(page)
        _check_skipped(skipped_users, scanned)
        progress(f"Users scanned: {scanned}, with a direct path to {settings.target_description}: {len(found)}")
    return found


# --------------------------------------------------------------------------
# Weakest links
# --------------------------------------------------------------------------


def goodhound_weakest_links(rows: list[PathResult], limit: int) -> list[WeakLink]:
    """GoodHound's ranking: how many (shown) paths each relationship appears in."""
    counts: Counter[EdgeKey] = Counter()
    exposure: defaultdict[EdgeKey, int] = defaultdict(int)
    sample: dict[EdgeKey, Hop] = {}
    for row in rows:
        for hop in dict.fromkeys(row.path.hops):
            key = (hop.source.objectid, hop.kind, hop.target.objectid)
            counts[key] += 1
            exposure[key] += row.members
            sample.setdefault(key, hop)
    total = len(rows) or 1
    limit = max(0, limit)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], -exposure[kv[0]], kv[0]))
    return [
        WeakLink(sample[key], n, round(n / total * 100, 1), exposure[key], estimate=True) for key, n in ranked[:limit]
    ]


async def probability_weakest_links(
    rows: list[PathResult],
    limit: int,
    settings: Settings,
    total_users: int,
    exposure: float | None,
    count_users: CountUsers,
    max_exact_links: int = MAX_EXACT_LINKS,
) -> list[WeakLink]:
    """Rank single relationships by how much tenant exposure disappears when they are removed.

    Candidates are every relationship in every start node's attack graph whose removal lowers that
    start node's reach, not only those on the most likely paths: a route that is not the most likely
    one still adds to the reach, so cutting it can matter more than a link on the shown path. Each is
    scored exactly with distinct users (each user at their best remaining member reach), which accounts for
    users who keep another path through a different group. A cheap upper bound decides which
    candidates need scoring.
    """
    links, truncated = await _rank_links(rows, limit, settings, total_users, exposure, count_users, (), max_exact_links)
    if truncated:
        log.warning("Weakest links: stopped after %d exact evaluations; ranking may be approximate", max_exact_links)
        for w in links:
            w.estimate = True
    return links


async def _rank_links(
    rows: list[PathResult],
    limit: int,
    settings: Settings,
    total_users: int,
    exposure: float | None,
    count_users: CountUsers,
    removed: tuple[EdgeKey, ...] = (),
    max_exact_links: int = MAX_EXACT_LINKS,
) -> tuple[list[WeakLink], bool]:
    """``probability_weakest_links`` once the ``removed`` relationships are gone (``exposure`` is
    the exposure without them). Also returns whether the exact evaluations were cut short (the
    scores are still exact, but a link that was not scored might rank higher)."""
    if limit <= 0:
        return [], False
    # Reach of every start node now, and without each relationship (only where that lowers it).
    reach: dict[int, float] = {}
    without: dict[EdgeKey, dict[int, float]] = defaultdict(dict)
    sample: dict[EdgeKey, Hop] = {}
    for idx, row in enumerate(rows):
        view = row.exposure_view
        if view is None:
            reach[idx] = row.exposure_reach
            continue
        reach[idx], effects = view.removal_effects(settings, removed)
        for key, reduced in effects.items():
            without[key][idx] = reduced
            if key not in sample:
                sample[key] = view.hop(key)

    # Upper bounds of the exact (distinct-user) reduction, in users x probability. A user's loss,
    # max(before) - max(after) over their start nodes, is at most the sum of what each of them loses,
    # and at most the largest of those losses. Summed over users: at most sum(members x loss), and at
    # most (users in an affected start node) x (largest loss). Evaluating candidates in order of the
    # bound and stopping once the limit-th exact score beats the next bound gives the exact top list.
    rough: dict[EdgeKey, float] = {}
    for key, affected_rows in without.items():
        losses = [(rows[i].members, reach[i] - reduced) for i, reduced in affected_rows.items()]
        spread = min(total_users or sum(m for m, _ in losses), sum(m for m, _ in losses))
        rough[key] = min(sum(m * d for m, d in losses), spread * max(d for _, d in losses))
    ordered = sorted(rough, key=lambda k: (-rough[k], k))
    groups = {idx: row for idx, row in enumerate(rows) if row.start_label == "Group"}
    users = {idx: row for idx, row in enumerate(rows) if row.start_label == "User"}
    scored: list[WeakLink] = []
    truncated = False
    for n_done, key in enumerate(ordered):
        bound = 100.0 * rough[key] / total_users if total_users else 0.0
        best = sorted((w.risk_reduction or 0.0 for w in scored), reverse=True)
        if len(best) >= limit and best[limit - 1] >= bound:
            break
        if n_done >= max_exact_links:
            truncated = True
            break
        affected = without[key]
        reduction: float | None = None
        estimate = False
        if exposure is not None:
            after, est = await distinct_exposure(
                {rows[i].path.start.objectid: affected.get(i, reach[i]) for i in groups},
                {rows[i].path.start.objectid: affected.get(i, reach[i]) for i in users},
                total_users,
                count_users,
                settings.exposure_levels,
            )
            if after is not None:
                reduction, estimate = max(0.0, exposure - after), est
        if reduction is None:  # fall back to the upper bound
            reduction, estimate = bound, True
        affected_groups = frozenset(rows[i].path.start.objectid for i in affected if i in groups)
        distinct = await count_users(affected_groups) if affected_groups else 0
        if distinct is None:
            distinct, estimate = sum(rows[i].members for i in affected if i in groups), True
        distinct += sum(1 for i in affected if i in users)
        scored.append(
            WeakLink(
                sample[key],
                len(affected),
                round(len(affected) / (len(rows) or 1) * 100, 1),
                min(distinct, total_users) if total_users else distinct,
                round(reduction, 2),
                estimate or bool(users),
            )
        )
    scored.sort(key=lambda w: (-(w.risk_reduction or 0.0), -w.paths, w.text))
    return scored[:limit], truncated


async def remediation_plan(
    rows: list[PathResult],
    steps: int,
    settings: Settings,
    total_users: int,
    exposure: float | None,
    count_users: CountUsers,
    first: WeakLink | None = None,
    first_complete: bool = True,
) -> list[PlanStep]:
    """Greedy multi-fix plan: the best fix, then the best fix once that one is done, and so on.

    Fixes do not add up: two relationships on the same route remove the same exposure, and cutting
    one route can make an alternative route the one that matters. Each step is therefore ranked again
    with the earlier fixes removed from every attack graph, scoring at most
    ``settings.plan_candidates`` fixes exactly. ``first`` is the weakest link already ranked with
    nothing removed (it is step 1). The exposure after each step is exact for the fixes chosen,
    however the search went. The plan stops early when no single relationship removes any exposure
    (0.01 points or more) any more.
    """
    if steps <= 0 or exposure is None or not total_users or settings.plan_candidates <= 0:
        return []
    plan: list[PlanStep] = []
    removed: list[EdgeKey] = []
    current = exposure
    for n in range(steps):
        if n == 0 and first is not None:
            best, complete = dataclasses.replace(first, rank_held=None), first_complete
        else:
            ranked, truncated = await _rank_links(
                rows, 1, settings, total_users, current, count_users, tuple(removed), settings.plan_candidates
            )
            if not ranked:
                break
            best, complete = ranked[0], not truncated
        if (best.risk_reduction or 0.0) < 0.01:
            break
        removed.append((best.hop.source.objectid, best.hop.kind, best.hop.target.objectid))
        after, estimate = await _exposure_without(rows, settings, total_users, count_users, tuple(removed))
        if after is None:
            break
        best.estimate = best.estimate or estimate
        current = after
        plan.append(PlanStep(best, round(after, 2), complete))
    return plan


async def _exposure_without(
    rows: list[PathResult], settings: Settings, total_users: int, count_users: CountUsers, removed: tuple[EdgeKey, ...]
) -> tuple[float | None, bool]:
    reach = {id(r): r.exposure_reach_without(settings, removed) for r in rows}
    return await distinct_exposure(
        {r.path.start.objectid: reach[id(r)] for r in rows if r.start_label == "Group"},
        {r.path.start.objectid: reach[id(r)] for r in rows if r.start_label == "User"},
        total_users,
        count_users,
        settings.exposure_levels,
    )


# --------------------------------------------------------------------------


async def analyse(
    source: CypherGraphSource,
    *,
    tenant: str,
    results: int = 5,
    sort: str = "risk",
    progress: ProgressFn | None = None,
    now: datetime | None = None,
) -> AnalysisResult:
    """Run the whole analysis. ``now`` fixes the clock (session ageing, report time); default: the current time."""
    settings = source.settings
    progress = progress or (lambda msg: log.info(msg))
    started = now or datetime.now(UTC)
    opengraph: dict[str, list[str]] = {}
    dual_control: frozenset[tuple[str, str]] = frozenset()
    if settings.opengraph:
        progress(f"Resolving OpenGraph relationship kinds for {', '.join(settings.opengraph)}")
        opengraph = await source.enable_opengraph()
        if any(k in DUAL_CONTROL_GATED_EDGES for kinds in opengraph.values() for k in kinds):
            dual_control = frozenset(await source.dual_control_platforms())
            progress(f"CyberArk platforms requiring dual control: {len(dual_control)}")
    azure_kinds: list[str] = []
    if settings.azure:
        progress("Resolving Azure / Entra ID relationship kinds")
        azure_kinds = await source.enable_azure()
    ctx = RiskContext(settings, started, dual_control)

    target: Node | None = None
    target_members: int | None = None
    if settings.target_objectid:
        found_target = (await source.query(cypher.node_by_objectid(settings.target_objectid))).by_objectid(
            settings.target_objectid
        )
        if found_target is None:
            raise QueryError(f"Target object {settings.target_objectid} was not found")
        target = found_target
        if target.kind == "Group":
            target_members = await source.member_count(target)
        progress(f"Target: {target.display} ({target.kind})")

    progress("Counting enabled non-Tier Zero users")
    total_users, domains = await asyncio.gather(source.count_enabled_users(), source.domains())

    progress("Finding paths from groups to Tier Zero")
    skipped: list[str] = []
    deep = _Deep()
    group_graphs = await _discover_groups(source, ctx, progress, skipped, deep)
    found: dict[str, tuple[AttackGraph, str]] = {oid: (g, "Group") for oid, g in group_graphs.items()}
    if settings.include_users or not found:
        progress("Finding paths users hold in their own right (not via group membership)")
        user_graphs = await _discover_users(source, ctx, group_graphs, progress, skipped, deep)
        found.update({oid: (g, "User") for oid, g in user_graphs.items()})

    group_ids = [oid for oid, (_, label) in found.items() if label == "Group"]
    progress(f"Counting members of {len(group_ids)} groups with a path")
    counts = await asyncio.gather(*(source.member_count(found[oid][0].start) for oid in group_ids))
    members = dict(zip(group_ids, counts, strict=True))

    progress("Scoring paths")
    probability_model = settings.risk_model == "probability"
    stitched = set(deep.stitched)
    rows: list[PathResult] = []
    for oid, (attack_graph, label) in found.items():
        n = members.get(oid, 1) if label == "Group" else 1
        pct = round(n / total_users * 100, 1) if total_users else 0.0
        path = attack_graph.best_path(ctx.objective)
        reach: Reach = attack_graph.reach(settings)
        risk = (
            probability_risk(reach.probability, n, total_users)
            if probability_model
            else risk_score(path.cost, pct, settings.max_path_cost)
        )
        rows.append(
            PathResult(
                path, label, n, pct, risk, reach.probability, reach.paths, reach.exact, attack_graph, oid in stitched
            )
        )

    # Distinct-user counts, memoised: the same group sets come up for many levels and links.
    cache: dict[frozenset[str], int | None] = {}

    async def count_users(groups: frozenset[str]) -> int | None:
        if groups not in cache:
            cache[groups] = await source.unique_members(sorted(groups))
        return cache[groups]

    user_rows = [r for r in rows if r.start_label == "User"]
    via_groups = await count_users(frozenset(group_ids))
    estimate = via_groups is None or bool(user_rows)
    if via_groups is None:
        via_groups = sum(members.values())
    users_with_path = via_groups + len(user_rows)
    if total_users:
        users_with_path = min(users_with_path, total_users)

    exposure: float | None = None
    exposure_estimate = False
    candidates: list[WeakLink] = []
    plan: list[PlanStep] = []
    universal = universal_groups(rows, total_users) if probability_model else []
    if universal:
        # Every user is also in the universal groups: a member of any start node has their routes too.
        for r in rows:
            if r.graph is not None:
                r.exposed = Combined(r.graph, [u.graph for u in universal if u.graph is not None])
                r.exposed_reach = r.exposed.reach(settings)
    if probability_model:
        progress("Computing exposure with distinct users")
        exposure, exposure_estimate = await distinct_exposure(
            {r.path.start.objectid: r.exposure_reach for r in rows if r.start_label == "Group"},
            {r.path.start.objectid: r.exposure_reach for r in user_rows},
            total_users,
            count_users,
            settings.exposure_levels,
        )
        progress("Ranking weakest links by exposure removed")
        # The sensitivity check compares the shown links with the next ones too: score twice as many.
        scored = results * 2 if settings.sensitivity_trials else results
        candidates, truncated = await _rank_links(rows, scored, settings, total_users, exposure, count_users)
        first = dataclasses.replace(candidates[0]) if candidates else None  # before the flag below
        if truncated:
            log.warning(
                "Weakest links: stopped after %d exact evaluations; ranking may be approximate", MAX_EXACT_LINKS
            )
            for w in candidates:
                w.estimate = True
        weakest = candidates[: max(0, results)]
        if first is not None and settings.plan_candidates:
            progress("Building the remediation plan (each fix ranked after the earlier ones)")
            plan = await remediation_plan(
                rows, results, settings, total_users, exposure, count_users, first, first_complete=not truncated
            )
    else:
        weakest = goodhound_weakest_links(rows, results)

    ranked = sorted(rows, key=SORT_KEYS.get(sort, SORT_KEYS["risk"]))
    results = max(0, results)
    trials = settings.sensitivity_trials if probability_model else 0
    if trials:
        progress(f"Checking how the rankings hold up under {trials} plausible calibrations")
        # Users with nothing but the universal groups' routes: all but those in a group that adds to them.
        floor_users = 0
        if universal:
            floor = max(r.exposure_reach for r in universal)
            above = frozenset(
                r.path.start.objectid for r in rows if r.start_label == "Group" and r.exposure_reach > floor + 1e-12
            )
            beating = await count_users(above) if above else 0
            floor_users = max(0, total_users - (beating if beating is not None else sum(members[g] for g in above)))
        rank_stability(rows, ranked[:results], weakest, candidates, settings, total_users, sort, floor_users)
    return AnalysisResult(
        tenant=tenant,
        generated_at=started,
        domains=domains,
        total_enabled_users=total_users,
        users_with_path=users_with_path,
        users_with_path_is_estimate=estimate,
        all_paths=ranked,
        busiest=ranked[:results],
        weakest=weakest,
        queries_sent=source.queries_sent,
        settings=settings,
        exposure=None if exposure is None else round(exposure, 2),
        exposure_is_estimate=exposure_estimate,
        skipped_start_nodes=sorted(skipped),
        single_path_fallbacks=sorted(set(source.single_path_fallbacks) - set(skipped)),
        opengraph=opengraph,
        azure_kinds=azure_kinds,
        dual_control_platforms=len(dual_control),
        dual_control_keys=dual_control,
        possibly_truncated=sorted(set(source.possibly_truncated) - set(skipped)),
        stitched=sorted(stitched),
        hop_limited=sorted(set(deep.hop_limited) - set(skipped)),
        stitch_unavailable=source.stitch_unsupported,
        resumed_queries=source.checkpoint.hits if source.checkpoint is not None else 0,
        reliable_searches=source.reliable_searches,
        reliable_search_starts=len(source.reliable_search_starts - set(skipped)),
        reliable_search_failed=sorted(set(source.reliable_search_failed) - set(skipped)),
        reliable_search_unavailable=source.reliable_search_unsupported,
        sensitivity_trials=trials,
        sensitivity_spread=settings.sensitivity_spread if trials else 0.0,
        plan=plan,
        target=target,
        target_members=target_members,
    )
