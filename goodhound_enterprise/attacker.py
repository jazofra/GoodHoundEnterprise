"""The attacker's view: from one chosen starting point, the paths an automated attacker is most likely
to complete, and the fixes that close most of them.

``run`` asks which paths matter for the whole population, so it starts where people are and weighs every
path by how many of them it serves. This view asks the opposite question: *this* account, computer or
application is lost, what happens next? It also starts from applications (Entra ID service principals,
Okta applications), which nobody is counted on: that is the way in after a vendor's breach.

What it does, per starting point:

1. Fetch every relationship the starting point holds itself, and the attack graph behind each one (the same
   queries and the same probabilities as ``run``).
2. List the most likely paths, best first, each with the chance that it *or a more likely one* works. That
   is an attacker who tries them all, as reported of ARTEX, rather than one who picks a single path.
3. Rank fixes by how far they lower the chance that any visible path works, one after the other.

It ranks the paths BloodHound sees. It does not predict what a given tool will do: an attacker only knows what
it has found so far, and no published source says how ARTEX's planner orders its next steps. Nothing here is
recorded in the history, and no figure of ``run`` depends on it. See docs/ATTACKER_VIEW.md.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import cypher
from .analysis import _check_skipped, _prefix, _stitch
from .backends.base import QueryError, RetryableQueryError
from .config import HUNTER_MAX_LIMIT, REMEDIATION_HINTS, Settings
from .graph import AttackPath, Edge, Graph, Hop, Node
from .platforms import (
    DUAL_CONTROL_GATED_EDGES,
    GRAPH_PERMISSIONS,
    NOT_REMOVABLE,
    ONE_GRANT,
    OWNER_VENDOR,
    PLATFORMS,
    Application,
    Platform,
    application_of_label,
    platform,
)
from .risk import AttackGraph, EdgeKey, RiskContext
from .source import CypherGraphSource, Rights

log = logging.getLogger(__name__)

ProgressFn = Callable[[str], None]

#: Which applications ``--from-apps`` starts from.
APP_CHOICES = ("vendor", "all")
#: More paths than this per starting point would no longer be a short list (and slow to combine exactly).
MAX_PATHS = 12
#: Fixes that lower the chance by less than this (0.05 points) are not worth a step.
MIN_GAIN = 0.0005


@dataclass
class Route:
    """One path of a starting point, in the order an attacker is most likely to complete them."""

    path: AttackPath
    so_far: float  # chance that this path or a more likely one works

    @property
    def keys(self) -> set[EdgeKey]:
        return {(h.source.objectid, h.kind, h.target.objectid) for h in self.path.hops}

    @property
    def query(self) -> str:
        return cypher.view_path([(h.source.objectid, h.kind, h.target.objectid) for h in self.path.hops])


@dataclass
class StartPoint:
    node: Node
    #: Whose application it is ("" when it is not one): see ``platforms.OWNER_VENDOR``.
    owner: str = ""
    graph: AttackGraph | None = field(default=None, repr=False)
    chance: float = 0.0  # that at least one visible path works
    paths: int = 0  # visible paths, capped at exact_path_limit + 1
    exact: bool = True  # chance computed exactly (False: Monte Carlo)
    routes: list[Route] = field(default_factory=list)
    is_target: bool = False  # already Tier Zero: there is no path to look for
    #: Some query behind it failed or was cut short: paths may be missing.
    incomplete: bool = False
    #: No path within the hop limit, but the search reached it.
    hop_limited: bool = False

    @property
    def paths_label(self) -> str:
        return str(self.paths) if self.exact else f"{self.paths - 1}+"


@dataclass
class Fix:
    """One change to make, scored once the earlier fixes are done: a relationship to remove, or a grant
    that BloodHound shows as one relationship per object it reaches (``platforms.ONE_GRANT``)."""

    hops: tuple[Hop, ...]  # what it removes: one relationship, or all those of the grant on a visible path
    routes_blocked: int  # listed paths that use it and that no earlier fix blocked
    starts_closed: int  # starting points left without any visible path
    removed: float  # how far it lowers the average chance
    left: float  # average chance after it and every earlier fix

    @property
    def source(self) -> Node:
        return self.hops[0].source

    @property
    def kinds(self) -> list[str]:
        return sorted({h.kind for h in self.hops})

    @property
    def target(self) -> str:
        names = list(dict.fromkeys(h.target.display for h in self.hops))
        return names[0] if len(names) == 1 else f"{names[0]} and {len(names) - 1} more"

    @property
    def text(self) -> str:
        return f"{self.source.display} - {', '.join(self.kinds)} -> {self.target}"

    @property
    def hint(self) -> str:
        if len(self.kinds) > 1:
            return "Remove the application's Microsoft Graph write permissions: each one is a way in by itself."
        return REMEDIATION_HINTS.get(self.kinds[0], "Review and remove this relationship if it is not required.")

    @property
    def query(self) -> str:
        if len(self.hops) == 1:
            hop = self.hops[0]
            return cypher.view_path([(hop.source.objectid, hop.kind, hop.target.objectid)])
        return cypher.outbound(self.source.objectid, self.kinds)


@dataclass
class AttackerView:
    tenant: str
    generated_at: datetime
    settings: Settings
    apps: str | None  # which applications were asked for (None: only named starting points)
    #: Starting points with a path, the most dangerous first.
    starts: list[StartPoint]
    #: Starting points that need no path: they are Tier Zero.
    targets: list[StartPoint]
    #: Named starting points without a visible path, and applications whose search is not conclusive.
    without: list[StartPoint]
    listed: list[StartPoint]  # those of ``starts`` whose paths are listed: the first ones and every named one
    asked_fixes: int  # how many fixes were asked for: a shorter list ran out of them
    fixes: list[Fix]
    chance: float  # average over ``starts``, before any fix
    apps_searched: int  # applications with rights of their own that were searched
    apps_skipped: Counter[str]  # applications with rights left out, by owner (``vendor`` only)
    platforms: list[str]
    queries_sent: int

    @property
    def routes(self) -> list[tuple[StartPoint, Route]]:
        return [(s, r) for s in self.listed for r in s.routes]

    @property
    def inconclusive(self) -> list[StartPoint]:
        return [s for s in (*self.starts, *self.without) if s.incomplete or s.hop_limited]

    @property
    def estimated(self) -> bool:
        return any(not s.exact for s in self.starts)


def _platform_of_application(node: Node) -> Platform | None:
    return next((p for p in PLATFORMS if any(node.is_a(a.label) for a in p.applications)), None)


def _application(node: Node) -> Application | None:
    owner = _platform_of_application(node)
    return next((a for a in owner.applications if node.is_a(a.label)), None) if owner else None


def _owner(node: Node) -> str:
    application = _application(node)
    return application.owner(node.properties) if application else ""


def _built_in_group(hop: Hop) -> bool:
    """Membership of a group that everyone is in by design. Nobody can be taken out of it."""
    if hop.kind == "MemberOf":
        sid = hop.target.objectid
        return sid.endswith(("-513", "-514", "-515", "S-1-1-0", "S-1-5-11", "S-1-5-32-545"))
    return hop.kind == "Okta_MemberOf" and hop.target.name.partition("@")[0].upper() == "EVERYONE"


def _removable(hop: Hop) -> bool:
    return hop.kind not in NOT_REMOVABLE and not _built_in_group(hop)


class _Explorer:
    """Attack graphs from single starting points; what lies behind a neighbour is fetched once."""

    def __init__(self, source: CypherGraphSource, ctx: RiskContext) -> None:
        self.source = source
        self.ctx = ctx
        self._graphs: dict[tuple[str, int], asyncio.Future[AttackGraph | None]] = {}

    def _behind(self, node: Node, hops: int) -> asyncio.Future[AttackGraph | None]:
        async def fetch() -> AttackGraph | None:
            return self.ctx.build(await self.source.shortest_paths(node, node.kind, hops), node.objectid)

        key = (node.objectid, hops)
        if key not in self._graphs:
            self._graphs[key] = asyncio.ensure_future(fetch())
        return self._graphs[key]

    async def _try(self, start: StartPoint, node: Node, hops: int) -> AttackGraph | None:
        """``_behind``, or None and a mark on the starting point when the backend could not answer."""
        try:
            return await self._behind(node, hops)
        except QueryError as exc:
            if not isinstance(exc, RetryableQueryError):
                raise  # a rejected query is a bug or a policy change, not a slow node
            problem: Exception = exc
        except Exception as exc:  # transport failures that outlived retries and reconnects
            problem = exc
        start.incomplete = True
        log.warning("Paths through %s are missing: %s", node.display, str(problem)[:200])
        return None

    async def explore(self, start: StartPoint, first: list[tuple[Edge, Node]] | Exception) -> None:
        """Fill in the attack graph of one starting point, from the relationships it holds itself."""
        node, settings = start.node, self.source.settings
        if isinstance(first, Exception):
            start.incomplete = True
            log.warning("Could not read the rights of %s: %s", node.display, str(first)[:200])
            return
        first = [(e, n) for e, n in first if n.objectid and n.kind and n.objectid != node.objectid]
        nodes: dict[str, Node] = {node.objectid: node, **{n.objectid: n for _, n in first}}
        edges = [self.ctx.gedge(node.objectid, edge, n) for edge, n in first]
        behind = {n.objectid: n for _, n in first if not n.tier_zero} if settings.max_hops > 1 else {}
        graphs = await asyncio.gather(*(self._try(start, n, settings.max_hops - 1) for n in behind.values()))
        if len(first) >= HUNTER_MAX_LIMIT:  # it holds more than one answer can carry
            start.incomplete = True
            graphs.append(await self._try(start, node, settings.max_hops))
        for graph in graphs:
            if graph is not None:
                nodes.update(graph.nodes)
                edges.extend(e for e in graph.edges if e.dst != node.objectid)
        start.graph = AttackGraph.from_edges(node, nodes, edges)
        if start.graph is None and first and settings.stitch:
            await self._beyond_the_limit(start)

    async def _beyond_the_limit(self, start: StartPoint) -> None:
        """Without a path inside the hop limit: go on from the groups at its edge, once."""
        node, settings = start.node, self.source.settings
        own = _platform_of_application(node) or next(
            (p for p in PLATFORMS if any(node.is_a(label) for label in p.labels)), None
        )
        waypoints = dict.fromkeys(["Group", *(c.label for c in (own.containers if own else ())[:1])])
        around = Graph()
        try:
            for waypoint in waypoints:
                graph = await self.source.paths_to_groups(node, node.kind, None, waypoint)
                if graph is not None:
                    around.merge(graph)
        except Exception as exc:  # there is no path inside the limit; only longer ones are unknown
            start.incomplete = True
            log.warning("Paths of %s over the hop limit are unknown: %s", node.display, str(exc)[:200])
            return
        if self.source.stitch_unsupported:  # nobody can say whether a longer path exists
            start.incomplete = True
            return
        prefix = _prefix(self.ctx, around, node, settings.max_hops)
        if prefix is None or not prefix.at_limit:
            return
        groups = [prefix.nodes[oid] for oid in sorted(prefix.groups)]
        graphs = await asyncio.gather(*(self._try(start, g, settings.max_hops) for g in groups))
        known = {g.objectid: graph for g, graph in zip(groups, graphs, strict=True) if graph is not None}
        start.graph = _stitch(prefix, known)
        start.hop_limited = start.graph is None


async def _resolve(source: CypherGraphSource, wanted: str) -> Node:
    """The one object with this objectid or name."""
    wanted = wanted.strip()
    if not wanted:
        raise ValueError("--from needs an objectid or a name")
    spellings = list(dict.fromkeys([wanted, wanted.upper()]))
    for objectid in spellings:
        node = (await source.query(cypher.node_by_objectid(objectid))).by_objectid(objectid)
        if node is not None:
            return node
    found = [n for n in (await source.query(cypher.nodes_by_name(spellings))).nodes.values() if n.objectid]
    if not found:
        raise QueryError(f"No object has the objectid or the name {wanted!r} (names are complete, such as USER@DOMAIN)")
    if len(found) > 1:
        options = ", ".join(f"{n.objectid} ({n.kind})" for n in sorted(found, key=lambda n: n.objectid))
        raise QueryError(f"Several objects are called {wanted!r}; name one by its objectid: {options}")
    return found[0]


async def _target_applications(source: CypherGraphSource, label: str) -> AsyncIterator[Node]:
    after: str | None = None
    while True:
        graph = await source.query(cypher.target_applications(source.settings, label, after))
        page = sorted((n for n in graph.nodes.values() if n.objectid), key=lambda n: n.objectid)
        for node in page:
            yield node
        if len(page) < HUNTER_MAX_LIMIT:
            return
        after = page[-1].objectid


Change = frozenset[EdgeKey]  # the relationships that one change removes


def _changes(graphs: Sequence[AttackGraph], removed: Iterable[EdgeKey], *, whole: bool) -> dict[EdgeKey, Change]:
    """The change behind each relationship that is not removed on its own: those of one grant go together.

    ``whole``: all the Microsoft Graph permissions of one application are one change.
    """
    grants: dict[tuple[str, str], set[EdgeKey]] = {}
    for key in {key for graph in graphs for key in graph.keys}.difference(removed):
        source, kind, _ = key
        if kind in ONE_GRANT:
            name = "Microsoft Graph" if whole and kind in GRAPH_PERMISSIONS else kind
            grants.setdefault((source, name), set()).add(key)
    return {key: frozenset(keys) for keys in grants.values() if len(keys) > 1 for key in keys}


def _gains(
    graphs: Sequence[AttackGraph], removed: Sequence[EdgeKey], settings: Settings, *, whole: bool
) -> dict[Change, float]:
    """How far each possible change lowers the chance, summed over the graphs."""
    grouped = _changes(graphs, removed, whole=whole)
    gain: dict[Change, float] = {}
    for graph in graphs:
        chance, effects = graph.removal_effects(settings, removed)
        for key, left in effects.items():
            if key not in grouped and _removable(graph.hop(key)):
                change = frozenset({key})
                gain[change] = gain.get(change, 0.0) + chance - left
        for change in {grouped[key] for key in graph.keys if key in grouped}:
            left = graph.reach(settings, [*removed, *change]).probability
            gain[change] = gain.get(change, 0.0) + chance - left
    return gain


def _plan_fixes(starts: Sequence[StartPoint], routes: Sequence[Route], steps: int, settings: Settings) -> list[Fix]:
    """The best single change, then the best one once that is done, and so on.

    Best = lowers the chance that any visible path works the most, averaged over the starting points (each is
    as likely to be the one that is lost). On a tie, the change that blocks more of the listed paths.
    """
    graphs = [s.graph for s in starts if s.graph is not None]
    fixes: list[Fix] = []
    removed: list[EdgeKey] = []
    open_routes = [r.keys for r in routes]
    while graphs and len(fixes) < steps:
        now = [graph.reach(settings, removed).probability for graph in graphs]
        for whole in (False, True):  # an application with several broad permissions may need all of them gone
            gain = _gains(graphs, removed, settings, whole=whole)
            blocked = {change: sum(not change.isdisjoint(keys) for keys in open_routes) for change in gain}
            best = min(gain, key=lambda c: (-round(gain[c], 9), -blocked[c], sorted(c)), default=None)
            if best is not None and gain[best] / len(graphs) >= MIN_GAIN:
                break
        else:
            break
        assert best is not None
        removed += sorted(best)
        after = [graph.reach(settings, removed).probability for graph in graphs]
        closed = sum(a <= 1e-12 < b for a, b in zip(after, now, strict=True))
        average = sum(after) / len(after)
        hops = tuple(next(g.hop(key) for g in graphs if key in g.keys) for key in sorted(best))
        fixes.append(Fix(hops, blocked[best], closed, sum(now) / len(now) - average, average))
        open_routes = [keys for keys in open_routes if best.isdisjoint(keys)]
    return fixes


async def attacker_view(
    source: CypherGraphSource,
    *,
    tenant: str,
    start_from: Sequence[str] = (),
    apps: str | None = None,
    results: int = 5,
    paths: int = 5,
    progress: ProgressFn | None = None,
    now: datetime | None = None,
) -> AttackerView:
    """Rank the paths from the named objects (``start_from``) and from applications (``apps``: "vendor" or "all")."""
    settings = source.settings
    progress = progress or (lambda msg: log.info(msg))
    if not start_from and apps is None:
        raise ValueError("Choose where the attacker starts: --from NAME-OR-OBJECTID, or --from-apps")
    if apps is not None and apps not in APP_CHOICES:
        raise ValueError(f"apps must be one of {', '.join(APP_CHOICES)}, got {apps!r}")
    if not 1 <= paths <= MAX_PATHS:
        raise ValueError(f"The number of paths must be between 1 and {MAX_PATHS}")
    if settings.risk_model != "probability":
        raise ValueError("The attacker's view needs the probability risk model")
    if settings.target_objectid:
        raise ValueError("The attacker's view leads to the target zone: target_objectid is not supported")
    started = now or datetime.now(UTC)
    extensions: dict[str, list[str]] = {}
    dual_control: frozenset[tuple[str, str]] = frozenset()
    if settings.extensions:
        progress("Looking for the platforms in the tenant")
        extensions = await source.enable_platforms()
        if any(k in DUAL_CONTROL_GATED_EDGES for kinds in extensions.values() for k in kinds):
            dual_control = frozenset(await source.dual_control_platforms())
    explorer = _Explorer(source, RiskContext(settings, started, dual_control))
    kinds = settings.traversable_edges

    named: dict[str, StartPoint] = {}
    for wanted in start_from:
        node = await _resolve(source, wanted)
        named[node.objectid] = StartPoint(node, _owner(node), is_target=node.tier_zero)
    points = dict(named)

    async def search(start: StartPoint, first: list[tuple[Edge, Node]] | Exception | None = None) -> None:
        if first is None:
            _, first = await source.first_hops(start.node, start.node.kind, kinds)
        await explorer.explore(start, first)

    if named:
        progress(f"Following the rights of {len(named)} chosen starting point{'s' if len(named) > 1 else ''}")
        await asyncio.gather(*(search(s) for s in named.values() if not s.is_target))

    searched = 0
    skipped: Counter[str] = Counter()
    if apps is not None:
        labels = [a.label for p in PLATFORMS if p.name in extensions for a in p.applications]
        labels = [label for label in labels if (await source.query(cypher.has_nodes([label]))).nodes]
        if not labels:
            # An empty report would read as good news that nothing supports.
            searched_on = ", ".join(platform(name).title for name in ("AD", *extensions))
            raise QueryError(
                "No application (Entra ID service principal or Okta application) was found. "
                f"Platforms searched: {searched_on}"
            )

        def wanted_application(node: Node, label: str) -> bool:
            application = application_of_label(label)
            assert application is not None
            if node.objectid in points or not application.usable(node.properties):
                return False
            owner = application.owner(node.properties)
            if apps == "vendor" and owner != OWNER_VENDOR:
                skipped[owner] += 1
                return False
            return True

        for label in labels:
            async for node in _target_applications(source, label):
                if wanted_application(node, label):
                    points[node.objectid] = StartPoint(node, _owner(node), is_target=True)
            failed: list[str] = []
            seen = 0
            async for page in source.iter_direct_rights(label, kinds):
                batch: list[tuple[StartPoint, Rights]] = []
                for rights in page:
                    holds_none = isinstance(rights[1], list) and not rights[1]  # asked one by one: all are listed
                    if not holds_none and not rights[0].tier_zero and wanted_application(rights[0], label):
                        start = points[rights[0].objectid] = StartPoint(rights[0], _owner(rights[0]))
                        batch.append((start, rights))
                await asyncio.gather(*(search(start, first) for start, (_, first) in batch))
                seen += len(batch)
                failed += [s.node.objectid for s, _ in batch if s.incomplete and s.graph is None]
                _check_skipped(failed, seen)
                progress(f"{label} with rights of their own searched: {seen}")
            searched += seen

    progress("Ranking the paths")
    for start in points.values():
        if start.graph is None:
            continue
        reach = start.graph.reach(settings)
        start.chance, start.paths, start.exact = reach.probability, reach.paths, reach.exact
        ranked, complete = start.graph.likeliest_paths(paths)
        # A sampled chance can fall a little below the exact one of its best paths.
        start.chance = max(start.chance, ranked[-1].so_far if ranked else 0.0)
        start.routes = [Route(r.path, r.so_far) for r in ranked]
        start.incomplete = start.incomplete or not complete
    truncated = {*source.possibly_truncated, *source.reliable_search_failed, *source.single_path_fallbacks}
    for start in points.values():
        behind = start.graph.nodes.keys() if start.graph is not None else set()
        start.incomplete = start.incomplete or start.node.objectid in truncated or bool(truncated & behind)

    def order(s: StartPoint) -> tuple:
        return (-round(s.chance, 9), -(s.routes[0].path.probability if s.routes else 0.0), s.node.display)

    with_path = sorted((s for s in points.values() if s.graph is not None), key=order)
    without = [
        s
        for s in points.values()
        if s.graph is None and not s.is_target and (s.node.objectid in named or s.incomplete or s.hop_limited)
    ]
    view = AttackerView(
        tenant=tenant,
        generated_at=started,
        settings=settings,
        apps=apps,
        starts=with_path,
        targets=sorted((s for s in points.values() if s.is_target), key=lambda s: s.node.display),
        without=sorted(without, key=lambda s: s.node.display),
        listed=[s for i, s in enumerate(with_path) if i < results or s.node.objectid in named],
        asked_fixes=results,
        fixes=[],
        chance=0.0,
        apps_searched=searched,
        apps_skipped=skipped,
        platforms=["AD", *extensions],
        queries_sent=0,
    )
    if with_path:
        view.chance = sum(s.chance for s in with_path) / len(with_path)
        progress("Ranking the fixes (each one after the earlier ones)")
        view.fixes = _plan_fixes(with_path, [r for _, r in view.routes], results, settings)
    view.queries_sent = source.queries_sent
    return view
