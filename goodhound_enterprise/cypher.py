"""Cypher builders that stay inside Hunter MCP's documented guard-rails.

Hunter's Cypher fallback (per the SpecterOps docs) must:

* end with a literal ``LIMIT`` between 1 and 100,
* bound every variable-length traversal to at most 10 hops,
* not mutate the graph,
* not use collection-producing result functions (e.g. ``collect()``).

GoodHound's original queries break all four rules (unbounded ``shortestPath``,
``SET r.cost``, APOC path combination, unbounded result sets), so the analysis
is decomposed into many small, bounded queries and the aggregation happens on
the client.  ``assert_hunter_safe`` double-checks every query before it is sent.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from .config import HUNTER_MAX_HOPS, HUNTER_MAX_LIMIT, HUNTER_MAX_LIST, Settings
from .platforms import ACTIVE_DIRECTORY, Identity, application_of_label, platform_of_label


class UnsafeQueryError(ValueError):
    """Raised when a generated query would be rejected by Hunter."""


def literal(value: str) -> str:
    """Quote a string as a Cypher single-quoted literal."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _label(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise UnsafeQueryError(f"Invalid label or relationship kind: {name!r}")
    return name


def rel_types(kinds: Iterable[str]) -> str:
    kinds = list(kinds)
    if not kinds:
        raise UnsafeQueryError("At least one relationship kind is required")
    return "|".join(_label(k) for k in kinds)


def _domain_clause(var: str, settings: Settings) -> str:
    return f" AND {var}.domainsid = {literal(settings.domain_sid)}" if settings.domain_sid else ""


# --------------------------------------------------------------------------
# Query builders
# --------------------------------------------------------------------------


def _identity_of(label: str) -> Identity | None:
    owner = platform_of_label(label)
    identity = owner.identity if owner else None
    return identity if identity is not None and identity.label == label else None


def _start_conditions(settings: Settings, label: str, var: str = "s") -> list[str]:
    """What makes a node of this kind a start node: not a target, active, and in the chosen domain."""
    where = [f"NOT {var}:{_label(settings.target_label)}"]
    identity, owner = _identity_of(label), platform_of_label(label)
    if identity is not None:
        where += identity.conditions(var)
    if owner is not None:
        where += [c.where for c in owner.containers if c.label == label and c.where]
    application = application_of_label(label)
    if application is not None:
        where += application.conditions(var)
    return where


def _in_domain(settings: Settings, label: str) -> bool:
    """The domain filter only means something for AD objects (and for labels this tool does not know)."""
    if application_of_label(label) is not None:
        return False
    return bool(settings.domain_sid) and platform_of_label(label) in (ACTIVE_DIRECTORY, None)


def count_enabled_users(settings: Settings) -> str:
    tz = _label(settings.target_label)
    return (
        f"MATCH (u:User) WHERE u.enabled = true AND NOT u:{tz}{_domain_clause('u', settings)} "
        "RETURN count(u) AS total LIMIT 1"
    )


def list_start_nodes(settings: Settings, start_label: str, after: str | None) -> str:
    """One keyset-paginated page of non-Tier Zero start nodes, ordered by objectid."""
    where = _start_conditions(settings, start_label)
    if after is not None:
        where.append(f"s.objectid > {literal(after)}")
    if _in_domain(settings, start_label):
        where.append(f"s.domainsid = {literal(settings.domain_sid or '')}")
    return (
        f"MATCH (s:{_label(start_label)}) WHERE {' AND '.join(where)} "
        f"RETURN s ORDER BY s.objectid ASC LIMIT {settings.page_size}"
    )


def has_nodes(labels: Sequence[str], target_label: str | None = None) -> str:
    """One node of any of these kinds (that is also a target), to see whether a platform is in the tenant."""
    if target_label:
        kinds = " OR ".join(f"n:{_label(name)}" for name in labels)
        return f"MATCH (n:{_label(target_label)}) WHERE ({kinds}) RETURN n LIMIT 1"
    return f"MATCH (n:{_label(labels[0])}) RETURN n LIMIT 1"


def direct_rights(settings: Settings, start_label: str, kinds: Iterable[str], after: str | None) -> str:
    """One page of the relationships that identities of one kind hold themselves, ordered by holder.

    A page can end in the middle of a holder's relationships: the caller drops that last holder and
    starts the next page at it.
    """
    where = _start_conditions(settings, start_label)
    if after is not None:
        where.append(f"s.objectid > {literal(after)}")
    if _in_domain(settings, start_label):
        where.append(f"s.domainsid = {literal(settings.domain_sid or '')}")
    return (
        f"MATCH p=(s:{_label(start_label)})-[:{rel_types(kinds)}]->(m) WHERE {' AND '.join(where)} "
        f"RETURN p ORDER BY s.objectid ASC LIMIT {HUNTER_MAX_LIMIT}"
    )


def list_nodes(label: str, after: str | None) -> str:
    """One keyset-paginated page of nodes with ``label``, ordered by objectid."""
    where = f" WHERE n.objectid > {literal(after)}" if after is not None else ""
    return f"MATCH (n:{_label(label)}){where} RETURN n ORDER BY n.objectid ASC LIMIT {HUNTER_MAX_LIMIT}"


def _target(settings: Settings) -> str:
    if settings.target_objectid:
        return f"(t {{objectid: {literal(settings.target_objectid)}}})"
    return f"(t:{_label(settings.target_label)})"


def shortest_paths_from(
    settings: Settings,
    start_label: str,
    objectid: str,
    max_hops: int | None = None,
    *,
    kinds: Iterable[str] | None = None,
) -> str:
    """Shortest paths from one start node to every reachable Tier Zero node.

    Returning up to ``paths_per_start`` paths (one per target) lets the client
    choose the cheapest among the shortest, which is what GoodHound's
    ``min(cost)`` did. ``kinds`` narrows the relationship kinds (default: every
    traversable kind).
    """
    rels = rel_types(settings.traversable_edges if kinds is None else kinds)
    hops = max_hops or settings.max_hops
    return (
        f"MATCH p=shortestPath((s:{_label(start_label)} {{objectid: {literal(objectid)}}})"
        f"-[:{rels}*1..{hops}]->{_target(settings)}) "
        f"RETURN p LIMIT {settings.paths_per_start}"
    )


def all_shortest_paths_from(
    settings: Settings,
    start_label: str,
    objectid: str,
    max_hops: int | None = None,
    *,
    kinds: Iterable[str] | None = None,
) -> str:
    """Every shortest path (not one per target) from a start node to Tier Zero."""
    rels = rel_types(settings.traversable_edges if kinds is None else kinds)
    return (
        f"MATCH p=allShortestPaths((s:{_label(start_label)} {{objectid: {literal(objectid)}}})"
        f"-[:{rels}*1..{max_hops or settings.max_hops}]->{_target(settings)}) "
        f"RETURN p LIMIT {settings.paths_per_start}"
    )


def paths_to_groups(
    settings: Settings,
    start_label: str,
    objectid: str,
    max_hops: int | None = None,
    *,
    all_paths: bool = True,
    waypoint: str = "Group",
) -> str:
    """Shortest paths from one node to the non-Tier Zero groups it reaches within the hop limit.

    Used for stitching: a node with no path to Tier Zero inside the limit may still reach a
    group that has one (see ``analysis``). ``waypoint``: the kind of group (``Okta_Group``, ...).
    """
    fn = "allShortestPaths" if all_paths else "shortestPath"
    return (
        f"MATCH p={fn}((s:{_label(start_label)} {{objectid: {literal(objectid)}}})"
        f"-[:{rel_types(settings.traversable_edges)}*1..{max_hops or settings.max_hops}]->(w:{_label(waypoint)})) "
        f"WHERE NOT w:{_label(settings.target_label)} AND s <> w "
        f"RETURN p LIMIT {settings.paths_per_start}"
    )


def first_hops(settings: Settings, objectid: str, start_label: str, kinds: Iterable[str]) -> str:
    """The relationships of these kinds that one identity holds itself."""
    return (
        f"MATCH p=(s:{_label(start_label)} {{objectid: {literal(objectid)}}})-[:{rel_types(kinds)}]->(m) "
        f"RETURN p LIMIT {HUNTER_MAX_LIMIT}"
    )


def in_lists(expr: str, values: Sequence[str]) -> str:
    """``expr IN [...]`` split into OR-ed lists of at most ``HUNTER_MAX_LIST`` items each."""
    chunks = [values[i : i + HUNTER_MAX_LIST] for i in range(0, len(values), HUNTER_MAX_LIST)] or [[]]
    parts = [f"{expr} IN [{', '.join(literal(v) for v in chunk)}]" for chunk in chunks]
    return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"


def unique_members(settings: Settings, group_objectids: Sequence[str]) -> str:
    tz = _label(settings.target_label)
    return (
        f"MATCH (u:User)-[:MemberOf*1..{settings.max_hops}]->(g:Group) "
        f"WHERE {in_lists('g.objectid', list(group_objectids))} AND u.enabled = true "
        f"AND NOT u:{tz}{_domain_clause('u', settings)} "
        "RETURN count(DISTINCT u) AS users LIMIT 1"
    )


def count_links(source: Identity, kinds: Iterable[str], target: Identity) -> str:
    """How many accounts are linked to another account of the same person, over these relationships."""
    return (
        f"MATCH (a:{_label(source.label)})-[:{rel_types(kinds)}]->(b:{_label(target.label)}) "
        "RETURN count(DISTINCT b) AS linked LIMIT 1"
    )


def linked_from(source: Identity, kinds: Iterable[str], var: str = "r") -> str:
    """Condition: ``var`` is linked from an active account of ``source`` (fixed length: no recursion)."""
    inline = f" {source.inline}" if source.inline else ""
    return f"(({var})<-[:{rel_types(kinds)}]-(:{_label(source.label)}{inline}))"


def linked_to(target: Identity, kinds: Iterable[str], var: str = "r") -> str:
    return f"(({var})-[:{rel_types(kinds)}]->(:{_label(target.label)}))"


def accounts_of_target_people(
    settings: Settings, source: Identity, kinds: Iterable[str], account: Identity, after: str | None
) -> str:
    """One page of accounts outside Tier Zero whose owner has an active Tier Zero account in ``source``."""
    tz = _label(settings.target_label)
    where = [f"h:{tz}", *source.conditions("h"), f"NOT r:{tz}", *account.conditions("r")]
    if after is not None:
        where.append(f"r.objectid > {literal(after)}")
    return (
        f"MATCH (h:{_label(source.label)})-[:{rel_types(kinds)}]->(r:{_label(account.label)}) "
        f"WHERE {' AND '.join(where)} RETURN DISTINCT r ORDER BY r.objectid ASC LIMIT {HUNTER_MAX_LIMIT}"
    )


def people(
    settings: Settings,
    account: Identity,
    conditions: Sequence[str],
    *,
    via: Iterable[str] = (),
    min_hops: int = 1,
    label: str = "",
    objectids: Sequence[str] = (),
) -> str:
    """How many people counted at ``account`` there are, or get to one of the given nodes.

    ``via``: account links and memberships to follow. ``conditions`` keep one account per person.
    ``label`` narrows the nodes they get to, ``objectids`` names them (at zero hops: the account itself).
    """
    where = [f"NOT r:{_label(settings.target_label)}", *account.conditions("r"), *conditions]
    if _in_domain(settings, account.label):
        where.append(f"r.domainsid = {literal(settings.domain_sid or '')}")
    pattern = f"(r:{_label(account.label)})"
    if label or objectids:
        end = f"g:{_label(label)}" if label else "g"
        pattern += f"-[:{rel_types(via)}*{min_hops}..{settings.max_hops}]->({end})"
    if objectids:
        where.append(in_lists("g.objectid", objectids))
    return f"MATCH {pattern} WHERE {' AND '.join(where)} RETURN count(DISTINCT r) AS people LIMIT 1"


def node_by_objectid(objectid: str) -> str:
    return f"MATCH (n {{objectid: {literal(objectid)}}}) RETURN n LIMIT 1"


def nodes_by_name(names: Sequence[str], limit: int = 10) -> str:
    """Nodes with exactly one of these names (for what somebody typed, as typed and in capitals)."""
    return f"MATCH (n) WHERE {in_lists('n.name', names)} RETURN n LIMIT {limit}"


def target_applications(settings: Settings, label: str, after: str | None) -> str:
    """One page of the applications of one kind that are targets themselves, ordered by objectid."""
    application = application_of_label(label)
    where = [f"s:{_label(settings.target_label)}", *(application.conditions("s") if application else ())]
    if after is not None:
        where.append(f"s.objectid > {literal(after)}")
    return (
        f"MATCH (s:{_label(label)}) WHERE {' AND '.join(where)} "
        f"RETURN s ORDER BY s.objectid ASC LIMIT {HUNTER_MAX_LIMIT}"
    )


def inbound(objectid: str, kinds: Iterable[str], limit: int = HUNTER_MAX_LIMIT) -> str:
    """One-hop relationships of the given kinds that point *at* an object."""
    return f"MATCH p=(a)-[:{rel_types(kinds)}]->(n {{objectid: {literal(objectid)}}}) RETURN p LIMIT {limit}"


def outbound(objectid: str, kinds: Iterable[str], limit: int = HUNTER_MAX_LIMIT) -> str:
    """One-hop relationships of the given kinds that start *from* an object."""
    return f"MATCH p=(n {{objectid: {literal(objectid)}}})-[:{rel_types(kinds)}]->(b) RETURN p LIMIT {limit}"


def list_domains() -> str:
    return f"MATCH (d:Domain) RETURN d LIMIT {HUNTER_MAX_LIMIT}"


def view_path(hops: Sequence[tuple[str, str, str]]) -> str:
    """Query that renders exactly one path in BloodHound Explore (or via Hunter).

    ``hops`` is a sequence of (source objectid, edge kind, target objectid).
    """
    if not hops:
        raise ValueError("empty path")
    parts = [f"(n0 {{objectid: {literal(hops[0][0])}}})"]
    for i, (_, kind, target) in enumerate(hops, start=1):
        parts.append(f"-[:{_label(kind)}]->(n{i} {{objectid: {literal(target)}}})")
    return f"MATCH p={''.join(parts)} RETURN p LIMIT 1"


# --------------------------------------------------------------------------
# Guard-rail check
# --------------------------------------------------------------------------

_LIMIT_RE = re.compile(r"\bLIMIT\s+(\d+)\s*;?\s*$", re.IGNORECASE)
_VARLEN_RE = re.compile(r"\*\s*(\d*)\s*(\.\.)?\s*(\d*)\s*\]")
_WRITE_RE = re.compile(r"\b(CREATE|MERGE|SET|DELETE|DETACH|REMOVE|DROP|LOAD\s+CSV|CALL)\b", re.IGNORECASE)
_COLLECT_RE = re.compile(r"\bcollect\s*\(", re.IGNORECASE)


_LIST_RE = re.compile(r"\[([^\[\]]*,[^\[\]]*)\]")


def _code_only(query: str) -> str:
    """``query`` as a Cypher parser reads it: string literals emptied, quoted names replaced
    and comments removed.

    One left-to-right pass, because each construct hides the others: a quote inside a
    comment does not start a string, and ``//`` inside a string is not a comment. Blanking
    single-quoted strings alone would let ``"a'" SET n.x = 1 ... '`` or ``/* ' */ SET ...``
    hide a write from the checks, and ``RETURN n // LIMIT 5`` pass for a bounded query.
    """
    out: list[str] = []
    i, n = 0, len(query)
    while i < n:
        c = query[i]
        if c in "'\"":
            j = i + 1
            while j < n and query[j] != c:
                j += 2 if query[j] == "\\" else 1
            if j >= n:
                raise UnsafeQueryError(f"Unterminated string literal: {query[:200]}")
            out.append("''")
            i = j + 1
        elif c == "`":  # quoted name; a doubled backtick is an escaped one
            j = i + 1
            while (j := query.find("`", j)) != -1 and query.startswith("``", j):
                j += 2
            if j == -1:
                raise UnsafeQueryError(f"Unterminated quoted name: {query[:200]}")
            out.append("_")
            i = j + 1
        elif query.startswith("//", i):
            end = query.find("\n", i)
            i = n if end == -1 else end
            out.append(" ")
        elif query.startswith("/*", i):
            end = query.find("*/", i + 2)
            if end == -1:
                raise UnsafeQueryError(f"Unterminated comment: {query[:200]}")
            out.append(" ")
            i = end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def assert_hunter_safe(query: str, max_hops: int = HUNTER_MAX_HOPS) -> None:
    """Raise ``UnsafeQueryError`` if ``query`` breaks a documented Hunter rule.

    The checks run on the code only (see ``_code_only``), so object names cannot
    trigger false positives and quotes or comments cannot hide a clause.
    """
    stripped = _code_only(query)
    m = _LIMIT_RE.search(stripped)
    if not m or not 1 <= int(m.group(1)) <= HUNTER_MAX_LIMIT:
        raise UnsafeQueryError(f"Query must end with LIMIT 1..{HUNTER_MAX_LIMIT}: {query}")
    for vm in _VARLEN_RE.finditer(stripped):
        lo, dots, hi = vm.groups()
        upper = hi if dots else lo
        if not upper or int(upper) > max_hops:
            raise UnsafeQueryError(f"Variable-length traversal must be bounded to <= {max_hops} hops: {query}")
    if _WRITE_RE.search(stripped):
        raise UnsafeQueryError(f"Query must be read-only: {query}")
    if _COLLECT_RE.search(stripped):
        raise UnsafeQueryError(f"collect() is not allowed by Hunter: {query}")
    for lm in _LIST_RE.finditer(stripped):
        if lm.group(1).count(",") + 1 > HUNTER_MAX_LIST:
            raise UnsafeQueryError(f"List literals may hold at most {HUNTER_MAX_LIST} items: {query[:200]}")
