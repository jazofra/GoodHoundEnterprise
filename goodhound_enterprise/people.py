"""How many people a set of start nodes stands for, each counted once.

Someone can have an AD, an Entra ID, an Okta and a GitHub account. The population at risk
is people, not accounts, so every person is counted at one *root* account: the one that
no other account of theirs feeds (AD before Okta before Entra ID before the rest, see
``platforms.ACCOUNT_LINKS``). From the root, a query follows the account links and then the
memberships, so a person is found in the groups of any of their accounts:

    MATCH (r:User)-[:Okta_PasswordSync|Okta_UserSync|MemberOf|Okta_MemberOf*1..10]->(g)
    WHERE g.objectid IN [...] ... RETURN count(DISTINCT r)

Roots of different platforms are different people, so their counts add up. That takes one
query per root platform that has a link to the platforms asked about; with only AD in
play it is the single query of an AD-only run.

Someone whose AD account is Tier Zero is not part of the population. Their other accounts,
when those are not Tier Zero themselves, are: they are a way in that Tier Zero does not
cover. They are listed once and count one by one.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from . import cypher
from .backends.base import QueryError
from .platforms import ACCOUNT_LINKS, ACTIVE_DIRECTORY, AccountLink, Identity, Platform, platform_of_label
from .source import CypherGraphSource

log = logging.getLogger(__name__)

#: Accounts that are start nodes themselves are named one by one in the count queries. Above this many
#: they are added to the count instead, which counts someone twice who is also in a counted group.
MAX_NAMED_ACCOUNTS = 2000
#: Tier Zero people's accounts outside Tier Zero that are listed before giving up on the rest.
MAX_ADMIN_ACCOUNTS = 1000


@dataclass(frozen=True)
class _Link:
    source: Platform
    target: Platform
    kinds: tuple[str, ...]
    reverse: bool


@dataclass
class People:
    """The population at risk: people with an active, non-Tier Zero account on a start platform."""

    source: CypherGraphSource
    platforms: Sequence[Platform]  # the start platforms, in attribution order
    #: Platform -> people counted there. The values add up to ``total``.
    roots: dict[str, int] = field(default_factory=dict)
    #: Platform -> people with an account there, wherever they are counted.
    holders: dict[str, int] = field(default_factory=dict)
    #: Accounts of Tier Zero people that are not Tier Zero, per platform.
    admin_accounts: dict[str, list[str]] = field(default_factory=dict)
    #: The backend rejected the account-link conditions: accounts are counted, not people.
    accounts_only: bool = False
    #: Some count is not exact (see ``MAX_NAMED_ACCOUNTS`` and ``accounts_only``).
    estimated: bool = False

    def __post_init__(self) -> None:
        self._links: list[_Link] = []
        self._labels: dict[str, str] = {}  # start node -> its kind
        self._cache: dict[frozenset[str], int | None] = {}
        self._parts: dict[tuple[str, frozenset[str]], int | None] = {}

    @property
    def total(self) -> int:
        return sum(self.roots.values())

    # ------------------------------------------------------------------ the population

    async def survey(self) -> None:
        """Find which accounts belong together, and count the people."""
        if len(self.platforms) > 1:
            await self._find_links()
        try:
            await self._count_roots()
        except QueryError as exc:
            if not self._links:
                raise
            log.warning("The account-link query was rejected (%s); counting accounts instead of people", str(exc)[:200])
            self._links, self.admin_accounts = [], {}
            self.accounts_only = self.estimated = True
            await self._count_roots()

    async def _find_links(self) -> None:
        by_name = {p.name: p for p in self.platforms}

        async def look(link: AccountLink) -> _Link | None:
            source, target = by_name.get(link.source), by_name.get(link.target)
            if source is None or target is None:
                return None
            kinds = tuple(k for k in link.kinds if self.source.knows_kind(k))
            if not kinds:
                return None
            query = cypher.count_links(_identity(source), kinds, _identity(target))
            try:
                linked = await self.source.scalar(query, "linked")
            except QueryError as exc:
                log.warning("Could not look for %s accounts linked to %s: %s", link.target, link.source, exc)
                self.estimated = True
                return None
            return _Link(source, target, kinds, link.reverse) if linked else None

        self._links = [link for link in await asyncio.gather(*map(look, ACCOUNT_LINKS)) if link is not None]

    async def _count_roots(self) -> None:
        await self._list_admin_accounts()
        totals = await asyncio.gather(*(self._count_root(p) for p in self.platforms))
        self.roots = {p.name: n for p, n in zip(self.platforms, totals, strict=True)}
        self.holders = dict(self.roots)
        pairs = [(root, p) for p in self.platforms for root in self._roots_of([p]) if root is not p]
        counts = await asyncio.gather(*(self._count_holders(root, p) for root, p in pairs))
        for (_, p), n in zip(pairs, counts, strict=True):
            self.holders[p.name] += n

    async def _list_admin_accounts(self) -> None:
        for link in self._links:
            if link.reverse:
                continue
            found = self.admin_accounts.setdefault(link.target.name, [])
            after: str | None = None
            while True:
                query = cypher.accounts_of_target_people(
                    self.source.settings, _identity(link.source), link.kinds, _identity(link.target), after
                )
                page = sorted(n.objectid for n in (await self.source.query(query)).nodes.values() if n.objectid)
                found.extend(oid for oid in page if oid not in found)
                if len(page) < cypher.HUNTER_MAX_LIMIT:
                    break
                if len(found) >= MAX_ADMIN_ACCOUNTS:
                    self.estimated = True
                    break
                after = page[-1]

    async def _count_root(self, root: Platform) -> int:
        conditions = self._conditions(root)
        if root is ACTIVE_DIRECTORY and not conditions:
            return await self.source.count_enabled_users()
        query = cypher.people(self.source.settings, _identity(root), conditions)
        return await self.source.scalar(query, "people")

    async def _count_holders(self, root: Platform, on: Platform) -> int:
        query = cypher.people(
            self.source.settings,
            _identity(root),
            self._conditions(root),
            via=self._link_kinds(),
            label=_identity(on).label,
        )
        return await self.source.scalar(query, "people")

    # ------------------------------------------------------------------ one account per person

    def _conditions(self, root: Platform) -> list[str]:
        """What keeps an account of ``root`` from counting when its owner is counted at another one."""
        parts = []
        for link in self._links:
            if link.target is not root:
                continue
            fed = cypher.linked_from(_identity(link.source), link.kinds)
            back = [k for o in self._links if o.source is root and o.target is link.source for k in o.kinds]
            if link.reverse and back:  # the two feed each other: this one stays the root
                parts.append(f"(NOT {fed} OR {cypher.linked_to(_identity(link.source), back)})")
            else:
                parts.append(f"NOT {fed}")
        extra = self.admin_accounts.get(root.name)
        if parts and extra:
            return [f"(({' AND '.join(parts)}) OR {cypher.in_lists('r.objectid', extra)})"]
        return parts

    def _roots_of(self, platforms: Iterable[Platform]) -> list[Platform]:
        """Platforms whose people can have an account on one of ``platforms``."""
        reached = {p.name for p in platforms}
        grown = True
        while grown:
            feeding = {link.source.name for link in self._links if link.target.name in reached}
            grown = not feeding <= reached
            reached |= feeding
        return [p for p in self.platforms if p.name in reached]

    def _link_kinds(self) -> list[str]:
        return list(dict.fromkeys(k for link in self._links for k in link.kinds))

    # ------------------------------------------------------------------ counting

    def register(self, objectid: str, label: str) -> None:
        """Make a start node countable."""
        self._labels[objectid] = label

    async def count(self, start_nodes: frozenset[str]) -> int | None:
        """People behind any of these start nodes, each once (None: the backend could not say)."""
        if start_nodes not in self._cache:
            self._cache[start_nodes] = await self._count(start_nodes)
        return self._cache[start_nodes]

    async def _count(self, start_nodes: frozenset[str]) -> int | None:
        by_platform: dict[str, set[str]] = {}
        named: set[str] = set()
        for oid in start_nodes:
            owner = platform_of_label(self._labels[oid])
            assert owner is not None
            by_platform.setdefault(owner.name, set()).add(oid)
            if owner.identity is not None and self._labels[oid] == owner.identity.label:
                named.add(oid)
        added = 0
        if len(named) > MAX_NAMED_ACCOUNTS:
            added, self.estimated = len(named), True
            by_platform = {name: ids - named for name, ids in by_platform.items() if ids - named}
        asked = [p for p in self.platforms if p.name in by_platform]
        total = added
        for root in self._roots_of(asked):
            ids = frozenset(
                oid
                for p in asked
                if root in self._roots_of([p])
                for oid in by_platform[p.name]
                if self.roots[root.name]
            )
            if not ids:
                continue
            key = (root.name, ids)
            if key not in self._parts:
                self._parts[key] = await self._count_part(root, ids)
            part = self._parts[key]
            if part is None:
                return None
            total += part
        return min(total, self.total)

    async def _count_part(self, root: Platform, ids: frozenset[str]) -> int | None:
        labels = {self._labels[oid] for oid in ids}
        conditions = self._conditions(root)
        if root is ACTIVE_DIRECTORY and labels == {"Group"} and not conditions:
            return await self.source.unique_members(sorted(ids))
        owners = {p.name: p for p in map(platform_of_label, labels) if p is not None}
        identities = {_identity(p).label for p in owners.values()}
        via = [
            *(self._link_kinds() if set(owners) != {root.name} else ()),
            *(k for p in owners.values() for k in p.membership),
        ]
        query = cypher.people(
            self.source.settings,
            _identity(root),
            conditions,
            via=dict.fromkeys(k for k in via if self.source.knows_kind(k)) or ["MemberOf"],
            min_hops=0 if labels & identities else 1,
            label=next(iter(labels)) if len(labels) == 1 else "",
            objectids=sorted(ids),
        )
        try:
            return await self.source.scalar(query, "people")
        except QueryError as exc:
            log.warning("Could not count the people behind %d start nodes: %s", len(ids), exc)
            return None


def _identity(platform: Platform) -> Identity:
    assert platform.identity is not None  # only platforms with accounts are start platforms
    return platform.identity
