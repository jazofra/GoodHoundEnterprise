"""How much do the rankings depend on the hand-set probabilities? (calibration sensitivity)

The technique probabilities are calibration defaults, not measurements. This module re-ranks the
busiest paths and the weakest links under many plausible calibrations, and gives every item shown the
share of trials in which it keeps its rank or a better one: its **rank held**. "This fix stays in the
top 1 in 94% of plausible calibrations" is a stronger statement than "this fix is #1".

A trial multiplies the odds of every relationship kind, and of every gate family, by its own random
factor ``exp(N(0, spread))``. With the default spread of 0.5, a 0.6 probability typically moves between
0.48 and 0.71. Not being detected (``per_action_detection``) and a session still being usable
(``session_ageing``) are families of their own, so a stronger or weaker SOC, or sessions that go stale
faster or slower, are tried too. A family's spread comes from ``[probability_spread]`` when set there
(``calibrate`` writes it from the pentest evidence: a technique tried many times varies less), else from
``sensitivity_spread``. Each family's draw for trial t is seeded by its name and t, so adding a kind to
the tenant does not reshuffle the others.

Everything is recomputed from the attack graphs in memory, with no queries:

* **Busiest paths** (``--sort risk`` only): risk is recomputed from the shifted reach. Exact graphs are
  recomputed; Monte Carlo graphs reweight their samples (``AttackGraph.shifted_reach``). Start nodes
  that could not overtake an item even at reach 1 are skipped.
* **Weakest links**: the exposure a link removes is counted with distinct users, which takes queries
  for each new calibration. A trial instead rescales each link's exact baseline score by how much a
  group-level estimate of it changes in that trial. The estimate sums, over the start nodes whose graph
  holds the link, the reach their members lose. Every user also belongs to the near-universal groups
  (Domain Users), whose reach is a floor under everyone's: a member only loses down to that floor, and
  the users whose best route *is* the floor (``floor_users``, counted once at the baseline) lose what
  the floor loses. The links compared are the ``2 x results`` scored exactly, so a link outside them
  never overtakes.
"""

from __future__ import annotations

import random
import zlib
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from .config import Settings
from .risk import EdgeKey

if TYPE_CHECKING:
    from .analysis import PathResult, WeakLink

Shift = Mapping[str, float]


def trial_shifts(
    families: Sequence[str], trials: int, spread: float, spreads: Mapping[str, float] | None = None
) -> list[dict[str, float]]:
    """One log-odds shift per family and trial, independent of which other families exist.

    ``spreads`` overrides ``spread`` per family; a family's draws only scale with its spread.
    """
    spreads = spreads or {}
    return [
        {f: random.Random(zlib.crc32(f"{f}\0{t}".encode())).gauss(0.0, spreads.get(f, spread)) for f in families}
        for t in range(trials)
    ]


def _key(link: WeakLink) -> EdgeKey:
    return (link.hop.source.objectid, link.hop.kind, link.hop.target.objectid)


class _Trial:
    """Shifted reach of each start node in one trial, computed once (with and without one link)."""

    def __init__(self, settings: Settings, shift: Shift) -> None:
        self.settings = settings
        self.shift = shift
        self._cache: dict[tuple[int, EdgeKey | None], float] = {}

    def reach(self, row: PathResult, without: EdgeKey | None = None) -> float:
        cached = self._cache.get((id(row), without))
        if cached is None:
            if row.graph is None:
                cached = row.reach if without is None else 0.0
            else:
                cached = row.graph.shifted_reach(self.settings, self.shift, () if without is None else [without])
            self._cache[(id(row), without)] = cached
        return cached

    def risk(self, row: PathResult, total_users: int) -> float:
        return round(100.0 * self.reach(row) * row.members / total_users, 2)

    def floor(self, universal: Sequence[PathResult], without: EdgeKey | None = None) -> float:
        return max((self.reach(r, without) for r in universal), default=0.0)

    def link_loss(
        self, key: EdgeKey, affected: Sequence[PathResult], universal: Sequence[PathResult], floor_users: int
    ) -> float:
        """Users x reach lost when ``key`` is removed, with the universal groups' reach as a floor."""
        before, after = self.floor(universal), self.floor(universal, key)
        loss = floor_users * (before - after)
        for r in affected:
            loss += r.members * (max(before, self.reach(r)) - max(after, self.reach(r, key)))
        return loss


#: A group with at least this share of all users counts as universal (Domain Users and the like).
UNIVERSAL_SHARE = 0.95


def universal_groups(rows: Sequence[PathResult], total_users: int) -> list[PathResult]:
    return [r for r in rows if r.start_label == "Group" and r.members >= UNIVERSAL_SHARE * total_users]


def rank_stability(
    rows: Sequence[PathResult],
    busiest: Sequence[PathResult],
    weakest: Sequence[WeakLink],
    candidates: Sequence[WeakLink],
    settings: Settings,
    total_users: int,
    sort: str = "risk",
    floor_users: int = 0,
) -> None:
    """Set ``rank_held`` (0-100) on the shown busiest paths and weakest links.

    ``floor_users``: users whose best route is a universal group's (see ``universal_groups``).
    """
    trials = settings.sensitivity_trials
    if trials <= 0 or total_users <= 0:
        return
    families = sorted({f for r in rows if r.graph is not None for f in r.graph.event_families})
    shifts = trial_shifts(families, trials, settings.sensitivity_spread, settings.probability_spread)

    if sort == "risk" and busiest:
        # risk <= 100 x members / users at reach 1: rows below an item's risk cannot overtake it.
        by_ceiling = sorted(rows, key=lambda r: -r.members)
        held = [0] * len(busiest)
        for shift in shifts:
            trial = _Trial(settings, shift)
            for rank, row in enumerate(busiest, 1):
                mine, ahead = trial.risk(row, total_users), 0
                for other in by_ceiling:
                    if round(100.0 * other.members / total_users, 2) <= mine:
                        break
                    if other is not row and trial.risk(other, total_users) > mine:
                        ahead += 1
                        if ahead >= rank:
                            break
                held[rank - 1] += ahead < rank
        for row, n in zip(busiest, held, strict=True):
            row.rank_held = round(100.0 * n / trials, 1)

    pool = list({_key(w): w for w in [*weakest, *candidates]}.values())
    if not weakest or not pool:
        return
    universal = universal_groups(rows, total_users)
    affected = {
        _key(w): [r for r in rows if r.graph is not None and _key(w) in r.graph.keys and r not in universal]
        for w in pool
    }
    baseline = _Trial(settings, {})
    ratio = {}
    for w in pool:
        loss = baseline.link_loss(_key(w), affected[_key(w)], universal, floor_users)
        ratio[_key(w)] = (w.risk_reduction or 0.0) / loss if loss > 0 else 0.0
    held = [0] * len(weakest)
    for shift in shifts:
        trial = _Trial(settings, shift)
        score = {
            key: round(ratio[key] * trial.link_loss(key, affected[key], universal, floor_users), 2) for key in ratio
        }
        for rank, link in enumerate(weakest, 1):
            mine = score[_key(link)]
            ahead = sum(1 for key, s in score.items() if key != _key(link) and s > mine)
            held[rank - 1] += ahead < rank
    for link, n in zip(weakest, held, strict=True):
        link.rank_held = round(100.0 * n / trials, 1)
