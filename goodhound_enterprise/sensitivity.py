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
* **Weakest links**: the exposure a link removes is counted with distinct people, which takes queries
  for each new calibration. A trial instead rescales each link's exact baseline score by how much a
  group-level estimate of it changes in that trial. The estimate sums, over the start nodes whose
  exposure view (their routes together with the universal groups', see ``risk.Combined``) holds the
  link, the reach their members lose, plus what the people with only the universal groups' routes
  (``floor_people``, counted once at the baseline) lose. The links compared are the ``2 x results``
  scored exactly, so a link outside them never overtakes.
"""

from __future__ import annotations

import random
import zlib
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from .config import Settings
from .risk import EdgeKey, ShiftCache

if TYPE_CHECKING:
    from .analysis import PathResult, WeakLink

Shift = Mapping[str, float]
#: Platform -> its universal groups, and the people there with no other routes.
Everyone = Mapping[str, tuple[Sequence["PathResult"], int]]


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
        self._exposed: dict[tuple[int, EdgeKey | None], float] = {}
        self._parts: ShiftCache = {}  # each attack graph's shifted reach, by (id(graph), removed key)

    def reach(self, row: PathResult, without: EdgeKey | None = None) -> float:
        if row.graph is None:
            return row.reach if without is None else 0.0
        removed = without if without is not None and without in row.graph.keys else None
        cached = self._parts.get((id(row.graph), removed))
        if cached is None:
            exclude = () if removed is None else (removed,)
            cached = row.graph.shifted_reach(self.settings, self.shift, exclude)
            self._parts[(id(row.graph), removed)] = cached
        return cached

    def exposed(self, row: PathResult, without: EdgeKey | None = None) -> float:
        """Shifted reach of a member: the start node's routes with the universal groups'."""
        if row.exposed is None:
            return self.reach(row, without)
        cached = self._exposed.get((id(row), without))
        if cached is None:
            exclude = () if without is None else (without,)
            cached = row.exposed.shifted_reach(self.settings, self.shift, exclude, cache=self._parts)
            self._exposed[(id(row), without)] = cached
        return cached

    def risk(self, row: PathResult, total_users: int) -> float:
        return round(100.0 * self.reach(row) * row.members / total_users, 2)

    def floor(self, universal: Sequence[PathResult], without: EdgeKey | None = None) -> float:
        return max((self.exposed(r, without) for r in universal), default=0.0)

    def link_loss(self, key: EdgeKey, affected: Sequence[PathResult], everyone: Everyone) -> float:
        """People x reach lost when ``key`` is removed: members of the start nodes whose exposure view
        holds it (each at most down to their platform's universal reach), and the people with nothing else."""
        before = {name: self.floor(rows) for name, (rows, _) in everyone.items()}
        after = {name: self.floor(rows, key) for name, (rows, _) in everyone.items()}
        loss = sum(people * (before[name] - after[name]) for name, (_, people) in everyone.items())
        for r in affected:
            low, high = after.get(r.platform, 0.0), before.get(r.platform, 0.0)
            loss += r.members * (max(high, self.exposed(r)) - max(low, self.exposed(r, key)))
        return loss


#: A group with at least this share of everyone on its platform counts as universal (Domain Users, Okta's
#: Everyone): its routes are combined with every start node's there for exposure (see ``risk.Combined``).
#: People outside it are credited with its routes too, so the share is kept high.
UNIVERSAL_SHARE = 0.99


def universal_groups(rows: Sequence[PathResult], holders: Mapping[str, int]) -> dict[str, list[PathResult]]:
    """Platform -> its universal groups. ``holders``: people with an account on each platform."""
    found: dict[str, list[PathResult]] = {}
    for r in rows:
        if not r.is_account and r.members >= UNIVERSAL_SHARE * holders.get(r.platform, 0) > 0:
            found.setdefault(r.platform, []).append(r)
    return found


def rank_stability(
    rows: Sequence[PathResult],
    busiest: Sequence[PathResult],
    weakest: Sequence[WeakLink],
    candidates: Sequence[WeakLink],
    settings: Settings,
    total_users: int,
    sort: str = "risk",
    universal: Mapping[str, Sequence[PathResult]] | None = None,
    floor_people: Mapping[str, int] | None = None,
) -> None:
    """Set ``rank_held`` (0-100) on the shown busiest paths and weakest links.

    ``floor_people``: people on each platform with no routes but its ``universal`` groups'.
    """
    trials = settings.sensitivity_trials
    if trials <= 0 or total_users <= 0:
        return
    families = sorted({f for r in rows if r.graph is not None for f in r.graph.event_families})
    shifts = trial_shifts(families, trials, settings.sensitivity_spread, settings.probability_spread)

    # Both rankings use the same trials, so each graph's shifted reach is computed once per trial.
    trials_run = [_Trial(settings, shift) for shift in shifts]
    if sort == "risk" and busiest:
        # risk <= 100 x members / users at reach 1: rows below an item's risk cannot overtake it.
        by_ceiling = sorted(rows, key=lambda r: -r.members)
        held = [0] * len(busiest)
        for trial in trials_run:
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
    floor_people = floor_people or {}
    everyone = {name: (found, floor_people.get(name, 0)) for name, found in (universal or {}).items()}
    shared = {id(r) for found, _ in everyone.values() for r in found}
    keys = {id(r): view.keys for r in rows if (view := r.exposure_view) is not None}
    affected = {_key(w): [r for r in rows if _key(w) in keys.get(id(r), ()) and id(r) not in shared] for w in pool}
    baseline = _Trial(settings, {})
    ratio = {}
    for w in pool:
        loss = baseline.link_loss(_key(w), affected[_key(w)], everyone)
        ratio[_key(w)] = (w.risk_reduction or 0.0) / loss if loss > 0 else 0.0
    held = [0] * len(weakest)
    for trial in trials_run:
        score = {key: round(ratio[key] * trial.link_loss(key, affected[key], everyone), 2) for key in ratio}
        for rank, link in enumerate(weakest, 1):
            mine = score[_key(link)]
            ahead = sum(1 for key, s in score.items() if key != _key(link) and s > mine)
            held[rank - 1] += ahead < rank
    for link, n in zip(weakest, held, strict=True):
        link.rank_held = round(100.0 * n / trials, 1)
