"""Calibrate the technique probabilities against pentest or red-team results.

The default probabilities reflect common tradecraft, not your estate. A test that tried a technique
n times and succeeded s times is evidence about it. ``goodhound-enterprise calibrate results.csv``
combines that evidence with the current value (the prior) and writes the result as a TOML file to
pass with a second ``-c``.

**The estimate.** The current probability p0 counts as ``prior_weight`` attempts' worth of belief:
a Beta(w·p0, w·(1 − p0)) prior. After s successes in n attempts the posterior is
Beta(w·p0 + s, w·(1 − p0) + n − s), and the new probability is its mean, (w·p0 + s) / (w + n). A
handful of attempts moves the value a little; many attempts let the data dominate. The 90% credible
interval (exact Beta quantiles) says how much is still unknown.

**The spread.** The same uncertainty, as a standard deviation of the log-odds, is written to
``[probability_spread]`` for the Rank Held trials: for Beta(a, b) the log-odds have variance
ψ1(a) + ψ1(b) (trigamma). A technique tried many times then varies less in those trials than one
nobody has tested. Targeted values ("GenericAll->Domain") get no spread of their own: the trials vary
relationship kinds.

**The CSV.** Columns ``kind,attempts,successes`` and optionally ``target_kind`` (for a probability
that depends on the target, such as ``GenericAll`` on a ``Domain``). Repeated rows add up. Count an
attempt the SOC detected and stopped as an attempt of the pseudo-kind ``per_action_detection``
(successes = detected), not as a failure of the technique: detection is modelled separately.
"""

from __future__ import annotations

import csv
import dataclasses
import json
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .config import DETECTION_FAMILY, EXTENSION_EDGE_PROBABILITY, OPENGRAPH_EDGE_PROBABILITY, Settings, is_azure_kind

DETECTION = DETECTION_FAMILY
#: Credible interval reported next to every estimate.
INTERVAL = 0.90
#: Keep the prior proper when the current value is 0 or 1.
_EDGE = 1e-3
#: The largest log-odds spread a configuration accepts.
MAX_SPREAD = 3.0


@dataclass(frozen=True)
class Observation:
    kind: str
    attempts: int
    successes: int
    target_kind: str | None = None


@dataclass(frozen=True)
class Estimate:
    kind: str
    target_kind: str | None
    attempts: int
    successes: int
    prior: float  # the current value
    value: float  # posterior mean
    low: float
    high: float
    spread: float = 0.0  # posterior standard deviation of the log-odds (capped at MAX_SPREAD)

    @property
    def key(self) -> str:
        """The setting it replaces: a kind, "Kind->TargetKind", or per_action_detection."""
        return f"{self.kind}->{self.target_kind}" if self.target_kind else self.kind

    @property
    def table(self) -> str | None:
        if self.kind == DETECTION:
            return None
        return "targeted_edge_probability" if self.target_kind else "edge_probability"

    @property
    def spread_key(self) -> str | None:
        """The [probability_spread] key this estimate sets (None: targeted values have none)."""
        return None if self.target_kind else self.kind

    @property
    def observed(self) -> float:
        return self.successes / self.attempts


# --------------------------------------------------------------------------- reading


def read_results(path: str | Path) -> list[Observation]:
    """Observations from the CSV, with repeated (kind, target) rows added up."""
    try:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.reader(fh))
    except OSError as exc:
        raise ValueError(f"Cannot read the results file {path}: {exc.strerror or exc}") from None
    rows = [r for r in rows if any(cell.strip() for cell in r) and not r[0].strip().startswith("#")]
    if not rows:
        raise ValueError(f"{path} is empty: expected a header kind,attempts,successes[,target_kind]")
    header = [h.strip().lower() for h in rows[0]]
    missing = {"kind", "attempts", "successes"} - set(header)
    if missing:
        raise ValueError(f"{path}: the header needs {', '.join(sorted(missing))} (got {', '.join(header)})")
    unknown = set(header) - {"kind", "attempts", "successes", "target_kind"}
    if unknown:
        raise ValueError(f"{path}: unknown column(s) {', '.join(sorted(unknown))}")
    totals: dict[tuple[str, str | None], list[int]] = {}
    for line, row in enumerate(rows[1:], 2):
        cells = dict(zip(header, (c.strip() for c in row), strict=False))
        kind, target = cells.get("kind", ""), cells.get("target_kind") or None
        if not kind:
            raise ValueError(f"{path} line {line}: no kind")
        attempts, successes = _count(path, line, cells, "attempts"), _count(path, line, cells, "successes")
        if attempts < 1:
            raise ValueError(f"{path} line {line}: attempts must be at least 1")
        if successes > attempts:
            raise ValueError(f"{path} line {line}: more successes ({successes}) than attempts ({attempts})")
        if kind == DETECTION and target:
            raise ValueError(f"{path} line {line}: {DETECTION} has no target kind")
        total = totals.setdefault((kind, target), [0, 0])
        total[0] += attempts
        total[1] += successes
    return [Observation(kind, n, s, target) for (kind, target), (n, s) in totals.items()]


def _count(path: str | Path, line: int, cells: dict[str, str], name: str) -> int:
    try:
        value = int(cells.get(name, ""))
    except ValueError:
        raise ValueError(f"{path} line {line}: {name} must be a whole number, got {cells.get(name)!r}") from None
    if value < 0:
        raise ValueError(f"{path} line {line}: {name} cannot be negative")
    return value


# --------------------------------------------------------------------------- estimating


def current_value(settings: Settings, obs: Observation) -> float:
    """The value the observation calibrates, as the given settings have it now."""
    if obs.kind == DETECTION:
        return settings.per_action_detection
    if obs.kind in settings.structural_edges:
        raise ValueError(f"{obs.kind} is structural (no attacker action): there is nothing to calibrate")
    opengraph = obs.kind in OPENGRAPH_EDGE_PROBABILITY and any(
        obs.kind.startswith(f"{prefix.rstrip('_')}_") for prefix in settings.opengraph if prefix
    )
    azure = settings.azure and is_azure_kind(obs.kind)
    if obs.kind not in settings.edge_probability and not opengraph and not azure:
        raise ValueError(
            f"{obs.kind} is not a relationship kind this configuration traverses "
            "(check the spelling, or enable its OpenGraph extension or azure = true in the config)"
        )
    fallback = EXTENSION_EDGE_PROBABILITY.get(obs.kind, settings.default_probability)
    base = settings.edge_probability.get(obs.kind, fallback)
    if obs.target_kind:
        return settings.targeted_probability.get(f"{obs.kind}->{obs.target_kind}", base)
    return base


def estimate(obs: Observation, prior: float, prior_weight: float) -> Estimate:
    p0 = min(max(prior, _EDGE), 1.0 - _EDGE)
    a = prior_weight * p0 + obs.successes
    b = prior_weight * (1.0 - p0) + obs.attempts - obs.successes
    tail = (1.0 - INTERVAL) / 2
    return Estimate(
        obs.kind,
        obs.target_kind,
        obs.attempts,
        obs.successes,
        prior,
        a / (a + b),
        beta_quantile(tail, a, b),
        beta_quantile(1.0 - tail, a, b),
        min(MAX_SPREAD, math.sqrt(trigamma(a) + trigamma(b))),
    )


def calibrate(observations: Iterable[Observation], settings: Settings, prior_weight: float = 10.0) -> list[Estimate]:
    if not prior_weight > 0:
        raise ValueError("The prior weight must be above 0 (the current value's worth, in attempts)")
    estimates = [estimate(obs, current_value(settings, obs), prior_weight) for obs in observations]
    return sorted(estimates, key=lambda e: (e.table or "", e.key))


def apply(settings: Settings, estimates: Sequence[Estimate]) -> Settings:
    """``settings`` with the calibrated values, checked like a configuration file would be."""
    edge = dict(settings.edge_probability)
    targeted = dict(settings.targeted_probability)
    detection = settings.per_action_detection
    spreads = dict(settings.probability_spread)
    for e in estimates:
        value = round(e.value, 3)
        if e.spread_key:
            spreads[e.spread_key] = round(e.spread, 3)
        if e.table is None:
            detection = value
        elif e.table == "targeted_edge_probability":
            targeted[e.key] = value
        else:
            edge[e.key] = value
    try:
        return dataclasses.replace(
            settings,
            edge_probability=edge,
            targeted_probability=targeted,
            per_action_detection=detection,
            probability_spread=spreads,
        )
    except ValueError as exc:
        raise ValueError(f"The calibrated values do not fit the rest of the configuration: {exc}") from None


# --------------------------------------------------------------------------- output


def to_toml(estimates: Sequence[Estimate], source: str, prior_weight: float) -> str:
    lines = [
        f"# Calibrated by `goodhound-enterprise calibrate` from {source}.",
        f"# Each value is the Beta posterior mean, with the previous value worth {prior_weight:g} attempts;",
        f"# the comment gives the evidence and the {INTERVAL:.0%} credible interval. Use it after your own",
        "# configuration: goodhound-enterprise run -c config.toml -c this-file.toml",
        "",
    ]

    def line(e: Estimate, key: str) -> str:
        return (
            f"{key} = {round(e.value, 3)}  # {e.successes} of {e.attempts}; "
            f"{INTERVAL:.0%} interval {e.low:.2f}-{e.high:.2f}; was {e.prior:g}"
        )

    for e in estimates:
        if e.table is None:
            lines.append(line(e, e.kind))
    for table in ("edge_probability", "targeted_edge_probability"):
        rows = [e for e in estimates if e.table == table]
        if rows:
            lines += ["", f"[{table}]"]
            lines += [line(e, e.key if table == "edge_probability" else json.dumps(e.key)) for e in rows]
    spread = [e for e in estimates if e.spread_key]
    if spread:
        lines += [
            "",
            "# How much each value still varies in the Rank Held trials (log-odds standard deviation of",
            "# the posterior). Values not listed use sensitivity_spread.",
            "[probability_spread]",
        ]
        lines += [f"{e.spread_key} = {round(e.spread, 3)}" for e in spread]
    return "\n".join(lines) + "\n"


def summary(estimates: Sequence[Estimate], prior_weight: float) -> list[list[str]]:
    rows = [["Setting", "Attempts", "Successes", "Observed", "Was", "Now", f"{INTERVAL:.0%} interval", "Spread"]]
    for e in estimates:
        rows.append(
            [
                e.key,
                str(e.attempts),
                str(e.successes),
                f"{e.observed:.2f}",
                f"{e.prior:g}",
                f"{e.value:.3f}",
                f"{e.low:.2f}-{e.high:.2f}",
                f"{e.spread:.2f}" if e.spread_key else "-",
            ]
        )
    return rows


# --------------------------------------------------------------------------- Beta quantiles


def trigamma(x: float) -> float:
    """ψ1(x), the second derivative of log Γ, for x > 0 (recurrence, then the asymptotic series)."""
    acc = 0.0
    while x < 6.0:
        acc += 1.0 / (x * x)
        x += 1.0
    inv = 1.0 / x
    inv2 = inv * inv
    return acc + inv + inv2 / 2 + inv * inv2 * (1 / 6 - inv2 * (1 / 30 - inv2 * (1 / 42 - inv2 / 30)))


def betainc(a: float, b: float, x: float) -> float:
    """Regularised incomplete beta function I_x(a, b) (continued fraction, Lentz's method)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_front = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    if x < (a + 1.0) / (a + b + 2.0):
        return math.exp(log_front) * _beta_fraction(a, b, x) / a
    return 1.0 - math.exp(log_front) * _beta_fraction(b, a, 1.0 - x) / b


def _beta_fraction(a: float, b: float, x: float) -> float:
    tiny = 1e-300
    c, d = 1.0, 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 500):
        for numerator in (
            m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)),
            -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1)),
        ):
            d = 1.0 + numerator * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + numerator / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            break
    return h


def beta_quantile(q: float, a: float, b: float) -> float:
    """x with I_x(a, b) = q, by bisection (the CDF is monotone)."""
    low, high = 0.0, 1.0
    for _ in range(80):
        mid = (low + high) / 2
        if betainc(a, b, mid) < q:
            low = mid
        else:
            high = mid
    return (low + high) / 2
