"""Regenerate the sample reports in examples/simulated-tenant/ from the simulated MERIDIAN.LOCAL estate.

    python examples/make_simulated_tenant.py     # the SharpHound zip (only if the generator changed)
    python examples/make_simulated_reports.py

Four runs against the same data, with a fixed clock so every number is reproducible:

- ``1-baseline``: the probability model.
- ``1-baseline-goodhound``: GoodHound's original formula, whose weakest links are ranked by how many
  paths contain them.
- ``2-fix-most-common-link``: after removing the link GoodHound ranks first (the domain admin's
  session on MGMT01, on the most paths).
- ``3-fix-top-weakest-link``: after removing the link GoodHound Enterprise ranks first instead
  (Domain Users' RDP right to the legacy terminal server, on one path).
"""

from __future__ import annotations

import asyncio
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from goodhound_enterprise import history, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.demo import DemoExecutor, DemoGraph
from goodhound_enterprise.backends.sharphound import load_sharphound
from goodhound_enterprise.config import Settings
from goodhound_enterprise.source import CypherGraphSource

OUT = Path(__file__).parent / "simulated-tenant"
DATA = OUT / "MERIDIAN.zip"
RUN_AT = datetime(2027, 1, 4, 9, 0, 0, tzinfo=UTC)
SESSIONS_SEEN = datetime(2027, 1, 3, 22, 0, 0, tzinfo=UTC)  # the day before the run
TENANT = "simulated (MERIDIAN.LOCAL)"


def without(graph: DemoGraph, src_name: str, kind: str, dst_name: str) -> DemoGraph:
    """The graph with one relationship removed, found by the names of its ends."""
    by_name = {n.name: n for n in graph.nodes.values()}
    src, dst = by_name[src_name], by_name[dst_name]
    if (kind, dst.id) not in graph.out.get(src.id, []):
        raise KeyError(f"No {src_name} -{kind}-> {dst_name} in the data")
    graph.out[src.id].remove((kind, dst.id))
    graph.inbound[dst.id].remove((kind, src.id))
    return graph


async def run(graph: DemoGraph, db: Path, stem: str, settings: Settings) -> None:
    source = CypherGraphSource(DemoExecutor(graph, sessions_seen=SESSIONS_SEEN), settings)
    result = await analyse(source, tenant=TENANT, now=RUN_AT, results=8)
    result.history = history.record(result, db).as_dict(result.total_paths)
    for suffix, render in (("md", report.to_markdown), ("html", report.to_html), ("json", report.to_json)):
        (OUT / f"{stem}.{suffix}").write_text(render(result), encoding="utf-8")
    print(f"{stem}: exposure {result.exposure}%, {result.total_paths} start nodes with a path")


async def main() -> None:
    probability = Settings(rate_limit=0, platforms=["AD"])
    goodhound = Settings(rate_limit=0, platforms=["AD"], risk_model="goodhound")
    with tempfile.TemporaryDirectory() as tmp:
        await run(load_sharphound([DATA]), Path(tmp) / "goodhound.db", "1-baseline-goodhound", goodhound)
        db = Path(tmp) / "history.db"
        await run(load_sharphound([DATA]), db, "1-baseline", probability)
        common = without(load_sharphound([DATA]), "MGMT01.MERIDIAN.LOCAL", "HasSession", "ADM.LMORALES@MERIDIAN.LOCAL")
        await run(common, Path(tmp) / "common.db", "2-fix-most-common-link", probability)
        top = without(load_sharphound([DATA]), "DOMAIN USERS@MERIDIAN.LOCAL", "CanRDP", "TS-LEGACY01.MERIDIAN.LOCAL")
        await run(top, db, "3-fix-top-weakest-link", probability)


if __name__ == "__main__":
    asyncio.run(main())
