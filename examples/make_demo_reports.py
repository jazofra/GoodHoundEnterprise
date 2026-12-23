"""Regenerate the sample reports in examples/ that come from the built-in demo tenant.

    python examples/make_demo_reports.py

demo-report: two runs on Active Directory alone, a baseline and one after removing Domain Users'
RDP right. cross-platform: two runs on the tenant with every platform (Entra ID, Okta, GitHub,
CyberArk, SQL Server, shares), with attacks that start anywhere and with attacks that start in AD.
attacker-view: what an attacker who controls a vendor's application would try.
The clock is fixed, so session ageing (and with it every number) is the same whenever this is run.
"""

from __future__ import annotations

import asyncio
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from goodhound_enterprise import attacker_report, history, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.attacker import attacker_view
from goodhound_enterprise.backends.demo import DEMO_SESSION_AGE, DOMAIN_SID, DemoExecutor, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.platforms import EXTENSIONS
from goodhound_enterprise.source import CypherGraphSource

AD_ONLY = Path(__file__).parent / "demo-report"
EVERY_PLATFORM = Path(__file__).parent / "cross-platform"
ATTACKER = Path(__file__).parent / "attacker-view"
RUN_AT = datetime(2026, 11, 6, 18, 42, 59, tzinfo=UTC)
SESSIONS_SEEN = RUN_AT - DEMO_SESSION_AGE  # as in a run of the demo
TENANT = "demo (CONTOSO.LOCAL)"


async def run(graph, db: Path, out: Path, stem: str, **settings) -> None:
    out.mkdir(parents=True, exist_ok=True)
    source = CypherGraphSource(DemoExecutor(graph, sessions_seen=SESSIONS_SEEN), Settings(rate_limit=0, **settings))
    result = await analyse(source, tenant=TENANT, now=RUN_AT)
    result.history = history.record(result, db).as_dict(result.total_paths)
    for suffix, render in (("md", report.to_markdown), ("html", report.to_html), ("json", report.to_json)):
        (out / f"{stem}.{suffix}").write_text(render(result), encoding="utf-8")
    print(f"{stem}: exposure {result.exposure}%, {result.total_paths} start nodes with a path")


async def view(graph, out: Path, stem: str, **options) -> None:
    out.mkdir(parents=True, exist_ok=True)
    source = CypherGraphSource(DemoExecutor(graph, sessions_seen=SESSIONS_SEEN), Settings(rate_limit=0))
    result = await attacker_view(source, tenant=TENANT, now=RUN_AT, **options)
    for suffix, render in (
        ("md", attacker_report.to_markdown),
        ("html", attacker_report.to_html),
        ("json", attacker_report.to_json),
    ):
        (out / f"{stem}.{suffix}").write_text(render(result), encoding="utf-8")
    print(f"{stem}: average chance {result.chance:.1%}, {len(result.starts)} starting points with a path")


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "history.db"
        await run(build_demo_graph(), db, AD_ONLY, "1-baseline", platforms=["AD"])
        fixed = build_demo_graph()
        domain_users = fixed.by_oid[f"{DOMAIN_SID}-513"]
        fixed.out[domain_users.id] = [e for e in fixed.out[domain_users.id] if e[0] != "CanRDP"]
        await run(fixed, db, AD_ONLY, "2-after-fix", platforms=["AD"])
        everything = build_demo_graph(platforms=[p.name for p in EXTENSIONS])
        await run(everything, Path(tmp) / "anywhere.db", EVERY_PLATFORM, "1-start-anywhere")
        await run(everything, Path(tmp) / "ad.db", EVERY_PLATFORM, "2-start-from-ad", start_from=["AD"])
        await view(everything, ATTACKER, "vendor-applications", apps="vendor")


if __name__ == "__main__":
    asyncio.run(main())
