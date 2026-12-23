"""Command-line interface.

goodhound-enterprise run --backend demo
goodhound-enterprise attacker-view --backend demo --from-apps
goodhound-enterprise discover --url https://acme.bloodhoundenterprise.io
goodhound-enterprise run --url https://acme.bloodhoundenterprise.io -o stdout -o html
goodhound-enterprise run --backend rest --url https://acme.bloodhoundenterprise.io   # BHE_TOKEN_ID / BHE_TOKEN_KEY
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sqlite3
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__, attacker, attacker_report, calibration, history, report
from .analysis import AnalysisResult, analyse
from .backends.base import QueryError
from .checkpoint import Checkpoint
from .config import HUNTER_MAX_HOPS, Settings, load_settings
from .cypher import UnsafeQueryError
from .platforms import EXTENSIONS
from .source import CypherGraphSource

#: The only target zone that data without a tenant has.
TIER_ZERO_LABEL = "Tag_Tier_Zero"
DEFAULT_CHECKPOINT = Path("goodhound-enterprise.checkpoint.db")

EPILOG = "Attackers think in graphs, defenders think in actions, management think in charts."


def _kv(value: str) -> tuple[str, Any]:
    key, sep, raw = value.partition("=")
    if not sep:
        raise argparse.ArgumentTypeError("expected key=value")
    try:
        return key, json.loads(raw)
    except ValueError:
        return key, raw


def _thresholds(value: str) -> list[float]:
    try:
        tiers = [float(part) for part in value.split(",") if part.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected probabilities separated by commas, got {value!r}") from None
    if not tiers or not all(0.0 < t <= 1.0 for t in tiers):
        raise argparse.ArgumentTypeError("each tier must be above 0 and at most 1")
    return tiers


def _count(minimum: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}") from None
        if number < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        return number

    return parse


def _add_connection(p: argparse.ArgumentParser, *, backends: bool = True) -> None:
    g = p.add_argument_group("Connection")
    if backends:
        g.add_argument(
            "-b",
            "--backend",
            choices=("hunter", "rest", "demo", "sharphound"),
            default="hunter",
            help="hunter = Hunter MCP (default); rest = BHE API token; demo = built-in sample data; "
            "sharphound = SharpHound output given with --data",
        )
        g.add_argument(
            "--data",
            action="append",
            type=Path,
            metavar="PATH",
            help="SharpHound zip, folder or JSON file for --backend sharphound (repeatable)",
        )
    g.add_argument(
        "-u",
        "--url",
        default=os.environ.get("BHE_URL"),
        help="BloodHound Enterprise tenant URL (or the full Hunter MCP URL). Env: BHE_URL",
    )
    h = p.add_argument_group("Hunter MCP")
    h.add_argument("--cypher-tool", help="Name of Hunter's Cypher tool (auto-discovered by default)")
    h.add_argument("--cypher-arg", help="Argument of the Cypher tool that takes the query (auto by default)")
    h.add_argument(
        "--tool-arg",
        action="append",
        type=_kv,
        default=[],
        metavar="KEY=VALUE",
        help="Extra fixed argument for the Cypher tool (repeatable), e.g. info_type=run",
    )
    h.add_argument("--callback-port", type=int, default=8765, help="Loopback port for the OAuth redirect")
    h.add_argument("--no-browser", action="store_true", help="Print the authorization URL instead of opening it")
    h.add_argument(
        "--manual-callback",
        action="store_true",
        help="Paste the redirect URL instead of running a loopback listener (headless hosts)",
    )
    h.add_argument(
        "--token-dir", type=Path, help="Where OAuth tokens are cached (default ~/.config/goodhound-enterprise)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="goodhound-enterprise",
        description="GoodHound-style busiest attack paths and weakest links for BloodHound Enterprise.",
        epilog=EPILOG,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Analyse the tenant and write the reports", epilog=EPILOG)
    _add_run_args(run, default_formats="stdout + html")

    fleet = sub.add_parser(
        "fleet",
        help="Analyse, then send AI agents to investigate the weakest links and busiest paths",
        epilog="Needs the 'fleet' extra (pip install 'goodhound-enterprise[fleet]') and Claude API credentials.",
    )
    _add_run_args(fleet, default_formats="html")
    f = fleet.add_argument_group("Agent fleet")
    f.add_argument("--links", type=_count(0), default=5, help="Weakest links to investigate (one agent each)")
    f.add_argument("--paths", type=_count(0), default=3, help="Busiest paths to validate (one agent each)")
    f.add_argument("--worker-model", default="claude-sonnet-5-6", help="Model for the analyst agents")
    f.add_argument("--worker-effort", default="medium", choices=("low", "medium", "high", "xhigh", "max"))
    f.add_argument("--lead-model", default="claude-opus-5-6", help="Model that writes the remediation plan")
    f.add_argument("--lead-effort", default="high", choices=("low", "medium", "high", "xhigh", "max"))
    f.add_argument("--agents", type=_count(1), default=4, help="Agents running at the same time")
    f.add_argument("--max-turns", type=_count(1), default=16, help="Model turns per analyst agent")
    f.add_argument(
        "--token-budget",
        type=_count(1),
        default=3_000_000,
        help="Total tokens (input+output+cache) after which no new agent turns start",
    )
    f.add_argument(
        "--no-fallbacks",
        action="store_true",
        help="Do not let the API retry a declined request on its recommended fallback model",
    )
    f.add_argument("--dry-run", action="store_true", help="Run the analysis and print the agent tasks; call no model")

    _add_attacker(sub)

    disc = sub.add_parser("discover", help="Connect to Hunter MCP and list its tools, prompts and status")
    _add_connection(disc, backends=False)
    disc.add_argument("--json", type=Path, help="Also write the catalogue to this file")

    cal = sub.add_parser(
        "calibrate",
        help="Turn pentest or red-team results into calibrated probabilities (a TOML file for -c)",
        description="Combine observed attempts and successes per relationship kind with the current "
        "probabilities (Beta posterior) and write the result as a TOML file to layer on top of your "
        "configuration: run -c config.toml -c calibrated.toml",
    )
    cal.add_argument(
        "results",
        type=Path,
        help="CSV with columns kind,attempts,successes[,target_kind]. Detected actions: kind per_action_detection, "
        "successes = detected",
    )
    cal.add_argument(
        "-c",
        "--config",
        type=Path,
        action="append",
        help="The configuration the results update (repeatable, later files win). Default: built-in values",
    )
    cal.add_argument(
        "--prior-weight",
        type=float,
        default=10.0,
        help="How many attempts the current value is worth (default 10): lower trusts the results more",
    )
    cal.add_argument("-o", "--output", type=Path, help="Write the TOML here (default: print it to stdout)")

    logout = sub.add_parser("logout", help="Forget cached Hunter OAuth tokens for a tenant")
    logout.add_argument("-u", "--url", default=os.environ.get("BHE_URL"), required=os.environ.get("BHE_URL") is None)
    logout.add_argument("--token-dir", type=Path)
    return parser


def _add_attacker(sub: Any) -> None:
    p = sub.add_parser(
        "attacker-view",
        help="Rank the paths an automated attacker is most likely to complete from one starting point",
        description="From an account, computer or application you name, or from every vendor application, list the "
        "paths most likely to reach Tier Zero and the fixes that close most of them. Separate from run: it "
        "changes no score and writes no history.",
        epilog="See docs/ATTACKER_VIEW.md.",
    )
    _add_connection(p)
    s = p.add_argument_group("Where the attacker starts")
    s.add_argument(
        "--from",
        action="append",
        dest="start_objects",
        metavar="OBJECT",
        help="Name or objectid of the account, computer, group or application that is lost (repeatable)",
    )
    s.add_argument(
        "--from-apps",
        nargs="?",
        const="vendor",
        choices=attacker.APP_CHOICES,
        help="Start from applications that hold rights: vendor (default) = Entra ID applications registered in "
        "another organization's tenant, not Microsoft's; all = every Entra ID and Okta application",
    )
    o = p.add_argument_group("Output")
    o.add_argument(
        "-o",
        "--output-format",
        action="append",
        choices=attacker_report.FORMATS,
        help="Repeatable. Default: stdout + html",
    )
    o.add_argument("-d", "--output-dir", type=Path, default=Path("ghe-reports"))
    o.add_argument("-r", "--results", type=_count(1), default=5, help="Starting points listed, and fixes (default 5)")
    o.add_argument(
        "--paths", type=_count(1), default=5, help=f"Paths per starting point (default 5, at most {attacker.MAX_PATHS})"
    )
    q = p.add_argument_group("Analysis")
    q.add_argument("-c", "--config", type=Path, action="append", help="TOML file, as for run (repeatable)")
    q.add_argument("--max-hops", type=int, help=f"Hops per query (1-{HUNTER_MAX_HOPS}, Hunter limit)")
    q.add_argument("--target-label", help="Label of the target zone (default Tag_Tier_Zero)")
    q.add_argument(
        "--detection",
        type=float,
        dest="per_action_detection",
        help="Chance (0-1) that each attacker action is detected and stopped (default 0.05)",
    )
    q.add_argument(
        "--platform", action="append", dest="platforms", metavar="NAME[,NAME]", help="As for run (default: auto)"
    )
    q.add_argument("--concurrency", type=_count(1), help="Parallel queries (default 4)")
    q.add_argument("--rate-limit", type=float, help="Max queries per second (default 10)")
    lg = p.add_argument_group("Logging")
    lg.add_argument("-q", "--quiet", action="store_true")
    lg.add_argument("-v", "--verbose", action="store_true")
    lg.add_argument("--debug", action="store_true")


def _add_run_args(run: argparse.ArgumentParser, *, default_formats: str) -> None:
    _add_connection(run)
    o = run.add_argument_group("Output")
    o.add_argument(
        "-o", "--output-format", action="append", choices=report.FORMATS, help=f"Repeatable. Default: {default_formats}"
    )
    o.add_argument("-d", "--output-dir", type=Path, default=Path("ghe-reports"))
    o.add_argument(
        "-r", "--results", type=_count(1), default=5, help="Rows in the busiest paths / weakest links tables"
    )
    o.add_argument("--sort", choices=("risk", "users", "hops", "probability"), default="risk")
    q = run.add_argument_group("Analysis")
    q.add_argument(
        "-c",
        "--config",
        type=Path,
        action="append",
        help="TOML file with edge costs and settings. Repeatable: later files win (e.g. a calibrate output)",
    )
    q.add_argument("--max-hops", type=int, help=f"Max path length (1-{HUNTER_MAX_HOPS}, Hunter limit)")
    q.add_argument("--target-label", help="Label of the target zone (default Tag_Tier_Zero)")
    q.add_argument(
        "--target-objectid",
        help="Measure who can reach this one object (its inbound exposure) instead of the target zone",
    )
    q.add_argument("--domain-sid", help="Only consider start nodes from this domain")
    q.add_argument(
        "--include-users",
        action="store_true",
        default=None,
        help="Also search from the rights AD and Entra ID users hold themselves, not through a group "
        "(always done on Okta, GitHub, CyberArk and SQL Server)",
    )
    q.add_argument(
        "--risk-model",
        choices=("probability", "goodhound"),
        help="probability (default): reach probability x users, links ranked by exposure removed; "
        "goodhound: the original cost formula",
    )
    q.add_argument(
        "--detection",
        type=float,
        dest="per_action_detection",
        help="Chance (0-1) that each attacker action is detected and stopped (default 0.05)",
    )
    q.add_argument(
        "--session-half-life",
        type=float,
        dest="session_half_life_days",
        help="Days after which a session's probability halves (default 14, 0 = no decay)",
    )
    q.add_argument(
        "--reuse-suffixes",
        action="store_true",
        default=None,
        help="Fewer queries: intermediate groups reuse another group's path (reach may be underestimated)",
    )
    q.add_argument(
        "--no-stitch",
        action="store_false",
        default=None,
        dest="stitch",
        help="Do not join paths longer than the hop limit (saves one query per start node without a path)",
    )
    q.add_argument(
        "--one-path-per-target",
        action="store_false",
        default=None,
        dest="all_shortest_paths",
        help="Use shortestPath instead of allShortestPaths (fewer alternatives counted)",
    )
    q.add_argument(
        "--no-reliable-search",
        action="store_false",
        default=None,
        dest="reliable_search",
        help="Do not search again over reliable relationships when the shortest paths use an unreliable one "
        "(saves one query per such start node; longer, more likely paths are then missed)",
    )
    q.add_argument(
        "--reliable-thresholds",
        type=_thresholds,
        metavar="P[,P]",
        help="Reliability tiers (technique probabilities, 0-1): for each tier the shortest paths fall below, "
        "search again over the kinds at or above it (default 0.8,0.6; the second finds paths with one "
        "session theft among reliable hops)",
    )
    q.add_argument(
        "--sensitivity-trials",
        type=_count(0),
        help="Calibrations tried for the Rank Held column (default 100, 0 = off; they run in memory)",
    )
    q.add_argument(
        "--sensitivity-spread",
        type=float,
        help="Spread of each relationship kind's log-odds in those trials (default 0.5, about x1.6 either way)",
    )
    q.add_argument(
        "--plan-candidates",
        type=_count(0),
        help="Candidate fixes scored exactly per remediation plan step (default 15, 0 = no plan; "
        "each scoring can take a few distinct-user counts)",
    )
    q.add_argument(
        "--platform",
        action="append",
        dest="platforms",
        metavar="NAME[,NAME]",
        help="Platforms to traverse besides Active Directory: "
        + ", ".join(p.name for p in EXTENSIONS)
        + ", or the relationship-kind prefix of another OpenGraph extension. Default: auto, every known platform "
        "found in the tenant. --platform AD keeps to Active Directory",
    )
    q.add_argument(
        "--start-from",
        action="append",
        metavar="NAME[,NAME]",
        help="Platforms an attack can start on (default: every one with accounts; only AD with --domain-sid). "
        "--start-from AD assumes the first foothold is an AD account",
    )
    q.add_argument("--opengraph", action="append", help=argparse.SUPPRESS)  # older names of --platform
    q.add_argument("--azure", action="store_true", help=argparse.SUPPRESS)
    q.add_argument(
        "--dual-control-probability",
        type=float,
        dest="dual_control_probability",
        help="Chance (0-1) of getting a CyberArk dual-control password release approved (default 0.25)",
    )
    q.add_argument("--concurrency", type=_count(1), help="Parallel queries (default 4)")
    q.add_argument("--rate-limit", type=float, help="Max queries per second (default 10)")
    d = run.add_argument_group("History")
    d.add_argument("--db", type=Path, default=Path("goodhound-enterprise.db"), help="SQLite history file")
    d.add_argument("--db-skip", action="store_true", help="Do not read or write history")
    c = run.add_argument_group("Interrupted runs")
    c.add_argument(
        "--resume",
        action="store_true",
        help="Continue an interrupted run: reuse the answers it already received (up to 24 hours old) "
        "and only send the remaining queries",
    )
    c.add_argument(
        "--checkpoint",
        type=Path,
        help=f"Where answers are kept while a run is in progress (default {DEFAULT_CHECKPOINT}; "
        "removed when the run completes)",
    )
    c.add_argument("--no-checkpoint", action="store_true", help="Keep nothing on disk during the run")
    lg = run.add_argument_group("Logging")
    lg.add_argument("-q", "--quiet", action="store_true")
    lg.add_argument("-v", "--verbose", action="store_true")
    lg.add_argument("--debug", action="store_true")


@asynccontextmanager
async def open_executor(args: argparse.Namespace, settings: Settings | None = None):
    backend = getattr(args, "backend", "hunter")
    if backend in ("demo", "sharphound") and settings is not None and settings.target_label != TIER_ZERO_LABEL:
        raise ValueError(f"--backend {backend} only knows the target label {TIER_ZERO_LABEL}")
    if backend == "demo":
        from .backends.demo import DEMO_SESSION_AGE, DemoExecutor, build_demo_graph

        # The demo tenant holds data of every platform the run may traverse.
        graph = build_demo_graph(platforms=[p.name for p in (settings or Settings()).extensions])
        yield DemoExecutor(graph, sessions_seen=datetime.now(UTC) - DEMO_SESSION_AGE)
        return
    if backend == "sharphound":
        from .backends.demo import DemoExecutor
        from .backends.sharphound import load_sharphound

        if not args.data:
            raise SystemExit("--backend sharphound needs --data (a SharpHound zip, folder or JSON file)")
        yield DemoExecutor(load_sharphound(args.data))
        return
    if not args.url:
        raise SystemExit("--url (or BHE_URL) is required for the hunter and rest backends")
    if backend == "rest":
        from .backends.rest import RestExecutor

        token_id, token_key = os.environ.get("BHE_TOKEN_ID"), os.environ.get("BHE_TOKEN_KEY")
        if not token_id or not token_key:
            raise SystemExit("Set BHE_TOKEN_ID and BHE_TOKEN_KEY for the rest backend")
        executor = RestExecutor(args.url, token_id, token_key)
        try:
            yield executor
        finally:
            await executor.aclose()
        return
    from .backends.hunter import HunterExecutor

    async with HunterExecutor.connect(
        args.url,
        token_dir=args.token_dir,
        callback_port=args.callback_port,
        open_browser=not args.no_browser,
        manual_callback=args.manual_callback,
        cypher_tool=args.cypher_tool,
        cypher_arg=args.cypher_arg,
        extra_args=dict(args.tool_arg),
    ) as hunter:
        await hunter.setup()
        yield hunter


def _open_checkpoint(args: argparse.Namespace, progress) -> Checkpoint | None:
    """The store of answers for this run, or None when nothing is kept on disk."""
    if args.no_checkpoint:
        if args.resume:
            raise ValueError("--resume needs the checkpoint: do not combine it with --no-checkpoint")
        return None
    path = args.checkpoint
    if path is None:
        if args.backend in ("demo", "sharphound") and not args.resume:
            return None  # the built-in data answers instantly: nothing worth keeping
        path = DEFAULT_CHECKPOINT
    checkpoint = Checkpoint(path, f"{args.backend}:{_tenant_name(args)}", resume=args.resume)
    if args.resume:
        if checkpoint.available:
            progress(f"Resuming: {checkpoint.available} answers from the interrupted run are reused")
        else:
            progress(f"Nothing to resume in {path} (no recent interrupted run for this tenant): starting afresh")
    return checkpoint


def _check_output_dir(args: argparse.Namespace) -> None:
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if not os.access(args.output_dir, os.W_OK):
        raise ValueError(f"Cannot write reports to {args.output_dir}")


def _check_outputs(args: argparse.Namespace) -> None:
    """Fail before the analysis, which can take hours, when its results could not be written."""
    _check_output_dir(args)
    if not args.db_skip:
        history.check(args.db)


async def _analyse(
    args: argparse.Namespace, source: CypherGraphSource, results: int, formats: list[str], progress
) -> AnalysisResult:
    """Run the analysis and write its reports, keeping its answers on disk until both are done."""
    checkpoint = _open_checkpoint(args, progress)
    source.checkpoint = checkpoint
    try:
        result = await analyse(source, tenant=_tenant_name(args), results=results, sort=args.sort, progress=progress)
        _finish_analysis(args, result, formats, progress)
    except BaseException:
        if checkpoint is not None:
            checkpoint.close()
            progress(f"Stopped before completing: run the same command with --resume to continue ({checkpoint.path})")
        raise
    finally:
        source.checkpoint = None  # anything asked after the analysis must be answered live
    if checkpoint is not None:
        checkpoint.complete()
    return result


def _tenant_name(args: argparse.Namespace) -> str:
    if getattr(args, "backend", None) == "demo":
        name = "demo (CONTOSO.LOCAL)"
    elif getattr(args, "backend", None) == "sharphound":
        name = "sharphound (" + ", ".join(sorted(Path(p).stem for p in args.data or [])) + ")"
    else:
        url = args.url if "://" in args.url else f"https://{args.url}"
        name = urlparse(url).hostname or args.url
    # History is keyed by tenant: keep target-object runs apart from Tier Zero runs.
    target = getattr(args, "target_objectid", None)
    return f"{name} [target {target}]" if target else name


def _names(values: list[str] | None) -> list[str] | None:
    """Repeatable, comma-separated options as one list (None: not given)."""
    return [p.strip() for v in values or [] for p in v.split(",") if p.strip()] or None


def _settings(args: argparse.Namespace):
    if args.rate_limit is None and args.backend in ("demo", "sharphound"):
        args.rate_limit = 0.0  # the data is in this process: nobody to be gentle with
    return load_settings(
        args.config,
        max_hops=args.max_hops,
        target_label=args.target_label,
        target_objectid=args.target_objectid,
        domain_sid=args.domain_sid,
        include_users=args.include_users,
        concurrency=args.concurrency,
        rate_limit=args.rate_limit,
        risk_model=args.risk_model,
        per_action_detection=args.per_action_detection,
        session_half_life_days=args.session_half_life_days,
        reuse_suffixes=args.reuse_suffixes,
        stitch=args.stitch,
        platforms=_names([*(args.platforms or []), *(args.opengraph or []), *(["Azure"] if args.azure else [])]),
        start_from=_names(args.start_from),
        dual_control_probability=args.dual_control_probability,
        all_shortest_paths=args.all_shortest_paths,
        reliable_search=args.reliable_search,
        reliable_thresholds=args.reliable_thresholds,
        sensitivity_trials=args.sensitivity_trials,
        sensitivity_spread=args.sensitivity_spread,
        plan_candidates=args.plan_candidates,
    )


def _progress(args: argparse.Namespace):
    return (lambda msg: None) if args.quiet else (lambda msg: print(f"[*] {msg}", file=sys.stderr))


def _finish_analysis(args: argparse.Namespace, result, formats: list[str], progress) -> None:
    if not args.db_skip:
        try:
            result.history = history.record(result, args.db).as_dict(result.total_paths)
        except (sqlite3.Error, OSError) as exc:  # the reports matter more than the trend
            print(f"warning: the history in {args.db} was not updated: {exc}", file=sys.stderr)
    if args.quiet:
        formats = [f for f in formats if f != "stdout"]
    for path in report.emit(result, formats, args.output_dir):
        progress(f"Wrote {path}")
    if not result.all_paths:
        progress(f"No paths to {result.settings.target_description}. Congratulations!")


async def cmd_run(args: argparse.Namespace) -> int:
    settings = _settings(args)
    progress = _progress(args)
    _check_outputs(args)
    async with open_executor(args, settings) as executor:
        source = CypherGraphSource(executor, settings)
        await _analyse(args, source, args.results, args.output_format or ["stdout", "html"], progress)
    return 0


async def cmd_attacker_view(args: argparse.Namespace) -> int:
    if not args.start_objects and not args.from_apps:
        raise ValueError("Choose where the attacker starts: --from NAME-OR-OBJECTID, or --from-apps")
    if args.rate_limit is None and args.backend in ("demo", "sharphound"):
        args.rate_limit = 0.0
    settings = load_settings(
        args.config,
        max_hops=args.max_hops,
        target_label=args.target_label,
        per_action_detection=args.per_action_detection,
        platforms=_names(args.platforms),
        concurrency=args.concurrency,
        rate_limit=args.rate_limit,
    )
    progress = _progress(args)
    _check_output_dir(args)
    async with open_executor(args, settings) as executor:
        view = await attacker.attacker_view(
            CypherGraphSource(executor, settings),
            tenant=_tenant_name(args),
            start_from=args.start_objects or [],
            apps=args.from_apps,
            results=args.results,
            paths=args.paths,
            progress=progress,
        )
    formats = [f for f in args.output_format or ["stdout", "html"] if not (args.quiet and f == "stdout")]
    for path in attacker_report.emit(view, formats, args.output_dir):
        progress(f"Wrote {path}")
    return 0


async def _check_claude(client: Any, models: list[str]) -> None:
    """Find missing or refused credentials and mistyped models before the analysis, not after it."""
    from anthropic import AnthropicError, AuthenticationError, NotFoundError

    for model in dict.fromkeys(models):
        try:
            await client.models.retrieve(model)
        except NotFoundError:
            print(f"warning: the Claude API does not list the model {model}", file=sys.stderr)
        except (AuthenticationError, TypeError) as exc:  # TypeError: no credentials at all
            raise ValueError(f"No valid Claude API credentials for the fleet: {exc}") from None
        except AnthropicError as exc:  # it may be back when the agents start
            print(f"warning: could not check the model {model}: {exc}", file=sys.stderr)


async def cmd_fleet(args: argparse.Namespace) -> int:
    from .fleet import FleetConfig, run_fleet
    from .fleet import report as fleet_report
    from .fleet.gateway import Gateway
    from .fleet.orchestrator import plan_tasks

    settings = _settings(args)
    progress = _progress(args)
    cfg = FleetConfig(
        links=args.links,
        paths=args.paths,
        worker_model=args.worker_model,
        worker_effort=args.worker_effort,
        lead_model=args.lead_model,
        lead_effort=args.lead_effort,
        concurrency=args.agents,
        max_turns=args.max_turns,
        token_budget=args.token_budget,
        fallbacks=not args.no_fallbacks,
    )
    _check_outputs(args)
    if not args.dry_run:
        try:  # fail before the (long) analysis, not after it
            from anthropic import AsyncAnthropic
        except ImportError:
            raise SystemExit("The fleet needs the Anthropic SDK: pip install 'goodhound-enterprise[fleet]'") from None
        async with AsyncAnthropic() as probe:
            await _check_claude(probe, [cfg.worker_model, cfg.lead_model])
    async with open_executor(args, settings) as executor:
        source = CypherGraphSource(executor, settings)
        results = max(args.results, args.links, args.paths)
        result = await _analyse(args, source, results, args.output_format or ["html"], progress)
        tasks = plan_tasks(result, cfg)
        if args.dry_run:
            for task in tasks:
                print(f"--- {task.item} ({task.kind}) ---\n{task.prompt}\n")
            progress(f"Dry run: {len(tasks)} agents would be launched; no model was called")
            return 0
        if not tasks:
            progress("Nothing for the fleet to investigate")
            return 0
        hunter = executor if getattr(executor, "name", "") == "hunter" else None
        gateway = Gateway(source, result, hunter)
        client = AsyncAnthropic()
        try:
            fleet_result = await run_fleet(gateway, client, cfg, progress)
        finally:
            await client.close()
    for path in fleet_report.write(fleet_result, args.output_dir):
        progress(f"Wrote {path}")
    if fleet_result.plan_error:
        progress(f"No remediation plan: {fleet_result.plan_error}")
        return 1
    return 0


async def cmd_discover(args: argparse.Namespace) -> int:
    args.backend = "hunter"
    from .backends.hunter import HunterExecutor

    if not args.url:
        raise SystemExit("--url (or BHE_URL) is required")
    async with HunterExecutor.connect(
        args.url,
        token_dir=args.token_dir,
        callback_port=args.callback_port,
        open_browser=not args.no_browser,
        manual_callback=args.manual_callback,
        cypher_tool=args.cypher_tool,
        cypher_arg=args.cypher_arg,
        extra_args=dict(args.tool_arg),
    ) as executor:
        catalogue = await executor.describe()
    text = json.dumps(catalogue, indent=2, default=str)
    if args.json:
        args.json.write_text(text)
    for tool in catalogue["tools"]:
        props = ", ".join((tool.get("input_schema") or {}).get("properties", {}) or [])
        print(f"tool    {tool['name']}({props})\n        {(tool.get('description') or '').strip()[:160]}")
    for prompt in catalogue.get("prompts", []):
        print(f"prompt  {prompt['name']}\n        {(prompt.get('description') or '').strip()[:160]}")
    print(f"\nCypher tool selected: {catalogue['selected_cypher_tool']}")
    if "bloodhound_status" in catalogue:
        print(f"bloodhound_status: {json.dumps(catalogue['bloodhound_status'])[:400]}")
    return 0


def cmd_calibrate(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    estimates = calibration.calibrate(calibration.read_results(args.results), settings, args.prior_weight)
    calibration.apply(settings, estimates)  # fails here, not at the next run, if they conflict
    rows = calibration.summary(estimates, args.prior_weight)
    print(report._table(rows[0], rows[1:]), file=sys.stderr)
    print(
        f"Now = Beta posterior mean, with the current value worth {args.prior_weight:g} attempts. "
        "Use the file after your configuration: run -c config.toml -c calibrated.toml",
        file=sys.stderr,
    )
    toml = calibration.to_toml(estimates, args.results.name, args.prior_weight)
    if args.output:
        args.output.write_text(toml, encoding="utf-8")
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        print(toml, end="")
    return 0


def cmd_logout(args: argparse.Namespace) -> int:
    from .backends.hunter import FileTokenStorage, default_token_dir, hunter_url

    storage = FileTokenStorage(args.token_dir or default_token_dir(), hunter_url(args.url))
    storage.clear()
    print(f"Removed cached tokens for {hunter_url(args.url)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.WARNING
    if getattr(args, "debug", False):
        level = logging.DEBUG
    elif getattr(args, "verbose", False):
        level = logging.INFO
    elif getattr(args, "quiet", False):
        level = logging.CRITICAL
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")
    try:
        if args.command == "run":
            return asyncio.run(cmd_run(args))
        if args.command == "attacker-view":
            return asyncio.run(cmd_attacker_view(args))
        if args.command == "fleet":
            return asyncio.run(cmd_fleet(args))
        if args.command == "discover":
            return asyncio.run(cmd_discover(args))
        if args.command == "calibrate":
            return cmd_calibrate(args)
        return cmd_logout(args)
    except (QueryError, UnsafeQueryError, ValueError, OSError, sqlite3.Error) as exc:
        logging.getLogger(__name__).debug("Stopped by an error", exc_info=exc)
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
