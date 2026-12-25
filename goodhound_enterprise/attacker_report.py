"""Writers for the attacker's view: stdout, markdown, html and json."""

from __future__ import annotations

import html
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .attacker import AttackerView, StartPoint
from .platforms import OWNER_VENDOR, platform
from .report import _CSS, _html_path, _md_code, _md_escape, _md_table, _pct, _table, free_stem

FORMATS = ("stdout", "md", "html", "json")

Table = tuple[list[str], list[list[str]]]


def _target(v: AttackerView) -> str:
    return "Tier Zero" if v.settings.target_label == "Tag_Tier_Zero" else v.settings.target_label


def _kind(s: StartPoint) -> str:
    if s.owner == OWNER_VENDOR:
        return f"{s.node.kind} (vendor's)"
    return f"{s.node.kind} ({s.owner})" if s.owner else s.node.kind


def _chance(value: float, exact: bool = True) -> str:
    return _pct(value) + ("" if exact else "*")


def _names(starts: Sequence[StartPoint], limit: int = 10) -> str:
    text = ", ".join(s.node.display for s in starts[:limit])
    return text + (f" and {len(starts) - limit} more" if len(starts) > limit else "")


def _headline(v: AttackerView) -> str:
    """The answer in one or two sentences."""
    target = _target(v)
    if not v.starts:
        already = f"{_names(v.targets)}: already {target}, so whoever controls it needs no path." if v.targets else ""
        if v.inconclusive:
            none = f"No path to {target} was found, but part of the search failed or was cut short: this is not an all-clear."
        else:
            none = f"No path to {target} was found from there."
        if not already:
            return none
        return f"{already} From {_names(v.without)}: {none[0].lower()}{none[1:]}" if v.without else already
    first = v.starts[0]
    text = (
        f"From {first.node.display}, an attacker who tries every visible path has a "
        f"{_chance(first.chance, first.exact)} chance of reaching {target}."
    )
    if v.fixes:
        fix = v.fixes[0]
        average = "" if len(v.starts) == 1 else "average "
        text += (
            f" Close first: {fix.text}. It blocks {fix.routes_blocked} of the {len(v.routes)} listed "
            f"path{'s' if len(v.routes) != 1 else ''} and takes the {average}chance from {_pct(v.chance)} to {_pct(fix.left)}."
        )
    else:
        text += " No single change lowers that: the paths are too many and too different."
    if v.targets:
        text += f" Already {target}, so no path is needed: {_names(v.targets, 3)}."
    return text


def _summary(v: AttackerView) -> list[list[str]]:
    exact = not v.estimated
    asked = {
        None: "The objects named with --from",
        "vendor": "Applications registered in another organization's tenant (Microsoft's own left out)",
        "all": "Every Entra ID and Okta application that holds rights",
    }[v.apps]
    rows = [
        ["Tenant", v.tenant],
        ["Generated (UTC)", v.generated_at.strftime("%Y-%m-%d %H:%M")],
        ["The attacker starts from", asked],
        ["Platforms crossed", ", ".join(platform(name).title for name in v.platforms)],
    ]
    if v.apps is not None:
        rows.append(["Applications with rights of their own searched", str(v.apps_searched)])
        if v.apps_skipped:
            rows.append(
                [
                    "Applications with rights left out",
                    ", ".join(f"{n} ({owner} owner)" for owner, n in sorted(v.apps_skipped.items()))
                    + ": use --from-apps all to include them",
                ]
            )
    if v.targets:
        rows.append(
            [f"Already {_target(v)} (no path needed)", f"{len(v.targets)}: {_names(v.targets)}"],
        )
    rows.append([f"Starting points with a path to {_target(v)}", str(len(v.starts))])
    if v.starts:
        label = "Chance of reaching it" if len(v.starts) == 1 else "Average chance of reaching it"
        rows.append([label, _chance(v.chance, exact)])
    clear = [s for s in v.without if not s.incomplete and not s.hop_limited]
    if clear:
        rows.append(["No path found", _names(clear)])
    limited = [s for s in v.without if s.hop_limited]
    if limited:
        rows.append([f"Cut off at the limit of {v.settings.max_hops} hops: a longer path may exist", _names(limited)])
    incomplete = [s for s in (*v.starts, *v.without) if s.incomplete]
    if incomplete:
        rows.append(["A query failed or was cut short: paths may be missing", _names(incomplete)])
    rows.append(["Queries sent", str(v.queries_sent)])
    return rows


def _start_table(v: AttackerView) -> Table:
    headers = ["#", "Starting Point", "Kind", "Chance", "Visible Paths", "Most Likely Path", "Hops"]
    rows = [
        [
            str(i),
            s.node.display,
            _kind(s),
            _chance(s.chance, s.exact),
            s.paths_label,
            _pct(s.routes[0].path.probability),
            str(s.routes[0].path.length),
        ]
        for i, s in enumerate(v.listed, 1)
        if s.routes
    ]
    return headers, rows


def _path_rows(v: AttackerView) -> list[list[str]]:
    """Rank within its starting point, path probability, chance so far, hops."""
    return [
        [str(i), _pct(r.path.probability), _pct(r.so_far), str(r.path.length)]
        for s in v.listed
        for i, r in enumerate(s.routes, 1)
    ]


def _path_table(v: AttackerView) -> Table:
    headers = ["#", "Path Prob.", "Chance So Far", "Hops", "Path"]
    return headers, [[*row, r.path.text] for row, (_, r) in zip(_path_rows(v), v.routes, strict=True)]


def _fix_table(v: AttackerView) -> Table:
    several = len(v.starts) > 1
    headers = ["Step", "Fix", "Listed Paths Blocked", *(["Starts Closed"] if several else []), "Chance After"]
    rows = [
        [
            str(i),
            f.text,
            f"{f.routes_blocked} of {len(v.routes)}",
            *([f"{f.starts_closed} of {len(v.starts)}"] if several else []),
            _chance(f.left, not v.estimated),
            f.hint,
        ]
        for i, f in enumerate(v.fixes, 1)
    ]
    return [*headers, "Suggested Action"], rows


def _path_note(v: AttackerView) -> str:
    note = (
        "Path Prob. = chance that this one path works. Chance So Far = chance that it or a path above it from the same "
        f"starting point works. Each attacker action has a {v.settings.per_action_detection:.0%} chance of being "
        "detected and stopped."
    )
    return note + (" * = estimated by simulation." if v.estimated else "")


def _fix_note(v: AttackerView) -> str:
    note = (
        "Each fix is chosen once the earlier ones are done: the one that lowers the chance of reaching the target most"
    )
    if len(v.starts) > 1:
        note += (
            f", averaged over the {len(v.starts)} starting points with a path (each counts the same). "
            "Starts Closed = starting points that this step leaves without a visible path"
        )
    note += (
        ". Relationships nobody can remove, such as an application running as its service principal, are not offered."
    )
    if any(len(f.hops) > 1 for f in v.fixes):
        note += (
            " A permission or role that one holder has over several objects is one fix, because it is granted and "
            "removed once."
        )
    if v.fixes and v.fixes[-1].left >= 0.0005 and len(v.fixes) < v.asked_fixes:
        note += " The list ends early because no single further fix lowers the chance."
    return note


def _assumptions(v: AttackerView) -> list[str]:
    target = _target(v)
    return [
        "This ranks the paths BloodHound sees. It does not predict what ARTEX or any other tool will do.",
        "Assumption: the attacker tries every visible path and keeps going when one fails. Reports describe ARTEX this "
        "way; no published source says how it orders its next steps.",
        "Assumption: each relationship is one chance. Repeating the same step does not raise it.",
        "The attacker controls the starting point from the outset. How it was lost, and how long a path takes, is not "
        "scored.",
        f"The probabilities are this tool's calibration defaults or your configuration, not ARTEX data. Only paths to "
        f"{target} count: data the starting point can read directly is not in this report.",
    ]


# --------------------------------------------------------------------------


def to_stdout(v: AttackerView) -> str:
    parts = ["ATTACKER'S VIEW", _headline(v), "", _table(["Metric", "Value"], _summary(v), 110)]
    if v.starts:
        parts += ["", "STARTING POINTS", _table(*_start_table(v))]
        rows = iter(_path_rows(v))
        for s in v.listed:
            parts += ["", f"PATHS TO CLOSE FIRST: {s.node.display}"]
            parts.append(
                _table(
                    ["#", "Path Prob.", "Chance So Far", "Hops", "Path"],
                    [[*next(rows), r.path.text] for r in s.routes],
                    200,
                )
            )
        if v.fixes:
            parts += ["", "FIXES, IN ORDER", _table(*_fix_table(v), 90)]
        parts += ["", _path_note(v), _fix_note(v)]
    parts += ["", "HOW TO READ THIS", *(f"- {a}" for a in _assumptions(v))]
    return "\n".join(parts)


def to_markdown(v: AttackerView) -> str:
    parts = ["# Attacker's view", "", f"**{_md_escape(_headline(v))}**", ""]
    parts.append(_md_table(["Metric", "Value"], _summary(v)))
    if v.starts:
        parts += ["", "## Starting points", "", _md_table(*_start_table(v)), "", "## Paths to close first"]
        rows = iter(_path_rows(v))
        for s in v.listed:
            table = [[*next(rows), r.path.text] for r in s.routes]
            parts += ["", f"### {_md_escape(s.node.display)}", "", _md_table(_path_table(v)[0], table), ""]
            parts += [f"{i}. {_md_code(r.query)}" for i, r in enumerate(s.routes, 1)]
        parts += ["", f"_{_md_escape(_path_note(v))}_"]
        if v.fixes:
            parts += ["", "## Fixes, in order", "", _md_table(*_fix_table(v))]
        parts += ["", f"_{_md_escape(_fix_note(v))}_"]
    parts += ["", "## How to read this", "", *(f"- {_md_escape(a)}" for a in _assumptions(v))]
    return "\n".join(parts) + "\n"


def to_json(v: AttackerView) -> str:
    def start(s: StartPoint) -> dict[str, Any]:
        return {
            "name": s.node.display,
            "objectid": s.node.objectid,
            "kind": s.node.kind,
            "application_owner": s.owner or None,
            "chance": round(s.chance, 6),
            "chance_exact": s.exact,
            "visible_paths": s.paths,
            "incomplete": s.incomplete,
            "hop_limited": s.hop_limited,
            "paths": [
                {
                    "path": r.path.text,
                    "hops": r.path.length,
                    "path_probability": round(r.path.probability, 6),
                    "chance_so_far": round(r.so_far, 6),
                    "edges": [
                        {
                            "source": h.source.objectid,
                            "kind": h.kind,
                            "target": h.target.objectid,
                            "probability": round(h.probability, 6),
                        }
                        for h in r.path.hops
                    ],
                    "query": r.query,
                }
                for r in s.routes
            ],
        }

    doc = {
        "report": "attacker-view",
        "tenant": v.tenant,
        "generated_at": v.generated_at.isoformat(),
        "headline": _headline(v),
        "target_label": v.settings.target_label,
        "per_action_detection": v.settings.per_action_detection,
        "applications": v.apps,
        "applications_searched": v.apps_searched,
        "applications_left_out": dict(v.apps_skipped),
        "average_chance": round(v.chance, 6),
        "starting_points": [start(s) for s in v.starts],
        "already_target": [start(s) for s in v.targets],
        "without_path": [start(s) for s in v.without],
        "fixes": [
            {
                "step": i,
                "link": f.text,
                "source": f.source.objectid,
                "kinds": f.kinds,
                "targets": list(dict.fromkeys(h.target.objectid for h in f.hops)),
                "listed_paths_blocked": f.routes_blocked,
                "starts_closed": f.starts_closed,
                "chance_removed": round(f.removed, 6),
                "chance_after": round(f.left, 6),
                "hint": f.hint,
                "query": f.query,
            }
            for i, f in enumerate(v.fixes, 1)
        ],
        "assumptions": _assumptions(v),
        "queries_sent": v.queries_sent,
    }
    return json.dumps(doc, indent=2, default=str)


def _html_table(headers: Sequence[str], rows: Sequence[Sequence[str]], numeric: set[str]) -> str:
    """``rows`` hold HTML already; headers are plain text."""
    classes = [' class="n"' if h in numeric else "" for h in headers]
    head = "".join(f"<th{c}>{html.escape(h)}</th>" for h, c in zip(headers, classes, strict=True))
    body = "".join(
        "<tr>" + "".join(f"<td{c}>{cell}</td>" for cell, c in zip(row, classes, strict=True)) + "</tr>" for row in rows
    )
    return f"<div class='card'><table><tr>{head}</tr>{body}</table></div>"


_NUMERIC = {
    "#",
    "Step",
    "Chance",
    "Visible Paths",
    "Most Likely Path",
    "Hops",
    "Path Prob.",
    "Chance So Far",
    "Chance After",
    "Listed Paths Blocked",
    "Starts Closed",
}


def to_html(v: AttackerView) -> str:
    e = html.escape

    def cypher(query: str) -> str:
        return f"<details><summary>Cypher</summary><code>{e(query)}</code></details>"

    body = []
    if v.starts:
        headers, rows = _start_table(v)
        body.append("<h2>Starting points</h2>" + _html_table(headers, [[e(c) for c in r] for r in rows], _NUMERIC))
        body.append("<h2>Paths to close first</h2>")
        numbers = iter(_path_rows(v))
        for s in v.listed:
            cells = [
                [*map(e, next(numbers)), f"<span class='path'>{_html_path(r.path)}</span>{cypher(r.query)}"]
                for r in s.routes
            ]
            body.append(f"<h3>{e(s.node.display)}</h3>" + _html_table(_path_table(v)[0], cells, _NUMERIC))
        body.append(f"<p class='note'>{e(_path_note(v))}</p>")
        if v.fixes:
            headers, rows = _fix_table(v)
            fixes = [
                [
                    e(row[0]),
                    f"<span class='path'><strong>{e(f.source.display)}</strong><span class='edge'>{e(', '.join(f.kinds))}"
                    f"</span>{e(f.target)}</span>{cypher(f.query)}",
                    *map(e, row[2:]),
                ]
                for row, f in zip(rows, v.fixes, strict=True)
            ]
            body.append("<h2>Fixes, in order</h2>" + _html_table(headers, fixes, _NUMERIC))
        body.append(f"<p class='note'>{e(_fix_note(v))}</p>")
    summary = "".join(f"<tr><th>{e(k)}</th><td>{e(value)}</td></tr>" for k, value in _summary(v))
    notes = "".join(f"<li>{e(a)}</li>" for a in _assumptions(v))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Attacker's view</title><style>{_CSS}h3{{font-size:14px;margin:18px 0 8px}}.lead{{font-size:16px;margin:0;padding:16px}}ul{{margin:0;padding:14px 14px 14px 32px}}</style></head>
<body><main>
<h1>Attacker's view</h1>
<p class="sub">{e(v.tenant)} · generated {e(v.generated_at.strftime("%Y-%m-%d %H:%M"))} UTC · target: {e(_target(v))}</p>
<div class="card"><p class="lead">{e(_headline(v))}</p></div>
{"".join(body)}
<h2>How to read this</h2><div class="card"><ul>{notes}</ul></div>
<h2>Summary</h2><div class="card"><table class="summary">{summary}</table></div>
</main></body></html>
"""


def emit(v: AttackerView, formats: Sequence[str], out_dir: Path) -> list[Path]:
    """Print/write the requested formats; return the files written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = free_stem(out_dir, f"{v.generated_at.strftime('%Y-%m-%d_%H%M')}_AttackerView")
    written: list[Path] = []
    for fmt in dict.fromkeys(formats):
        if fmt == "stdout":
            print(to_stdout(v))
            continue
        render = {"md": to_markdown, "html": to_html, "json": to_json}[fmt]
        path = out_dir / f"{stem}.{fmt}"
        path.write_text(render(v), encoding="utf-8")
        written.append(path)
    return written
