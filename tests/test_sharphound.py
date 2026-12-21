"""The SharpHound loader: collector output -> the demo backend's graph."""

from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path

import pytest

from goodhound_enterprise.backends.sharphound import load_sharphound

SID = "S-1-5-21-1-2-3"
DOMAIN = "LAB.LOCAL"


def _doc(kind: str, data: list[dict]) -> dict:
    return {"data": data, "meta": {"methods": 0, "type": kind, "count": len(data), "version": 6}}


def _user(rid: int, name: str, *, enabled: bool = True, aces: list | None = None) -> dict:
    return {
        "ObjectIdentifier": f"{SID}-{rid}",
        "Properties": {"name": f"{name}@{DOMAIN}", "domainsid": SID, "enabled": enabled},
        "PrimaryGroupSID": f"{SID}-513",
        "Aces": aces or [],
    }


def _group(rid: int, name: str, members: list[int]) -> dict:
    return {
        "ObjectIdentifier": f"{SID}-{rid}",
        "Properties": {"name": f"{name}@{DOMAIN}", "domainsid": SID},
        "Members": [{"ObjectIdentifier": f"{SID}-{m}", "ObjectType": "Base"} for m in members],
        "Aces": [],
    }


def _ace(rid: int | str, right: str) -> dict:
    principal = rid if isinstance(rid, str) else f"{SID}-{rid}"
    return {"PrincipalSID": principal, "PrincipalType": "Group", "RightName": right, "IsInherited": False}


@pytest.fixture
def lab(tmp_path: Path) -> Path:
    server = f"{SID}-2001"
    docs = {
        "users": _doc(
            "users",
            [
                _user(500, "ADMINISTRATOR"),
                _user(1101, "ADM.ONE"),
                _user(1102, "ALICE"),
                _user(1103, "BOB", aces=[_ace(1201, "ForceChangePassword")]),
                _user(1104, "OLD", enabled=False),
            ],
        ),
        "groups": _doc(
            "groups",
            [
                _group(512, "DOMAIN ADMINS", [1101]),
                _group(513, "DOMAIN USERS", [1102, 1103, 1104]),
                _group(1201, "HELPDESK", [1102]),
                _group(1202, "SERVER ADMINS", [1201]),
            ],
        ),
        "computers": _doc(
            "computers",
            [
                {
                    "ObjectIdentifier": server,
                    "Properties": {"name": f"SRV01.{DOMAIN}", "domainsid": SID, "enabled": True},
                    "LocalGroups": [
                        {"ObjectIdentifier": f"{server}-544", "Results": [{"ObjectIdentifier": f"{SID}-1202"}]}
                    ],
                    "Sessions": {"Results": [{"UserSID": f"{SID}-1101", "ComputerSID": server}]},
                    "PrimaryGroupSID": f"{SID}-515",
                    "Aces": [],
                }
            ],
        ),
        "domains": _doc(
            "domains",
            [
                {
                    "ObjectIdentifier": SID,
                    "Properties": {"name": DOMAIN, "domainsid": SID},
                    "Aces": [_ace(1202, "GetChanges"), _ace(1202, "GetChangesAll"), _ace(1201, "GetChanges")],
                }
            ],
        ),
        "certtemplates": _doc(
            "certtemplates",
            [
                {
                    "ObjectIdentifier": "T1",
                    "Properties": {
                        "name": f"VULN@{DOMAIN}",
                        "enrolleesuppliessubject": True,
                        "requiresmanagerapproval": False,
                        "authorizedsignatures": 0,
                        "effectiveekus": ["1.3.6.1.5.5.7.3.2"],
                    },
                    "Aces": [_ace(1201, "Enroll")],
                },
                {
                    "ObjectIdentifier": "T2",
                    "Properties": {
                        "name": f"SAFE@{DOMAIN}",
                        "enrolleesuppliessubject": True,
                        "requiresmanagerapproval": True,
                    },
                    "Aces": [_ace(513, "Enroll")],
                },
            ],
        ),
        "enterprisecas": _doc(
            "enterprisecas",
            [
                {
                    "ObjectIdentifier": "CA1",
                    "Properties": {"name": f"CA@{DOMAIN}", "domainsid": SID},
                    "CARegistryData": {"CASecurity": {"Data": [_ace(f"{DOMAIN}-S-1-5-11", "Enroll")]}},
                    "EnabledCertTemplates": [{"ObjectIdentifier": "T1"}, {"ObjectIdentifier": "T2"}],
                }
            ],
        ),
    }
    path = tmp_path / "lab.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for kind, doc in docs.items():
            archive.writestr(f"x_{kind}.json", "﻿" + json.dumps(doc))  # SharpHound writes a BOM
    return path


def _edges(graph) -> set[tuple[str, str, str]]:
    return {
        (graph.nodes[src].name.split("@")[0].split(".")[0], kind, graph.nodes[dst].name.split("@")[0].split(".")[0])
        for src, out in graph.out.items()
        for kind, dst in out
    }


def test_relationships(lab: Path) -> None:
    edges = _edges(load_sharphound([lab]))
    assert ("ALICE", "MemberOf", "HELPDESK") in edges
    assert ("HELPDESK", "MemberOf", "SERVER ADMINS") in edges
    assert ("SERVER ADMINS", "AdminTo", "SRV01") in edges
    assert ("SRV01", "HasSession", "ADM") in edges
    assert ("HELPDESK", "ForceChangePassword", "BOB") in edges
    # DCSync needs both rights.
    assert ("SERVER ADMINS", "DCSync", "LAB") in edges
    assert ("HELPDESK", "DCSync", "LAB") not in edges
    # ESC1: the CA lets Authenticated Users enroll; only the template without approval counts.
    assert ("HELPDESK", "ADCSESC1", "LAB") in edges
    assert ("DOMAIN USERS", "ADCSESC1", "LAB") not in edges
    assert ("DOMAIN USERS", "MemberOf", "AUTHENTICATED USERS") in edges


def test_tier_zero_and_enabled(lab: Path) -> None:
    graph = load_sharphound([lab])
    by_name = {n.name: n for n in graph.nodes.values()}
    assert by_name[f"DOMAIN ADMINS@{DOMAIN}"].tier_zero
    assert by_name[f"ADM.ONE@{DOMAIN}"].tier_zero  # nested in a Tier Zero group
    assert by_name[DOMAIN].tier_zero
    assert not by_name[f"HELPDESK@{DOMAIN}"].tier_zero
    assert not by_name[f"OLD@{DOMAIN}"].enabled
    assert graph.tenant == DOMAIN


def test_missing_data(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_sharphound([tmp_path / "nope.zip"])
    (tmp_path / "empty.json").write_text(json.dumps(_doc("users", [])))
    with pytest.raises(ValueError):
        load_sharphound([tmp_path / "empty.json"])


async def test_pipeline_on_sharphound_data(lab: Path) -> None:
    from goodhound_enterprise.analysis import analyse
    from goodhound_enterprise.backends.demo import DemoExecutor
    from goodhound_enterprise.config import Settings
    from goodhound_enterprise.source import CypherGraphSource

    source = CypherGraphSource(DemoExecutor(load_sharphound([lab])), Settings(rate_limit=0, sensitivity_trials=0))
    result = await analyse(source, tenant="lab")
    starts = {row.path.start.name for row in result.all_paths}
    assert f"HELPDESK@{DOMAIN}" in starts
    assert result.exposure is not None and result.exposure > 0


def test_simulated_tenant_generator(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location(
        "make_simulated_tenant", Path(__file__).parents[1] / "examples" / "make_simulated_tenant.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    first, second = tmp_path / "a.zip", tmp_path / "b.zip"
    module.build().write(first)
    module.build().write(second)
    assert first.read_bytes() == second.read_bytes()  # reproducible
    edges = _edges(load_sharphound([first]))
    assert ("DOMAIN USERS", "CanRDP", "TS-LEGACY01") in edges
    assert ("FINANCE AP", "ADCSESC1", "MERIDIAN") in edges
    assert ("ENGINEERING", "GenericWrite", "BUILD ADMINS") in edges
