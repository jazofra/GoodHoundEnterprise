"""Azure / Entra ID traversal: hybrid paths from AD start nodes to Tier Zero in AD or Entra ID."""

import json

import pytest

from goodhound_enterprise import cli, report
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.demo import DemoExecutor, build_demo_graph
from goodhound_enterprise.calibration import Observation, calibrate
from goodhound_enterprise.config import Settings
from goodhound_enterprise.platforms import AZURE
from goodhound_enterprise.source import CypherGraphSource

FCP, RDP, SESSION = 0.95, 0.4, 0.6
SYNC, ELIGIBLE, RESET, WRITEBACK = 0.7, 0.7, 0.8, 0.8


async def run(azure, executor=None, **kw):
    executor = executor or DemoExecutor(build_demo_graph(platforms=["Azure"]))
    settings = Settings(rate_limit=0, session_half_life_days=0, per_action_detection=0, **kw)
    settings.platforms = Settings(platforms=["Azure"] if azure else ["AD"]).platforms
    return await analyse(CypherGraphSource(executor, settings), tenant="demo"), executor


def row(result, name):
    return next(r for r in result.all_paths if r.path.start.name.startswith(f"{name}@"))


async def test_hybrid_routes_count_only_with_azure():
    ad_only, executor = await run(azure=False)
    assert not any("AZ" in q or "Synced" in q for q in executor.log)  # unknown kinds never reach a query
    assert ad_only.platforms == {}
    hybrid, _ = await run(azure=True)
    assert {"SyncedToEntraUser", "AZMemberOf"} <= set(hybrid.platforms["Azure"])

    it_support = 1 - (1 - 0.9 * SESSION) ** 2  # HELPDESK is nested in IT SUPPORT
    domain_users = RDP * SESSION  # A.CLOUD is in Domain Users
    assert row(ad_only, "HELPDESK").reach == pytest.approx(1 - (1 - it_support) * (1 - FCP * domain_users))
    # A.CLOUD's Entra ID identity: a team eligible for a Tier Zero role, and able to reset the cloud
    # password of ADM.KLEE, which writeback carries to AD (as short as the RDP route: both are seen).
    cloud = SYNC * (1 - (1 - ELIGIBLE) * (1 - RESET * WRITEBACK))
    via_engineer = FCP * (1 - (1 - domain_users) * (1 - cloud))
    assert row(hybrid, "HELPDESK").reach == pytest.approx(1 - (1 - it_support) * (1 - via_engineer))
    assert hybrid.exposure > ad_only.exposure
    graph = row(hybrid, "HELPDESK").graph
    kinds = {k[1] for k in graph.keys}
    assert {"SyncedToEntraUser", "AZRoleEligible", "AZResetPassword", "SyncedToADUser"} <= kinds
    targets = {graph.nodes[k[2]].kind for k in graph.keys if graph.nodes[k[2]].tier_zero}
    assert {"AZRole", "User"} <= targets  # Tier Zero in Entra ID and in AD
    # Each Azure relationship is a candidate fix; the plan reaches it once the AD routes are cut.
    assert any(AZURE.owns_kind(s.link.hop.kind) for s in hybrid.plan)


async def test_kinds_come_from_the_catalog_when_there_is_one():
    class WithCatalog(DemoExecutor):
        async def relationship_catalog(self):
            return {
                "AZMemberOf": True,
                "AZRoleEligible": True,
                "AZResetPassword": True,
                "SyncedToEntraUser": True,
                "SyncedToADUser": True,
                "AZNewTechnique": True,  # unknown to the built-in table: default probability
                "AZScopedTo": False,  # not traversable
                "CyberArk_HasAccessTo": True,  # another extension: not Azure
                "AdminTo": True,
            }

    result, executor = await run(azure=True, executor=WithCatalog(build_demo_graph(platforms=["Azure"])))
    assert result.platforms["Azure"] == [
        "AZMemberOf",
        "AZNewTechnique",
        "AZResetPassword",
        "AZRoleEligible",
        "SyncedToADUser",
        "SyncedToEntraUser",
    ]
    assert result.settings.edge_probability["AZNewTechnique"] == result.settings.default_probability
    assert not any("AZScopedTo" in q or "CyberArk" in q or "AZOwner" in q for q in executor.log)
    # Without a catalog (REST backend, demo): BloodHound's Azure pathfinding kinds from the built-in table.
    plain, _ = await run(azure=True)
    assert set(plain.platforms["Azure"]) == set(AZURE.probabilities)


def test_settings_and_kinds():
    assert all(AZURE.owns_kind(k) for k in AZURE.probabilities)
    assert not any(AZURE.owns_kind(k) for k in ("AdminTo", "AZ", "Azure_Thing", "CyberArk_HasAccessTo"))
    assert {"AZMemberOf", "AZHasRole", "AZContains"} <= Settings().structural_edges
    assert Settings(platforms=["Azure"]).fingerprint() != Settings(platforms=["AD"]).fingerprint()
    # Spreads and calibration accept Azure kinds once Azure is traversed.
    with pytest.raises(ValueError, match="not a relationship kind"):
        Settings(platforms=["AD"], probability_spread={"AZNewTechnique": 0.4})
    assert Settings(platforms=["Azure"], probability_spread={"AZNewTechnique": 0.4}).spread("AZNewTechnique") == 0.4
    with pytest.raises(ValueError, match="structural"):
        Settings(platforms=["Azure"], probability_spread={"AZMemberOf": 0.4})
    with pytest.raises(ValueError, match="add its platform"):
        calibrate([Observation("AZResetPassword", 4, 1)], Settings(platforms=["AD"]))
    estimate = calibrate([Observation("AZResetPassword", 4, 1)], Settings(platforms=["Azure"]))[0]
    assert estimate.prior == AZURE.probabilities["AZResetPassword"] and estimate.value < estimate.prior


async def test_command_line_and_reports():
    parse = cli.build_parser().parse_args
    assert cli._settings(parse(["run", "--azure"])).platforms == ["Azure"]  # the older name of the option
    args = parse(["run", "--backend", "demo", "--platform", "entra"])
    settings = cli._settings(args)
    assert settings.platforms == ["Azure"]
    async with cli.open_executor(args, settings) as executor:  # the demo becomes a hybrid tenant
        assert any(n.kind == "AZUser" for n in executor.g.nodes.values())
    async with cli.open_executor(args, Settings(platforms=["AD"])) as executor:
        assert not any(n.kind.startswith("AZ") for n in executor.g.nodes.values())

    result, _ = await run(azure=True, sensitivity_trials=0)
    summary = dict(report._summary(result))
    assert summary["Platforms crossed besides AD"] == f"Azure ({len(result.platforms['Azure'])} kinds)"
    doc = json.loads(report.to_json(result))
    assert doc["platforms"] == result.platforms and doc["settings"]["platforms"] == ["Azure"]
    plain, _ = await run(azure=False, sensitivity_trials=0)
    assert "Platforms crossed besides AD" not in dict(report._summary(plain))
