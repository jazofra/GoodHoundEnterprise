"""Counting people: once each, however many accounts they have."""

import random

import pytest

from goodhound_enterprise import cypher
from goodhound_enterprise.analysis import analyse
from goodhound_enterprise.backends.base import QueryError
from goodhound_enterprise.backends.demo import DOMAIN_SID, DemoExecutor, build_demo_graph
from goodhound_enterprise.config import Settings
from goodhound_enterprise.people import People
from goodhound_enterprise.platforms import LINK_KINDS, PLATFORMS, platform_of_label
from goodhound_enterprise.source import CypherGraphSource

ALL = [p.name for p in PLATFORMS]
IDENTITIES = {p.identity.label: p.identity for p in PLATFORMS if p.identity}
MEMBERSHIPS = {k for p in PLATFORMS for k in p.membership}


async def people_of(graph, executor=None):
    source = CypherGraphSource(executor or DemoExecutor(graph), Settings(rate_limit=0))
    await source.enable_platforms()
    people = People(source, [p for p in PLATFORMS if p.identity])
    await people.survey()
    return people


def persons(g):
    """The people of a tenant, worked out directly: accounts joined by any account link are one person."""
    accounts = [n for n in g.nodes.values() if n.kind in IDENTITIES]
    owner = {n.id: n.id for n in accounts}

    def find(i):
        while owner[i] != i:
            i = owner[i]
        return i

    for src, out in g.out.items():
        for kind, dst in out:
            if kind in LINK_KINDS and src in owner and dst in owner:
                owner[find(dst)] = find(src)
    groups: dict[int, list] = {}
    for n in accounts:
        groups.setdefault(find(n.id), []).append(n)
    return list(groups.values())


def at_risk(g, n):
    props = {"enabled": n.enabled, **n.properties}
    return not n.tier_zero and IDENTITIES[n.kind].active(props)


def in_any(g, account, targets):
    seen, stack = {account.id}, [account.id]
    while stack:
        at = stack.pop()
        if at in targets:
            return True
        for kind, dst in g.out.get(at, ()):
            if kind in MEMBERSHIPS and dst not in seen:
                seen.add(dst)
                stack.append(dst)
    return False


async def test_counts_match_a_direct_count():
    g = build_demo_graph(platforms=ALL)
    people = await people_of(g)
    crowd = [active for person in persons(g) if (active := [n for n in person if at_risk(g, n)])]
    assert people.total == len(crowd) == 426
    starts = [n for n in g.nodes.values() if platform_of_label(n.kind) and not n.tier_zero]
    for n in starts:
        people.register(n.objectid, n.kind)
    containers = [n for n in starts if n.kind not in IDENTITIES]
    accounts = [n for n in starts if n.kind in IDENTITIES and at_risk(g, n)]
    rng = random.Random(7)
    for _ in range(60):
        chosen = rng.sample(containers, rng.randint(1, 4)) + rng.sample(accounts, rng.choice([0, 0, 1, 5]))
        expected = sum(any(in_any(g, a, {n.id for n in chosen}) for a in person) for person in crowd)
        assert await people.count(frozenset(n.objectid for n in chosen)) == expected, [n.name for n in chosen]


async def test_one_person_with_three_accounts_counts_once():
    g = build_demo_graph(platforms=["Okta", "GitHub"])
    people = await people_of(g)
    # USER0050 is in DEVELOPERS (AD), PLATFORM OPERATIONS (Okta) and the developer team (GitHub).
    groups = {
        f"{DOMAIN_SID}-1205": "Group",
        "OKTAGROUP-OPERATIONS-DEMO": "Okta_Group",
        "GHTEAM-DEVELOPERS-DEMO": "GH_Team",
    }
    for oid, label in groups.items():
        people.register(oid, label)
    developers = await people.count(frozenset({f"{DOMAIN_SID}-1205"}))
    assert await people.count(frozenset({"OKTAGROUP-OPERATIONS-DEMO"})) == 1
    assert await people.count(frozenset({f"{DOMAIN_SID}-1205", "OKTAGROUP-OPERATIONS-DEMO"})) == developers
    assert (people.holders["AD"], people.holders["Okta"], people.holders["GitHub"]) == (386, 319, 50)


async def test_accounts_that_sign_in_to_each_other_are_one_person():
    """Okta signs in to Entra ID and Entra ID to Okta: neither may cancel the other out."""
    g = build_demo_graph(platforms=["Okta", "Azure"])
    before = (await people_of(g)).total
    okta = g.add("OKTAUSER-TWIN-DEMO", "TWIN@CONTOSO.COM", "Okta_User")
    entra = g.add("AZUSER-TWIN-DEMO", "TWIN@CONTOSO.COM", "AZUser")
    g.link(okta, "Okta_OutboundSSO", entra)
    g.link(entra, "Okta_InboundSSO", okta)
    # Someone who only signs in the other way.
    okta2 = g.add("OKTAUSER-GUEST-DEMO", "GUEST@CONTOSO.COM", "Okta_User")
    entra2 = g.add("AZUSER-GUEST-DEMO", "GUEST@CONTOSO.COM", "AZUser")
    g.link(entra2, "Okta_InboundSSO", okta2)
    assert (await people_of(g)).total == before + 2


async def test_other_accounts_of_tier_zero_people_are_listed():
    g = build_demo_graph(platforms=["Azure"])
    people = await people_of(g)
    assert people.admin_accounts["Azure"] == ["AZUSER-ADM.KLEE-DEMO"]  # their AD account is Tier Zero, this is not
    assert people.roots["Azure"] == 1
    g.by_oid["AZUSER-ADM.KLEE-DEMO"].tier_zero = True
    people = await people_of(g)
    assert people.admin_accounts["Azure"] == [] and people.roots["Azure"] == 0


async def test_accounts_are_counted_when_links_are_rejected():
    class NoPatterns(DemoExecutor):
        async def run(self, query):
            if "<-[:" in query and "RETURN count" in query:
                raise QueryError("pattern predicates are not supported")
            return await super().run(query)

    graph = build_demo_graph(platforms=["Okta"])
    source = CypherGraphSource(NoPatterns(graph), Settings(rate_limit=0, sensitivity_trials=0))
    result = await analyse(source, tenant="demo")
    enabled = sum(n.enabled for n in graph.nodes.values() if n.kind == "Okta_User")
    assert result.accounts_only and result.total_enabled_users == 386 + enabled
    assert result.exposure_is_estimate and result.users_with_path_is_estimate


async def test_many_named_accounts_are_added_up(monkeypatch):
    import goodhound_enterprise.people as people_mod

    g = build_demo_graph(platforms=["Okta"])
    people = await people_of(g)
    ids = [n.objectid for n in g.nodes.values() if n.kind == "Okta_User" and n.enabled][:5]
    for oid in ids:
        people.register(oid, "Okta_User")
    assert await people.count(frozenset(ids)) == 5 and not people.estimated
    monkeypatch.setattr(people_mod, "MAX_NAMED_ACCOUNTS", 3)
    people._cache.clear()
    assert await people.count(frozenset(ids)) == 5 and people.estimated


@pytest.mark.parametrize("platforms", [ALL, ["Okta"], ["Azure", "GitHub"]])
async def test_count_queries_follow_hunters_rules(platforms):
    executor = DemoExecutor(build_demo_graph(platforms=platforms))
    people = await people_of(None, executor)
    for q in executor.log:
        cypher.assert_hunter_safe(q)
    assert sum(people.roots.values()) == people.total
