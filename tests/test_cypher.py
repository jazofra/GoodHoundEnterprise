import pytest

from goodhound_enterprise import cypher
from goodhound_enterprise.config import Settings, load_settings
from goodhound_enterprise.platforms import ACCOUNT_LINKS, BY_NAME


@pytest.fixture
def settings():
    return Settings()


def people_queries(settings):
    """Counting and linking accounts, for every platform that has them."""
    queries = []
    for link in ACCOUNT_LINKS:
        source, target = BY_NAME[link.source].identity, BY_NAME[link.target].identity
        queries += [
            cypher.count_links(source, link.kinds, target),
            cypher.accounts_of_target_people(settings, source, link.kinds, target, "x"),
            cypher.people(settings, target, [f"NOT {cypher.linked_from(source, link.kinds)}"]),
            cypher.people(
                settings,
                source,
                [f"(NOT {cypher.linked_from(target, ['A'])} OR {cypher.linked_to(target, link.kinds)})"],
                via=[*link.kinds, "MemberOf"],
                min_hops=0,
                objectids=[str(i) for i in range(250)],
            ),
        ]
    return queries


def all_queries(settings):
    return [
        cypher.count_enabled_users(settings),
        cypher.list_start_nodes(settings, "Group", None),
        cypher.list_start_nodes(settings, "User", "S-1-5-21-1-2-3-1000"),
        cypher.shortest_paths_from(settings, "Group", "S-1-5-21-1-2-3-513"),
        cypher.direct_rights(settings, "User", ["AdminTo"], None),
        cypher.direct_rights(settings, "Okta_User", ["Okta_AppAdmin"], "00u1"),
        cypher.first_hops(settings, "S-1-5-21-1-2-3-1000", "User", ["AdminTo"]),
        cypher.has_nodes(["Okta_Organization"]),
        cypher.has_nodes(["File", "Directory"], settings.target_label),
        *people_queries(settings),
        cypher.unique_members(settings, ["A", "B"]),
        cypher.list_domains(),
        cypher.view_path([("A", "MemberOf", "B"), ("B", "AdminTo", "C")]),
    ]


def test_every_generated_query_respects_hunter_rules(settings):
    for q in all_queries(settings):
        cypher.assert_hunter_safe(q)


def test_domain_filter_is_applied():
    s = Settings(domain_sid="S-1-5-21-9")
    assert "domainsid = 'S-1-5-21-9'" in cypher.list_start_nodes(s, "Group", None)
    assert "domainsid = 'S-1-5-21-9'" in cypher.count_enabled_users(s)


@pytest.mark.parametrize(
    "query",
    [
        "MATCH (n) RETURN n",  # no LIMIT
        "MATCH (n) RETURN n LIMIT 500",  # LIMIT too large
        "MATCH p=shortestPath((a)-[*1..]->(b)) RETURN p LIMIT 1",  # unbounded
        "MATCH p=(a)-[*]->(b) RETURN p LIMIT 1",  # unbounded
        "MATCH p=(a)-[:MemberOf*1..15]->(b) RETURN p LIMIT 1",  # > 10 hops
        "MATCH (n) SET n.cost = 1 RETURN n LIMIT 1",  # write
        "MATCH (n) RETURN collect(n) LIMIT 1",  # collection result
    ],
)
def test_unsafe_queries_are_rejected(query):
    with pytest.raises(cypher.UnsafeQueryError):
        cypher.assert_hunter_safe(query)


def test_literals_are_escaped_and_do_not_confuse_the_checker():
    q = cypher.view_path([("O'BRIEN SET LIMIT 5", "MemberOf", "B")])
    assert "O\\'BRIEN" in q
    cypher.assert_hunter_safe(q)


@pytest.mark.parametrize(
    "query",
    [
        # A single quote inside a double-quoted string must not start a string that swallows the SET.
        """MATCH (n:User) WHERE n.name = "a'" SET n.owned = true RETURN n.name + '' LIMIT 1""",
        # ... nor one inside a comment.
        "MATCH (n) /* ' */ SET n.x = 1 RETURN n // ' LIMIT 1",
        # A LIMIT inside a comment does not bound the query.
        "MATCH (n) RETURN n // LIMIT 5",
        "MATCH (n) RETURN n /* LIMIT 5 */",
        # A quoted name is a name, not a place to hide a quote.
        "MATCH (n:`'`) SET n.x = 1 RETURN n.name + '' LIMIT 1",
        # Anything left open cannot be checked.
        "MATCH (n) WHERE n.name = 'x RETURN n LIMIT 1",
        'MATCH (n) WHERE n.name = "x RETURN n LIMIT 1',
        "MATCH (n:`x) RETURN n LIMIT 1",
        "MATCH (n) RETURN n LIMIT 1 /* x",
    ],
)
def test_quotes_and_comments_cannot_hide_a_clause(query):
    """Agents write run_cypher queries, and object names they read can carry instructions."""
    with pytest.raises(cypher.UnsafeQueryError):
        cypher.assert_hunter_safe(query)


@pytest.mark.parametrize(
    "query",
    [
        'MATCH (n) WHERE n.description = "SET // DELETE /* LIMIT 500" RETURN n LIMIT 1',
        "MATCH (n) WHERE n.name = 'it\\'s // not a comment' RETURN n LIMIT 1",
        "MATCH (n:`Odd``Label`)-[:MemberOf*1..3]->(g) RETURN n LIMIT 10 // trailing comment",
        "MATCH (n) /* a comment with a ' quote */ RETURN n\n// and another\nLIMIT 1",
    ],
)
def test_strings_names_and_comments_are_allowed(query):
    cypher.assert_hunter_safe(query)


def test_labels_are_validated():
    with pytest.raises(cypher.UnsafeQueryError):
        cypher.rel_types(["MemberOf]->(x) DETACH DELETE x //"])


def test_settings_enforce_hunter_limits():
    with pytest.raises(ValueError):
        Settings(max_hops=11)
    with pytest.raises(ValueError):
        Settings(page_size=101)


def test_targeted_costs_match_goodhound():
    s = Settings()
    assert s.cost("GenericAll", "User") == 1
    assert s.cost("GenericAll", "Domain") == 2
    assert s.cost("HasSession") == 3
    assert s.cost("SomethingNew") == s.default_cost
    assert s.max_path_cost == 31  # 10 hops * cost 3 + 1


def test_load_settings_from_toml(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text("max_hops = 6\n[edges]\nHasSession = 5\nCustomEdge = 2\n")
    s = load_settings(cfg, domain_sid="S-1", max_hops=None)
    assert s.max_hops == 6 and s.domain_sid == "S-1"
    assert s.cost("HasSession") == 5 and s.cost("CustomEdge") == 2
    assert "MemberOf" in s.edge_costs  # defaults kept unless replace_default_edges


def test_long_id_lists_are_split_into_hunter_sized_chunks(settings):
    ids = [f"S-1-5-21-1-2-3-{i}" for i in range(250)]
    q = cypher.unique_members(settings, ids)
    cypher.assert_hunter_safe(q)
    assert q.count("g.objectid IN [") == 3 and " OR " in q
    assert all(f"'{i}'" in q for i in ids)


def test_list_literals_over_100_items_are_rejected():
    items = ", ".join(f"'{i}'" for i in range(101))
    with pytest.raises(cypher.UnsafeQueryError, match="at most 100"):
        cypher.assert_hunter_safe(f"MATCH (g:Group) WHERE g.objectid IN [{items}] RETURN count(g) AS n LIMIT 1")
