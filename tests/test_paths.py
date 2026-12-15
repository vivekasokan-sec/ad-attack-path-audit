"""Lowest-cost paths are not the same thing as fewest hops."""

from tests.factory import computer, da, domain, group, run, user

from ad_attack_path_audit.models import Ace


def test_likely_path_prefers_lower_cost_over_fewer_hops() -> None:
    # Membership in a Tier 0 group would make the source Tier 0, so the longer
    # path stops at a non-Tier-0 group that holds GenericAll.
    holder = user(1113, "frank")
    middle = group(2100, "ops", members=[holder.id])
    admins = da()
    admins.aces = [Ace(middle.id, "GenericAll")]
    dc = computer(1000, "DC01", is_dc=True)
    dc.raw["local_admins"] = [holder.id]
    result = run(domain(), admins, middle, holder, dc)
    likely = next(path for path in result.likely_paths if path.source == holder.id)
    shortest = result.shortest_paths[holder.id]
    assert likely.hops == 2
    assert likely.cost == 3
    assert likely.edge_kinds == ("MemberOf", "GenericAll")
    assert shortest.hops == 1
    assert shortest.cost == 4
    assert shortest.edge_kinds == ("AdminTo",)


def test_removal_of_a_shared_edge_is_the_choke_point() -> None:
    members = [user(1200 + index, f"u{index}") for index in range(3)]
    direct = user(1210, "direct")
    shared = group(2200, "shared", members=[item.id for item in members])
    admins = da()
    admins.aces = [Ace(shared.id, "GenericAll"), Ace(direct.id, "GenericAll")]
    result = run(domain(), admins, shared, direct, *members)
    shared_edge = next(item for item in result.chokes if item.edge.src == shared.id)
    assert shared_edge.disconnects == 3
    assert all(item.disconnects < 3 for item in result.chokes if item.edge.src == direct.id)


def test_local_admin_is_a_path_edge_but_not_a_finding() -> None:
    holder = user(1113, "frank")
    host = computer(1101, "FILE01")
    host.raw["local_admins"] = [holder.id]
    result = run(domain(), da(), holder, host)
    assert result.findings == []
    assert any(
        edge.kind == "AdminTo" and edge.src == holder.id and edge.dst == host.id
        for edge in result.graph.edges
    )
