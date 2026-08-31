from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.support_matrix import build_support_matrix_dict
from dcent_toolbox.core.route_registry import find_route_by_id, list_routes
from dcent_toolbox.tui.install.routes import RouteContext, classify_routes


def test_real_antminer_writers_are_available_even_when_experimental():
    facts = [
        fact for fact in iter_install_support_facts()
        if fact.board_family in {"am1", "am2", "am3-bb", "amlogic"}
        and fact.install_availability == "available"
    ]
    assert facts
    assert any(fact.install_maturity == "experimental" for fact in facts)
    assert all(fact.planner_outcome == "supported" for fact in facts)


def test_evidence_signposts_without_a_writer_remain_unavailable():
    signposts = [
        fact for fact in iter_install_support_facts()
        if fact.planner_outcome == "evidence-gap" and fact.install_method == ""
    ]
    assert signposts
    assert all(fact.install_availability == "unavailable" for fact in signposts)
    assert all(fact.install_maturity == "not_applicable" for fact in signposts)


def test_matrix_separates_availability_from_maturity():
    rows = build_support_matrix_dict()["rows"]
    experimental = [
        row for row in rows
        if row["kind"] == "install" and row["install_maturity"] == "experimental"
    ]
    assert experimental
    assert all(row["install_availability"] == "available" for row in experimental)


def test_cli_registry_and_support_matrix_publish_the_same_route_audit():
    matrix = {
        row["route_id"]: (row["install_availability"], row["install_maturity"])
        for row in build_support_matrix_dict()["rows"]
        if row["kind"] == "install"
    }
    registry = {
        route.route_id: (route.install_availability, route.install_maturity)
        for route in list_routes()
    }
    assert registry == matrix


def test_tui_bound_routes_inherit_authoritative_availability_and_maturity():
    contexts = (
        RouteContext(firmware_type="stock", family="am1-s9"),
        RouteContext(firmware_type="stock", family="am2-s17"),
        RouteContext(
            firmware_type="stock",
            family="am3-aml-s21",
            has_root_ssh=True,
            artifact_state="restore_verified",
            package_family="s21",
        ),
    )
    bound = [
        plan
        for context in contexts
        for plan in classify_routes(context)
        if plan.executor_route_id
    ]
    assert bound
    for plan in bound:
        route = find_route_by_id(plan.executor_route_id)
        assert route is not None
        assert plan.install_availability == route.install_availability
        assert plan.install_maturity == route.install_maturity
