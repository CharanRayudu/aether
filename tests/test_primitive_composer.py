"""Tests for PrimitiveComposer — exploit primitive algebra."""

from aegis.engine.reason.primitive_composer import (
    PrimitiveComposer,
    ExploitPrimitive,
    CompositionPath,
)


def test_extract_primitives_from_sqli():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "sqli", "endpoint": "/api/search", "hypothesis_id": "h-1"}]
    prims = composer.extract_primitives(vulns)
    labels = {p.label for p in prims}
    assert "read(db)" in labels
    assert "write(db)" in labels
    assert "leak(schema)" in labels


def test_extract_primitives_from_xss():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "xss", "endpoint": "/search", "hypothesis_id": "h-2"}]
    prims = composer.extract_primitives(vulns)
    labels = {p.label for p in prims}
    assert "leak(session)" in labels


def test_extract_primitives_from_ssrf():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "ssrf", "endpoint": "/proxy", "hypothesis_id": "h-3"}]
    prims = composer.extract_primitives(vulns)
    labels = {p.label for p in prims}
    assert "read(internal_network)" in labels


def test_compose_rce_path():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "rce", "endpoint": "/api/exec", "hypothesis_id": "h-4"}]
    prims = composer.extract_primitives(vulns)
    paths = composer.compose(prims, objectives=["rce"])
    assert len(paths) >= 1
    assert paths[0].objective == "rce"
    assert any("execute" in s.label for s in paths[0].steps)


def test_compose_data_exfil_from_sqli():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "sqli", "endpoint": "/api/search", "hypothesis_id": "h-5"}]
    prims = composer.extract_primitives(vulns)
    paths = composer.compose(prims, objectives=["data_exfiltration"])
    assert len(paths) >= 1
    assert paths[0].objective == "data_exfiltration"


def test_compose_account_takeover_from_xss():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "xss", "endpoint": "/comments", "hypothesis_id": "h-6"}]
    prims = composer.extract_primitives(vulns)
    paths = composer.compose(prims, objectives=["account_takeover"])
    assert len(paths) >= 1
    assert paths[0].objective == "account_takeover"


def test_compose_no_paths_when_insufficient_primitives():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "open_redirect", "endpoint": "/redir", "hypothesis_id": "h-7"}]
    prims = composer.extract_primitives(vulns)
    paths = composer.compose(prims, objectives=["rce"])
    assert len(paths) == 0, "open_redirect alone should not compose to RCE"


def test_compose_admin_access_from_auth_bypass():
    composer = PrimitiveComposer()
    vulns = [{"vuln_type": "auth_bypass", "endpoint": "/admin", "hypothesis_id": "h-8"}]
    prims = composer.extract_primitives(vulns)
    paths = composer.compose(prims, objectives=["admin_access"])
    assert len(paths) >= 1
    assert paths[0].objective == "admin_access"


def test_compose_hypothesis_inputs_end_to_end():
    composer = PrimitiveComposer()
    vulns = [
        {"vuln_type": "sqli", "endpoint": "/api/search", "hypothesis_id": "h-10"},
        {"vuln_type": "auth_bypass", "endpoint": "/admin", "hypothesis_id": "h-11"},
    ]
    inputs = composer.compose_hypothesis_inputs(vulns)
    assert len(inputs) > 0
    assert all("hypothesis_id" in inp for inp in inputs)
    assert all(inp["hypothesis_type"] == "chain" for inp in inputs)


def test_entity_based_primitives_with_backend_model():
    bm = {
        "entities": {
            "user": {
                "name": "user",
                "fields": ["id", "email", "role"],
                "has_role_field": True,
                "has_user_ref": False,
                "endpoints": ["/api/users/{id}"],
            },
            "order": {
                "name": "order",
                "fields": ["id", "user_id", "total"],
                "has_role_field": False,
                "has_user_ref": True,
                "endpoints": ["/api/orders"],
            },
        },
        "relationships": [
            {"from": "order", "to": "user", "field": "user_id"},
        ],
    }
    composer = PrimitiveComposer(backend_model=bm)
    # IDOR on orders: the related entity "user" has has_role_field=True → should yield escalate primitive
    vulns = [{"vuln_type": "idor", "endpoint": "/api/orders", "hypothesis_id": "h-12"}]
    prims = composer.extract_primitives(vulns)
    escalate_prims = [p for p in prims if p.primitive_type == "escalate"]
    assert len(escalate_prims) >= 1, "Should derive escalate primitive from FK to user with role field"


def test_composition_path_to_chain_dicts():
    path = CompositionPath(
        path_id="test-001",
        objective="rce",
        steps=[
            ExploitPrimitive("read", "db", "database", "v1", "/api/search", "sqli"),
            ExploitPrimitive("execute", "os_command", "os", "v2", "/api/exec", "rce"),
        ],
        confidence=0.6,
        description="test chain",
    )
    dicts = path.to_chain_hypothesis_dicts()
    assert len(dicts) == 2
    assert dicts[0]["hypothesis_id"] == "composed-test-001-s1"
    assert dicts[1]["severity_estimate"] == "critical"
