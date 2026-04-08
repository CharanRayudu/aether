"""Tests for SpecGapDetector — logic bug detection via spec-gap analysis."""

from aegis.engine.reason.spec_gap_detector import SpecGapDetector, SpecGap


class _FakeAccessResult:
    def __init__(self, value):
        self.value = value


class _FakeRole:
    def __init__(self, name, role_type):
        self.name = name
        self.role_type = role_type


class _FakeAnomaly:
    def __init__(self, atype, endpoint="", description="", evidence=None):
        self.anomaly_type = atype
        self.endpoint = endpoint
        self.description = description
        self.evidence = evidence or []


class _FakeAppState:
    def __init__(self, anomalies=None):
        self._anomalies = anomalies or []

    def find_anomalies(self):
        return self._anomalies


class _FakeAuthBoundary:
    def __init__(self, matrix=None, roles=None):
        self._matrix = matrix or {}
        self._roles = roles or []

    def get_permission_matrix(self):
        return self._matrix

    def get_roles(self):
        return self._roles


class _FakeWorldModel:
    def __init__(self, auth=None, app_state=None):
        self.auth_boundaries = auth
        self.app_state = app_state


def test_auth_inconsistency_detection():
    auth = _FakeAuthBoundary(
        matrix={
            "anonymous": {
                "/api/users:GET": _FakeAccessResult("allowed"),
                "/api/users:POST": _FakeAccessResult("denied"),
                "/api/users:PUT": _FakeAccessResult("allowed"),
            },
        },
    )
    wm = _FakeWorldModel(auth=auth)
    detector = SpecGapDetector(wm)
    gaps = detector._detect_auth_inconsistencies()
    assert len(gaps) >= 1
    gap = gaps[0]
    assert gap.gap_type == "auth_inconsistency"
    assert "auth" in gap.description.lower() or "method" in gap.description.lower()


def test_state_skip_detection():
    app_state = _FakeAppState(anomalies=[
        _FakeAnomaly(
            "missing_transition",
            endpoint="/checkout",
            description="Checkout accessible without cart",
            evidence=["No add-to-cart step required"],
        ),
    ])
    wm = _FakeWorldModel(app_state=app_state)
    detector = SpecGapDetector(wm)
    gaps = detector._detect_state_skips()
    assert len(gaps) == 1
    assert gaps[0].gap_type == "state_skip"
    assert gaps[0].endpoint == "/checkout"


def test_business_rule_gap_detection():
    backend_model = {
        "entities": {
            "order": {
                "name": "order",
                "fields": ["id", "amount", "user_id"],
                "field_types": {"id": "int", "amount": "decimal", "user_id": "int"},
                "endpoints": ["/api/orders"],
            },
        },
    }
    wm = _FakeWorldModel()
    detector = SpecGapDetector(wm, backend_model=backend_model)
    gaps = detector._detect_business_rule_gaps()
    assert len(gaps) > 0
    amounts = [g for g in gaps if "amount" in g.description]
    assert len(amounts) > 0, "Should detect business rule tests for 'amount' field"
    negatives = [g for g in amounts if "negative" in g.description.lower()]
    assert negatives, "Should test negative values for amount"


def test_role_consistency_detection():
    auth = _FakeAuthBoundary(
        matrix={
            "admin": {
                "/api/admin/delete:DELETE": _FakeAccessResult("allowed"),
                "/api/users:GET": _FakeAccessResult("allowed"),
            },
            "user": {
                "/api/users:GET": _FakeAccessResult("allowed"),
            },
        },
        roles=[
            _FakeRole("admin", "admin"),
            _FakeRole("user", "user"),
        ],
    )
    wm = _FakeWorldModel(auth=auth)
    detector = SpecGapDetector(wm)
    gaps = detector._detect_role_consistency_gaps()
    assert len(gaps) >= 1
    assert gaps[0].gap_type == "role_consistency"
    assert "admin" in gaps[0].description.lower() or "user" in gaps[0].description.lower()


def test_spec_gap_to_hypothesis_dict():
    gap = SpecGap(
        gap_id="specgap-0001",
        gap_type="auth_inconsistency",
        endpoint="/api/users",
        method="PUT",
        description="PUT is open but POST requires auth",
        evidence=["test"],
        confidence=0.7,
    )
    d = gap.to_hypothesis_dict()
    assert d["hypothesis_id"] == "specgap-0001"
    assert d["hypothesis_type"] == "state_machine"
    assert "spec_gap" in d["summary"]
    assert d["vuln_classes"] == ["auth_bypass"]


def test_detect_all_aggregates():
    app_state = _FakeAppState(anomalies=[
        _FakeAnomaly("bypass_opportunity", "/checkout", "Skip payment"),
    ])
    wm = _FakeWorldModel(app_state=app_state)
    detector = SpecGapDetector(wm)
    gaps = detector.detect_all()
    assert len(gaps) >= 1
