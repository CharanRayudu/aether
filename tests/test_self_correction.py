"""Tests for SelfCorrectionLoop — recursive self-correction engine."""

from aegis.engine.reason.self_correction import (
    SelfCorrectionLoop,
    CorrectionAction,
    CorrectionResult,
)


class _FakeDataFlowTracker:
    def __init__(self):
        self.flows = []

    def get_flows_for_endpoint(self, endpoint):
        return [f for f in self.flows if f.endpoint == endpoint]


class _FakeFlow:
    def __init__(self, endpoint, source_param="", sanitized=False):
        self.endpoint = endpoint
        self.source_param = source_param
        self.sanitized = sanitized
        self.sanitization_notes = ""


class _FakeWorldModel:
    def __init__(self):
        self.data_flows = _FakeDataFlowTracker()
        self._hypothesis_inputs = []

    def get_hypothesis_inputs(self):
        return self._hypothesis_inputs


class _FakeHypothesis:
    def __init__(self, hid, endpoint, confidence=0.5):
        self.hypothesis_id = hid
        self.endpoint = endpoint
        self.confidence = confidence

    def to_dict(self):
        return {
            "hypothesis_id": self.hypothesis_id,
            "endpoint": self.endpoint,
            "parameter": "",
            "method": "GET",
            "vuln_classes": [],
        }


class _FakeGenerator:
    def __init__(self, hypotheses):
        self._hypotheses = hypotheses

    def generate_all(self, inputs):
        return list(self._hypotheses)


class _FakeRanker:
    def rank(self, hypotheses, skip_rules=None, source_inference=None):
        return hypotheses


def test_correction_marks_flows_as_sanitized():
    wm = _FakeWorldModel()
    flow = _FakeFlow("/api/users", source_param="id")
    wm.data_flows.flows.append(flow)

    gen = _FakeGenerator([])
    loop = SelfCorrectionLoop(wm, gen, _FakeRanker())

    refuted = [{
        "hypothesis_id": "h-1",
        "endpoint": "/api/users",
        "parameter": "id",
        "vuln_classes": ["sqli"],
        "failure_reason": "parameterized_query detected",
    }]
    result = loop.correct_and_regenerate(refuted)

    assert len(result.corrections_applied) == 1
    assert result.corrections_applied[0].action_type == "remove_sink"
    assert flow.sanitized is True
    assert "self-correction" in flow.sanitization_notes


def test_correction_generates_novel_hypotheses():
    wm = _FakeWorldModel()
    new_h = _FakeHypothesis("h-new", "/api/orders")
    gen = _FakeGenerator([new_h])
    loop = SelfCorrectionLoop(wm, gen, _FakeRanker())

    refuted = [{
        "hypothesis_id": "h-1",
        "endpoint": "/api/users",
        "parameter": "id",
        "vuln_classes": ["sqli"],
        "failure_reason": "input_sanitized",
    }]
    result = loop.correct_and_regenerate(refuted)
    assert len(result.new_hypotheses) == 1
    assert result.new_hypotheses[0].hypothesis_id == "h-new"


def test_correction_filters_out_refuted_duplicates():
    wm = _FakeWorldModel()
    dup = _FakeHypothesis("h-1", "/api/users")
    gen = _FakeGenerator([dup])
    loop = SelfCorrectionLoop(wm, gen, _FakeRanker())

    refuted = [{
        "hypothesis_id": "h-1",
        "endpoint": "/api/users",
        "parameter": "",
        "method": "GET",
        "vuln_classes": [],
        "failure_reason": "not_injectable",
    }]
    result = loop.correct_and_regenerate(refuted)
    assert len(result.new_hypotheses) == 0, "Refuted hypothesis should be filtered out"


def test_correction_empty_refuted_is_noop():
    wm = _FakeWorldModel()
    loop = SelfCorrectionLoop(wm, _FakeGenerator([]), _FakeRanker())
    result = loop.correct_and_regenerate([])
    assert result.corrections_applied == []
    assert result.new_hypotheses == []
    assert result.discarded_count == 0


def test_waf_blocked_adds_constraint():
    wm = _FakeWorldModel()
    gen = _FakeGenerator([])
    loop = SelfCorrectionLoop(wm, gen, _FakeRanker())

    refuted = [{
        "hypothesis_id": "h-2",
        "endpoint": "/api/admin",
        "parameter": "cmd",
        "vuln_classes": ["rce"],
        "failure_reason": "waf_blocked the payload",
    }]
    result = loop.correct_and_regenerate(refuted)
    assert any(c.action_type == "add_constraint" for c in result.corrections_applied)
    assert hasattr(wm, "_constraints")
    assert wm._constraints[0]["endpoint"] == "/api/admin"
