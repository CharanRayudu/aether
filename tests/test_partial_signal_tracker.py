import shutil
from pathlib import Path
from uuid import uuid4

from aegis.core.partial_signal_tracker import PartialSignalTracker


class _Hyp:
    def to_dict(self):
        return {
            "hypothesis_id": "h-1",
            "method": "GET",
            "suggested_payloads": ["' OR 1=1"],
        }


class _Oracle:
    confidence = 0.42
    reason = "inconclusive timing delta"
    evidence = ["timing delta observed"]
    diff_summary = "small delta"


def test_partial_signal_record_and_resolve():
    tmp_path = Path(".tmp_test_runs") / f"tmp-{uuid4().hex}"
    tmp_path.mkdir(parents=True, exist_ok=True)
    tracker = PartialSignalTracker(str(tmp_path))
    signal = tracker.record_inconclusive(_Hyp(), _Oracle())
    assert signal.hypothesis_id == "h-1"
    assert "POST" in signal.angles_remaining
    assert tracker.get_stats()["unresolved"] == 1
    tracker.record_angle_attempt(signal.signal_id, signal.angles_remaining[0], "confirmed")
    assert tracker.get_stats()["resolved"] == 1
    shutil.rmtree(tmp_path, ignore_errors=True)


def test_angle_mutation_changes_method():
    from aegis.agents.phases.exploit_agent import _apply_angle_mutation

    base = {
        "hypothesis_id": "h-1",
        "method": "GET",
        "endpoint": "/api/users/1",
        "summary": "IDOR on users",
        "suggested_payloads": ["' OR 1=1"],
        "test_instructions": ["Send request"],
    }

    mutated = _apply_angle_mutation(base, "POST")
    assert mutated["method"] == "POST"
    assert base["method"] == "GET", "Original should not be mutated"
    assert "[angle:POST]" in mutated["summary"]


def test_angle_mutation_double_encodes_payloads():
    from aegis.agents.phases.exploit_agent import _apply_angle_mutation

    base = {
        "hypothesis_id": "h-2",
        "method": "GET",
        "suggested_payloads": ["' OR 1=1"],
        "test_instructions": [],
        "summary": "test",
    }
    mutated = _apply_angle_mutation(base, "double_encoded")
    assert mutated["_encoding"] == "double_encoded"
    assert mutated["suggested_payloads"][0] != "' OR 1=1", \
        "Payload should be double-encoded"
    assert "%27" not in mutated["suggested_payloads"][0] or "%25" in mutated["suggested_payloads"][0], \
        "Double encoding should encode the percent signs themselves"


def test_angle_mutation_sets_auth_role():
    from aegis.agents.phases.exploit_agent import _apply_angle_mutation

    base = {"hypothesis_id": "h-3", "method": "GET", "summary": "test",
            "suggested_payloads": [], "test_instructions": []}
    anon = _apply_angle_mutation(base, "as_anonymous")
    assert anon["_auth_role"] == "anonymous"
    admin = _apply_angle_mutation(base, "as_admin")
    assert admin["_auth_role"] == "admin"


def test_vuln_class_aware_angles_sqli():
    """PartialSignalTracker should generate SQLi-specific angles when vuln_classes includes sqli."""
    tmp_path = Path(".tmp_test_runs") / f"tmp-{uuid4().hex}"
    tmp_path.mkdir(parents=True, exist_ok=True)
    tracker = PartialSignalTracker(str(tmp_path))

    class _SqliHyp:
        def to_dict(self):
            return {
                "hypothesis_id": "h-sqli",
                "method": "GET",
                "suggested_payloads": ["' OR 1=1"],
                "vuln_classes": ["sqli"],
            }

    signal = tracker.record_inconclusive(_SqliHyp(), _Oracle())
    sqli_angles = {"time_based_blind", "error_based", "union_based", "stacked_queries"}
    assert sqli_angles.issubset(set(signal.angles_remaining)), \
        f"Missing SQLi angles: {sqli_angles - set(signal.angles_remaining)}"
    shutil.rmtree(tmp_path, ignore_errors=True)


def test_vuln_class_aware_angles_idor():
    """PartialSignalTracker should generate IDOR-specific angles."""
    tmp_path = Path(".tmp_test_runs") / f"tmp-{uuid4().hex}"
    tmp_path.mkdir(parents=True, exist_ok=True)
    tracker = PartialSignalTracker(str(tmp_path))

    class _IdorHyp:
        def to_dict(self):
            return {
                "hypothesis_id": "h-idor",
                "method": "GET",
                "suggested_payloads": [],
                "vuln_classes": ["idor"],
            }

    signal = tracker.record_inconclusive(_IdorHyp(), _Oracle())
    idor_angles = {"adjacent_id", "uuid_enumeration", "negative_id", "zero_id"}
    assert idor_angles.issubset(set(signal.angles_remaining)), \
        f"Missing IDOR angles: {idor_angles - set(signal.angles_remaining)}"
    shutil.rmtree(tmp_path, ignore_errors=True)


def test_hydration_preserves_angle_metadata():
    """Bug fix: _hydrate_hypotheses should forward _encoding/_auth_role to test_instructions."""
    from aegis.agents.phases.exploit_agent import _apply_angle_mutation, _hydrate_hypotheses

    base = {
        "hypothesis_id": "h-meta",
        "hypothesis_type": "injection_sink",
        "method": "GET",
        "endpoint": "/api/test",
        "summary": "test",
        "suggested_payloads": ["test"],
        "test_instructions": [],
    }
    mutated = _apply_angle_mutation(base, "double_encoded")
    assert mutated["_encoding"] == "double_encoded"

    hydrated = _hydrate_hypotheses([mutated])
    assert len(hydrated) == 1
    instructions = hydrated[0].test_instructions
    meta_entries = [i for i in instructions if i.startswith("META:")]
    assert any("_encoding=double_encoded" in m for m in meta_entries), \
        f"Metadata should be preserved via test_instructions: {instructions}"


def test_hydration_accepts_type_key():
    """Bug fix: _hydrate_hypotheses should accept 'type' as well as 'hypothesis_type'."""
    from aegis.agents.phases.exploit_agent import _hydrate_hypotheses

    d = {
        "hypothesis_id": "h-typekey",
        "type": "idor",
        "summary": "test",
        "endpoint": "/api/users/1",
        "method": "GET",
    }
    hydrated = _hydrate_hypotheses([d])
    assert len(hydrated) == 1
    assert hydrated[0].hypothesis_type.value == "idor"
