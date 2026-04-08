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
