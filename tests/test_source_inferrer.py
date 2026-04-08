from aegis.observe.source_inferrer import SourceInferrer


def test_framework_detection_from_headers():
    inferrer = SourceInferrer()
    fw, conf, evidence = inferrer._infer_framework([{
        "response_headers": {"x-powered-by": "Express", "set-cookie": "connect.sid=abc"},
        "response_body": "",
        "status_code": 200,
    }])
    assert fw == "Express"
    assert conf > 0.3
    assert evidence


def test_framework_inference_generates_orm_hypotheses():
    """generate_from_source_inference should produce ORM-specific SQLi hypotheses
    and framework-specific path probes from framework_inference entries."""
    from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator

    gen = HypothesisGenerator.__new__(HypothesisGenerator)
    gen._id_counter = 0
    gen._seen_fingerprints = set()
    gen._next_id = lambda: f"h-{gen.__dict__.setdefault('_ctr', 0)}"; None
    # Proper _next_id
    counter = {"n": 0}
    def _next_id():
        counter["n"] += 1
        return f"h-{counter['n']}"
    gen._next_id = _next_id
    gen._seen_fingerprints = set()
    def _dedup(h):
        return h
    gen._dedup = _dedup

    entries = [
        {
            "type": "framework_inference",
            "source": "source_inferrer",
            "framework": "django",
            "orm": "django orm",
            "database": "postgresql",
            "auth_pattern": "jwt",
            "confidence": 0.7,
            "evidence": "x-powered-by: Django",
        },
    ]
    hypotheses = gen.generate_from_source_inference(entries)

    types_found = {h.hypothesis_type.value for h in hypotheses}
    summaries = [h.summary for h in hypotheses]

    assert any(h.hypothesis_type.value == "injection_sink" for h in hypotheses), \
        f"Should produce ORM-specific SQLi hypothesis, got types: {types_found}"

    orm_h = [h for h in hypotheses if h.hypothesis_type.value == "injection_sink"][0]
    assert orm_h.suggested_payloads, "ORM hypothesis should have suggested payloads"
    assert "django orm" in orm_h.summary.lower() or "orm" in orm_h.summary.lower()

    assert any(h.hypothesis_type.value == "framework_vuln" for h in hypotheses), \
        f"Should produce framework path probes, got types: {types_found}"

    assert any(h.hypothesis_type.value == "auth_bypass" for h in hypotheses), \
        f"Should produce JWT auth hypothesis, got types: {types_found}"
    jwt_h = [h for h in hypotheses if h.hypothesis_type.value == "auth_bypass"][0]
    assert "jwt" in jwt_h.summary.lower() or "jwt" in " ".join(jwt_h.vuln_classes)
