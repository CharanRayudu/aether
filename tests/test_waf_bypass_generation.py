"""Tests for WAF bypass → HypothesisGenerator pipeline."""


def _make_generator():
    from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator

    gen = HypothesisGenerator.__new__(HypothesisGenerator)
    gen._seen_fingerprints = set()
    counter = {"n": 0}

    def _next_id():
        counter["n"] += 1
        return f"h-{counter['n']}"

    gen._next_id = _next_id
    gen._dedup = lambda h: h
    return gen


def test_waf_bypass_insights_produce_hypotheses():
    gen = _make_generator()
    entries = [
        {
            "type": "waf_bypass",
            "source": "waf_bypass",
            "waf": "cloudflare",
            "bypass_insights": [
                "URL-encoded double slash bypassed path filter",
                "Unicode normalization bypassed keyword block",
                "Chunked transfer encoding evaded body inspection",
            ],
            "confidence": 0.6,
        },
    ]
    hypotheses = gen.generate_from_waf_bypass(entries)
    assert len(hypotheses) == 1
    h = hypotheses[0]
    assert "cloudflare" in h.summary.lower()
    assert "waf_bypass" in h.vuln_classes
    assert len(h.suggested_payloads) == 3


def test_waf_bypass_strategy_replays_winning_payloads():
    gen = _make_generator()
    entries = [
        {
            "type": "waf_bypass_strategy",
            "source": "waf_bypass",
            "waf": "aws_waf",
            "vuln_type": "sqli",
            "endpoint": "/api/search",
            "successful_payloads": ["' OR 1=1--", "1; SELECT SLEEP(5)--"],
            "bypass_insights": ["Double-URL encoding bypassed AWS WAF"],
            "confidence": 0.65,
        },
    ]
    hypotheses = gen.generate_from_waf_bypass(entries)
    assert len(hypotheses) == 1
    h = hypotheses[0]
    assert h.hypothesis_type.value == "injection_sink"
    assert h.endpoint == "/api/search"
    assert len(h.suggested_payloads) == 2
    assert "sqli" in h.vuln_classes
    assert "waf_bypass" in h.vuln_classes


def test_waf_bypass_pattern_from_patterndb():
    gen = _make_generator()
    entries = [
        {
            "type": "waf_bypass_pattern",
            "source": "waf_bypass",
            "waf": "modsecurity",
            "waf_bypass_technique": "/*!50000UNION*/+SELECT+NULL--",
            "vuln_type": "sqli",
            "endpoint_pattern": "/api/{resource}",
            "confidence": 0.55,
        },
    ]
    hypotheses = gen.generate_from_waf_bypass(entries)
    assert len(hypotheses) == 1
    h = hypotheses[0]
    assert "PatternDB" in h.summary
    assert h.suggested_payloads == ["/*!50000UNION*/+SELECT+NULL--"]
    assert h.endpoint == "/api/{resource}"


def test_generate_all_routes_waf_bypass_source():
    gen = _make_generator()
    inputs = [
        {
            "type": "waf_bypass",
            "source": "waf_bypass",
            "waf": "cloudflare",
            "bypass_insights": ["chunked encoding bypass"],
            "confidence": 0.5,
        },
        {
            "type": "waf_bypass_strategy",
            "source": "waf_bypass",
            "waf": "cloudflare",
            "vuln_type": "xss",
            "endpoint": "/search",
            "successful_payloads": ["<svg onload=alert(1)>"],
            "bypass_insights": [],
            "confidence": 0.6,
        },
    ]
    hypotheses = gen.generate_all(inputs)
    assert len(hypotheses) >= 2
    sources = {h.evidence_source for h in hypotheses}
    assert "waf_bypass" in sources
