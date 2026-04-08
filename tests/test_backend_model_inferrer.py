from types import SimpleNamespace

from aegis.observe.backend_model_inferrer import BackendModelInferrer


class _WM:
    class data_flows:
        _flows = []


def test_backend_model_relationship_and_missing_ops():
    inferrer = BackendModelInferrer()
    endpoints = [
        {"url": "https://example.com/api/users/1", "method": "GET", "parameters": ["id"], "has_id_pattern": True, "resource_type": "user"},
        {"url": "https://example.com/api/orders", "method": "GET", "parameters": ["id", "user_id"], "has_id_pattern": False, "resource_type": "order"},
        {"url": "https://example.com/api/orders", "method": "POST", "parameters": ["user_id"], "has_id_pattern": False, "resource_type": "order"},
    ]
    model = inferrer.infer(SimpleNamespace(endpoints=endpoints), _WM(), source_inference=None)
    assert "order" in model.entities
    assert any(r.field == "user_id" for r in model.relationships)
    assert any(m.operation == "delete" for m in model.missing_operations)
