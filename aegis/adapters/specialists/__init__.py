"""14 Specialist Exploit Subagents.

Role: Adapter.

Each specialist focuses on a single vulnerability class with
deep domain expertise and targeted tooling.
"""

from __future__ import annotations

from typing import Optional

from aegis.agents import BaseAgent


def get_specialist_agent(name: str, llm_router, tool_runner, config,
                          audit_log=None) -> Optional[BaseAgent]:
    """Factory: get a specialist agent by name."""
    registry = {
        "xss": "aegis.adapters.specialists.xss_agent:XSSAgent",
        "sqli": "aegis.adapters.specialists.sqli_agent:SQLiAgent",
        "ssrf": "aegis.adapters.specialists.ssrf_agent:SSRFAgent",
        "idor": "aegis.adapters.specialists.idor_agent:IDORAgent",
        "rce": "aegis.adapters.specialists.rce_agent:RCEAgent",
        "lfi": "aegis.adapters.specialists.lfi_agent:LFIAgent",
        "xxe": "aegis.adapters.specialists.xxe_agent:XXEAgent",
        "auth_bypass": "aegis.adapters.specialists.auth_bypass_agent:AuthBypassAgent",
        "csrf": "aegis.adapters.specialists.csrf_agent:CSRFAgent",
        "open_redirect": "aegis.adapters.specialists.open_redirect_agent:OpenRedirectAgent",
        "jwt_session": "aegis.adapters.specialists.jwt_session_agent:JWTSessionAgent",
        "race_condition": "aegis.adapters.specialists.race_condition_agent:RaceConditionAgent",
        "business_logic": "aegis.adapters.specialists.business_logic_agent:BusinessLogicAgent",
        "api": "aegis.adapters.specialists.api_agent:APIAgent",
    }

    path = registry.get(name)
    if not path:
        return None

    module_path, class_name = path.rsplit(":", 1)
    import importlib
    module = importlib.import_module(module_path)
    cls = getattr(module, class_name)
    return cls(llm_router, tool_runner, config, audit_log)
