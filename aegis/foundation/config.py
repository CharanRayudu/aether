"""AEGIS Core - configuration, scope enforcement, and infrastructure.

Role: Foundation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

load_dotenv()


@dataclass
class ModelConfig:
    """Per-agent model assignments."""
    orchestrator: str = "anthropic/claude-sonnet-4-6"
    scope: str = "google/gemini-3-flash-preview"
    recon: str = "x-ai/grok-4.1-fast"
    analysis: str = "anthropic/claude-sonnet-4-6"
    exploit: str = "anthropic/claude-sonnet-4-6"
    validate: str = "anthropic/claude-sonnet-4-6"
    report: str = "deepseek/deepseek-v3.2"
    learn: str = "google/gemini-3-flash-preview"
    # Persona models
    persona_hunter: str = "anthropic/claude-sonnet-4-6"
    persona_auditor: str = "deepseek/deepseek-v3.2"
    persona_pentester: str = "anthropic/claude-sonnet-4-6"
    persona_researcher: str = "anthropic/claude-sonnet-4-6"
    persona_redteam: str = "anthropic/claude-sonnet-4-6"
    persona_skeptic: str = "anthropic/claude-haiku-4-5-20251001"
    # Specialist models
    specialist_default: str = "anthropic/claude-sonnet-4-6"

    @classmethod
    def from_env(cls) -> "ModelConfig":
        cfg = cls()
        env_map = {
            "AEGIS_MODEL_ORCHESTRATOR": "orchestrator",
            "AEGIS_MODEL_SCOPE": "scope",
            "AEGIS_MODEL_RECON": "recon",
            "AEGIS_MODEL_ANALYSIS": "analysis",
            "AEGIS_MODEL_EXPLOIT": "exploit",
            "AEGIS_MODEL_VALIDATE": "validate",
            "AEGIS_MODEL_REPORT": "report",
            "AEGIS_MODEL_LEARN": "learn",
            "AEGIS_MODEL_PERSONA_HUNTER": "persona_hunter",
            "AEGIS_MODEL_PERSONA_AUDITOR": "persona_auditor",
            "AEGIS_MODEL_PERSONA_PENTESTER": "persona_pentester",
            "AEGIS_MODEL_PERSONA_RESEARCHER": "persona_researcher",
            "AEGIS_MODEL_PERSONA_REDTEAM": "persona_redteam",
            "AEGIS_MODEL_PERSONA_SKEPTIC": "persona_skeptic",
            "AEGIS_MODEL_SPECIALIST_DEFAULT": "specialist_default",
        }
        for env_key, attr in env_map.items():
            val = os.getenv(env_key)
            if val:
                setattr(cfg, attr, val)
        return cfg


@dataclass
class TargetScope:
    """Authorized testing scope definition."""
    domains: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    excluded_vuln_types: list[str] = field(default_factory=list)
    platform: str = "hackerone"  # hackerone, bugcrowd, intigriti
    program_handle: str = ""
    max_rps: float = 1.0
    wildcard_scopes: list[str] = field(default_factory=list)


@dataclass
class AegisConfig:
    """Master configuration for the AEGIS system."""
    # LLM
    llm_provider: str = "openrouter"
    openrouter_api_key: str = ""
    openai_api_key: str = ""
    codex_enabled: bool = False
    models: ModelConfig = field(default_factory=ModelConfig)
    provider_overrides: dict[str, str] = field(default_factory=dict)

    # Temporal
    temporal_host: str = "localhost:7233"
    temporal_namespace: str = "aegis"
    task_queue: str = "aegis-queue"

    # Scan limits
    max_concurrent_scans: int = 3
    scan_timeout_minutes: int = 120
    rate_limit_per_second: float = 1.0
    max_agent_iterations: int = 15

    # Consensus
    consensus_threshold: int = 4  # out of 6 personas
    confidence_promotion: int = 80  # min confidence for auto-report
    confidence_review: int = 50  # min confidence for human review

    # Notifications
    discord_webhook: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    slack_webhook: str = ""

    # Paths
    data_dir: str = ""
    output_dir: str = ""

    # Scope
    targets: list[TargetScope] = field(default_factory=list)

    @classmethod
    def load(cls) -> "AegisConfig":
        import yaml

        cfg = cls(
            llm_provider=os.getenv("AEGIS_LLM_PROVIDER", "openrouter"),
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
            openai_api_key=os.getenv("OPENAI_API_KEY", ""),
            codex_enabled=os.getenv("CODEX_ENABLED", "false").lower() == "true",
            models=ModelConfig.from_env(),
            temporal_host=os.getenv("TEMPORAL_HOST", "localhost:7233"),
            temporal_namespace=os.getenv("TEMPORAL_NAMESPACE", "aegis"),
            task_queue=os.getenv("AEGIS_TASK_QUEUE", "aegis-queue"),
            max_concurrent_scans=int(os.getenv("AEGIS_MAX_CONCURRENT_SCANS", "3")),
            scan_timeout_minutes=int(os.getenv("AEGIS_SCAN_TIMEOUT_MINUTES", "120")),
            rate_limit_per_second=float(os.getenv("AEGIS_RATE_LIMIT_PER_SECOND", "1")),
            max_agent_iterations=int(os.getenv("AEGIS_MAX_AGENT_ITERATIONS", "15")),
            consensus_threshold=int(os.getenv("AEGIS_CONSENSUS_THRESHOLD", "4")),
            confidence_promotion=int(os.getenv("AEGIS_CONFIDENCE_PROMOTION", "80")),
            confidence_review=int(os.getenv("AEGIS_CONFIDENCE_REVIEW", "50")),
            discord_webhook=os.getenv("DISCORD_WEBHOOK_URL", ""),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
            slack_webhook=os.getenv("SLACK_WEBHOOK_URL", ""),
        )

        base = Path(__file__).parent.parent
        cfg.data_dir = str(base / "data")
        cfg.output_dir = str(base / "output")
        Path(cfg.data_dir).mkdir(exist_ok=True)
        Path(cfg.output_dir).mkdir(exist_ok=True)

        config_path = base.parent / "config.yaml"
        if config_path.exists():
            with open(config_path) as f:
                raw = yaml.safe_load(f) or {}
            for t in raw.get("targets", []):
                cfg.targets.append(TargetScope(
                    domains=t.get("domains", []),
                    excluded_paths=t.get("excluded_paths", []),
                    excluded_vuln_types=t.get("excluded_vuln_types", []),
                    platform=t.get("platform", "hackerone"),
                    program_handle=t.get("program_handle", ""),
                    max_rps=t.get("max_rps", 1.0),
                    wildcard_scopes=t.get("wildcard_scopes", []),
                ))

        for key, val in os.environ.items():
            if key.startswith("AEGIS_PROVIDER_"):
                agent = key.replace("AEGIS_PROVIDER_", "").lower()
                cfg.provider_overrides[agent] = val

        return cfg
