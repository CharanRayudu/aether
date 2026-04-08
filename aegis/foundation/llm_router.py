"""LLM Router - multi-provider, multi-model routing for all agents and personas.

Role: Foundation.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

from aegis.foundation.providers import LLMProvider, LLMResponse

logger = logging.getLogger("aegis.llm_router")


class LLMRouter:
    """Routes LLM calls to the right provider and model per agent/persona."""

    def __init__(self, config):
        from aegis.foundation.providers.openrouter_provider import OpenRouterProvider
        from aegis.foundation.providers.openai_provider import OpenAIProvider
        from aegis.foundation.providers.codex_provider import CodexProvider

        self.config = config
        self.providers: dict[str, LLMProvider] = {}
        self.token_usage: dict[str, dict[str, int]] = {}

        if config.openrouter_api_key:
            self.providers["openrouter"] = OpenRouterProvider(config.openrouter_api_key)
        if config.openai_api_key:
            self.providers["openai"] = OpenAIProvider(config.openai_api_key)
        if config.codex_enabled:
            self.providers["codex"] = CodexProvider()

    def _get_model_for(self, agent_name: str) -> str:
        """Resolve model name for an agent or persona."""
        models = self.config.models
        # Direct attribute lookup
        clean = agent_name.replace("-", "_").replace(" ", "_").lower()
        if hasattr(models, clean):
            return getattr(models, clean)
        # Persona lookup
        if clean.startswith("persona_"):
            return getattr(models, clean, models.specialist_default)
        # Specialist agents use default
        return models.specialist_default

    def _get_provider_for(self, agent_name: str) -> LLMProvider:
        """Resolve provider for an agent."""
        override = self.config.provider_overrides.get(agent_name)
        provider_name = override or self.config.llm_provider

        if provider_name in self.providers:
            return self.providers[provider_name]
        # Fallback to first available
        if self.providers:
            return next(iter(self.providers.values()))
        raise RuntimeError("No LLM providers configured. Set OPENROUTER_API_KEY or OPENAI_API_KEY.")

    async def complete(self, agent_name: str, messages: list[dict],
                       tools: list[dict] | None = None,
                       temperature: float = 0.7,
                       max_tokens: int = 4096) -> LLMResponse:
        """Route a completion request to the appropriate provider and model."""
        model = self._get_model_for(agent_name)
        provider = self._get_provider_for(agent_name)

        logger.debug(f"[{agent_name}] → {provider.__class__.__name__} / {model}")

        response = await provider.complete(
            model=model,
            messages=messages,
            tools=tools,
            temperature=temperature,
            max_tokens=max_tokens,
        )

        # Track usage
        if agent_name not in self.token_usage:
            self.token_usage[agent_name] = {"input": 0, "output": 0}
        self.token_usage[agent_name]["input"] += response.input_tokens
        self.token_usage[agent_name]["output"] += response.output_tokens

        return response

    async def race(self, agent_names: list[str], messages: list[dict],
                   temperature: float = 0.3,
                   max_tokens: int = 2048) -> LLMResponse:
        """Multi-model racing — dispatch to multiple models, return fastest.

        Inspired by shuvonsec/claude-bug-bounty brain.py multi-model racing.
        Used for time-sensitive analysis where model availability varies.
        """
        import asyncio

        tasks = {
            name: asyncio.create_task(
                self.complete(name, messages, temperature=temperature,
                              max_tokens=max_tokens)
            )
            for name in agent_names
            if self._get_provider_for(name) is not None
        }

        if not tasks:
            raise RuntimeError("No providers available for racing")

        done, pending = await asyncio.wait(
            tasks.values(),
            return_when=asyncio.FIRST_COMPLETED,
        )
        # Cancel remaining
        for task in pending:
            task.cancel()

        # Return first successful result
        for task in done:
            try:
                result = task.result()
                winner = next(k for k, v in tasks.items() if v is task)
                logger.info(f"Model race won by: {winner}")
                return result
            except Exception:
                continue

        raise RuntimeError("All models failed in race")

    def get_usage_summary(self) -> dict[str, dict[str, int]]:
        return dict(self.token_usage)
