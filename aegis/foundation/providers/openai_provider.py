"""OpenAI direct provider."""

from __future__ import annotations

from openai import AsyncOpenAI

from aegis.core.providers import LLMProvider, LLMResponse


class OpenAIProvider(LLMProvider):
    """Direct OpenAI API integration."""

    def __init__(self, api_key: str):
        self.client = AsyncOpenAI(api_key=api_key)

    async def complete(self, model: str, messages: list[dict],
                       tools: list[dict] | None = None,
                       temperature: float = 0.7,
                       max_tokens: int = 4096) -> LLMResponse:
        kwargs: dict = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        response = await self.client.chat.completions.create(**kwargs)
        choice = response.choices[0]

        tool_calls = []
        if choice.message.tool_calls:
            for tc in choice.message.tool_calls:
                tool_calls.append({
                    "id": tc.id,
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments,
                    },
                })

        return LLMResponse(
            content=choice.message.content or "",
            tool_calls=tool_calls,
            input_tokens=getattr(response.usage, "prompt_tokens", 0),
            output_tokens=getattr(response.usage, "completion_tokens", 0),
            model=model,
            finish_reason=choice.finish_reason or "",
        )
