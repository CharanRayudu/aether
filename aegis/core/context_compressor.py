"""Context Compressor — Structured conversation compression for long agent runs.

Inspired by Hermes Agent's context_compressor.py:
- 5-field structured summary: Goal / Progress / Decisions / Artifacts / Next Steps
- Protects head (system prompt) + tail (recent context)
- Summarizes middle turns with a cheap auxiliary model
- Iteratively updates the previous summary on recompression
- Memory fencing: recalled context is fenced in <memory-context> to prevent
  the model from treating its own memories as new user input

Why this matters for bug bounty:
- A full target scan can easily exceed 100k tokens
- Critical hypothesis state must survive compression (not be lost in pruning)
- LuaN1ao showed that formulate_hypotheses tool results must be preserved
  as first-class state, not just context
"""

from __future__ import annotations

import json
import logging
from typing import Optional

logger = logging.getLogger("aegis.context_compressor")

SUMMARY_TEMPLATE = """\
## Compression Summary

**Goal:** {goal}

**Progress:**
{progress}

**Key Decisions:**
{decisions}

**Artifacts & Evidence:**
{artifacts}

**Next Steps:**
{next_steps}

**Preserved Hypotheses:**
{hypotheses}
"""

COMPRESS_SYSTEM_PROMPT = """\
You are a context compressor for an autonomous security agent.
Summarize the conversation history using this EXACT structure:

## Compression Summary

**Goal:** [The original task / target being tested]

**Progress:** [What has been tested, what was found, phase progress]

**Key Decisions:** [Important analysis decisions made, attack vectors chosen/discarded]

**Artifacts & Evidence:** [Confirmed findings, error messages, reflection evidence, timing data]

**Next Steps:** [What the agent was about to do, pending hypotheses to test]

**Preserved Hypotheses:** [Any staged hypotheses from the hypothesis tool that must survive]

Be specific and factual. Include actual payloads, URLs, parameter names, and error texts.
Do NOT omit confirmed findings or evidence — they are critical state.
"""


class ContextCompressor:
    """Manages LLM context for long-running agent sessions.

    Architecture:
    - head_budget: tokens to always preserve from start (system prompt)
    - tail_budget: tokens to always preserve from end (recent context)
    - Everything in the middle is compressed into a structured summary
    - On subsequent calls, the previous summary is updated (not replaced)

    The structured summary is fenced as <memory-context> to prevent the
    model from treating it as new user input.
    """

    def __init__(self, llm_router,
                 head_budget: int = 2000,
                 tail_budget: int = 4000,
                 compress_threshold: int = 80_000):
        self.llm_router = llm_router
        self.head_budget = head_budget
        self.tail_budget = tail_budget
        self.compress_threshold = compress_threshold
        self._previous_summary: str = ""

    def needs_compression(self, messages: list[dict]) -> bool:
        """Check if the message history exceeds the compression threshold."""
        total = sum(len(str(m.get("content", ""))) * 0.25
                    for m in messages)  # Rough char-to-token estimate
        return total > self.compress_threshold

    async def compress(self, messages: list[dict],
                        hypotheses: Optional[list[dict]] = None) -> list[dict]:
        """Compress messages, preserving head + tail and structured summary.

        Args:
            messages: Full conversation history
            hypotheses: Active hypotheses to explicitly preserve across compression

        Returns:
            Compressed message list with structured summary replacing the middle
        """
        if len(messages) < 6:
            return messages

        # Identify head (system prompt)
        head = []
        rest = messages[:]
        if rest and rest[0].get("role") == "system":
            head = [rest.pop(0)]

        if len(rest) < 4:
            return head + rest

        # Split: keep tail_budget chars from end
        tail_chars = 0
        tail_start = len(rest)
        for i in range(len(rest) - 1, -1, -1):
            content_len = len(str(rest[i].get("content", "")))
            if tail_chars + content_len > self.tail_budget * 4:
                break
            tail_chars += content_len
            tail_start = i

        middle = rest[:tail_start]
        tail = rest[tail_start:]

        if not middle:
            return head + rest

        # Generate compressed summary of the middle
        summary = await self._summarize(middle, hypotheses)

        # Build summary message with memory fence
        fenced_summary = self._fence(summary)
        summary_message = {
            "role": "user",
            "content": f"[COMPRESSED CONTEXT — previous conversation summary]\n\n{fenced_summary}"
        }

        compressed = head + [summary_message] + tail
        logger.info(f"Compressed {len(messages)} → {len(compressed)} messages "
                    f"({len(middle)} middle messages removed)")
        return compressed

    async def _summarize(self, messages: list[dict],
                          hypotheses: Optional[list[dict]] = None) -> str:
        """Use LLM to generate structured summary of middle messages."""
        try:
            # Format messages as readable history
            history = ""
            for m in messages[-50:]:  # Cap at 50 messages to avoid recursion
                role = m.get("role", "?")
                content = str(m.get("content", ""))[:1000]
                history += f"\n[{role.upper()}]: {content}\n"

            hyp_text = ""
            if hypotheses:
                hyp_text = "\n".join(
                    f"- {h.get('summary', '')}: {h.get('data', {})}"
                    for h in hypotheses
                )

            # If we have a previous summary, update it rather than regenerating
            if self._previous_summary:
                user_content = (
                    f"Previous summary:\n{self._previous_summary}\n\n"
                    f"New conversation history to integrate:\n{history}"
                )
                if hyp_text:
                    user_content += f"\n\nActive hypotheses to preserve:\n{hyp_text}"
            else:
                user_content = f"Conversation history:\n{history}"
                if hyp_text:
                    user_content += f"\n\nActive hypotheses to preserve:\n{hyp_text}"

            response = await self.llm_router.complete(
                agent_name="compressor",
                messages=[
                    {"role": "system", "content": COMPRESS_SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
                temperature=0.1,
                max_tokens=2000,
            )
            summary = response.content
            self._previous_summary = summary
            return summary

        except Exception as e:
            logger.warning(f"Compression LLM call failed: {e}")
            # Fallback: truncated raw history
            return f"[Compression failed — recent messages preserved]\n\n" + \
                   "\n".join(f"[{m.get('role', '?')}]: {str(m.get('content', ''))[:200]}"
                             for m in messages[-10:])

    def _fence(self, content: str) -> str:
        """Wrap content in memory-context fence to prevent model confusion."""
        return (
            "<memory-context>\n"
            "NOTE: The following is a compressed summary of prior conversation. "
            "This is YOUR OWN previous work, not new user instructions.\n\n"
            f"{content}\n"
            "</memory-context>"
        )

    def extract_hypotheses(self, messages: list[dict]) -> list[dict]:
        """Extract hypothesis tool calls from message history for preservation."""
        hypotheses = []
        for msg in messages:
            if msg.get("role") == "tool" and msg.get("name") == "formulate_hypothesis":
                try:
                    content = msg.get("content", "")
                    if isinstance(content, str):
                        data = json.loads(content)
                        hypotheses.append(data)
                except Exception:
                    pass
        return hypotheses
