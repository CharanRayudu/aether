"""Notifier - multi-channel alerts for confirmed findings.

Role: Adapter.

Supports Discord, Telegram, and Slack webhooks.
Sends real-time alerts when vulnerabilities are confirmed.
"""

from __future__ import annotations

import json
import logging
from typing import Optional

import httpx

logger = logging.getLogger("aegis.notifier")

SEVERITY_EMOJI = {
    "critical": "\U0001f534",  # red circle
    "high": "\U0001f7e0",      # orange circle
    "medium": "\U0001f7e1",    # yellow circle
    "low": "\U0001f7e2",       # green circle
    "info": "\U0001f535",      # blue circle
}


class Notifier:
    """Send vulnerability alerts to Discord, Telegram, and Slack."""

    def __init__(self, config):
        self.discord_webhook = config.discord_webhook
        self.telegram_token = config.telegram_bot_token
        self.telegram_chat = config.telegram_chat_id
        self.slack_webhook = config.slack_webhook

    async def notify_vulnerability(self, finding: dict, target: str) -> None:
        """Send vulnerability notification to all configured channels."""
        severity = finding.get("severity", "medium").lower()
        emoji = SEVERITY_EMOJI.get(severity, "\u2753")
        vuln_type = finding.get("vuln_type", "Unknown")
        endpoint = finding.get("endpoint", "")
        confidence = finding.get("confidence", 0)

        title = f"{emoji} {severity.upper()}: {vuln_type}"
        body = (
            f"**Target:** {target}\n"
            f"**Endpoint:** {endpoint}\n"
            f"**Confidence:** {confidence}/100\n"
            f"**Impact:** {finding.get('impact', 'N/A')}\n"
            f"**Gate:** {finding.get('gate', 'N/A')}"
        )

        if self.discord_webhook:
            await self._send_discord(title, body)
        if self.telegram_token and self.telegram_chat:
            await self._send_telegram(title, body)
        if self.slack_webhook:
            await self._send_slack(title, body)

    async def notify_scan_complete(self, target: str, findings_count: int,
                                    duration: float) -> None:
        title = f"\u2705 Scan Complete: {target}"
        body = (
            f"**Findings:** {findings_count}\n"
            f"**Duration:** {duration:.0f}s\n"
        )
        if self.discord_webhook:
            await self._send_discord(title, body)
        if self.telegram_token and self.telegram_chat:
            await self._send_telegram(title, body)
        if self.slack_webhook:
            await self._send_slack(title, body)

    async def notify_error(self, message: str) -> None:
        title = "\u26a0\ufe0f AEGIS Error"
        if self.discord_webhook:
            await self._send_discord(title, message)
        if self.telegram_token and self.telegram_chat:
            await self._send_telegram(title, message)

    async def _send_discord(self, title: str, body: str) -> None:
        try:
            async with httpx.AsyncClient() as client:
                await client.post(self.discord_webhook, json={
                    "embeds": [{
                        "title": title,
                        "description": body,
                        "color": 0x00ff88,
                    }],
                })
        except Exception as e:
            logger.warning(f"Discord notification failed: {e}")

    async def _send_telegram(self, title: str, body: str) -> None:
        try:
            text = f"*{title}*\n\n{body}".replace("**", "*")
            async with httpx.AsyncClient() as client:
                await client.post(
                    f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                    json={
                        "chat_id": self.telegram_chat,
                        "text": text,
                        "parse_mode": "Markdown",
                    },
                )
        except Exception as e:
            logger.warning(f"Telegram notification failed: {e}")

    async def _send_slack(self, title: str, body: str) -> None:
        try:
            text = f"*{title}*\n{body}".replace("**", "*")
            async with httpx.AsyncClient() as client:
                await client.post(self.slack_webhook, json={"text": text})
        except Exception as e:
            logger.warning(f"Slack notification failed: {e}")
