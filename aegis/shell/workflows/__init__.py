"""AEGIS Temporal Workflows — durable pipeline orchestration.

Role: Shell.

Workflows:
- ScanWorkflow: Full 7-phase pipeline for a single target
- HuntWorkflow: Continuous autonomous hunting (24/7)
- DaemonWorkflow: Cron-scheduled target rotation
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import timedelta
from typing import Optional

from temporalio import activity, workflow

logger = logging.getLogger("aegis.workflows")


# ============================================
# ACTIVITIES (durable Temporal tasks)
# ============================================

def _setup():
    """Create config, router, runner for activity execution."""
    from aegis.foundation.config import AegisConfig
    from aegis.foundation.llm_router import LLMRouter
    from aegis.foundation.scope import ScopeEnforcer
    from aegis.core.tool_runner import ToolRunner

    config = AegisConfig.load()
    router = LLMRouter(config)

    all_domains = []
    all_excluded = []
    all_wildcards = []
    for t in config.targets:
        all_domains.extend(t.domains)
        all_excluded.extend(t.excluded_paths)
        all_wildcards.extend(t.wildcard_scopes)

    scope = ScopeEnforcer(all_domains, all_excluded, all_wildcards)
    runner = ToolRunner(scope, rate_limit=config.rate_limit_per_second)

    return config, router, runner


@activity.defn
async def full_scan_activity(target: str) -> dict:
    """Run the full 7-phase pipeline on a target."""
    config, router, runner = _setup()

    from aegis.shell.orchestrator import Orchestrator
    orchestrator = Orchestrator(config, router, runner)
    state = await orchestrator.run_full_scan(target, notify=False)

    return {
        "target": target,
        "completed": state.completed,
        "findings": len(state.validated_findings),
        "phases": list(state.phase_results.keys()),
        "duration": time.time() - state.start_time,
        "error": state.error,
        "validated_findings": state.validated_findings[:50],
    }


@activity.defn
async def hunt_cycle_activity(targets: list[str], max_cycles: int) -> dict:
    """Run continuous hunting across targets."""
    config, router, runner = _setup()

    from aegis.shell.orchestrator import Orchestrator
    orchestrator = Orchestrator(config, router, runner)
    results = await orchestrator.run_continuous_hunt(targets, max_cycles)

    total_findings = sum(len(r.validated_findings) for r in results)
    return {
        "targets": targets,
        "cycles": len(results),
        "total_findings": total_findings,
        "completed": all(r.completed for r in results),
    }


@activity.defn
async def notify_activity(scan_result: dict) -> dict:
    """Send notifications for a completed scan result."""
    config, _, _ = _setup()
    from aegis.adapters.notifications.notifier import Notifier
    notifier = Notifier(config)

    findings = scan_result.get("validated_findings", [])
    target = scan_result.get("target", "")

    for finding in findings:
        await notifier.notify_vulnerability(finding, target)

    if target:
        await notifier.notify_scan_complete(
            target,
            scan_result.get("findings", len(findings)),
            float(scan_result.get("duration", 0.0)),
        )

    return {"notified": len(findings)}


# ============================================
# WORKFLOWS
# ============================================

@workflow.defn
class ScanWorkflow:
    """Full 7-phase pipeline for a single target."""

    @workflow.run
    async def run(self, target: str) -> dict:
        result = await workflow.execute_activity(
            full_scan_activity,
            target,
            start_to_close_timeout=timedelta(hours=3),
            heartbeat_timeout=timedelta(minutes=10),
        )

        if result.get("completed"):
            await workflow.execute_activity(
                notify_activity,
                result,
                start_to_close_timeout=timedelta(minutes=5),
            )

        return result


@workflow.defn
class HuntWorkflow:
    """Continuous autonomous hunting mode."""

    @workflow.run
    async def run(self, targets: list[str], max_cycles: int = 25) -> dict:
        return await workflow.execute_activity(
            hunt_cycle_activity,
            args=[targets, max_cycles],
            start_to_close_timeout=timedelta(hours=24),
            heartbeat_timeout=timedelta(minutes=30),
        )


@workflow.defn
class DaemonWorkflow:
    """24/7 cron-scheduled scanning."""

    @workflow.run
    async def run(self, targets: list[str], interval_hours: int = 6) -> dict:
        cycle = 0
        total_findings = 0

        while True:
            cycle += 1
            logger.info(f"Daemon cycle {cycle}")

            for target in targets:
                result = await workflow.execute_activity(
                    full_scan_activity,
                    target,
                    start_to_close_timeout=timedelta(hours=3),
                    heartbeat_timeout=timedelta(minutes=10),
                )
                total_findings += result.get("findings", 0)

                if result.get("completed"):
                    await workflow.execute_activity(
                        notify_activity,
                        result,
                        start_to_close_timeout=timedelta(minutes=5),
                    )

            # Sleep until next cycle
            await asyncio.sleep(interval_hours * 3600)
