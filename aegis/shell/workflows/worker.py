"""Temporal Worker - registers AEGIS workflows and activities.

Role: Shell.
"""

from __future__ import annotations

import asyncio
import logging

from temporalio.client import Client
from temporalio.worker import Worker

logger = logging.getLogger("aegis.worker")


async def run_worker():
    """Start the Temporal worker process."""
    from aegis.foundation.config import AegisConfig
    from aegis.shell.workflows import (
        ScanWorkflow,
        HuntWorkflow,
        DaemonWorkflow,
        full_scan_activity,
        hunt_cycle_activity,
        notify_activity,
    )

    config = AegisConfig.load()

    client = await Client.connect(config.temporal_host, namespace=config.temporal_namespace)
    logger.info(f"Connected to Temporal at {config.temporal_host}")

    worker = Worker(
        client,
        task_queue=config.task_queue,
        workflows=[ScanWorkflow, HuntWorkflow, DaemonWorkflow],
        activities=[full_scan_activity, hunt_cycle_activity, notify_activity],
    )

    logger.info(f"AEGIS Worker started on queue: {config.task_queue}")
    await worker.run()


def main():
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
