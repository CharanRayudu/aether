"""AEGIS shell package.

Role: Shell.
Operational wrappers around the core engine: CLI, orchestrator, phases, workflows.
"""

from aegis.shell.orchestrator import Orchestrator, PipelineState

__all__ = ["Orchestrator", "PipelineState"]
