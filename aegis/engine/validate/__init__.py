"""Validation Sandbox — Prove findings through controlled experiments.

Components:
    ReplayHarness        — Deterministic exploit replay for validation
    DifferentialOracle   — Baseline vs exploit comparison (eliminates FPs)
    ExperimentRunner     — Controlled A/B experiment framework
"""

from aegis.core.validation.replay_harness import ReplayHarness, ReplayResult
from aegis.core.validation.differential_oracle import DifferentialOracle, OracleVerdict
from aegis.core.validation.experiment_runner import ExperimentRunner, ExperimentResult

__all__ = [
    "ReplayHarness",
    "ReplayResult",
    "DifferentialOracle",
    "OracleVerdict",
    "ExperimentRunner",
    "ExperimentResult",
]
