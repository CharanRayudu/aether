"""Reasoning Engine — Hypothesis-driven security research.

This package replaces the shallow LLM-prompt-based planning with structured
algorithmic hypothesis generation, multi-signal ranking, systematic variant
discovery, and deep semantic response diffing.

Components:
    HypothesisGenerator  — Generates hypotheses FROM world model observations
    HypothesisRanker     — Ranks by expected value (probability × impact × novelty)
    VariantDiscoveryEngine — Discovers sibling, parameter, version, chain variants
    SemanticDiffer       — Deep semantic HTTP response comparison
"""

from aegis.core.reasoning.hypothesis_generator import (
    HypothesisGenerator,
    Hypothesis,
    HypothesisType,
)
from aegis.core.reasoning.hypothesis_ranker import HypothesisRanker
from aegis.core.reasoning.variant_discovery import VariantDiscoveryEngine
from aegis.core.reasoning.semantic_differ import SemanticDiffer

__all__ = [
    "HypothesisGenerator",
    "HypothesisRanker",
    "Hypothesis",
    "HypothesisType",
    "VariantDiscoveryEngine",
    "SemanticDiffer",
]
