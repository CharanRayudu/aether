"""Compatibility tests for the staged namespace restructure."""

from pathlib import Path
import shutil


def test_old_and_new_namespaces_resolve_same_symbols():
    from aegis.core import AegisConfig as LegacyConfig
    from aegis.foundation.config import AegisConfig as NewConfig
    from aegis.core.scope import ScopeEnforcer as LegacyScopeEnforcer
    from aegis.foundation.scope import ScopeEnforcer as NewScopeEnforcer
    from aegis.core.llm_router import LLMRouter as LegacyLLMRouter
    from aegis.foundation.llm_router import LLMRouter as NewLLMRouter
    from aegis.core.http_engine import HTTPEngine as LegacyHTTPEngine
    from aegis.engine.runtime.http_engine import HTTPEngine as NewHTTPEngine
    from aegis.observe.source_inferrer import SourceInferrer as LegacySourceInferrer
    from aegis.engine.observe.source_inferrer import SourceInferrer as NewSourceInferrer
    from aegis.observe.backend_model_inferrer import BackendModelInferrer as LegacyBackendModelInferrer
    from aegis.engine.observe.backend_model_inferrer import BackendModelInferrer as NewBackendModelInferrer
    from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator as LegacyHypothesisGenerator
    from aegis.engine.reason.hypothesis_generator import HypothesisGenerator as NewHypothesisGenerator
    from aegis.core.validation.pipeline import ValidationPipeline as LegacyValidationPipeline
    from aegis.engine.validate.pipeline import ValidationPipeline as NewValidationPipeline
    from aegis.memory.semantic_learner import SemanticLearner as LegacySemanticLearner
    from aegis.engine.learn.semantic_learner import SemanticLearner as NewSemanticLearner
    from aegis.agents.orchestrator import Orchestrator as LegacyOrchestrator
    from aegis.shell.orchestrator import Orchestrator as NewOrchestrator
    from aegis.notifications.notifier import Notifier as LegacyNotifier
    from aegis.adapters.notifications.notifier import Notifier as NewNotifier

    assert LegacyConfig is NewConfig
    assert LegacyScopeEnforcer is NewScopeEnforcer
    assert LegacyLLMRouter is NewLLMRouter
    assert LegacyHTTPEngine is NewHTTPEngine
    assert LegacySourceInferrer is NewSourceInferrer
    assert LegacyBackendModelInferrer is NewBackendModelInferrer
    assert LegacyHypothesisGenerator is NewHypothesisGenerator
    assert LegacyValidationPipeline is NewValidationPipeline
    assert LegacySemanticLearner is NewSemanticLearner
    assert LegacyOrchestrator is NewOrchestrator
    assert LegacyNotifier is NewNotifier


def test_cli_surface_is_preserved():
    from aegis.cli import cli as legacy_cli, main as legacy_main
    from aegis.shell.cli import cli as new_cli, main as new_main

    expected = {"scan", "hunt", "daemon", "worker", "findings", "graph", "skills", "journal", "status"}

    assert legacy_cli is new_cli
    assert legacy_main is new_main
    assert expected.issubset(set(new_cli.commands))


def test_workflow_aliases_match():
    from aegis.workflows import ScanWorkflow as LegacyScanWorkflow
    from aegis.workflows import HuntWorkflow as LegacyHuntWorkflow
    from aegis.workflows import DaemonWorkflow as LegacyDaemonWorkflow
    from aegis.shell.workflows import ScanWorkflow as NewScanWorkflow
    from aegis.shell.workflows import HuntWorkflow as NewHuntWorkflow
    from aegis.shell.workflows import DaemonWorkflow as NewDaemonWorkflow
    from aegis.workflows.worker import run_worker as legacy_run_worker
    from aegis.shell.workflows.worker import run_worker as new_run_worker

    assert LegacyScanWorkflow.__name__ == NewScanWorkflow.__name__
    assert LegacyHuntWorkflow.__name__ == NewHuntWorkflow.__name__
    assert LegacyDaemonWorkflow.__name__ == NewDaemonWorkflow.__name__
    assert legacy_run_worker is new_run_worker


def test_specialist_factory_alias_matches():
    from aegis.agents.specialists import get_specialist_agent as legacy_factory
    from aegis.adapters.specialists import get_specialist_agent as new_factory

    assert legacy_factory is new_factory
    assert new_factory("nonexistent", None, None, None) is None


def test_orchestrator_smoke_construction():
    from aegis.foundation.config import AegisConfig, TargetScope
    from aegis.foundation.llm_router import LLMRouter
    from aegis.foundation.scope import ScopeEnforcer
    from aegis.core.tool_runner import ToolRunner
    from aegis.shell.orchestrator import Orchestrator

    run_root = Path(__file__).resolve().parents[1] / ".tmp_test_runs" / "namespace-compat"
    if run_root.exists():
        shutil.rmtree(run_root, ignore_errors=True)
    run_root.mkdir(parents=True, exist_ok=True)

    try:
        config = AegisConfig.load()
        config.targets = [TargetScope(domains=["example.com"], excluded_paths=[], wildcard_scopes=[])]
        config.data_dir = str(run_root / "data")
        config.output_dir = str(run_root / "output")

        router = LLMRouter(config)
        scope = ScopeEnforcer(["example.com"])
        runner = ToolRunner(scope, rate_limit=config.rate_limit_per_second)
        orchestrator = Orchestrator(config, router, runner)

        assert orchestrator.scope.is_domain_allowed("example.com")
        assert orchestrator.findings_db is not None
        assert orchestrator.validation_pipeline is not None

        orchestrator.cleanup()
    finally:
        shutil.rmtree(run_root, ignore_errors=True)
