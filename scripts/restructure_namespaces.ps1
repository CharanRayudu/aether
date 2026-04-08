param()

$ErrorActionPreference = "Stop"

function Ensure-Dir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
  }
}

function Write-CompatModule([string]$OldPath, [string]$NewImport) {
  $content = @"
"""Compatibility facade for ``$OldPath``.

Role: Compatibility Facade.
This module preserves the legacy import path while the runtime moves to ``$NewImport``.
"""

from $NewImport import *  # noqa: F401,F403
"@
  Set-Content -LiteralPath $OldPath -Value $content -Encoding UTF8
}

$dirs = @(
  "aegis\foundation",
  "aegis\foundation\providers",
  "aegis\foundation\primitives",
  "aegis\engine",
  "aegis\engine\runtime",
  "aegis\engine\model",
  "aegis\engine\model\world_model",
  "aegis\engine\reason",
  "aegis\engine\validate",
  "aegis\engine\learn",
  "aegis\engine\observe",
  "aegis\shell",
  "aegis\shell\phases",
  "aegis\shell\workflows",
  "aegis\shell\personas",
  "aegis\adapters",
  "aegis\adapters\specialists",
  "aegis\adapters\notifications"
)
$dirs | ForEach-Object { Ensure-Dir $_ }

$moves = @(
  @{Old="aegis\core\__init__.py"; New="aegis\foundation\config.py"; Import="aegis.foundation.config"},
  @{Old="aegis\core\scope.py"; New="aegis\foundation\scope.py"; Import="aegis.foundation.scope"},
  @{Old="aegis\core\llm_router.py"; New="aegis\foundation\llm_router.py"; Import="aegis.foundation.llm_router"},
  @{Old="aegis\core\providers\__init__.py"; New="aegis\foundation\providers\__init__.py"; Import="aegis.foundation.providers"},
  @{Old="aegis\core\providers\codex_provider.py"; New="aegis\foundation\providers\codex_provider.py"; Import="aegis.foundation.providers.codex_provider"},
  @{Old="aegis\core\providers\openai_provider.py"; New="aegis\foundation\providers\openai_provider.py"; Import="aegis.foundation.providers.openai_provider"},
  @{Old="aegis\core\providers\openrouter_provider.py"; New="aegis\foundation\providers\openrouter_provider.py"; Import="aegis.foundation.providers.openrouter_provider"},
  @{Old="aegis\core\primitives\__init__.py"; New="aegis\foundation\primitives\__init__.py"; Import="aegis.foundation.primitives"},
  @{Old="aegis\core\http_engine.py"; New="aegis\engine\runtime\http_engine.py"; Import="aegis.engine.runtime.http_engine"},
  @{Old="aegis\core\session_manager.py"; New="aegis\engine\runtime\session_manager.py"; Import="aegis.engine.runtime.session_manager"},
  @{Old="aegis\core\partial_signal_tracker.py"; New="aegis\engine\validate\partial_signal_tracker.py"; Import="aegis.engine.validate.partial_signal_tracker"},
  @{Old="aegis\core\exploit_chain_planner.py"; New="aegis\engine\reason\exploit_chain_planner.py"; Import="aegis.engine.reason.exploit_chain_planner"},
  @{Old="aegis\observe\__init__.py"; New="aegis\engine\observe\__init__.py"; Import="aegis.engine.observe"},
  @{Old="aegis\observe\auth_matrix.py"; New="aegis\engine\observe\auth_matrix.py"; Import="aegis.engine.observe.auth_matrix"},
  @{Old="aegis\observe\backend_model_inferrer.py"; New="aegis\engine\observe\backend_model_inferrer.py"; Import="aegis.engine.observe.backend_model_inferrer"},
  @{Old="aegis\observe\native_crawler.py"; New="aegis\engine\observe\native_crawler.py"; Import="aegis.engine.observe.native_crawler"},
  @{Old="aegis\observe\source_inferrer.py"; New="aegis\engine\observe\source_inferrer.py"; Import="aegis.engine.observe.source_inferrer"},
  @{Old="aegis\observe\state_explorer.py"; New="aegis\engine\observe\state_explorer.py"; Import="aegis.engine.observe.state_explorer"},
  @{Old="aegis\core\world_model\__init__.py"; New="aegis\engine\model\world_model\__init__.py"; Import="aegis.engine.model.world_model"},
  @{Old="aegis\core\world_model\app_state_model.py"; New="aegis\engine\model\world_model\app_state_model.py"; Import="aegis.engine.model.world_model.app_state_model"},
  @{Old="aegis\core\world_model\auth_boundary_graph.py"; New="aegis\engine\model\world_model\auth_boundary_graph.py"; Import="aegis.engine.model.world_model.auth_boundary_graph"},
  @{Old="aegis\core\world_model\data_flow_tracker.py"; New="aegis\engine\model\world_model\data_flow_tracker.py"; Import="aegis.engine.model.world_model.data_flow_tracker"},
  @{Old="aegis\core\world_model\protocol_analyzer.py"; New="aegis\engine\model\world_model\protocol_analyzer.py"; Import="aegis.engine.model.world_model.protocol_analyzer"},
  @{Old="aegis\core\world_model\trust_boundary_mapper.py"; New="aegis\engine\model\world_model\trust_boundary_mapper.py"; Import="aegis.engine.model.world_model.trust_boundary_mapper"},
  @{Old="aegis\core\reasoning\__init__.py"; New="aegis\engine\reason\__init__.py"; Import="aegis.engine.reason"},
  @{Old="aegis\core\reasoning\hypothesis_executor.py"; New="aegis\engine\reason\hypothesis_executor.py"; Import="aegis.engine.reason.hypothesis_executor"},
  @{Old="aegis\core\reasoning\hypothesis_generator.py"; New="aegis\engine\reason\hypothesis_generator.py"; Import="aegis.engine.reason.hypothesis_generator"},
  @{Old="aegis\core\reasoning\hypothesis_ranker.py"; New="aegis\engine\reason\hypothesis_ranker.py"; Import="aegis.engine.reason.hypothesis_ranker"},
  @{Old="aegis\core\reasoning\semantic_differ.py"; New="aegis\engine\reason\semantic_differ.py"; Import="aegis.engine.reason.semantic_differ"},
  @{Old="aegis\core\reasoning\variant_discovery.py"; New="aegis\engine\reason\variant_discovery.py"; Import="aegis.engine.reason.variant_discovery"},
  @{Old="aegis\core\validation\__init__.py"; New="aegis\engine\validate\__init__.py"; Import="aegis.engine.validate"},
  @{Old="aegis\core\validation\differential_oracle.py"; New="aegis\engine\validate\differential_oracle.py"; Import="aegis.engine.validate.differential_oracle"},
  @{Old="aegis\core\validation\experiment_runner.py"; New="aegis\engine\validate\experiment_runner.py"; Import="aegis.engine.validate.experiment_runner"},
  @{Old="aegis\core\validation\pipeline.py"; New="aegis\engine\validate\pipeline.py"; Import="aegis.engine.validate.pipeline"},
  @{Old="aegis\core\validation\replay_harness.py"; New="aegis\engine\validate\replay_harness.py"; Import="aegis.engine.validate.replay_harness"},
  @{Old="aegis\memory\__init__.py"; New="aegis\engine\learn\__init__.py"; Import="aegis.engine.learn"},
  @{Old="aegis\memory\episodic_memory.py"; New="aegis\engine\learn\episodic_memory.py"; Import="aegis.engine.learn.episodic_memory"},
  @{Old="aegis\memory\failure_taxonomy.py"; New="aegis\engine\learn\failure_taxonomy.py"; Import="aegis.engine.learn.failure_taxonomy"},
  @{Old="aegis\memory\findings_db.py"; New="aegis\engine\learn\findings_db.py"; Import="aegis.engine.learn.findings_db"},
  @{Old="aegis\memory\hunt_journal.py"; New="aegis\engine\learn\hunt_journal.py"; Import="aegis.engine.learn.hunt_journal"},
  @{Old="aegis\memory\knowledge_graph.py"; New="aegis\engine\learn\knowledge_graph.py"; Import="aegis.engine.learn.knowledge_graph"},
  @{Old="aegis\memory\semantic_learner.py"; New="aegis\engine\learn\semantic_learner.py"; Import="aegis.engine.learn.semantic_learner"},
  @{Old="aegis\memory\skill_store.py"; New="aegis\engine\learn\skill_store.py"; Import="aegis.engine.learn.skill_store"},
  @{Old="aegis\memory\technique_genealogy.py"; New="aegis\engine\learn\technique_genealogy.py"; Import="aegis.engine.learn.technique_genealogy"},
  @{Old="aegis\memory\vector_store.py"; New="aegis\engine\learn\vector_store.py"; Import="aegis.engine.learn.vector_store"},
  @{Old="aegis\cli.py"; New="aegis\shell\cli.py"; Import="aegis.shell.cli"},
  @{Old="aegis\agents\orchestrator.py"; New="aegis\shell\orchestrator.py"; Import="aegis.shell.orchestrator"},
  @{Old="aegis\agents\phases\__init__.py"; New="aegis\shell\phases\__init__.py"; Import="aegis.shell.phases"},
  @{Old="aegis\agents\phases\analysis_agent.py"; New="aegis\shell\phases\analysis_agent.py"; Import="aegis.shell.phases.analysis_agent"},
  @{Old="aegis\agents\phases\exploit_agent.py"; New="aegis\shell\phases\exploit_agent.py"; Import="aegis.shell.phases.exploit_agent"},
  @{Old="aegis\agents\phases\learn_agent.py"; New="aegis\shell\phases\learn_agent.py"; Import="aegis.shell.phases.learn_agent"},
  @{Old="aegis\agents\phases\recon_agent.py"; New="aegis\shell\phases\recon_agent.py"; Import="aegis.shell.phases.recon_agent"},
  @{Old="aegis\agents\phases\report_agent.py"; New="aegis\shell\phases\report_agent.py"; Import="aegis.shell.phases.report_agent"},
  @{Old="aegis\agents\phases\scope_agent.py"; New="aegis\shell\phases\scope_agent.py"; Import="aegis.shell.phases.scope_agent"},
  @{Old="aegis\agents\phases\validate_agent.py"; New="aegis\shell\phases\validate_agent.py"; Import="aegis.shell.phases.validate_agent"},
  @{Old="aegis\workflows\__init__.py"; New="aegis\shell\workflows\__init__.py"; Import="aegis.shell.workflows"},
  @{Old="aegis\workflows\worker.py"; New="aegis\shell\workflows\worker.py"; Import="aegis.shell.workflows.worker"},
  @{Old="aegis\agents\specialists\__init__.py"; New="aegis\adapters\specialists\__init__.py"; Import="aegis.adapters.specialists"},
  @{Old="aegis\agents\specialists\api_agent.py"; New="aegis\adapters\specialists\api_agent.py"; Import="aegis.adapters.specialists.api_agent"},
  @{Old="aegis\agents\specialists\auth_bypass_agent.py"; New="aegis\adapters\specialists\auth_bypass_agent.py"; Import="aegis.adapters.specialists.auth_bypass_agent"},
  @{Old="aegis\agents\specialists\business_logic_agent.py"; New="aegis\adapters\specialists\business_logic_agent.py"; Import="aegis.adapters.specialists.business_logic_agent"},
  @{Old="aegis\agents\specialists\csrf_agent.py"; New="aegis\adapters\specialists\csrf_agent.py"; Import="aegis.adapters.specialists.csrf_agent"},
  @{Old="aegis\agents\specialists\idor_agent.py"; New="aegis\adapters\specialists\idor_agent.py"; Import="aegis.adapters.specialists.idor_agent"},
  @{Old="aegis\agents\specialists\jwt_session_agent.py"; New="aegis\adapters\specialists\jwt_session_agent.py"; Import="aegis.adapters.specialists.jwt_session_agent"},
  @{Old="aegis\agents\specialists\lfi_agent.py"; New="aegis\adapters\specialists\lfi_agent.py"; Import="aegis.adapters.specialists.lfi_agent"},
  @{Old="aegis\agents\specialists\open_redirect_agent.py"; New="aegis\adapters\specialists\open_redirect_agent.py"; Import="aegis.adapters.specialists.open_redirect_agent"},
  @{Old="aegis\agents\specialists\race_condition_agent.py"; New="aegis\adapters\specialists\race_condition_agent.py"; Import="aegis.adapters.specialists.race_condition_agent"},
  @{Old="aegis\agents\specialists\rce_agent.py"; New="aegis\adapters\specialists\rce_agent.py"; Import="aegis.adapters.specialists.rce_agent"},
  @{Old="aegis\agents\specialists\sqli_agent.py"; New="aegis\adapters\specialists\sqli_agent.py"; Import="aegis.adapters.specialists.sqli_agent"},
  @{Old="aegis\agents\specialists\ssrf_agent.py"; New="aegis\adapters\specialists\ssrf_agent.py"; Import="aegis.adapters.specialists.ssrf_agent"},
  @{Old="aegis\agents\specialists\xss_agent.py"; New="aegis\adapters\specialists\xss_agent.py"; Import="aegis.adapters.specialists.xss_agent"},
  @{Old="aegis\agents\specialists\xxe_agent.py"; New="aegis\adapters\specialists\xxe_agent.py"; Import="aegis.adapters.specialists.xxe_agent"},
  @{Old="aegis\notifications\__init__.py"; New="aegis\adapters\notifications\__init__.py"; Import="aegis.adapters.notifications"},
  @{Old="aegis\notifications\notifier.py"; New="aegis\adapters\notifications\notifier.py"; Import="aegis.adapters.notifications.notifier"}
)

foreach ($move in $moves) {
  $old = $move.Old
  $new = $move.New
  Ensure-Dir (Split-Path -Parent $new)
  if (Test-Path -LiteralPath $old) {
    Move-Item -LiteralPath $old -Destination $new -Force
  }
  Ensure-Dir (Split-Path -Parent $old)
  Write-CompatModule -OldPath $old -NewImport $move.Import
}

$files = @{
  "aegis\foundation\__init__.py" = @'
"""AEGIS foundation package.

Role: Foundation.
Holds configuration, scope, provider routing, and shared primitives.
"""

from aegis.foundation.config import AegisConfig, ModelConfig, TargetScope

__all__ = ["AegisConfig", "ModelConfig", "TargetScope"]
'@;
  "aegis\engine\__init__.py" = @'
"""AEGIS engine package.

Role: Core Runtime.
This is the canonical semantic runtime path: observe -> model -> hypothesize -> validate -> learn.
"""
'@;
  "aegis\engine\runtime\__init__.py" = @'
"""Engine runtime primitives.

Role: Core Runtime.
Native request/session components that sit on the primary execution path.
"""

from aegis.engine.runtime.http_engine import HTTPEngine, HTTPRequest, HTTPResponse
from aegis.engine.runtime.session_manager import Session, SessionManager

__all__ = ["HTTPEngine", "HTTPRequest", "HTTPResponse", "Session", "SessionManager"]
'@;
  "aegis\engine\model\__init__.py" = @'
"""Engine model layer.

Role: Core Runtime.
Structured target understanding used by the hypothesis engine.
"""

from aegis.engine.model.world_model import WorldModel

__all__ = ["WorldModel"]
'@;
  "aegis\engine\learn\__init__.py" = @'
"""Engine learning and persistence layer.

Role: Core Runtime.
Stores findings, episodes, failures, graph knowledge, and synthesized rules.
"""
'@;
  "aegis\shell\__init__.py" = @'
"""AEGIS shell package.

Role: Shell.
Operational wrappers around the core engine: CLI, orchestrator, phases, workflows.
"""

from aegis.shell.orchestrator import Orchestrator, PipelineState

__all__ = ["Orchestrator", "PipelineState"]
'@;
  "aegis\shell\personas\__init__.py" = @'
"""Shell personas compatibility surface.

Role: Legacy/Fallback.
Persona prompts remain available for consensus and fallback analysis flows.
"""

from aegis.agents.personas import *  # noqa: F401,F403
'@;
  "aegis\adapters\__init__.py" = @'
"""AEGIS adapters package.

Role: Adapter.
Optional integrations, specialists, notifications, and tool-facing helpers.
"""
'@;
  "aegis\adapters\tool_runner.py" = @'
"""Adapter surface for subprocess-backed tooling.

Role: Adapter.
"""

from aegis.core.tool_runner import *  # noqa: F401,F403
'@;
  "aegis\adapters\waf_evasion.py" = @'
"""Adapter surface for WAF-aware payload mutation.

Role: Adapter.
"""

from aegis.core.waf_evasion import *  # noqa: F401,F403
'@;
  "aegis\adapters\nuclei_template_gen.py" = @'
"""Adapter surface for Nuclei template generation and scope sweeps.

Role: Adapter.
"""

from aegis.core.nuclei_template_gen import *  # noqa: F401,F403
'@;
  "aegis\adapters\oast_manager.py" = @'
"""Adapter surface for OAST integrations.

Role: Adapter.
"""

from aegis.core.oast_manager import *  # noqa: F401,F403
'@;
  "aegis\adapters\sploitus_client.py" = @'
"""Adapter surface for exploit intelligence clients.

Role: Adapter.
"""

from aegis.core.sploitus_client import *  # noqa: F401,F403
'@;
  "aegis\adapters\response_analyzer.py" = @'
"""Adapter surface for response classification helpers.

Role: Adapter.
"""

from aegis.core.response_analyzer import *  # noqa: F401,F403
'@;
  "aegis\adapters\personas.py" = @'
"""Adapter surface for persona prompts.

Role: Legacy/Fallback.
"""

from aegis.agents.personas import *  # noqa: F401,F403
'@
}

foreach ($entry in $files.GetEnumerator()) {
  Ensure-Dir (Split-Path -Parent $entry.Key)
  Set-Content -LiteralPath $entry.Key -Value $entry.Value -Encoding UTF8
}
