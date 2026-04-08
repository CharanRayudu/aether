"""AEGIS Orchestrator — the Brain that drives the 7-phase pipeline.

Role: Shell.

Architecture (best-of-breed from research):
- P-E-R roles: Planner (attack DAG) + Executor (phase agents) + Reflector (veto + QC)
- CausalGraph: Evidence → Hypothesis → Vulnerability → Exploit chain enforcement
- BulletinBoard: Real-time findings sharing across concurrent specialist agents
- OASTManager: Out-of-band callback confirmation for blind vulnerabilities
- EvidenceFirstProber: Pre-probes before LLM analysis (no speculation)
- BlastRadiusMapper: Post-confirmation scope enumeration
- NucleiTemplateGen: Dynamic templates from findings → full scope sweep
- SploitusClient: CVE/exploit intel for known-vulnerability hunting
- ContextCompressor: Structured 5-field compression for long sessions
- Full persistence: FindingsDB + KnowledgeGraph + HuntJournal + VectorStore + SkillStore
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from aegis.agents import AgentResult
from aegis.foundation.primitives import AuditLog, GateController, MessageBus

logger = logging.getLogger("aegis.orchestrator")


@dataclass
class PipelineState:
    target: str
    scan_id: str = ""
    current_phase: int = 0
    phase_results: dict[str, AgentResult] = field(default_factory=dict)
    scope_data: dict = field(default_factory=dict)
    recon_data: dict = field(default_factory=dict)
    analysis_candidates: list[dict] = field(default_factory=list)
    confirmed_vulns: list[dict] = field(default_factory=list)
    validated_findings: list[dict] = field(default_factory=list)
    reports: list[dict] = field(default_factory=list)
    failed_hypotheses: list[dict] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    start_time: float = 0.0
    completed: bool = False
    error: str = ""


PHASE_NAMES = ["scope", "recon", "analysis", "exploit", "validate", "report", "learn"]


class Orchestrator:
    """Drives the full 7-phase autonomous pipeline.

    Implements P-E-R architecture:
    - Planner: generates attack hypothesis DAG before exploit phase
    - Executor: the 7 phase agents + 14 specialists
    - Reflector: vetos unsupported hypotheses, validates findings pre-report
    """

    def __init__(self, config, llm_router, tool_runner):
        self.config = config
        self.llm_router = llm_router
        self.tool_runner = tool_runner
        self.audit_log = AuditLog(
            log_file=f"{config.data_dir}/audit.jsonl" if config.data_dir else ""
        )
        self.gate = GateController()
        self.message_bus = MessageBus()

        # === Scope enforcer — must exist before HTTPEngine ===
        from aegis.core.scope import ScopeEnforcer
        all_domains: list[str] = []
        all_excluded: list[str] = []
        all_wildcard: list[str] = []
        for t in config.targets:
            all_domains.extend(t.domains)
            all_excluded.extend(getattr(t, "excluded_paths", []) or [])
            all_wildcard.extend(getattr(t, "wildcard_scopes", []) or [])
        self.scope = ScopeEnforcer(all_domains, all_excluded, all_wildcard)

        # === Persistence layer ===
        from aegis.memory.findings_db import FindingsDB
        from aegis.memory.knowledge_graph import KnowledgeGraph
        from aegis.memory.hunt_journal import HuntJournal, PatternDB
        from aegis.memory.skill_store import SkillStore
        from aegis.memory.vector_store import VectorStore

        self.findings_db = FindingsDB(config.data_dir)
        self.knowledge_graph = KnowledgeGraph(config.data_dir)
        self.hunt_journal = HuntJournal(config.data_dir)
        self.pattern_db = PatternDB(config.data_dir)
        self.skill_store = SkillStore(config.data_dir)
        self.vector_store = VectorStore(config.data_dir)

        # === Advanced components (new) ===
        from aegis.core.causal_graph import CausalGraphReasoner
        from aegis.core.bulletin_board import BulletinBoard
        from aegis.core.oast_manager import OASTManager
        from aegis.core.planner_reflector import Planner, Reflector
        from aegis.core.blast_radius import BlastRadiusMapper
        from aegis.core.nuclei_template_gen import NucleiTemplateGen
        from aegis.core.sploitus_client import SploitusClient
        from aegis.core.context_compressor import ContextCompressor

        self.causal_graph = CausalGraphReasoner(config.data_dir)
        self.bulletin_board = BulletinBoard()
        self.oast_manager = OASTManager(config)
        self.planner = Planner(llm_router)
        self.reflector = Reflector(llm_router)
        self.blast_mapper = BlastRadiusMapper(llm_router, tool_runner, self.oast_manager,
                                               http_engine=None)  # set after http_engine init
        self.template_gen = NucleiTemplateGen(llm_router, tool_runner, config.data_dir)
        self.sploitus = SploitusClient(config)
        self.context_compressor = ContextCompressor(llm_router)

        # Intel engine + recon ranker (from claude-bug-bounty)
        from aegis.core.intel_engine import IntelEngine
        from aegis.core.recon_ranker import ReconRanker
        self.intel_engine = IntelEngine(
            self.sploitus, self.findings_db, self.pattern_db, self.hunt_journal
        )
        self.recon_ranker = ReconRanker(self.pattern_db)

        # === World Model — structured target understanding ===
        from aegis.core.world_model import WorldModel
        self.world_model = WorldModel(config.data_dir)

        # === Native HTTP Engine — auto-feeds world model ===
        from aegis.core.http_engine import HTTPEngine
        from aegis.core.session_manager import SessionManager

        self.http_engine = HTTPEngine(
            scope_enforcer=self.scope,
            world_model=self.world_model,
            rate_limit=1.0 / config.max_rps if hasattr(config, 'max_rps') and config.max_rps else 1.0,
        )
        # Load auth sessions from config
        self.http_engine.sessions.load_from_config(config)

        # Back-fill http_engine into blast_mapper now that it's initialized
        self.blast_mapper.http_engine = self.http_engine

        # === Reasoning Engine — hypothesis-driven security research ===
        from aegis.core.reasoning.hypothesis_generator import HypothesisGenerator
        from aegis.core.reasoning.hypothesis_ranker import HypothesisRanker
        from aegis.core.reasoning.variant_discovery import VariantDiscoveryEngine
        from aegis.core.reasoning.semantic_differ import SemanticDiffer

        self.hypothesis_generator = HypothesisGenerator()
        self.hypothesis_ranker = HypothesisRanker()
        self.variant_engine = VariantDiscoveryEngine()
        self.semantic_differ = SemanticDiffer()

        # === Validation Sandbox — controlled experiment validation ===
        from aegis.core.validation.replay_harness import ReplayHarness
        from aegis.core.validation.differential_oracle import DifferentialOracle
        from aegis.core.validation.experiment_runner import ExperimentRunner

        self.replay_harness = ReplayHarness(tool_runner, config, http_engine=self.http_engine)
        self.diff_oracle = DifferentialOracle(tool_runner, config, http_engine=self.http_engine)
        self.experiment_runner = ExperimentRunner(tool_runner, config)

        # === Learning Memory — episodic + failure + technique learning ===
        from aegis.memory.episodic_memory import EpisodicMemory
        from aegis.memory.failure_taxonomy import FailureTaxonomy
        from aegis.memory.technique_genealogy import TechniqueGenealogy
        from aegis.memory.semantic_learner import SemanticLearner
        from aegis.core.partial_signal_tracker import PartialSignalTracker
        from aegis.core.exploit_chain_planner import ExploitChainPlanner

        self.episodic_memory = EpisodicMemory(config.data_dir)
        self.failure_taxonomy = FailureTaxonomy(config.data_dir)
        self.technique_genealogy = TechniqueGenealogy(config.data_dir)
        self.partial_signal_tracker = PartialSignalTracker(config.data_dir)
        self.semantic_learner = SemanticLearner(
            episodic_memory=self.episodic_memory,
            failure_taxonomy=self.failure_taxonomy,
            technique_genealogy=self.technique_genealogy,
            data_dir=config.data_dir,
        )
        self.chain_planner = ExploitChainPlanner(
            http_engine=self.http_engine,
            world_model=self.world_model,
            variant_engine=self.variant_engine,
            llm_router=self.llm_router,
        )

        # === Mythos-tier: Recursive Self-Correction ===
        from aegis.engine.reason.self_correction import SelfCorrectionLoop
        self.self_correction_loop = SelfCorrectionLoop(
            world_model=self.world_model,
            hypothesis_generator=self.hypothesis_generator,
            hypothesis_ranker=self.hypothesis_ranker,
            failure_taxonomy=self.failure_taxonomy,
        )

        # === Mythos-tier: Spec-Gap Detector ===
        from aegis.engine.reason.spec_gap_detector import SpecGapDetector
        self.spec_gap_detector = SpecGapDetector(world_model=self.world_model)

        # === Mythos-tier: Primitive Composer ===
        from aegis.engine.reason.primitive_composer import PrimitiveComposer
        self.primitive_composer = PrimitiveComposer()

        # === Hypothesis Executor — primary exploit path ===
        from aegis.core.reasoning.hypothesis_executor import HypothesisExecutor

        self.hypothesis_executor = HypothesisExecutor(
            http_engine=self.http_engine,
            episodic_memory=self.episodic_memory,
            failure_taxonomy=self.failure_taxonomy,
            technique_genealogy=self.technique_genealogy,
            variant_engine=self.variant_engine,
            semantic_differ=self.semantic_differ,
        )

        # === Unified Validation Pipeline — the one true path ===
        from aegis.core.validation.pipeline import ValidationPipeline
        self.validation_pipeline = ValidationPipeline(
            diff_oracle=self.diff_oracle,
            replay_harness=self.replay_harness,
            blast_mapper=self.blast_mapper,
            variant_engine=self.variant_engine,
            episodic_memory=self.episodic_memory,
            failure_taxonomy=self.failure_taxonomy,
            technique_genealogy=self.technique_genealogy,
            partial_signal_tracker=self.partial_signal_tracker,
        )

        self._oast_ready = False
        self._bump_file = f"{config.data_dir}/operator_bump.txt" if config.data_dir else ""

    async def run_full_scan(self, target: str, notify: bool = True) -> PipelineState:
        """Execute the complete 7-phase pipeline on a target."""
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"
        state = PipelineState(target=target, scan_id=scan_id, start_time=time.time())

        self.findings_db.start_scan(scan_id, target)
        self.audit_log.log("GO", "orchestrator", f"Starting scan {scan_id}: {target}")
        self.hunt_journal.log_action("orchestrator", "scan_start",
                                     {"target": target, "scan_id": scan_id})
        self.knowledge_graph.add_domain(target)

        # Setup OAST in background (non-blocking)
        asyncio.create_task(self._setup_oast())

        skip_phases: set[str] = set()

        for phase_idx, phase_name in enumerate(PHASE_NAMES):
            if phase_name in skip_phases:
                logger.info(f"[PHASE {phase_idx + 1}/7] {phase_name.upper()} — SKIPPED")
                continue

            state.current_phase = phase_idx
            logger.info(f"[PHASE {phase_idx + 1}/7] {phase_name.upper()} — {target}")
            self.audit_log.log("GO", "orchestrator", f"Phase {phase_idx + 1}: {phase_name}")

            try:
                # === OPERATOR BUMP FILE (mid-run guidance injection) ===
                bump = self._check_operator_bump()
                if bump:
                    logger.info(f"[OPERATOR BUMP] Injecting guidance: {bump[:100]}")
                    self.audit_log.log("MSG", "operator", f"Bump: {bump[:200]}")
                    self.hunt_journal.log_action("operator", "bump_injected",
                                                 {"message": bump, "phase": phase_name})

                # === PRE-PHASE HOOKS ===
                if phase_name == "analysis":
                    await self._pre_analysis(state)
                elif phase_name == "exploit":
                    await self._pre_exploit(state)

                agent = self._create_phase_agent(phase_name)
                context = self._build_phase_context(phase_name, state)
                result = await agent.run(context)

                state.phase_results[phase_name] = result
                self._update_state(phase_name, result, state)

                if not result.success:
                    logger.warning(f"Phase {phase_name} had issues: {result.error}")

                # === POST-PHASE HOOKS ===
                if phase_name == "recon":
                    self._populate_graph_from_recon(target, result)
                    await self._post_recon(state, result)
                    # Build world model from recon data
                    try:
                        self.world_model.build_from_recon(
                            state.recon_data, state.tech_stack
                        )
                        logger.info(f"World model built: {self.world_model.get_stats()}")
                    except Exception as e:
                        logger.debug(f"World model build failed (non-critical): {e}")

                    # Native observation layer: crawl + auth matrix + state exploration
                    await self._run_native_observation(state, target)

                elif phase_name == "analysis":
                    # Feed evidence prober results to world model
                    try:
                        evidence = state.recon_data.get("evidence_results", [])
                        if evidence:
                            self.world_model.build_from_evidence(evidence)
                            logger.info(f"World model enriched from evidence: {len(evidence)} results")
                    except Exception as e:
                        logger.debug(f"World model evidence enrichment failed: {e}")

                elif phase_name == "exploit":
                    await self._post_exploit(state)

                elif phase_name == "validate":
                    await self._post_validate(state)

                # === CONFIDENCE GATES ===
                if phase_name == "analysis" and not state.analysis_candidates:
                    # Still try hypothesis executor even with no LLM candidates
                    hyp_inputs = self.world_model.get_hypothesis_inputs()
                    if hyp_inputs:
                        logger.info(f"Analysis found no candidates, but world model has {len(hyp_inputs)} inputs — trying hypothesis executor")
                    else:
                        logger.info("No candidates from analysis — skipping exploit/validate/report")
                        skip_phases.update({"exploit", "validate", "report"})

                if phase_name == "exploit" and not state.confirmed_vulns:
                    logger.info("No confirmed vulns — skipping validate/report")
                    skip_phases.update({"validate", "report"})

                if phase_name == "validate" and not state.validated_findings:
                    logger.info("No validated findings — skipping report")
                    skip_phases.add("report")

            except Exception as e:
                logger.error(f"Phase {phase_name} failed: {e}")
                self.audit_log.log("ERR", "orchestrator", f"Phase {phase_name} error: {e}")
                state.error = f"Phase {phase_name}: {e}"

        # === PERSIST EVERYTHING ===
        self._persist_findings(state)
        self._persist_graph(state)

        # Persist new reasoning & learning components
        try:
            self.world_model.save()
            self.technique_genealogy.save()
        except Exception as e:
            logger.debug(f"Learning memory persist failed: {e}")

        state.completed = True
        duration = time.time() - state.start_time

        self.findings_db.complete_scan(
            scan_id, list(state.phase_results.keys()), len(state.validated_findings)
        )
        self.audit_log.log("RET", "orchestrator", f"Scan complete in {duration:.0f}s",
                           {"findings": len(state.validated_findings)})
        self.hunt_journal.log_action("orchestrator", "scan_complete", {
            "target": target, "scan_id": scan_id,
            "duration": round(duration, 1),
            "findings": len(state.validated_findings),
            "phases": list(state.phase_results.keys()),
            "causal_graph": self.causal_graph.get_stats(),
            "bulletin_board": self.bulletin_board.summarize(),
            "world_model": self.world_model.get_stats(),
            "episodic_memory": self.episodic_memory.get_stats(),
            "failure_taxonomy": self.failure_taxonomy.get_stats(),
            "technique_genealogy": self.technique_genealogy.get_stats(),
        })

        if notify and state.validated_findings:
            await self._notify_findings(state)

        return state

    # ===== PRE/POST PHASE HOOKS =====

    async def _setup_oast(self) -> None:
        """Setup OAST in background."""
        try:
            self._oast_ready = await self.oast_manager.setup()
        except Exception as e:
            logger.debug(f"OAST setup failed (non-critical): {e}")

    async def _pre_analysis(self, state: PipelineState) -> None:
        """Before analysis: fetch intel report, rank surface, and build world model context."""
        try:
            techs = self._extract_tech_stack(state.recon_data)
            state.tech_stack = techs

            # Full intel engine (CVE + cross-target patterns)
            if techs:
                intel_report = await self.intel_engine.gather(state.target, techs)
                state.recon_data["intel_report"] = intel_report.to_llm_context()
                state.recon_data["priority_attacks"] = self.intel_engine.get_priority_attacks(intel_report)
                logger.info(f"Intel: {len(intel_report.critical_items)} critical CVEs, "
                            f"{len(intel_report.cross_target_patterns)} cross-target patterns")

            # Rank attack surface with 8-signal scorer + learning memory
            endpoints = state.recon_data.get("endpoints", [])
            if endpoints:
                patterns = self.pattern_db.get_patterns()
                # Enrich patterns with episodic memory — successful past techniques
                try:
                    ep_patterns = self.episodic_memory.get_successful_patterns(limit=20)
                    if ep_patterns:
                        patterns = patterns + ep_patterns
                except Exception:
                    pass
                ranked = self.recon_ranker.rank(endpoints, techs, patterns)
                state.recon_data["ranked_surface"] = self.recon_ranker.format_summary(ranked)
                # Inject top P1/P2 targets back for analysis agent
                top_targets = self.recon_ranker.get_top_n(ranked, n=30, min_priority="P2")
                state.recon_data["priority_endpoints"] = [
                    {"url": ep.url, "method": ep.method, "priority": ep.priority,
                     "score": ep.score, "suggested_attacks": ep.suggested_attacks,
                     "auto_promoted": ep.auto_promoted, "signals": ep.signals[:3]}
                    for ep in top_targets
                ]
                logger.info(f"Ranked {len(ranked)} endpoints: "
                            f"{sum(1 for e in ranked if e.priority == 'P1')} P1, "
                            f"{sum(1 for e in ranked if e.priority == 'P2')} P2")

            # Inject world model attack surface summary into analysis context
            try:
                attack_surface = self.world_model.get_attack_surface_summary()
                state.recon_data["world_model_summary"] = attack_surface
                state.recon_data["world_model_context"] = self.world_model.to_llm_context()
                hypothesis_inputs = self.world_model.get_hypothesis_inputs()
                if hypothesis_inputs:
                    state.recon_data["hypothesis_inputs"] = hypothesis_inputs
                    logger.info(f"World model: {len(hypothesis_inputs)} hypothesis inputs generated")
                learned_rules = self.semantic_learner.get_rules_for_target(
                    state.tech_stack, [ep.get("url", "") for ep in state.recon_data.get("endpoints", []) if isinstance(ep, dict)]
                )
                if learned_rules:
                    state.recon_data.setdefault("hypothesis_inputs", []).extend([
                        {
                            "type": "learned_rule",
                            "source": "semantic_learner",
                            "rule_id": r.rule_id,
                            "name": r.name,
                            "condition": r.condition,
                            "action": r.action,
                            "confidence": r.confidence,
                        }
                        for r in learned_rules
                    ])
            except Exception as e:
                logger.debug(f"World model context injection failed: {e}")

            # Git history analysis (optional, for source-available targets)
            try:
                git_repo = getattr(self.config, "git_repo_path", "") or ""
                if git_repo:
                    from aegis.engine.observe.git_history_analyzer import GitHistoryAnalyzer
                    git_analyzer = GitHistoryAnalyzer(repo_path=git_repo)
                    git_result = git_analyzer.analyze()
                    if git_result.hypothesis_inputs:
                        state.recon_data.setdefault("hypothesis_inputs", []).extend(
                            git_result.hypothesis_inputs
                        )
                        logger.info(
                            f"Git history: {len(git_result.security_commits)} security commits, "
                            f"{len(git_result.reverted_fixes)} reverted fixes, "
                            f"{len(git_result.hypothesis_inputs)} hypothesis inputs"
                        )
            except Exception as e:
                logger.debug(f"Git history analysis failed (non-critical): {e}")

            # WAF bypass: pull successful bypass payloads from episodic memory
            # and inject as hypothesis inputs so HypothesisGenerator can use them
            try:
                detected_waf = (
                    state.scope_data.get("waf_detected", "")
                    or state.scope_data.get("waf", "")
                    or state.recon_data.get("waf", "")
                    or ""
                )
                state.recon_data["detected_waf"] = detected_waf

                waf_inputs = self._extract_waf_bypass_inputs(detected_waf, state)
                if waf_inputs:
                    state.recon_data.setdefault("hypothesis_inputs", []).extend(waf_inputs)
                    logger.info(f"WAF bypass: injected {len(waf_inputs)} bypass-informed hypothesis inputs"
                                f" (WAF={detected_waf or 'unknown'})")
            except Exception as e:
                logger.debug(f"WAF bypass input extraction failed: {e}")

        except Exception as e:
            logger.debug(f"Pre-analysis intel/ranking failed: {e}")

    async def _pre_exploit(self, state: PipelineState) -> None:
        """Before exploit: hypothesis engine + executor + Planner DAG."""
        try:
            # === STEP 1: Generate hypotheses from world model ===
            hypothesis_inputs = state.recon_data.get("hypothesis_inputs", [])
            if not hypothesis_inputs:
                hypothesis_inputs = self.world_model.get_hypothesis_inputs()

            ranked = []
            if hypothesis_inputs:
                hypotheses = self.hypothesis_generator.generate_all(hypothesis_inputs)
                if hypotheses:
                    # Enrich ranker with cross-session learning
                    cross_patterns = []
                    tested = set()
                    try:
                        cross_patterns = self.pattern_db.get_patterns()
                    except Exception:
                        pass

                    # Use winning strategies from episodic memory
                    from aegis.core.reasoning.hypothesis_ranker import HypothesisRanker
                    self.hypothesis_ranker = HypothesisRanker(
                        cross_target_patterns=cross_patterns,
                        tested_hypotheses=tested,
                    )
                    ranked = self.hypothesis_ranker.rank(hypotheses)

                    # Inject into state for LLM fallback agent
                    state.recon_data["ranked_hypotheses"] = [
                        r.hypothesis.to_dict() for r in ranked[:30]
                    ]
                    state.recon_data["ranked_hypotheses_context"] = \
                        self.hypothesis_ranker.to_llm_context(ranked, top_n=15)

                    # Feed into causal graph
                    for r in ranked[:30]:
                        h = r.hypothesis
                        ev_id = self.causal_graph.add_evidence(
                            summary=f"Hypothesis: {h.summary}",
                            data=h.to_dict(),
                        )
                        self.causal_graph.stage_hypothesis(
                            summary=h.summary,
                            parent_ids=[ev_id],
                            data=h.to_dict(),
                            confidence=h.confidence,
                        )

                    logger.info(
                        f"Hypothesis engine: {len(hypotheses)} generated, "
                        f"{len(ranked)} ranked, top score: {ranked[0].total_score:.2f} "
                        f"({ranked[0].hypothesis.summary[:50]})"
                    )

            # === STEP 2: Run hypothesis executor (PRIMARY ATTACK PATH) ===
            if ranked:
                await self._run_hypothesis_executor(state, ranked)

            # === STEP 2.5: Self-Correction Loop (Mythos) ===
            try:
                refuted = state.failed_hypotheses
                if refuted and self.self_correction_loop:
                    correction_result = self.self_correction_loop.correct_and_regenerate(
                        refuted,
                        existing_hypotheses=[r.hypothesis for r in ranked] if ranked else None,
                        source_inference=state.recon_data.get("source_inference"),
                        skip_rules=self.semantic_learner.integrate_failure_taxonomy(),
                        max_new=15,
                    )
                    if correction_result.new_hypotheses:
                        corrected_ranked = self.hypothesis_ranker.rank(
                            correction_result.new_hypotheses
                        )
                        if corrected_ranked:
                            logger.info(
                                f"Self-correction: {len(correction_result.corrections_applied)} "
                                f"world model corrections, {len(corrected_ranked)} new hypotheses"
                            )
                            await self._run_hypothesis_executor(state, corrected_ranked[:10])
            except Exception as e:
                logger.debug(f"Self-correction loop failed: {e}")

            # === STEP 3: Planner DAG (for LLM fallback agent) ===
            plan = await self.planner.plan(
                state={
                    "target": state.target,
                    "scope_data": state.scope_data,
                    "recon_data": state.recon_data,
                    "active_hypotheses": [
                        {"summary": n.summary, "data": n.data}
                        for n in self.causal_graph.get_active_hypotheses()
                    ],
                    "validated_findings": state.validated_findings,
                },
                causal_graph_stats=self.causal_graph.get_stats(),
                exploit_intel=state.recon_data.get("exploit_intel", {}),
                failed_history=state.failed_hypotheses,
            )

            for op in plan.graph_operations:
                if op.get("operation") == "ADD_HYPOTHESIS":
                    ev_id = self.causal_graph.add_evidence(
                        summary=f"Analysis candidate: {op.get('endpoint', '')}",
                        data={"endpoint": op.get("endpoint"), "parameter": op.get("parameter")},
                    )
                    self.causal_graph.stage_hypothesis(
                        summary=op.get("summary", ""),
                        parent_ids=[ev_id],
                        data={
                            "specialist": op.get("specialist", ""),
                            "endpoint": op.get("endpoint", ""),
                            "parameter": op.get("parameter", ""),
                            "priority": op.get("priority", "medium"),
                        },
                        confidence=op.get("confidence", 0.5),
                    )

            for node_id in plan.deprecated_nodes:
                self.causal_graph.reject(node_id, reason="Planner deprecated")

            logger.info(f"Planner: {len(plan.graph_operations)} ops, "
                        f"focus: {plan.focus_areas}, reasoning: {plan.reasoning[:80]}")

        except Exception as e:
            logger.debug(f"Pre-exploit planning failed: {e}")

    async def _run_hypothesis_executor(self, state: PipelineState,
                                         ranked: list) -> None:
        """Run the hypothesis executor as the PRIMARY exploit path.

        This replaces the LLM-driven exploit agent for all hypotheses that
        have specific endpoints + parameters. The LLM agent handles the rest.
        """
        try:
            # Collect known endpoints and params from recon
            known_endpoints = [
                ep.get("url", ep) if isinstance(ep, dict) else ep
                for ep in state.recon_data.get("endpoints", [])[:50]
            ]
            roles = self.http_engine.sessions.get_roles()

            # Execute hypotheses through controlled experiments
            result = await self.hypothesis_executor.execute_batch(
                ranked[:20],
                known_endpoints=known_endpoints,
                roles=roles,
            )

            # Merge confirmed findings into state
            for finding in result.get_findings():
                state.confirmed_vulns.append(finding)

            # Queue variant hypotheses for next iteration
            if result.variants_queued:
                variant_ranked = self.hypothesis_ranker.rank(result.variants_queued)
                if variant_ranked:
                    logger.info(f"Variant queue: {len(variant_ranked)} hypotheses from executor")
                    variant_result = await self.hypothesis_executor.execute_batch(
                        variant_ranked[:10],
                        known_endpoints=known_endpoints,
                        roles=roles,
                    )
                    for finding in variant_result.get_findings():
                        state.confirmed_vulns.append(finding)

            logger.info(
                f"Hypothesis executor result: {result.to_dict()}"
            )

        except Exception as e:
            logger.debug(f"Hypothesis executor failed (falling back to LLM agent): {e}")

    async def _post_recon(self, state: PipelineState, result: AgentResult) -> None:
        """After recon: add evidence nodes + feed endpoints to world model."""
        try:
            endpoints = state.recon_data.get("endpoints", [])
            for ep in endpoints[:50]:  # Cap to avoid graph explosion
                url = ep.get("url", ep) if isinstance(ep, dict) else ep
                params = ep.get("params", []) if isinstance(ep, dict) else []
                if url:
                    ev_id = self.causal_graph.add_evidence(
                        summary=f"Discovered endpoint: {url}",
                        data={"url": url, "params": params,
                              "method": ep.get("method", "GET") if isinstance(ep, dict) else "GET"},
                    )
                    logger.debug(f"Evidence node: {ev_id} for {url}")
        except Exception as e:
            logger.debug(f"Post-recon evidence nodes failed: {e}")

    async def _run_native_observation(
        self, state: PipelineState, target: str
    ) -> None:
        """Native observation layer: crawl + auth matrix + state exploration.

        This is the architectural inversion point. Instead of parsing tool output
        and hoping the LLM understands it, we:
          1. Crawl the target natively → WorldModel in real-time
          2. Build a permission matrix → IDOR/escalation hypotheses
          3. Map state machines → business logic hypotheses

        Results are merged into state.recon_data so the hypothesis engine
        and analysis agent both have richer, structured observations.
        """
        from aegis.observe.native_crawler import NativeCrawler
        from aegis.observe.auth_matrix import AuthMatrixBuilder
        from aegis.observe.state_explorer import StateExplorer

        seed_url = target if target.startswith("http") else f"https://{target}"

        # ── 1. Native Crawl ──────────────────────────────────────────────
        try:
            crawler = NativeCrawler(
                http_engine=self.http_engine,
                world_model=self.world_model,
                scope_enforcer=self.scope,
                max_concurrent=5,
                request_delay_ms=300.0,
            )
            crawl_result = await crawler.crawl(
                seed_url,
                max_depth=3,
                max_urls=150,
                role="anonymous",
            )
            # Merge into state.recon_data
            crawl_data = crawl_result.to_recon_data()
            existing_eps = {
                ep.get("url", ep) if isinstance(ep, dict) else ep
                for ep in state.recon_data.get("endpoints", [])
            }
            for ep in crawl_data["endpoints"]:
                if ep["url"] not in existing_eps:
                    state.recon_data.setdefault("endpoints", []).append(ep)
            for form in crawl_data["forms"]:
                state.recon_data.setdefault("forms", []).append(form)
            for tech in crawl_data["tech_stack"]:
                if tech not in state.tech_stack:
                    state.tech_stack.append(tech)
            if crawl_data["api_schema"]:
                state.recon_data["api_schema"] = crawl_data["api_schema"]
            state.recon_data["state_hints"] = crawl_data.get("state_hints", [])
            state.recon_data["native_crawl_stats"] = {
                "endpoints": len(crawl_result.endpoints),
                "forms": len(crawl_result.forms),
                "api_endpoints": len(crawl_result.api_endpoints),
                "with_id_pattern": len(crawl_result.endpoints_with_ids),
                "duration_ms": crawl_result.duration_ms,
            }
            logger.info(
                f"[native_obs] Crawl: {len(crawl_result.endpoints)} endpoints, "
                f"{len(crawl_result.forms)} forms, tech={crawl_result.tech_stack}"
            )
        except Exception as e:
            logger.debug(f"[native_obs] Crawl failed (non-critical): {e}")
            crawl_result = None

        # ── 2. Auth Permission Matrix ─────────────────────────────────
        try:
            auth_builder = AuthMatrixBuilder(
                http_engine=self.http_engine,
                world_model=self.world_model,
                scope_enforcer=self.scope,
                max_concurrent=8,
                delay_ms=200.0,
            )
            # Load all configured roles
            loaded = auth_builder.load_roles_from_session_manager(
                self.http_engine.sessions
            )
            if loaded < 2:
                # Need at least two roles for meaningful diff
                auth_builder.add_role("anonymous")

            # Use crawl endpoints if available, else fall back to recon data
            endpoints_to_probe = (
                crawl_result.endpoints[:60] if crawl_result else []
            )
            if not endpoints_to_probe:
                from aegis.observe.native_crawler import DiscoveredEndpoint
                for ep in state.recon_data.get("endpoints", [])[:40]:
                    url = ep.get("url", ep) if isinstance(ep, dict) else ep
                    if url:
                        endpoints_to_probe.append(
                            DiscoveredEndpoint(url=url, method=ep.get("method", "GET")
                                               if isinstance(ep, dict) else "GET")
                        )

            if endpoints_to_probe:
                perm_matrix = await auth_builder.build(endpoints_to_probe)
                state.recon_data["auth_matrix_summary"] = perm_matrix.summary()
                state.recon_data["auth_matrix_idor_candidates"] = perm_matrix.idor_candidates
                state.recon_data["auth_matrix_escalations"] = perm_matrix.escalation_paths
                # Inject violations as hypothesis inputs for the generator
                hyp_inputs = perm_matrix.to_hypothesis_inputs()
                if hyp_inputs:
                    state.recon_data.setdefault("hypothesis_inputs", []).extend(hyp_inputs)
                    logger.info(
                        f"[native_obs] Auth matrix: {len(perm_matrix.violations)} violations, "
                        f"{len(perm_matrix.idor_candidates)} IDOR candidates → "
                        f"{len(hyp_inputs)} hypotheses injected"
                    )
        except Exception as e:
            logger.debug(f"[native_obs] Auth matrix failed (non-critical): {e}")

        # ── 3. State Machine Exploration ─────────────────────────────
        try:
            all_urls = [
                (ep.url if hasattr(ep, "url") else
                 (ep.get("url", ep) if isinstance(ep, dict) else ep))
                for ep in state.recon_data.get("endpoints", [])
            ]
            state_hints = state.recon_data.get("state_hints", [])
            if all_urls and state_hints:
                state_explorer = StateExplorer(
                    http_engine=self.http_engine,
                    world_model=self.world_model,
                    scope_enforcer=self.scope,
                    delay_ms=400.0,
                )
                workflows = await state_explorer.explore(
                    all_urls,
                    max_workflows=3,
                )
                workflow_hyps: list[dict] = []
                for wf in workflows:
                    workflow_hyps.extend(wf.to_hypothesis_inputs())
                    if wf.successful_bypasses:
                        logger.warning(
                            f"[native_obs] State bypass in '{wf.workflow_name}': "
                            f"{len(wf.successful_bypasses)} successful invalid transitions"
                        )
                if workflow_hyps:
                    state.recon_data.setdefault("hypothesis_inputs", []).extend(workflow_hyps)
                    logger.info(
                        f"[native_obs] State explorer: {len(workflows)} workflows, "
                        f"{len(workflow_hyps)} business-logic hypotheses"
                    )
        except Exception as e:
            logger.debug(f"[native_obs] State exploration failed (non-critical): {e}")

        # ── 4. Rebuild WorldModel with richer data ────────────────────
        try:
            self.world_model.build_from_recon(
                state.recon_data, state.tech_stack
            )
            logger.info(f"[native_obs] WorldModel rebuilt: {self.world_model.get_stats()}")
        except Exception as e:
            logger.debug(f"[native_obs] WorldModel rebuild failed: {e}")

    async def _probe_auth_boundaries(self, state: PipelineState) -> None:
        """Probe endpoints with multiple auth roles to build the auth boundary graph.

        This is the live observation loop: real HTTP requests with different roles
        feed world_model.observe_access() to build the permission matrix.
        """
        try:
            roles = self.http_engine.sessions.get_roles()
            if len(roles) < 2:
                # Need at least anonymous + one authenticated role
                return

            # Sample endpoints to probe (top priority from recon ranker)
            endpoints = state.recon_data.get("endpoints", [])
            probe_urls = []
            for ep in endpoints[:15]:
                url = ep.get("url", ep) if isinstance(ep, dict) else ep
                if url:
                    probe_urls.append(url)

            if not probe_urls:
                return

            logger.info(f"Auth boundary probing: {len(probe_urls)} endpoints × {len(roles)} roles")

            for url in probe_urls:
                for role in roles:
                    try:
                        from aegis.core.http_engine import HTTPRequest
                        resp = await self.http_engine.send_as(
                            role,
                            HTTPRequest(method="GET", url=url, timeout=10),
                        )
                        # observe_access is called automatically by send_as()
                    except Exception:
                        pass

            # Now the auth boundary graph has real access data
            violations = self.world_model.auth_boundaries.find_boundary_violations()
            if violations:
                logger.info(f"Auth probing found {len(violations)} boundary violations")
                for v in violations[:5]:
                    state.recon_data.setdefault("auth_violations", []).append(
                        v.to_hypothesis_input()
                    )

        except Exception as e:
            logger.debug(f"Auth boundary probing failed: {e}")

    async def _post_exploit(self, state: PipelineState) -> None:
        """After exploit: reflector + learning memory recording."""
        try:
            staged = [
                {"node_id": n.node_id, "summary": n.summary, "data": n.data,
                 "confidence": n.confidence}
                for n in self.causal_graph.get_staged_nodes()
            ]
            if not staged:
                return

            reflection = await self.reflector.reflect(
                completed_tasks=[
                    {"phase": "exploit", "findings_count": len(state.confirmed_vulns),
                     "findings": state.confirmed_vulns[:5]}
                ],
                staged_nodes=staged,
                validated_findings=state.validated_findings,
            )

            for node_id in reflection.approved_nodes:
                self.causal_graph.approve(node_id)

            for rejection in reflection.rejected_nodes:
                self.causal_graph.reject(
                    rejection["node_id"],
                    reason=rejection.get("reason", "Reflector rejected")
                )
                state.failed_hypotheses.append({
                    "node_id": rejection["node_id"],
                    "reason": rejection.get("reason"),
                    "level": rejection.get("failure_level", "L3"),
                })

                # === CLOSED LEARNING LOOP: Record failure ===
                try:
                    from aegis.memory.failure_taxonomy import FailureLevel
                    node_data = rejection.get("data", {}) if isinstance(rejection, dict) else {}
                    self.failure_taxonomy.record_failure(
                        hypothesis_id=rejection.get("node_id", ""),
                        hypothesis_type=node_data.get("specialist", "unknown"),
                        vuln_type=node_data.get("vuln_type", ""),
                        endpoint=node_data.get("endpoint", ""),
                        parameter=node_data.get("parameter", ""),
                        level=FailureLevel.L3_WRONG_HYPOTHESIS,
                        description=rejection.get("reason", "Reflector rejected"),
                        root_cause="Reflector analysis determined finding is false positive",
                        target=state.target,
                    )
                except Exception as fe:
                    logger.debug(f"Failure taxonomy record failed: {fe}")

            # === CLOSED LEARNING LOOP: Record confirmed vulns as episodes ===
            for vuln in state.confirmed_vulns:
                try:
                    from aegis.memory.episodic_memory import ActionType, OutcomeType
                    ep = self.episodic_memory.start_episode(
                        title=f"{vuln.get('vuln_type', 'unknown')} on {vuln.get('endpoint', '?')}",
                        target=state.target,
                        vuln_type=vuln.get("vuln_type", ""),
                        endpoint=vuln.get("endpoint", ""),
                        parameter=vuln.get("parameter", ""),
                    )
                    ep.add_step(ActionType.OBSERVE, f"Exploit phase found {vuln.get('vuln_type', '')}")
                    ep.add_step(ActionType.TEST, f"Payload: {str(vuln.get('payload', ''))[:80]}")
                    ep.close(
                        OutcomeType.CONFIRMED,
                        severity=vuln.get("severity", ""),
                        insights=[f"Specialist: {vuln.get('specialist', 'exploit_agent')}"],
                    )
                    self.episodic_memory.save_episode(ep)

                    # Record technique success
                    vuln_type = vuln.get("vuln_type", "").lower()
                    tech_id = f"{vuln_type}-base" if vuln_type else ""
                    if tech_id:
                        self.technique_genealogy.record_use(tech_id, success=True)

                except Exception as me:
                    logger.debug(f"Episodic memory record failed: {me}")

            logger.info(f"Reflector: {len(reflection.approved_nodes)} approved, "
                        f"{len(reflection.rejected_nodes)} rejected. "
                        f"{reflection.quality_assessment[:80]}")

        except Exception as e:
            logger.debug(f"Post-exploit reflection failed: {e}")

    async def _post_validate(self, state: PipelineState) -> None:
        """After validate: blast radius + variant discovery + learning."""
        enhanced_findings = []

        for finding in state.validated_findings:
            enhanced = dict(finding)

            # 1. Blast radius analysis
            try:
                blast = await self.blast_mapper.analyze(
                    finding, state.target, state.tech_stack
                )
                enhanced["blast_radius"] = self.blast_mapper.format_for_report(blast)
                if blast.severity_upgrade:
                    enhanced["severity"] = blast.upgraded_severity
                    enhanced["severity_upgrade_reason"] = blast.cvss_upgrade_reason
                    logger.info(f"Severity upgraded: {finding.get('vuln_type')} "
                                f"{finding.get('severity')} → {blast.upgraded_severity}")
            except Exception as e:
                logger.debug(f"Blast radius failed: {e}")

            # 2. Reflector single-finding validation (skeptical review)
            try:
                valid, reason = await self.reflector.validate_finding(enhanced)
                if not valid:
                    logger.info(f"Reflector rejected finding: {reason}")
                    enhanced["reflector_rejected"] = True
                    enhanced["rejection_reason"] = reason
                    continue  # Skip this finding
            except Exception as e:
                logger.debug(f"Reflector validation failed: {e}")

            # 3. Confirm vulnerability in causal graph
            causal_node_id = enhanced.get("causal_node_id", "")
            if causal_node_id:
                self.causal_graph.confirm(
                    causal_node_id,
                    confidence=enhanced.get("confidence", 0) / 100.0,
                )

            # 4. Publish to bulletin board for cross-pollination
            await self.bulletin_board.publish(
                source_agent="validate",
                finding_type="vulnerability",
                summary=f"{enhanced.get('vuln_type')} confirmed on {enhanced.get('endpoint', '')}",
                data=enhanced,
                tags=[enhanced.get("vuln_type", "").lower(),
                      enhanced.get("severity", "").lower(),
                      "confirmed"],
            )

            enhanced_findings.append(enhanced)

        state.validated_findings = enhanced_findings

        # 5. === VARIANT DISCOVERY — confirmed vuln → sibling hunt ===
        await self._run_variant_discovery(state)

        # 6. Generate Nuclei templates for confirmed findings + scope sweep
        await self._generate_and_sweep_templates(state)

    async def _run_variant_discovery(self, state: PipelineState) -> None:
        """After validation: discover variant vulns from confirmed findings.

        This operationalizes the VariantDiscoveryEngine:
        confirmed vuln → sibling/method/version/role variants → test via executor.
        """
        if not state.validated_findings:
            return

        try:
            all_endpoints = [ep.get("url", ep) if isinstance(ep, dict) else ep
                             for ep in state.recon_data.get("endpoints", [])[:50]]
            roles = self.http_engine.sessions.get_roles()

            total_variants = 0
            total_new_findings = 0

            for finding in state.validated_findings[:10]:  # Cap to avoid explosion
                # Build params map from world model
                endpoint = finding.get("endpoint", "")
                known_params = []
                try:
                    for flow in self.world_model.data_flows.get_injection_candidates():
                        if hasattr(flow, 'endpoint') and flow.endpoint == endpoint:
                            known_params.append(flow.parameter if hasattr(flow, 'parameter') else "")
                except Exception:
                    pass

                try:
                    variants = self.variant_engine.discover_all(
                        vuln=finding,
                        known_endpoints=all_endpoints,
                        known_params=known_params,
                        roles=roles,
                    )
                    total_variants += len(variants)

                    if variants:
                        # Rank and test top variants
                        ranked = self.hypothesis_ranker.rank(variants)
                        variant_results = await self.hypothesis_executor.execute_batch(
                            ranked[:5],
                            known_endpoints=all_endpoints,
                            roles=roles,
                        )

                        for new_finding in variant_results.get_findings():
                            new_finding["variant_of"] = finding.get("endpoint", "")
                            state.validated_findings.append(new_finding)
                            total_new_findings += 1

                except Exception as e:
                    logger.debug(f"Variant discovery failed for {endpoint}: {e}")

            if total_variants > 0:
                logger.info(
                    f"Variant discovery: {total_variants} variants generated, "
                    f"{total_new_findings} new findings confirmed"
                )

        except Exception as e:
            logger.debug(f"Variant discovery phase failed: {e}")

    async def _generate_and_sweep_templates(self, state: PipelineState) -> None:
        """Generate Nuclei templates from findings and sweep full scope."""
        scope_domains = []
        for t in self.config.targets:
            scope_domains.extend(t.domains)

        sweep_findings = []
        for finding in state.validated_findings:
            try:
                template = await self.template_gen.generate_from_finding(finding)
                if template:
                    # Validate against original endpoint
                    validated = await self.template_gen.validate_template(template)
                    if validated and scope_domains:
                        new_findings = await self.template_gen.sweep_scope(
                            template, scope_domains
                        )
                        sweep_findings.extend(new_findings)
                        if new_findings:
                            logger.info(
                                f"Template sweep: {len(new_findings)} additional instances of "
                                f"{finding.get('vuln_type')} across scope"
                            )
            except Exception as e:
                logger.debug(f"Template gen failed for finding: {e}")

        # Add sweep findings to state
        state.validated_findings.extend(sweep_findings)

    # ===== PHASE AGENT CREATION =====

    def _create_phase_agent(self, phase_name: str):
        """Instantiate the appropriate phase agent."""
        from aegis.agents.phases.scope_agent import ScopeAgent
        from aegis.agents.phases.recon_agent import ReconAgent
        from aegis.agents.phases.analysis_agent import AnalysisAgent
        from aegis.agents.phases.exploit_agent import ExploitAgent
        from aegis.agents.phases.validate_agent import ValidateAgent
        from aegis.agents.phases.report_agent import ReportAgent
        from aegis.agents.phases.learn_agent import LearnAgent

        agents = {
            "scope": ScopeAgent,
            "recon": ReconAgent,
            "analysis": AnalysisAgent,
            "exploit": ExploitAgent,
            "validate": ValidateAgent,
            "report": ReportAgent,
            "learn": LearnAgent,
        }
        cls = agents[phase_name]
        agent = cls(self.llm_router, self.tool_runner, self.config, self.audit_log)

        from aegis.core.context_compressor import ContextCompressor

        template = self.context_compressor
        agent.context_compressor = ContextCompressor(
            self.llm_router,
            head_budget=template.head_budget,
            tail_budget=template.tail_budget,
            compress_threshold=template.compress_threshold,
        )

        # Wire native HTTP engine + world model to all agents
        agent.http_engine = self.http_engine
        agent.world_model = self.world_model

        # Inject unified validation pipeline into exploit and validate agents
        if phase_name in ("exploit", "validate"):
            agent.validation_pipeline = self.validation_pipeline
        if phase_name == "exploit":
            agent.partial_signal_tracker = self.partial_signal_tracker
            agent.chain_planner = self.chain_planner
            agent.variant_engine = self.variant_engine
            agent.self_correction_loop = self.self_correction_loop
            agent.primitive_composer = self.primitive_composer
        if phase_name == "analysis":
            agent.spec_gap_detector = self.spec_gap_detector
        if phase_name == "learn":
            agent.semantic_learner = self.semantic_learner

        return agent

    def _build_phase_context(self, phase_name: str, state: PipelineState) -> dict:
        """Build rich context for each phase including new intelligence sources."""
        base = {"target": state.target, "phase": phase_name, "scan_id": state.scan_id}
        kg_stats = self.knowledge_graph.get_stats()
        causal_stats = self.causal_graph.get_stats()

        if phase_name == "scope":
            return {**base, "config_targets": [
                {"domains": t.domains, "excluded_paths": t.excluded_paths,
                 "platform": t.platform, "program_handle": t.program_handle,
                 "wildcard_scopes": t.wildcard_scopes}
                for t in self.config.targets
            ]}

        if phase_name == "recon":
            return {**base, "scope": state.scope_data, "knowledge_graph": kg_stats}

        if phase_name == "analysis":
            # Include world model context instead of raw recon dump
            world_model_ctx = ""
            try:
                world_model_ctx = self.world_model.to_llm_context()
            except Exception:
                pass

            return {
                **base,
                "recon_results": {
                    k: v for k, v in state.recon_data.items()
                    if k not in ("endpoints",)
                },
                "knowledge_graph": kg_stats,
                "causal_graph": causal_stats,
                "intel_report": state.recon_data.get("intel_report", ""),
                "priority_attacks": state.recon_data.get("priority_attacks", []),
                "ranked_surface": state.recon_data.get("ranked_surface", ""),
                "priority_endpoints": state.recon_data.get("priority_endpoints", [])[:20],
                "tech_stack": state.tech_stack,
                "oast_domain": self.oast_manager.oast_domain if self._oast_ready else "",
                # World model replaces raw recon dump
                "world_model_context": world_model_ctx,
                "hypothesis_inputs": state.recon_data.get("hypothesis_inputs", []),
                "source_inference": state.recon_data.get("source_inference", {}),
                "failure_skip_rules": self.semantic_learner.integrate_failure_taxonomy(),
                "backend_model": state.recon_data.get("backend_model", {}),
                "instruction": (
                    "IMPORTANT: The WORLD MODEL CONTEXT above shows structured target analysis "
                    "including state model, auth boundaries, data flows, trust boundaries, "
                    "and protocol insights. Use this as your PRIMARY source of truth. "
                    "Base ALL hypotheses on EVIDENCE from the world model. "
                    "Do not speculate beyond what the model provides."
                ),
            }

        if phase_name == "exploit":
            bulletin_context = self.bulletin_board.get_context_for_agent("exploit")
            active_hypotheses = [
                {"summary": n.summary, "data": n.data, "confidence": n.confidence}
                for n in self.causal_graph.get_active_hypotheses()
            ]

            # Include learning memory context for the LLM fallback agent
            episodic_ctx = ""
            failure_ctx = ""
            technique_ctx = ""
            try:
                episodic_ctx = self.episodic_memory.to_llm_context(limit=5)
                failure_ctx = self.failure_taxonomy.to_llm_context()
                technique_ctx = self.technique_genealogy.to_llm_context(top_n=5)
            except Exception:
                pass

            return {
                **base,
                "candidates": state.analysis_candidates,
                "ranked_hypotheses": state.recon_data.get("ranked_hypotheses", []),
                "endpoints": state.recon_data.get("endpoints", []),
                "active_hypotheses": active_hypotheses,
                "knowledge_graph": kg_stats,
                "bulletin_board": bulletin_context,
                "oast_ready": self._oast_ready,
                "oast_domain": self.oast_manager.oast_domain if self._oast_ready else "",
                "tech_stack": state.tech_stack,
                # Hypothesis executor already ran — LLM agent handles what's left
                "executor_findings": [v for v in state.confirmed_vulns if v.get("source") == "hypothesis_executor"],
                "backend_model": state.recon_data.get("backend_model", {}),
                "detected_waf": state.recon_data.get("detected_waf", ""),
                # Learning memory context
                "episodic_memory": episodic_ctx,
                "failure_taxonomy": failure_ctx,
                "technique_genealogy": technique_ctx,
                "instruction_addendum": (
                    "NOTE: The hypothesis executor has already tested ranked hypotheses. "
                    "Focus on: (1) complex multi-step attacks the executor can't handle, "
                    "(2) 0-day hunting via spec-level reasoning, (3) attack chains."
                ),
            }

        if phase_name == "validate":
            return {
                **base,
                "confirmed_vulns": state.confirmed_vulns,
                "oast_ready": self._oast_ready,
                # Include executor-confirmed findings for differential validation
                "executor_confirmed": [v for v in state.confirmed_vulns if v.get("source") == "hypothesis_executor"],
            }

        if phase_name == "report":
            return {
                **base,
                "validated_findings": state.validated_findings,
                "platform": self.config.targets[0].platform if self.config.targets else "hackerone",
                "causal_graph_findings": self.causal_graph.to_findings(),
            }

        if phase_name == "learn":
            existing_patterns = self.pattern_db.get_patterns()
            existing_skills = self.skill_store.get_all_skills()
            return {
                **base,
                "all_findings": state.validated_findings,
                "confirmed_vulns": state.confirmed_vulns,
                "failed_hypotheses": state.failed_hypotheses,
                "phase_results": {
                    k: {"success": v.success, "findings_count": len(v.findings)}
                    for k, v in state.phase_results.items()
                },
                "existing_patterns": len(existing_patterns),
                "existing_skills": len(existing_skills),
                "knowledge_graph": kg_stats,
                "causal_graph": causal_stats,
                "bulletin_board": self.bulletin_board.summarize(),
                # Learning memory stats for the learn agent
                "episodic_memory_stats": self.episodic_memory.get_stats(),
                "failure_taxonomy_stats": self.failure_taxonomy.get_stats(),
                "technique_genealogy_stats": self.technique_genealogy.get_stats(),
                "world_model_stats": self.world_model.get_stats(),
            }

        return base

    def _update_state(self, phase_name: str, result: AgentResult, state: PipelineState) -> None:
        """Update pipeline state from phase results."""
        if phase_name == "scope":
            state.scope_data = result.data
        elif phase_name == "recon":
            state.recon_data = result.data
        elif phase_name == "analysis":
            state.analysis_candidates = result.findings
        elif phase_name == "exploit":
            state.confirmed_vulns = result.findings
        elif phase_name == "validate":
            validated = [
                f for f in result.findings
                if f.get("gate") in ("promote", "review")
            ]
            if not validated and result.findings:
                validated = [
                    f for f in result.findings
                    if f.get("confidence", 0) >= self.config.confidence_review
                ]
            if not validated and result.findings:
                validated = result.findings
            state.validated_findings = validated
        elif phase_name == "report":
            state.reports = result.findings

    # ===== PERSISTENCE =====

    def _populate_graph_from_recon(self, target: str, result: AgentResult) -> None:
        """Populate knowledge graph with reconnaissance data."""
        data = result.data or {}

        for sub in data.get("subdomains", []):
            if isinstance(sub, str):
                self.knowledge_graph.add_host(sub, target)

        for host_info in data.get("live_hosts", []):
            if isinstance(host_info, dict):
                host = host_info.get("host", "")
                if host:
                    self.knowledge_graph.add_host(host, target, status=host_info.get("status"))
                    for tech in host_info.get("tech", []):
                        self.knowledge_graph.add_technology(tech, host)
            elif isinstance(host_info, str):
                self.knowledge_graph.add_host(host_info, target)

        for ep in data.get("endpoints", []):
            if isinstance(ep, dict):
                url = ep.get("url", "")
                method = ep.get("method", "GET")
                if url:
                    self.knowledge_graph.add_endpoint(url, target, method)
                    for param in ep.get("params", []):
                        self.knowledge_graph.add_parameter(param, f"{target}:{method}:{url}")
            elif isinstance(ep, str):
                self.knowledge_graph.add_endpoint(ep, target)

        techs = data.get("technologies", {})
        if isinstance(techs, dict):
            for _, tech_name in techs.items():
                if isinstance(tech_name, str) and tech_name:
                    self.knowledge_graph.add_technology(tech_name, target)
        elif isinstance(techs, list):
            for tech_name in techs:
                self.knowledge_graph.add_technology(str(tech_name), target)

        self.knowledge_graph.save()
        logger.info(f"Knowledge graph updated: {self.knowledge_graph.get_stats()}")

    def _persist_findings(self, state: PipelineState) -> None:
        """Persist all validated findings to all memory systems."""
        from aegis.memory.knowledge_graph import VulnState

        for finding in state.validated_findings:
            vuln_type = finding.get("vuln_type", finding.get("type", "unknown"))
            severity = finding.get("severity", "medium")
            endpoint = finding.get("endpoint", finding.get("url", ""))
            parameter = finding.get("parameter", "")
            payload = finding.get("payload", "")
            confidence = finding.get("confidence", 0)
            poc = finding.get("poc", finding.get("http_request", ""))
            evidence = finding.get("evidence", finding.get("http_response", ""))
            blast_radius = finding.get("blast_radius", "")
            gate = finding.get("gate", "review")
            cvss = finding.get("cvss_score", 0.0)

            # Include blast radius in evidence
            full_evidence = str(evidence)[:3000]
            if blast_radius:
                full_evidence += f"\n\n{blast_radius[:2000]}"

            db_state = "confirmed" if gate == "promote" else "review"

            finding_id = self.findings_db.add_finding(
                target=state.target,
                vuln_type=vuln_type,
                severity=severity,
                endpoint=endpoint,
                parameter=parameter,
                payload=payload,
                evidence=full_evidence[:5000],
                cvss_score=cvss,
                confidence=confidence,
                poc=str(poc)[:5000],
                scan_id=state.scan_id,
                state=db_state,
                platform=self.config.targets[0].platform if self.config.targets else "",
            )

            if finding_id:
                logger.info(f"Finding #{finding_id}: {vuln_type} on {endpoint} [{severity}]")

                vuln_id = f"vuln-{finding_id}-{vuln_type}"
                ep_id = f"{state.target}:GET:{endpoint}" if endpoint else state.target
                self.knowledge_graph.add_vulnerability(
                    vuln_id, ep_id, vuln_type, severity,
                    state=VulnState.CONFIRMED if gate == "promote" else VulnState.TESTING,
                    confidence=confidence, payload=payload,
                )

                doc_content = (
                    f"{vuln_type} vulnerability in {endpoint} parameter {parameter} "
                    f"on {state.target}. Severity: {severity}. "
                    f"Payload: {payload}. Impact: {finding.get('impact', '')} "
                    f"Tech: {' '.join(state.tech_stack[:3])}"
                )
                self.vector_store.add(
                    f"finding-{finding_id}",
                    doc_content,
                    {"vuln_type": vuln_type, "target": state.target, "severity": severity},
                )

                if gate == "promote":
                    self.pattern_db.add_pattern(
                        vuln_class=vuln_type,
                        tech_stack=finding.get("tech_stack", state.tech_stack),
                        payload=payload,
                        endpoint_pattern=endpoint,
                        waf_bypass=finding.get("waf_bypass", ""),
                        notes=f"Confidence: {confidence} | Blast: {blast_radius[:100]}",
                    )

        # Also save unvalidated confirmed vulns
        for vuln in state.confirmed_vulns:
            if isinstance(vuln, dict) and vuln not in state.validated_findings:
                self.findings_db.add_finding(
                    target=state.target,
                    vuln_type=vuln.get("vuln_type", "unknown"),
                    severity=vuln.get("severity", "medium"),
                    endpoint=vuln.get("endpoint", ""),
                    parameter=vuln.get("parameter", ""),
                    payload=vuln.get("payload", ""),
                    confidence=vuln.get("confidence", 0),
                    scan_id=state.scan_id,
                    state="unvalidated",
                )

    def _persist_graph(self, state: PipelineState) -> None:
        """Save all graphs to disk."""
        self.knowledge_graph.save()
        self.pattern_db.save()
        self.causal_graph.save()
        logger.info(f"Graphs saved — KG: {self.knowledge_graph.get_stats()}, "
                    f"Causal: {self.causal_graph.get_stats()}")

    # ===== CONTINUOUS HUNT =====

    async def run_continuous_hunt(self, targets: list[str],
                                   max_cycles: int = 25) -> list[PipelineState]:
        """24/7 continuous hunting loop with P-E-R decision making."""
        results = []
        cycle = 0

        while cycle < max_cycles:
            for target in targets:
                cycle += 1
                if cycle > max_cycles:
                    break

                logger.info(f"[HUNT CYCLE {cycle}/{max_cycles}] Target: {target}")
                self.audit_log.log("FLOW", "orchestrator", f"Hunt cycle {cycle}: {target}")

                state = await self.run_full_scan(target)
                results.append(state)

                decision = await self._get_orchestrator_decision(state, results)
                self.audit_log.log("PLAN", "orchestrator", f"Decision: {decision}")

                if decision.get("action") == "pause":
                    logger.info("Orchestrator recommends pause")
                    break

        return results

    async def _get_orchestrator_decision(self, current: PipelineState,
                                          history: list[PipelineState]) -> dict:
        """Use LLM to decide next action in continuous hunt mode."""
        try:
            total_findings = sum(len(r.validated_findings) for r in history)
            response = await self.llm_router.complete(
                agent_name="orchestrator",
                messages=[
                    {"role": "system", "content": """You are the AEGIS orchestrator brain.
Analyze scan results and decide the next action.
Respond with JSON: {"action": "deep_dive"|"next_target"|"pause", "reason": "..."}"""},
                    {"role": "user", "content": json.dumps({
                        "target": current.target,
                        "findings_this_scan": len(current.validated_findings),
                        "total_findings_all_scans": total_findings,
                        "phases_completed": list(current.phase_results.keys()),
                        "scan_count": len(history),
                        "knowledge_graph": self.knowledge_graph.get_stats(),
                        "causal_graph": self.causal_graph.get_stats(),
                        "failed_hypotheses_count": len(current.failed_hypotheses),
                        "untested_endpoints": len(self.knowledge_graph.get_untested_endpoints()),
                    }, default=str)},
                ],
                temperature=0.3,
            )
            start = response.content.find("{")
            end = response.content.rfind("}") + 1
            if start >= 0 and end > start:
                return json.loads(response.content[start:end])
        except Exception:
            pass
        return {"action": "next_target", "reason": "default"}

    async def _notify_findings(self, state: PipelineState) -> None:
        """Send notifications for confirmed findings."""
        from aegis.notifications.notifier import Notifier
        notifier = Notifier(self.config)
        for finding in state.validated_findings:
            await notifier.notify_vulnerability(finding, state.target)
        await notifier.notify_scan_complete(
            state.target, len(state.validated_findings),
            time.time() - state.start_time,
        )

    def _check_operator_bump(self) -> str:
        """Check for and consume the operator bump file (mid-run guidance injection).

        Drop a file at data_dir/operator_bump.txt during a scan to inject
        human guidance into the next phase iteration without restarting.
        The file is consumed (deleted) after being read.
        """
        if not self._bump_file:
            return ""
        try:
            from pathlib import Path
            path = Path(self._bump_file)
            if path.exists():
                content = path.read_text().strip()
                path.unlink()  # Consume — delete after reading
                return content
        except Exception:
            pass
        return ""

    def _extract_waf_bypass_inputs(self, detected_waf: str, state) -> list[dict]:
        """Build hypothesis inputs from episodic WAF bypass data.

        Pulls three sources:
        1. get_waf_bypass_insights() — free-text insights from successful episodes
        2. get_winning_strategies(waf=...) — full step sequences that beat this WAF
        3. PatternDB patterns with waf_bypass field set
        """
        inputs: list[dict] = []

        # 1. Episodic bypass insights → payload-enriched hypotheses
        if detected_waf:
            insights = self.episodic_memory.get_waf_bypass_insights(detected_waf)
            if insights:
                inputs.append({
                    "type": "waf_bypass",
                    "source": "waf_bypass",
                    "waf": detected_waf,
                    "bypass_insights": insights[:20],
                    "confidence": 0.6,
                })

        # 2. Winning strategies that beat this WAF → replay as hypotheses
        strategies = self.episodic_memory.get_winning_strategies(waf=detected_waf) if detected_waf else []
        if not strategies:
            strategies = self.episodic_memory.get_winning_strategies()[:5]
        for strat in strategies[:10]:
            payloads = []
            for step in strat.get("steps", []):
                desc = step.get("description", "")
                if any(kw in desc.lower() for kw in ("payload", "inject", "bypass", "encoded", "mutation")):
                    payloads.append(desc)
            strat_insights = strat.get("key_insights", [])
            if payloads or strat_insights:
                inputs.append({
                    "type": "waf_bypass_strategy",
                    "source": "waf_bypass",
                    "waf": detected_waf or strat.get("context", {}).get("waf", ""),
                    "vuln_type": strat.get("vuln_type", ""),
                    "endpoint": strat.get("endpoint", ""),
                    "successful_payloads": payloads,
                    "bypass_insights": strat_insights,
                    "confidence": 0.65,
                })

        # 3. PatternDB entries with waf_bypass field
        try:
            for pattern in self.pattern_db.get_patterns():
                waf_bypass = pattern.get("waf_bypass", "") if isinstance(pattern, dict) else getattr(pattern, "waf_bypass", "")
                if waf_bypass:
                    inputs.append({
                        "type": "waf_bypass_pattern",
                        "source": "waf_bypass",
                        "waf": detected_waf,
                        "waf_bypass_technique": waf_bypass,
                        "vuln_type": pattern.get("vuln_type", "") if isinstance(pattern, dict) else getattr(pattern, "vuln_type", ""),
                        "endpoint_pattern": pattern.get("endpoint_pattern", "") if isinstance(pattern, dict) else getattr(pattern, "endpoint_pattern", ""),
                        "confidence": 0.55,
                    })
        except Exception:
            pass

        return inputs

    def _extract_tech_stack(self, recon_data: dict) -> list[str]:
        """Extract technology list from recon data."""
        techs = []
        tech_data = recon_data.get("technologies", {})
        if isinstance(tech_data, dict):
            techs.extend(str(v) for v in tech_data.values() if v)
        elif isinstance(tech_data, list):
            techs.extend(str(t) for t in tech_data)

        for host_info in recon_data.get("live_hosts", []):
            if isinstance(host_info, dict):
                techs.extend(host_info.get("tech", []))

        return list(set(t for t in techs if t and len(t) > 1))[:15]

    def cleanup(self) -> None:
        """Clean up resources."""
        self.findings_db.close()
        self.knowledge_graph.save()
        self.pattern_db.save()
        self.causal_graph.save()
        self.oast_manager.deregister()
