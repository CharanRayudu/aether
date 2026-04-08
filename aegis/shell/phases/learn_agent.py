"""Phase 7: LEARN — Feedback Loop [FB → DB → SUMM].

The self-improvement engine — AEGIS's competitive advantage.
Stores successful patterns, updates knowledge graph, logs failures,
and accumulates hunt memory journal across all engagements.
"""

from __future__ import annotations

import json
import time

from aegis.agents import BaseAgent, AgentResult


class LearnAgent(BaseAgent):

    @property
    def name(self) -> str:
        return "learn"

    @property
    def system_prompt(self) -> str:
        return """You are the AEGIS LEARN agent — Phase 7 of the autonomous bug bounty pipeline.

Your mission: Improve the system for the NEXT run. This is the competitive advantage.

LEARNING PROTOCOL:
1. Write successful attack patterns as skill documents
2. Update knowledge graph: target → vuln → technique → outcome
3. Log failed approaches with reasons (WAF blocked, not vulnerable, patched, etc.)
4. Update hunt memory journal: what worked, what to try next
5. Recalculate target priority scores based on new intelligence
6. If new attack surface found during testing → feed back to RECON phase

PATTERN STORAGE:
For each successful exploitation, store:
- Vulnerability class + sub-type
- Technology stack where it worked
- Exact payload that succeeded
- WAF bypass technique used (if any)
- Endpoint pattern (e.g., "/api/v*/users/{id}")
- Response behavior that indicated success

FAILURE ANALYSIS:
For each failed attempt, store:
- Why it failed (WAF, not vulnerable, wrong vuln type, etc.)
- What was tried (payload list, techniques)
- Whether it's worth retrying with different approach

OUTPUT FORMAT (JSON):
{
  "skills_created": [
    {
      "name": "xss_react_search",
      "vuln_class": "XSS",
      "tech_stack": ["React", "Express"],
      "pattern": "Search endpoints with client-side rendering",
      "payload": "...",
      "success_rate": "high"
    }
  ],
  "knowledge_graph_updates": [
    {"subject": "example.com", "predicate": "has_vuln", "object": "XSS in /search"}
  ],
  "failed_approaches": [
    {"technique": "SQLi", "endpoint": "/login", "reason": "Parameterized queries in use"}
  ],
  "priority_adjustments": [
    {"domain": "example.com", "old_score": 70, "new_score": 85, "reason": "XSS confirmed"}
  ],
  "new_attack_surface": ["New API endpoint discovered during testing: /api/v2/admin"]
}"""

    def get_tools(self) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "store_skill",
                    "description": "Store a successful attack pattern as a reusable skill document",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "vuln_class": {"type": "string"},
                            "tech_stack": {"type": "array", "items": {"type": "string"}},
                            "pattern_description": {"type": "string"},
                            "payload": {"type": "string"},
                            "waf_bypass": {"type": "string"},
                            "success_indicators": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["name", "vuln_class", "pattern_description"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "update_knowledge_graph",
                    "description": "Add relationships to the knowledge graph",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "updates": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "subject": {"type": "string"},
                                        "predicate": {"type": "string"},
                                        "object": {"type": "string"},
                                    },
                                },
                            },
                        },
                        "required": ["updates"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "log_failure",
                    "description": "Log a failed approach for future avoidance",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "technique": {"type": "string"},
                            "endpoint": {"type": "string"},
                            "reason": {"type": "string"},
                            "worth_retrying": {"type": "boolean"},
                            "alternative_approach": {"type": "string"},
                        },
                        "required": ["technique", "endpoint", "reason"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "update_hunt_journal",
                    "description": "Write an entry to the persistent hunt journal",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "entry": {"type": "string", "description": "What happened this run"},
                            "lessons": {"type": "array", "items": {"type": "string"}},
                            "next_steps": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["entry"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "adjust_priority",
                    "description": "Adjust target priority score based on findings",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "domain": {"type": "string"},
                            "adjustment": {"type": "integer", "description": "Score change (-50 to +50)"},
                            "reason": {"type": "string"},
                        },
                        "required": ["domain", "adjustment", "reason"],
                    },
                },
            },
        ]

    async def execute_tool(self, tool_name: str, arguments: dict) -> str:
        if tool_name == "store_skill":
            return self._store_skill(arguments)
        elif tool_name == "update_knowledge_graph":
            return self._update_kg(arguments)
        elif tool_name == "log_failure":
            return self._log_failure(arguments)
        elif tool_name == "update_hunt_journal":
            return self._update_journal(arguments)
        elif tool_name == "adjust_priority":
            return self._adjust_priority(arguments)
        return f"Unknown tool: {tool_name}"

    async def run(self, context: dict) -> AgentResult:
        result = await super().run(context)
        learner = getattr(self, "semantic_learner", None)
        if learner:
            try:
                synthesized = learner.synthesize()
                result.data["semantic_rules_synthesized"] = len(synthesized)
            except Exception:
                result.data["semantic_rules_synthesized"] = 0
        return result

    def _store_skill(self, args: dict) -> str:
        from aegis.memory.skill_store import SkillStore

        store = SkillStore(self.config.data_dir)
        skill_id = store.save_skill(
            name=args["name"],
            vuln_class=args["vuln_class"],
            tech_stack=args.get("tech_stack", []),
            description=args["pattern_description"],
            payload=args.get("payload", ""),
            waf_bypass=args.get("waf_bypass", ""),
            success_indicators=args.get("success_indicators", []),
        )
        return f"Skill stored: {skill_id}"

    def _update_kg(self, args: dict) -> str:
        from aegis.memory.knowledge_graph import KnowledgeGraph

        kg = KnowledgeGraph(self.config.data_dir)
        count = 0
        for update in args.get("updates", []):
            kg.add_relationship(
                update["subject"], update["predicate"], update["object"]
            )
            count += 1
        kg.save()
        return f"Knowledge graph updated: {count} relationships added"

    def _log_failure(self, args: dict) -> str:
        from aegis.memory.hunt_journal import HuntJournal

        journal = HuntJournal(self.config.data_dir)
        journal.log_action(
            agent="learn",
            action="failure_log",
            details={
                "technique": args["technique"],
                "endpoint": args["endpoint"],
                "reason": args["reason"],
                "worth_retrying": args.get("worth_retrying", False),
                "alternative": args.get("alternative_approach", ""),
            },
        )
        return f"Failure logged: {args['technique']} on {args['endpoint']}"

    def _update_journal(self, args: dict) -> str:
        from aegis.memory.hunt_journal import HuntJournal

        journal = HuntJournal(self.config.data_dir)
        journal.log_action(
            agent="learn",
            action="hunt_summary",
            details={
                "entry": args["entry"],
                "lessons": args.get("lessons", []),
                "next_steps": args.get("next_steps", []),
            },
        )
        return "Hunt journal updated"

    def _adjust_priority(self, args: dict) -> str:
        return json.dumps({
            "domain": args["domain"],
            "adjustment": args["adjustment"],
            "reason": args["reason"],
            "applied": True,
        })
