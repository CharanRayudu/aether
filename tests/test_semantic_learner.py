import shutil
from pathlib import Path
from uuid import uuid4

from aegis.memory.episodic_memory import EpisodicMemory, OutcomeType
from aegis.memory.failure_taxonomy import FailureTaxonomy
from aegis.memory.semantic_learner import SemanticLearner
from aegis.memory.technique_genealogy import TechniqueGenealogy


def test_semantic_learner_synthesizes_rules():
    tmp_path = Path(".tmp_test_runs") / f"tmp-{uuid4().hex}"
    tmp_path.mkdir(parents=True, exist_ok=True)
    episodes = EpisodicMemory(str(tmp_path))
    for i in range(3):
        ep = episodes.start_episode(
            title=f"IDOR episode {i}",
            target="example.com",
            vuln_type="idor",
            endpoint=f"/api/users/{i+1}",
            context={"tech_stack": ["Django"]},
        )
        ep.close(OutcomeType.CONFIRMED, severity="high")
        episodes.save_episode(ep)
    learner = SemanticLearner(
        episodic_memory=episodes,
        failure_taxonomy=FailureTaxonomy(str(tmp_path)),
        technique_genealogy=TechniqueGenealogy(str(tmp_path)),
        data_dir=str(tmp_path),
    )
    rules = learner.synthesize(min_episodes=3)
    assert rules
    assert rules[0].action["vuln_type"] == "idor"

    # Dedup test: re-running synthesize should NOT create duplicate rules
    rules2 = learner.synthesize(min_episodes=3)
    all_rule_ids = list(learner._rules.keys())
    assert len(all_rule_ids) == len(set(all_rule_ids)), "Rule IDs should be unique (dedup check)"

    # The second run should update existing rules (merged episodes), not add new
    assert len(learner._rules) == 1, f"Expected 1 rule after dedup, got {len(learner._rules)}"

    shutil.rmtree(tmp_path, ignore_errors=True)


def test_semantic_learner_confidence_decay():
    """Rules applied many times but never confirmed should lose confidence."""
    tmp_path = Path(".tmp_test_runs") / f"tmp-{uuid4().hex}"
    tmp_path.mkdir(parents=True, exist_ok=True)
    episodes = EpisodicMemory(str(tmp_path))
    for i in range(3):
        ep = episodes.start_episode(
            title=f"XSS episode {i}",
            target="example.com",
            vuln_type="xss",
            endpoint=f"/api/comments/{100 + i}",
            context={"tech_stack": ["Express"]},
        )
        ep.close(OutcomeType.CONFIRMED, severity="medium")
        episodes.save_episode(ep)

    learner = SemanticLearner(
        episodic_memory=episodes,
        failure_taxonomy=FailureTaxonomy(str(tmp_path)),
        technique_genealogy=TechniqueGenealogy(str(tmp_path)),
        data_dir=str(tmp_path),
    )
    rules = learner.synthesize(min_episodes=3)
    assert rules
    rule = rules[0]
    original_confidence = rule.confidence

    # Simulate many applications with no confirmations
    rule.times_applied = 10
    rule.times_confirmed = 0

    # Re-synthesize triggers decay
    learner.synthesize(min_episodes=3)
    assert rule.confidence < original_confidence, "Confidence should decay when applied but not confirmed"
    shutil.rmtree(tmp_path, ignore_errors=True)
