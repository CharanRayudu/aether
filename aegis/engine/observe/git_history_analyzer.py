"""GitHistoryAnalyzer — Security-relevant git history analysis.

Role: Optional Runtime (only activates when a git repo URL/path is provided).

When the target is open-source or source is available, analyses git history to
find security-relevant signals:

    1. Security commit detection — commits mentioning fix/vuln/CVE/sanitize/escape
    2. Revert detection — reverted security fixes = likely still vulnerable
    3. Change hotspots — files with high churn in auth/crypto/input-handling paths
    4. Patch gap analysis — time between report and fix → prioritise similar patterns
"""

from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.observe.git_history_analyzer")

_SECURITY_KEYWORDS: set[str] = {
    "fix", "vuln", "cve", "security", "sanitize", "escape", "validate",
    "xss", "sqli", "injection", "csrf", "ssrf", "idor", "auth",
    "bypass", "privilege", "overflow", "rce", "deserialization",
    "patch", "hotfix", "remediat",
}

_SENSITIVE_PATH_PATTERNS: list[re.Pattern] = [
    re.compile(r"auth", re.I),
    re.compile(r"crypt", re.I),
    re.compile(r"session", re.I),
    re.compile(r"password", re.I),
    re.compile(r"token", re.I),
    re.compile(r"sanitiz", re.I),
    re.compile(r"valid", re.I),
    re.compile(r"input", re.I),
    re.compile(r"middleware", re.I),
    re.compile(r"permission", re.I),
    re.compile(r"access.?control", re.I),
]


@dataclass
class SecurityCommit:
    sha: str
    message: str
    author: str
    date: str
    keywords_matched: list[str] = field(default_factory=list)
    files_changed: list[str] = field(default_factory=list)
    is_revert: bool = False
    reverts_sha: str = ""


@dataclass
class ChangeHotspot:
    file_path: str
    change_count: int
    security_change_count: int
    sensitivity_score: float


@dataclass
class GitAnalysisResult:
    security_commits: list[SecurityCommit] = field(default_factory=list)
    reverted_fixes: list[SecurityCommit] = field(default_factory=list)
    hotspots: list[ChangeHotspot] = field(default_factory=list)
    patch_gaps: list[dict] = field(default_factory=list)
    hypothesis_inputs: list[dict] = field(default_factory=list)


class GitHistoryAnalyzer:
    """Analyses git history of a local repo clone for security signals."""

    def __init__(self, repo_path: str, max_commits: int = 500):
        self.repo_path = Path(repo_path)
        self.max_commits = max_commits

    def analyze(self) -> GitAnalysisResult:
        if not (self.repo_path / ".git").exists():
            logger.info("[git-history] No .git directory found, skipping analysis")
            return GitAnalysisResult()

        result = GitAnalysisResult()

        commits = self._get_commit_log()
        security_commits = self._filter_security_commits(commits)
        result.security_commits = security_commits

        result.reverted_fixes = self._find_reverted_fixes(commits, security_commits)
        result.hotspots = self._compute_hotspots(commits)
        result.patch_gaps = self._compute_patch_gaps(security_commits)
        result.hypothesis_inputs = self._to_hypothesis_inputs(result)

        logger.info(
            f"[git-history] Found {len(security_commits)} security commits, "
            f"{len(result.reverted_fixes)} reverted fixes, "
            f"{len(result.hotspots)} hotspots"
        )
        return result

    # ── Git log parsing ───────────────────────────────────────────────────

    def _get_commit_log(self) -> list[dict]:
        """Parse git log into structured dicts."""
        try:
            raw = subprocess.run(
                ["git", "log", f"--max-count={self.max_commits}",
                 "--pretty=format:%H|%an|%ai|%s", "--name-only"],
                cwd=str(self.repo_path),
                capture_output=True, text=True, timeout=30,
            )
            if raw.returncode != 0:
                logger.debug(f"[git-history] git log failed: {raw.stderr}")
                return []
        except Exception as e:
            logger.debug(f"[git-history] git log error: {e}")
            return []

        commits: list[dict] = []
        current: dict | None = None
        for line in raw.stdout.splitlines():
            if "|" in line and len(line.split("|")) >= 4:
                if current:
                    commits.append(current)
                parts = line.split("|", 3)
                current = {
                    "sha": parts[0],
                    "author": parts[1],
                    "date": parts[2],
                    "message": parts[3],
                    "files": [],
                }
            elif current and line.strip():
                current["files"].append(line.strip())
        if current:
            commits.append(current)

        return commits

    def _filter_security_commits(self, commits: list[dict]) -> list[SecurityCommit]:
        results: list[SecurityCommit] = []
        for c in commits:
            msg_lower = c["message"].lower()
            matched = [kw for kw in _SECURITY_KEYWORDS if kw in msg_lower]
            if matched:
                results.append(SecurityCommit(
                    sha=c["sha"],
                    message=c["message"],
                    author=c["author"],
                    date=c["date"],
                    keywords_matched=matched,
                    files_changed=c["files"],
                    is_revert="revert" in msg_lower,
                    reverts_sha=self._extract_reverted_sha(c["message"]),
                ))
        return results

    # ── Revert detection ──────────────────────────────────────────────────

    def _find_reverted_fixes(
        self, all_commits: list[dict], security_commits: list[SecurityCommit]
    ) -> list[SecurityCommit]:
        """Find commits that revert a security fix."""
        sec_shas = {sc.sha for sc in security_commits}
        reverted: list[SecurityCommit] = []

        for c in all_commits:
            msg_lower = c["message"].lower()
            if "revert" not in msg_lower:
                continue
            reverted_sha = self._extract_reverted_sha(c["message"])
            if reverted_sha and any(s.startswith(reverted_sha) for s in sec_shas):
                reverted.append(SecurityCommit(
                    sha=c["sha"],
                    message=c["message"],
                    author=c["author"],
                    date=c["date"],
                    is_revert=True,
                    reverts_sha=reverted_sha,
                    files_changed=c["files"],
                ))

        return reverted

    @staticmethod
    def _extract_reverted_sha(message: str) -> str:
        m = re.search(r'[Rr]evert[s]?\s+(?:commit\s+)?([0-9a-f]{7,40})', message)
        return m.group(1) if m else ""

    # ── Hotspot analysis ──────────────────────────────────────────────────

    def _compute_hotspots(self, commits: list[dict]) -> list[ChangeHotspot]:
        file_changes: dict[str, int] = {}
        file_sec_changes: dict[str, int] = {}

        for c in commits:
            is_sec = any(kw in c["message"].lower() for kw in _SECURITY_KEYWORDS)
            for f in c["files"]:
                file_changes[f] = file_changes.get(f, 0) + 1
                if is_sec:
                    file_sec_changes[f] = file_sec_changes.get(f, 0) + 1

        hotspots: list[ChangeHotspot] = []
        for fpath, count in file_changes.items():
            sensitivity = self._path_sensitivity(fpath)
            sec_count = file_sec_changes.get(fpath, 0)
            if sensitivity > 0 or sec_count > 0:
                hotspots.append(ChangeHotspot(
                    file_path=fpath,
                    change_count=count,
                    security_change_count=sec_count,
                    sensitivity_score=sensitivity + (sec_count * 0.3),
                ))

        hotspots.sort(key=lambda h: h.sensitivity_score, reverse=True)
        return hotspots[:30]

    @staticmethod
    def _path_sensitivity(path: str) -> float:
        score = 0.0
        for pattern in _SENSITIVE_PATH_PATTERNS:
            if pattern.search(path):
                score += 0.4
        return min(score, 1.0)

    # ── Patch gap analysis ────────────────────────────────────────────────

    def _compute_patch_gaps(self, security_commits: list[SecurityCommit]) -> list[dict]:
        """Identify clusters of similar security fixes (potential recurring pattern)."""
        gaps: list[dict] = []
        by_keyword: dict[str, list[SecurityCommit]] = {}
        for sc in security_commits:
            for kw in sc.keywords_matched:
                by_keyword.setdefault(kw, []).append(sc)

        for kw, commits in by_keyword.items():
            if len(commits) >= 2:
                gaps.append({
                    "keyword": kw,
                    "commit_count": len(commits),
                    "files": list({f for c in commits for f in c.files_changed}),
                    "latest_sha": commits[0].sha,
                    "description": f"Recurring '{kw}'-related security changes across {len(commits)} commits",
                })

        return gaps

    # ── Hypothesis input generation ───────────────────────────────────────

    def _to_hypothesis_inputs(self, result: GitAnalysisResult) -> list[dict]:
        inputs: list[dict] = []

        for sc in result.reverted_fixes:
            inputs.append({
                "type": "git_reverted_fix",
                "source": "git_history",
                "sha": sc.reverts_sha,
                "message": sc.message,
                "files": sc.files_changed,
                "description": f"Reverted security fix: {sc.message}",
                "confidence": 0.75,
            })

        for hs in result.hotspots[:10]:
            if hs.security_change_count > 0:
                inputs.append({
                    "type": "git_security_hotspot",
                    "source": "git_history",
                    "file": hs.file_path,
                    "changes": hs.change_count,
                    "security_changes": hs.security_change_count,
                    "description": f"Security hotspot: {hs.file_path} ({hs.security_change_count} sec changes)",
                    "confidence": min(0.7, 0.3 + hs.sensitivity_score),
                })

        for gap in result.patch_gaps:
            inputs.append({
                "type": "git_patch_pattern",
                "source": "git_history",
                "keyword": gap["keyword"],
                "files": gap["files"],
                "description": gap["description"],
                "confidence": 0.5,
            })

        return inputs
