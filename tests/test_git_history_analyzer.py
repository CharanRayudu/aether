"""Tests for GitHistoryAnalyzer — git history security analysis."""

from aegis.engine.observe.git_history_analyzer import (
    GitHistoryAnalyzer,
    GitAnalysisResult,
    SecurityCommit,
    ChangeHotspot,
    _SECURITY_KEYWORDS,
)


def test_filter_security_commits():
    analyzer = GitHistoryAnalyzer(repo_path=".")
    commits = [
        {"sha": "aaa", "author": "dev", "date": "2025-01-01", "message": "fix SQL injection in login", "files": ["auth.py"]},
        {"sha": "bbb", "author": "dev", "date": "2025-01-02", "message": "add new feature", "files": ["feature.py"]},
        {"sha": "ccc", "author": "dev", "date": "2025-01-03", "message": "CVE-2024-1234 patch sanitize input", "files": ["input.py"]},
    ]
    sec = analyzer._filter_security_commits(commits)
    assert len(sec) == 2
    shas = {s.sha for s in sec}
    assert "aaa" in shas
    assert "ccc" in shas
    assert "bbb" not in shas
    assert "fix" in sec[0].keywords_matched
    assert "cve" in sec[1].keywords_matched or "sanitize" in sec[1].keywords_matched


def test_find_reverted_fixes():
    analyzer = GitHistoryAnalyzer(repo_path=".")
    all_commits = [
        {"sha": "aaa1234bbb", "author": "dev", "date": "2025-01-01", "message": "fix xss vuln", "files": ["views.py"]},
        {"sha": "ccc5678ddd", "author": "dev", "date": "2025-01-02", "message": "Revert commit aaa1234bbb", "files": ["views.py"]},
        {"sha": "eee9012fff", "author": "dev", "date": "2025-01-03", "message": "Revert ddd0000", "files": ["other.py"]},
    ]
    sec_commits = [SecurityCommit(sha="aaa1234bbb", message="fix xss vuln", author="dev", date="2025-01-01")]
    reverted = analyzer._find_reverted_fixes(all_commits, sec_commits)
    assert len(reverted) == 1
    assert reverted[0].sha == "ccc5678ddd"
    assert reverted[0].is_revert


def test_compute_hotspots():
    analyzer = GitHistoryAnalyzer(repo_path=".")
    commits = [
        {"sha": "a", "author": "dev", "date": "d", "message": "fix auth bypass", "files": ["auth/login.py"]},
        {"sha": "b", "author": "dev", "date": "d", "message": "refactor auth", "files": ["auth/login.py"]},
        {"sha": "c", "author": "dev", "date": "d", "message": "add tests", "files": ["tests/test_login.py"]},
    ]
    hotspots = analyzer._compute_hotspots(commits)
    auth_hotspots = [h for h in hotspots if "auth" in h.file_path]
    assert auth_hotspots, "auth/login.py should be a hotspot"
    assert auth_hotspots[0].security_change_count >= 1


def test_patch_gap_analysis():
    analyzer = GitHistoryAnalyzer(repo_path=".")
    sec_commits = [
        SecurityCommit(sha="a", message="fix xss", author="dev", date="d1",
                       keywords_matched=["fix", "xss"], files_changed=["views.py"]),
        SecurityCommit(sha="b", message="fix another xss", author="dev", date="d2",
                       keywords_matched=["fix", "xss"], files_changed=["views.py"]),
    ]
    gaps = analyzer._compute_patch_gaps(sec_commits)
    xss_gaps = [g for g in gaps if g["keyword"] == "xss"]
    assert xss_gaps, "Should detect recurring xss fix pattern"
    assert xss_gaps[0]["commit_count"] == 2


def test_hypothesis_inputs_from_reverted_fix():
    analyzer = GitHistoryAnalyzer(repo_path=".")
    result = GitAnalysisResult(
        reverted_fixes=[SecurityCommit(
            sha="bbb", message="Revert aaa", author="dev", date="d",
            is_revert=True, reverts_sha="aaa", files_changed=["auth.py"],
        )],
        hotspots=[ChangeHotspot("auth.py", 5, 3, 0.8)],
    )
    inputs = analyzer._to_hypothesis_inputs(result)
    reverted = [i for i in inputs if i["type"] == "git_reverted_fix"]
    assert len(reverted) == 1
    assert reverted[0]["confidence"] == 0.75

    hotspot = [i for i in inputs if i["type"] == "git_security_hotspot"]
    assert len(hotspot) == 1


def test_extract_reverted_sha():
    assert GitHistoryAnalyzer._extract_reverted_sha("Revert abc1234") == "abc1234"
    assert GitHistoryAnalyzer._extract_reverted_sha("Revert commit abc1234def") == "abc1234def"
    assert GitHistoryAnalyzer._extract_reverted_sha("No revert here") == ""
