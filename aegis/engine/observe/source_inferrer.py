"""SourceInferrer — Infer backend implementation from black-box HTTP behavior.

Role: Primary Runtime.

Mythos-level gap: AEGIS sees HTTP responses but doesn't know *what the backend
is doing*. This module infers framework, ORM, database, and auth patterns from:
  - Response headers and cookies
  - Error message formats and stack trace fragments
  - Response timing distributions (N+1, existence-check bimodal)
  - API response shapes

This gives HypothesisGenerator ORM-specific payloads, timing-oracle IDOR
hypotheses, and framework-specific attack paths — without any source access.

Usage:
    inferrer = SourceInferrer()
    inference = inferrer.analyze(world_model, crawl_result)
    # inference.framework = "Django"
    # inference.orm = "Django ORM"
    # inference.timing_patterns[0].existence_check_suspected = True
"""

from __future__ import annotations

import re
import statistics
import logging
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.core.world_model import WorldModel
    from aegis.observe.native_crawler import CrawlResult

logger = logging.getLogger("aegis.observe.source_inferrer")


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class TimingPattern:
    """Statistical summary of response times for a class of request."""
    endpoint_pattern: str         # e.g. /api/users/{id}
    sample_count: int
    mean_ms: float
    std_dev_ms: float
    min_ms: float
    max_ms: float
    n_plus_one_suspected: bool    # high std_dev on list endpoints relative to mean
    existence_check_suspected: bool  # bimodal: fast (miss) vs slow (hit)
    bimodal_fast_ms: float = 0.0
    bimodal_slow_ms: float = 0.0


@dataclass
class SourceInference:
    """Inferred backend implementation from black-box analysis."""
    framework: str = "unknown"
    framework_confidence: float = 0.0
    orm: str = "unknown"
    orm_confidence: float = 0.0
    database: str = "unknown"
    database_confidence: float = 0.0
    auth_pattern: str = "unknown"
    timing_patterns: list[TimingPattern] = field(default_factory=list)
    error_signatures: list[str] = field(default_factory=list)
    overall_confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)

    def to_hypothesis_inputs(self) -> list[dict]:
        """Convert inference to hypothesis_inputs format for HypothesisGenerator."""
        inputs = []

        # Timing-oracle IDOR hypotheses
        for tp in self.timing_patterns:
            if tp.existence_check_suspected:
                inputs.append({
                    "type": "timing_oracle_idor",
                    "endpoint_pattern": tp.endpoint_pattern,
                    "fast_ms": tp.bimodal_fast_ms,
                    "slow_ms": tp.bimodal_slow_ms,
                    "confidence": 0.75,
                    "evidence": f"bimodal timing: {tp.bimodal_fast_ms:.0f}ms (miss) vs {tp.bimodal_slow_ms:.0f}ms (hit)",
                    "source": "source_inferrer",
                })

        # Framework-specific hypothesis inputs
        if self.framework != "unknown" and self.framework_confidence >= 0.6:
            inputs.append({
                "type": "framework_inference",
                "framework": self.framework,
                "orm": self.orm,
                "database": self.database,
                "auth_pattern": self.auth_pattern,
                "confidence": self.framework_confidence,
                "evidence": "; ".join(self.evidence[:5]),
                "source": "source_inferrer",
            })

        return inputs

    def to_dict(self) -> dict:
        return {
            "framework": self.framework,
            "framework_confidence": self.framework_confidence,
            "orm": self.orm,
            "orm_confidence": self.orm_confidence,
            "database": self.database,
            "database_confidence": self.database_confidence,
            "auth_pattern": self.auth_pattern,
            "timing_patterns": [
                {
                    "endpoint_pattern": tp.endpoint_pattern,
                    "mean_ms": tp.mean_ms,
                    "n_plus_one_suspected": tp.n_plus_one_suspected,
                    "existence_check_suspected": tp.existence_check_suspected,
                }
                for tp in self.timing_patterns
            ],
            "error_signatures": self.error_signatures,
            "overall_confidence": self.overall_confidence,
            "evidence": self.evidence,
        }


# ── Detection rules ──────────────────────────────────────────────────────────

# (header_name_lower, value_pattern, framework, confidence_boost)
_FRAMEWORK_HEADER_RULES: list[tuple[str, re.Pattern, str, float]] = [
    ("x-powered-by",   re.compile(r"express",        re.I), "Express",   0.7),
    ("x-powered-by",   re.compile(r"php",            re.I), "Laravel",   0.4),  # or raw PHP
    ("x-powered-by",   re.compile(r"asp\.net",       re.I), "ASP.NET",   0.7),
    ("server",         re.compile(r"gunicorn|uwsgi",  re.I), "Django",    0.3),
    ("server",         re.compile(r"puma|unicorn",    re.I), "Rails",     0.4),
    ("server",         re.compile(r"jetty|tomcat",    re.I), "Spring",    0.5),
    ("x-frame-options",re.compile(r"sameorigin",      re.I), "Django",    0.2),
    ("vary",           re.compile(r"accept",          re.I), "DRF",       0.1),
]

# (cookie_name_pattern, framework, confidence_boost)
_FRAMEWORK_COOKIE_RULES: list[tuple[re.Pattern, str, float]] = [
    (re.compile(r"csrftoken",       re.I), "Django",  0.6),
    (re.compile(r"laravel_session", re.I), "Laravel", 0.7),
    (re.compile(r"_rails_session", re.I),  "Rails",   0.7),
    (re.compile(r"JSESSIONID",     re.I),  "Spring",  0.6),
    (re.compile(r"ASP\.NET_SessionId", re.I), "ASP.NET", 0.7),
    (re.compile(r"connect\.sid",   re.I),  "Express", 0.6),
    (re.compile(r"wp_settings",    re.I),  "WordPress", 0.8),
]

# (body_pattern, framework, confidence_boost)
_FRAMEWORK_BODY_RULES: list[tuple[re.Pattern, str, float]] = [
    (re.compile(r"django\.core|django\.db|django\.http",    re.I), "Django",    0.9),
    (re.compile(r"ActionController|ActionDispatch",         re.I), "Rails",     0.9),
    (re.compile(r"Illuminate\\|laravel",                    re.I), "Laravel",   0.9),
    (re.compile(r"Whitelabel Error Page|Spring Boot",        re.I), "Spring",   0.9),
    (re.compile(r"Cannot GET |Cannot POST ",                      ), "Express",  0.8),
    (re.compile(r"SQLSTATE\[",                              re.I), "Laravel",   0.5),
    (re.compile(r"traceback \(most recent call last\)",     re.I), "Django",    0.4),  # Python
    (re.compile(r"struts\.action|struts2",                  re.I), "Struts",    0.9),
]

# ORM → database mapping (most likely)
_ORM_TO_DB: dict[str, str] = {
    "Django ORM":   "PostgreSQL",   # Django default
    "ActiveRecord": "MySQL",        # Rails default
    "Hibernate":    "PostgreSQL",
    "Sequelize":    "MySQL",
    "TypeORM":      "PostgreSQL",
    "Eloquent":     "MySQL",        # Laravel
    "SQLAlchemy":   "PostgreSQL",
}

# Database error fingerprints
_DB_ERROR_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"PG::.*Error|psycopg2|PostgreSQL",           re.I), "PostgreSQL"),
    (re.compile(r"mysql_fetch|You have an error in your SQL", re.I), "MySQL"),
    (re.compile(r"MSSQL|Microsoft SQL|SqlException",          re.I), "MSSQL"),
    (re.compile(r"SQLite3::Exception|sqlite3\.OperationalError", re.I), "SQLite"),
    (re.compile(r"MongoError|MongoServerError",               re.I), "MongoDB"),
    (re.compile(r"ORA-\d{5}",                                 re.I), "Oracle"),
]

# Auth pattern detection
_AUTH_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"Bearer\s+ey[A-Za-z0-9_-]+",    re.I), "JWT"),
    (re.compile(r"authorization.*bearer",         re.I), "JWT"),
    (re.compile(r"x-api-key",                    re.I), "API-key"),
    (re.compile(r"oauth.*token|access_token",     re.I), "OAuth2"),
]


# ── Main class ───────────────────────────────────────────────────────────────

class SourceInferrer:
    """Infers backend implementation from observed HTTP behavior.

    Purely passive — reads from WorldModel's collected exchanges and
    CrawlResult's discovered endpoints. Makes no additional HTTP requests.
    """

    def analyze(
        self,
        world_model: "WorldModel",
        crawl_result: "CrawlResult",
    ) -> SourceInference:
        """Produce a SourceInference from observed traffic.

        Args:
            world_model: WorldModel populated by NativeCrawler
            crawl_result: CrawlResult from NativeCrawler.crawl()

        Returns:
            SourceInference with framework, ORM, DB, timing patterns
        """
        inference = SourceInference()

        # Gather all HTTP exchanges from WorldModel's app_state
        exchanges = self._collect_exchanges(world_model)
        if not exchanges:
            logger.debug("SourceInferrer: no exchanges to analyze")
            return inference

        # 1. Framework detection
        framework, fw_conf, fw_evidence = self._infer_framework(exchanges)
        inference.framework = framework
        inference.framework_confidence = fw_conf
        inference.evidence.extend(fw_evidence)

        # 2. ORM detection (from framework + error signatures)
        error_sigs = self._detect_error_signatures(exchanges)
        inference.error_signatures = error_sigs
        orm, orm_conf = self._infer_orm(framework, error_sigs)
        inference.orm = orm
        inference.orm_confidence = orm_conf

        # 3. Database detection
        db, db_conf = self._infer_database(error_sigs, orm)
        inference.database = db
        inference.database_confidence = db_conf

        # 4. Auth pattern detection
        inference.auth_pattern = self._infer_auth_pattern(exchanges, crawl_result)

        # 5. Timing analysis
        inference.timing_patterns = self._analyze_timing(crawl_result)

        # Overall confidence
        inference.overall_confidence = (fw_conf + orm_conf + db_conf) / 3.0

        logger.info(
            f"SourceInferrer: framework={framework}({fw_conf:.2f}) "
            f"orm={orm}({orm_conf:.2f}) db={db}({db_conf:.2f}) "
            f"timing_patterns={len(inference.timing_patterns)}"
        )
        return inference

    # ── Private: collection ──────────────────────────────────────────────────

    def _collect_exchanges(self, world_model: "WorldModel") -> list[dict]:
        """Extract exchange records from WorldModel's app_state history."""
        exchanges = []
        try:
            # AppStateModel stores observed exchanges as _states/_transitions
            app_state = world_model.app_state
            # Access internal _exchanges list if present
            if hasattr(app_state, "_exchanges"):
                exchanges = list(app_state._exchanges)
            elif hasattr(app_state, "_transitions"):
                # Reconstruct from transition objects
                for t in app_state._transitions:
                    if hasattr(t, "__dict__"):
                        exchanges.append(t.__dict__)
        except Exception as e:
            logger.debug(f"SourceInferrer: exchange collection error: {e}")
        return exchanges

    # ── Private: framework ───────────────────────────────────────────────────

    def _infer_framework(
        self, exchanges: list[dict]
    ) -> tuple[str, float, list[str]]:
        """Score all frameworks across all exchanges and return best match."""
        scores: dict[str, float] = {}
        evidence: list[str] = []

        for exc in exchanges:
            resp_headers: dict = exc.get("response_headers", {}) or {}
            resp_body: str = exc.get("response_body", "") or ""
            cookies: str = resp_headers.get("set-cookie", "") or ""

            # Header rules
            for hname, pattern, fw, boost in _FRAMEWORK_HEADER_RULES:
                val = resp_headers.get(hname, "") or resp_headers.get(hname.title(), "")
                if val and pattern.search(val):
                    scores[fw] = scores.get(fw, 0) + boost
                    ev = f"Header {hname}: {val!r} → {fw}"
                    if ev not in evidence:
                        evidence.append(ev)

            # Cookie rules
            for pattern, fw, boost in _FRAMEWORK_COOKIE_RULES:
                if pattern.search(cookies):
                    scores[fw] = scores.get(fw, 0) + boost
                    ev = f"Cookie pattern {pattern.pattern} → {fw}"
                    if ev not in evidence:
                        evidence.append(ev)

            # Body rules (only on error responses to limit false positives)
            status = exc.get("status_code", 200)
            if status >= 400 or "error" in resp_body.lower()[:200]:
                for pattern, fw, boost in _FRAMEWORK_BODY_RULES:
                    if pattern.search(resp_body[:3000]):
                        scores[fw] = scores.get(fw, 0) + boost
                        ev = f"Body pattern {pattern.pattern[:40]} → {fw}"
                        if ev not in evidence:
                            evidence.append(ev)

        if not scores:
            return "unknown", 0.0, []

        best = max(scores, key=lambda k: scores[k])
        # Normalise: cap at 1.0, require at least 0.4 to claim detection
        conf = min(scores[best] / 2.0, 1.0)
        if conf < 0.3:
            return "unknown", conf, evidence
        return best, conf, evidence

    # ── Private: ORM ─────────────────────────────────────────────────────────

    def _infer_orm(self, framework: str, error_sigs: list[str]) -> tuple[str, float]:
        """Map framework → most likely ORM; adjust from error signatures."""
        _fw_to_orm = {
            "Django":   ("Django ORM",   0.8),
            "Rails":    ("ActiveRecord", 0.8),
            "Laravel":  ("Eloquent",     0.8),
            "Spring":   ("Hibernate",    0.6),
            "Express":  ("Sequelize",    0.4),   # or Mongoose, Knex — less certain
            "ASP.NET":  ("Entity Framework", 0.6),
            "Struts":   ("Hibernate",    0.5),
        }
        orm, conf = _fw_to_orm.get(framework, ("unknown", 0.0))

        # Boost from error signatures
        sig_text = " ".join(error_sigs).lower()
        if "sequelize" in sig_text:
            orm, conf = "Sequelize", 0.9
        elif "typeorm" in sig_text:
            orm, conf = "TypeORM", 0.9
        elif "sqlalchemy" in sig_text:
            orm, conf = "SQLAlchemy", 0.9
        elif "activerecord" in sig_text:
            orm, conf = "ActiveRecord", 0.95
        elif "hibernate" in sig_text:
            orm, conf = "Hibernate", 0.9

        return orm, conf

    # ── Private: database ────────────────────────────────────────────────────

    def _infer_database(self, error_sigs: list[str], orm: str) -> tuple[str, float]:
        """Detect database from error messages; fall back to ORM default."""
        sig_text = " ".join(error_sigs)

        for pattern, db in _DB_ERROR_PATTERNS:
            if pattern.search(sig_text):
                return db, 0.9

        # Fall back to ORM default
        db = _ORM_TO_DB.get(orm, "unknown")
        conf = 0.4 if db != "unknown" else 0.0
        return db, conf

    # ── Private: error signatures ────────────────────────────────────────────

    def _detect_error_signatures(self, exchanges: list[dict]) -> list[str]:
        """Extract framework/ORM/DB fingerprint strings from error responses."""
        sigs: list[str] = []
        seen: set[str] = set()

        for exc in exchanges:
            status = exc.get("status_code", 200)
            body = exc.get("response_body", "") or ""
            if status < 400 or not body:
                continue

            # Extract lines that look like stack trace or error identifiers
            for line in body.splitlines():
                line = line.strip()
                # Skip empty or very long lines (JS minified, HTML)
                if not line or len(line) > 200 or len(line) < 5:
                    continue
                # Must contain a dotted module path or known error keyword
                if (re.search(r'[A-Z][a-z]+\.[A-Z][a-z]|Error:|Exception:', line)
                        and line not in seen):
                    seen.add(line)
                    sigs.append(line[:120])
                    if len(sigs) >= 20:
                        return sigs

        return sigs

    # ── Private: auth pattern ────────────────────────────────────────────────

    def _infer_auth_pattern(
        self, exchanges: list[dict], crawl_result: "CrawlResult"
    ) -> str:
        """Detect authentication pattern from headers and cookies."""
        has_jwt = False
        has_session = False
        has_api_key = False
        has_oauth = False

        for exc in exchanges:
            headers = exc.get("request_headers", {}) or {}
            resp_headers = exc.get("response_headers", {}) or {}

            auth_hdr = headers.get("authorization", "") or headers.get("Authorization", "")
            cookies = resp_headers.get("set-cookie", "") or ""
            resp_body = exc.get("response_body", "") or ""

            for pattern, ptype in _AUTH_PATTERNS:
                target = auth_hdr + " " + resp_body[:500]
                if pattern.search(target):
                    if ptype == "JWT":
                        has_jwt = True
                    elif ptype == "API-key":
                        has_api_key = True
                    elif ptype == "OAuth2":
                        has_oauth = True

            if re.search(r"session_id|sessionid|PHPSESSID", cookies, re.I):
                has_session = True

        parts = []
        if has_jwt:
            parts.append("JWT")
        if has_oauth:
            parts.append("OAuth2")
        if has_api_key:
            parts.append("API-key")
        if has_session:
            parts.append("session")

        return "+".join(parts) if parts else "unknown"

    # ── Private: timing ──────────────────────────────────────────────────────

    def _analyze_timing(self, crawl_result: "CrawlResult") -> list[TimingPattern]:
        """Detect N+1 and existence-check bimodal timing patterns."""
        patterns: list[TimingPattern] = []

        # Group endpoints by generalised pattern (/api/users/42 → /api/users/{id})
        by_pattern: dict[str, list[float]] = {}

        endpoints = getattr(crawl_result, "endpoints", []) or []
        for ep in endpoints:
            rt = getattr(ep, "response_time_ms", None)
            if rt is None and isinstance(ep, dict):
                rt = ep.get("response_time_ms")
            if rt is None or rt <= 0:
                continue

            url = getattr(ep, "url", None) or ep.get("url", "")
            pat = re.sub(r"/\d{1,12}", "/{id}", url)
            pat = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27}", "/{uuid}", pat, flags=re.I)
            by_pattern.setdefault(pat, []).append(float(rt))

        for pat, times in by_pattern.items():
            if len(times) < 3:
                continue

            mean = statistics.mean(times)
            std = statistics.stdev(times) if len(times) > 1 else 0.0
            mn = min(times)
            mx = max(times)

            # N+1 suspected: high coefficient of variation on a list endpoint
            n_plus_one = (
                std / mean > 0.5
                and "{id}" not in pat
                and mean > 50
            )

            # Existence-check bimodal: two clear clusters
            existence_check = False
            fast_ms = 0.0
            slow_ms = 0.0
            if len(times) >= 5 and "{id}" in pat:
                sorted_times = sorted(times)
                mid = len(sorted_times) // 2
                lower_mean = statistics.mean(sorted_times[:mid])
                upper_mean = statistics.mean(sorted_times[mid:])
                ratio = upper_mean / lower_mean if lower_mean > 0 else 1
                # Bimodal if upper cluster is ≥2× lower cluster
                if ratio >= 2.0 and lower_mean < 100:
                    existence_check = True
                    fast_ms = lower_mean
                    slow_ms = upper_mean

            patterns.append(TimingPattern(
                endpoint_pattern=pat,
                sample_count=len(times),
                mean_ms=mean,
                std_dev_ms=std,
                min_ms=mn,
                max_ms=mx,
                n_plus_one_suspected=n_plus_one,
                existence_check_suspected=existence_check,
                bimodal_fast_ms=fast_ms,
                bimodal_slow_ms=slow_ms,
            ))

        return patterns
