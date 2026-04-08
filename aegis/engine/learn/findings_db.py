"""Findings Database — SQLite with FTS5 for full-text search across engagements."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class Finding:
    id: int
    fingerprint: str
    target: str
    vuln_type: str
    severity: str
    endpoint: str
    parameter: str
    payload: str
    evidence: str
    cvss_score: float
    confidence: int
    state: str  # confirmed, false_positive, reported, duplicate, review
    poc: str
    created_at: float
    scan_id: str
    platform: str
    report_url: str


class FindingsDB:
    """Persistent findings store with deduplication and FTS5 search."""

    def __init__(self, data_dir: str):
        self.db_path = os.path.join(data_dir, "findings.db")
        os.makedirs(data_dir, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self) -> None:
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                target TEXT NOT NULL,
                vuln_type TEXT NOT NULL,
                severity TEXT DEFAULT 'medium',
                endpoint TEXT,
                parameter TEXT,
                payload TEXT,
                evidence TEXT,
                cvss_score REAL DEFAULT 0.0,
                confidence INTEGER DEFAULT 0,
                state TEXT DEFAULT 'confirmed',
                poc TEXT,
                created_at REAL,
                scan_id TEXT,
                platform TEXT DEFAULT '',
                report_url TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                started_at REAL,
                completed_at REAL,
                phases_completed TEXT,
                findings_count INTEGER DEFAULT 0,
                status TEXT DEFAULT 'running'
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5(
                target, vuln_type, endpoint, parameter, payload, evidence, poc,
                content='findings',
                content_rowid='id'
            );

            CREATE TRIGGER IF NOT EXISTS findings_ai AFTER INSERT ON findings BEGIN
                INSERT INTO findings_fts(rowid, target, vuln_type, endpoint, parameter, payload, evidence, poc)
                VALUES (new.id, new.target, new.vuln_type, new.endpoint, new.parameter, new.payload, new.evidence, new.poc);
            END;
        """)
        self.conn.commit()

    def _fingerprint(self, vuln_type: str, endpoint: str, method: str, parameter: str) -> str:
        raw = f"{vuln_type}:{endpoint}:{method}:{parameter}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def add_finding(self, target: str, vuln_type: str, severity: str,
                    endpoint: str, parameter: str = "", payload: str = "",
                    evidence: str = "", cvss_score: float = 0.0,
                    confidence: int = 0, poc: str = "",
                    scan_id: str = "", state: str = "confirmed",
                    platform: str = "") -> int | None:
        """Add a finding. Returns ID or None if duplicate."""
        fp = self._fingerprint(vuln_type, endpoint, "GET", parameter)

        try:
            cursor = self.conn.execute("""
                INSERT INTO findings (fingerprint, target, vuln_type, severity,
                    endpoint, parameter, payload, evidence, cvss_score, confidence,
                    state, poc, created_at, scan_id, platform)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (fp, target, vuln_type, severity, endpoint, parameter,
                  payload, evidence, cvss_score, confidence, state, poc,
                  time.time(), scan_id, platform))
            self.conn.commit()
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            return None  # Duplicate

    def get_finding(self, finding_id: int) -> Finding | None:
        row = self.conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row:
            return Finding(**dict(row))
        return None

    def get_findings(self, target: str = "", severity: str = "",
                     state: str = "", limit: int = 100) -> list[Finding]:
        query = "SELECT * FROM findings WHERE 1=1"
        params: list = []
        if target:
            query += " AND target = ?"
            params.append(target)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if state:
            query += " AND state = ?"
            params.append(state)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        rows = self.conn.execute(query, params).fetchall()
        return [Finding(**dict(r)) for r in rows]

    def search(self, query: str, limit: int = 50) -> list[Finding]:
        """Full-text search across all findings using FTS5."""
        rows = self.conn.execute("""
            SELECT f.* FROM findings f
            JOIN findings_fts fts ON f.id = fts.rowid
            WHERE findings_fts MATCH ?
            LIMIT ?
        """, (query, limit)).fetchall()
        return [Finding(**dict(r)) for r in rows]

    def update_state(self, finding_id: int, state: str) -> None:
        self.conn.execute("UPDATE findings SET state = ? WHERE id = ?", (state, finding_id))
        self.conn.commit()

    def get_stats(self) -> dict:
        total = self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        by_severity = {}
        for row in self.conn.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
            by_severity[row[0]] = row[1]
        by_state = {}
        for row in self.conn.execute("SELECT state, COUNT(*) FROM findings GROUP BY state"):
            by_state[row[0]] = row[1]
        return {"total": total, "by_severity": by_severity, "by_state": by_state}

    # --- Scan tracking ---

    def start_scan(self, scan_id: str, target: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO scans (id, target, started_at, status) VALUES (?, ?, ?, 'running')",
            (scan_id, target, time.time()),
        )
        self.conn.commit()

    def complete_scan(self, scan_id: str, phases: list[str], findings_count: int) -> None:
        self.conn.execute("""
            UPDATE scans SET completed_at = ?, phases_completed = ?, findings_count = ?, status = 'completed'
            WHERE id = ?
        """, (time.time(), json.dumps(phases), findings_count, scan_id))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
