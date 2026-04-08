from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class PartialSignal:
    signal_id: str
    hypothesis_id: str
    original_hypothesis: dict[str, Any]
    anomaly_type: str
    anomaly_evidence: dict[str, Any]
    angles_tried: list[str] = field(default_factory=list)
    angles_remaining: list[str] = field(default_factory=list)
    priority: float = 0.5
    created_at: str = ""
    last_attempted: str = ""
    resolved: bool = False
    resolution: str = ""


class PartialSignalTracker:
    def __init__(self, data_dir: str = ""):
        self._path = Path(data_dir) / "partial_signals.jsonl" if data_dir else None
        self._signals: dict[str, PartialSignal] = {}
        if self._path and self._path.exists():
            self._load()

    def record_inconclusive(self, hypothesis, oracle_result) -> PartialSignal:
        hypothesis_dict = hypothesis.to_dict() if hasattr(hypothesis, "to_dict") else dict(hypothesis)
        signal = PartialSignal(
            signal_id=f"ps-{uuid.uuid4().hex[:8]}",
            hypothesis_id=hypothesis_dict.get("hypothesis_id", ""),
            original_hypothesis=hypothesis_dict,
            anomaly_type=getattr(oracle_result, "reason", "inconclusive"),
            anomaly_evidence={
                "evidence": getattr(oracle_result, "evidence", []),
                "confidence": getattr(oracle_result, "confidence", 0.0),
                "diff_summary": getattr(oracle_result, "diff_summary", ""),
            },
            angles_remaining=self._generate_remaining_angles(hypothesis_dict, oracle_result),
            priority=float(getattr(oracle_result, "confidence", 0.3) or 0.3),
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
        self._signals[signal.signal_id] = signal
        self._persist(signal)
        return signal

    def get_actionable(self, limit: int = 10) -> list[PartialSignal]:
        pending = [
            s for s in self._signals.values()
            if not s.resolved and s.angles_remaining
        ]
        pending.sort(key=lambda s: s.priority, reverse=True)
        return pending[:limit]

    def record_angle_attempt(self, signal_id: str, angle: str, result: str) -> None:
        signal = self._signals.get(signal_id)
        if not signal:
            return
        if angle in signal.angles_remaining:
            signal.angles_remaining.remove(angle)
        if angle not in signal.angles_tried:
            signal.angles_tried.append(angle)
        signal.last_attempted = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if result.lower() == "confirmed":
            self.resolve(signal_id, "CONFIRMED")
        elif result.lower() == "refuted" and not signal.angles_remaining:
            self.resolve(signal_id, "EXHAUSTED")
        else:
            self._persist(signal)

    def resolve(self, signal_id: str, resolution: str) -> None:
        signal = self._signals.get(signal_id)
        if not signal:
            return
        signal.resolved = True
        signal.resolution = resolution
        signal.last_attempted = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._persist(signal)

    def get_stats(self) -> dict[str, int]:
        total = len(self._signals)
        unresolved = sum(1 for s in self._signals.values() if not s.resolved)
        resolved = total - unresolved
        return {"total": total, "resolved": resolved, "unresolved": unresolved}

    _VULN_CLASS_ANGLES: dict[str, list[str]] = {
        "sqli": ["time_based_blind", "error_based", "union_based", "stacked_queries"],
        "xss": ["dom_based", "event_handler", "svg_injection", "polyglot"],
        "idor": ["adjacent_id", "uuid_enumeration", "negative_id", "zero_id"],
        "auth_bypass": ["verb_tampering", "path_traversal_bypass", "case_variation"],
        "ssrf": ["ip_encoding", "dns_rebind", "redirect_chain", "protocol_smuggle"],
        "lfi": ["null_byte", "double_dot_encode", "php_wrapper", "utf8_bypass"],
        "ssti": ["alternate_syntax", "sandbox_escape", "blind_ssti"],
        "rce": ["command_separator", "backtick_injection", "env_injection"],
    }

    def _generate_remaining_angles(self, hypothesis: dict[str, Any], oracle_result) -> list[str]:
        method = (hypothesis.get("method") or "GET").upper()
        payloads = hypothesis.get("suggested_payloads", []) or []
        evidence = " ".join(getattr(oracle_result, "evidence", []) or []).lower()
        vuln_classes = hypothesis.get("vuln_classes", []) or []
        angles: list[str] = []

        if method == "GET":
            angles.extend(["POST", "PUT", "PATCH"])
        if payloads:
            angles.extend(["URL_encoded", "double_encoded", "base64"])

        for vc in vuln_classes:
            vc_lower = vc.lower().replace("-", "_").replace(" ", "_")
            for key, class_angles in self._VULN_CLASS_ANGLES.items():
                if key in vc_lower:
                    angles.extend(class_angles)
                    break

        angles.extend(["as_anonymous", "as_admin"])
        if "timing" in evidence:
            angles.append("timing_oracle")
        angles.append("header_variant")

        seen: set[str] = set()
        return [a for a in angles if not (a in seen or seen.add(a))]

    def _persist(self, signal: PartialSignal) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(signal), default=str) + "\n")

    def _load(self) -> None:
        if not self._path:
            return
        with open(self._path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                signal = PartialSignal(**data)
                self._signals[signal.signal_id] = signal
