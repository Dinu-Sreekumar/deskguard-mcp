"""Optional cross-session incident memory (sanitized, marked untrusted on recall)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from shared.sanitize import sanitize_text, wrap_untrusted
from shared.schemas import IncidentReport, canonical_json, utc_now_iso


class IncidentMemory:
    """Append-only JSONL memory storing compact incident summaries."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def save(self, report: IncidentReport) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": utc_now_iso(),
            "incident_id": report.incident_id,
            "severity": report.severity,
            "summary": sanitize_text(report.summary, max_length=400),
            "citation_precision": report.citation_precision,
            "tainted": report.tainted_context,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry) + "\n")

    def recall_recent(self, limit: int = 5) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()[-limit:]
        recalled: list[dict[str, Any]] = []
        for line in lines:
            try:
                item = json.loads(line)
                if item.get("tainted"):
                    item["summary"] = wrap_untrusted(str(item.get("summary", "")))
                recalled.append(item)
            except json.JSONDecodeError:
                continue
        return recalled
