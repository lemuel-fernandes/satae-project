"""SQLite persistence for analyses and dashboard statistics."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from satae.config import SETTINGS
from satae.domain import AnalysisResult, Severity


class AnalysisStore:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path or SETTINGS.database_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, timeout=15)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    model_probability REAL,
                    critical_flags TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC)"
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_kind ON analyses(kind)")
            connection.commit()

    def save(self, result: AnalysisResult) -> None:
        payload = json.dumps(result.to_dict(), ensure_ascii=False)
        with self._connection() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO analyses
                (id, kind, created_at, title, verdict, severity, risk_score,
                 model_probability, critical_flags, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.kind,
                    result.created_at,
                    result.title,
                    result.verdict,
                    result.severity.value,
                    float(result.risk_score),
                    result.model_probability,
                    json.dumps(result.critical_flags),
                    payload,
                ),
            )
            connection.commit()

    def get(self, analysis_id: str) -> AnalysisResult | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT payload FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if row is None:
            return None
        return AnalysisResult.from_dict(json.loads(row["payload"]))

    def delete(self, analysis_id: str) -> bool:
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
            connection.commit()
            return cursor.rowcount > 0

    def list(
        self,
        *,
        limit: int = 50,
        kind: str | None = None,
        verdict: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ) -> list[AnalysisResult]:
        clauses = []
        parameters: list[Any] = []
        if kind and kind != "all":
            clauses.append("kind = ?")
            parameters.append(kind)
        if verdict and verdict != "all":
            clauses.append("verdict = ?")
            parameters.append(verdict)
        if severity and severity != "all":
            clauses.append("severity = ?")
            parameters.append(severity)
        if search:
            clauses.append("(title LIKE ? OR payload LIKE ?)")
            parameters.extend([f"%{search}%", f"%{search}%"])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT payload FROM analyses {where} ORDER BY created_at DESC LIMIT ?"
        parameters.append(int(limit))
        with self._connection() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [AnalysisResult.from_dict(json.loads(row["payload"])) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self._connection() as connection:
            rows = connection.execute("SELECT payload FROM analyses").fetchall()
        results = [AnalysisResult.from_dict(json.loads(row["payload"])) for row in rows]
        total = len(results)
        if total == 0:
            return {
                "total": 0,
                "files": 0,
                "behaviors": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "malicious": 0,
                "suspicious": 0,
                "benign": 0,
                "bot_like": 0,
                "average_risk": 0.0,
                "average_elapsed_ms": 0,
                "verdict_distribution": {},
                "severity_distribution": {},
                "risk_trend": [],
                "recent_critical": [],
                "top_rules": [],
            }

        severity_counts = {severity.value: 0 for severity in Severity}
        verdict_counts: dict[str, int] = {}
        rule_counts: dict[str, int] = {}
        for result in results:
            severity_counts[result.severity.value] = (
                severity_counts.get(result.severity.value, 0) + 1
            )
            verdict_counts[result.verdict] = verdict_counts.get(result.verdict, 0) + 1
            for finding in result.findings:
                if finding.weight > 0:
                    rule_counts[finding.title] = rule_counts.get(finding.title, 0) + 1
        recent_critical = [
            {
                "id": result.id,
                "title": result.title,
                "verdict": result.verdict,
                "severity": result.severity.value,
                "risk_score": result.risk_score,
                "created_at": result.created_at,
                "critical_flags": result.critical_flags,
            }
            for result in sorted(results, key=lambda item: item.created_at, reverse=True)
            if result.severity in {Severity.CRITICAL, Severity.HIGH}
        ][:10]
        return {
            "total": total,
            "files": sum(1 for result in results if result.kind == "file"),
            "behaviors": sum(1 for result in results if result.kind == "behavior"),
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "malicious": verdict_counts.get("Malicious", 0),
            "suspicious": verdict_counts.get("Suspicious", 0),
            "benign": verdict_counts.get("Benign", 0) + verdict_counts.get("Likely benign", 0),
            "bot_like": verdict_counts.get("Bot-like", 0),
            "average_risk": round(sum(result.risk_score for result in results) / total, 1),
            "average_elapsed_ms": int(sum(result.elapsed_ms for result in results) / total),
            "verdict_distribution": dict(sorted(verdict_counts.items(), key=lambda item: -item[1])),
            "severity_distribution": dict(
                sorted(severity_counts.items(), key=lambda item: -item[1])
            ),
            "risk_trend": [
                {"created_at": result.created_at, "risk_score": result.risk_score}
                for result in sorted(results, key=lambda item: item.created_at)[-30:]
            ],
            "recent_critical": recent_critical,
            "top_rules": [
                {"rule": rule, "count": count}
                for rule, count in sorted(rule_counts.items(), key=lambda item: -item[1])[:10]
            ],
        }
