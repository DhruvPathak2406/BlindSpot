"""SQLite persistence for adaptive decisions and benchmark results."""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blindspot.discovery.discovery_engine import ActionRecord
from blindspot.intelligence.action_selector import ActionCandidate
from blindspot.intelligence.belief_model import BeliefModel


def _json_default(value: object) -> str:
    if hasattr(value, "value"):
        return str(value.value)
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "__dict__"):
        return str(value)
    raise TypeError(f"cannot JSON-encode {type(value).__name__}")


class SQLiteExperimentStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE IF NOT EXISTS experiments (
                    experiment_id TEXT PRIMARY KEY,
                    strategy TEXT NOT NULL,
                    seed INTEGER NOT NULL,
                    budget INTEGER NOT NULL,
                    config_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS decisions (
                    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    experiment_id TEXT NOT NULL REFERENCES experiments(experiment_id),
                    sequence INTEGER NOT NULL,
                    strategy TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    port INTEGER,
                    expected_information_gain REAL NOT NULL,
                    action_cost REAL NOT NULL,
                    action_score REAL NOT NULL,
                    actual_information_gain REAL NOT NULL,
                    uncertainty_before REAL NOT NULL,
                    uncertainty_after REAL NOT NULL,
                    context_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(experiment_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS observations (
                    observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id INTEGER NOT NULL REFERENCES decisions(decision_id),
                    observation_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS belief_updates (
                    update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id INTEGER NOT NULL REFERENCES decisions(decision_id),
                    belief_snapshot_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS benchmark_results (
                    result_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    seed INTEGER NOT NULL,
                    budget INTEGER NOT NULL,
                    metrics_json TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def start_experiment(self, *, strategy: str, seed: int, budget: int, config: dict[str, Any]) -> str:
        experiment_id = str(uuid.uuid4())
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO experiments (experiment_id, strategy, seed, budget, config_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (experiment_id, strategy, seed, budget, json.dumps(config, sort_keys=True), datetime.now(timezone.utc).isoformat()),
            )
        return experiment_id

    def record_decision(
        self,
        experiment_id: str,
        strategy: str,
        context: dict[str, float | int],
        candidate: ActionCandidate,
        record: ActionRecord,
        uncertainty_before: float,
        uncertainty_after: float,
        beliefs: BeliefModel,
        actual_information_gain: float,
    ) -> None:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO decisions (
                    experiment_id, sequence, strategy, action_type, target, port,
                    expected_information_gain, action_cost, action_score,
                    actual_information_gain, uncertainty_before, uncertainty_after,
                    context_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    experiment_id,
                    record.sequence,
                    strategy,
                    record.action.action_type.value,
                    record.action.target,
                    record.action.port,
                    candidate.expected_information_gain,
                    candidate.cost,
                    candidate.score,
                    actual_information_gain,
                    uncertainty_before,
                    uncertainty_after,
                    json.dumps(context, sort_keys=True),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            decision_id = cursor.lastrowid
            connection.executemany(
                "INSERT INTO observations (decision_id, observation_json) VALUES (?, ?)",
                [(decision_id, json.dumps(observation, default=_json_default, sort_keys=True)) for observation in record.observations],
            )
            connection.execute(
                "INSERT INTO belief_updates (decision_id, belief_snapshot_json) VALUES (?, ?)",
                (decision_id, json.dumps(beliefs.snapshot(), sort_keys=True)),
            )

    def record_benchmark_result(
        self,
        *,
        batch_id: str,
        strategy: str,
        seed: int,
        budget: int,
        metrics: dict[str, float | int | None],
        config: dict[str, Any],
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO benchmark_results (batch_id, strategy, seed, budget, metrics_json, config_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (batch_id, strategy, seed, budget, json.dumps(metrics), json.dumps(config), datetime.now(timezone.utc).isoformat()),
            )

    def list_experiments(self, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT experiment_id, strategy, seed, budget, config_json, created_at FROM experiments ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "config": json.loads(row["config_json"])} for row in rows]
