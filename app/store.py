from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

from app.redaction import redact_data


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def event_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class SupersededIncidentEvent(Exception):
    pass


class IncidentStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        directory = os.path.dirname(db_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._lock:
            with self._connect() as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                      incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                      external_incident_key TEXT NOT NULL UNIQUE,
                      source_system TEXT NOT NULL,
                      source_event_id TEXT NOT NULL,
                      betterstack_alert_id TEXT NOT NULL,
                      betterstack_incident_id TEXT,
                      betterstack_monitor_name TEXT NOT NULL,
                      betterstack_monitor_url TEXT NOT NULL,
                      betterstack_status TEXT NOT NULL,
                      betterstack_alert_type TEXT NOT NULL,
                      betterstack_check_timestamp TEXT NOT NULL,
                      betterstack_severity TEXT,
                      normalized_severity TEXT,
                      incident_type TEXT,
                      current_status TEXT NOT NULL,
                      team_id TEXT NOT NULL,
                      channel_id TEXT NOT NULL,
                      root_message_id TEXT NOT NULL,
                      reply_to_message_id TEXT,
                      raw_payload_json TEXT NOT NULL,
                      created_at TEXT NOT NULL,
                      updated_at TEXT NOT NULL,
                      resolved_at TEXT
                    );

                    CREATE TABLE IF NOT EXISTS audit_events (
                      event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                      incident_id INTEGER NOT NULL,
                      event_type TEXT NOT NULL,
                      summary TEXT NOT NULL,
                      details_json TEXT NOT NULL,
                      created_at TEXT NOT NULL,
                      FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                    );

                    CREATE TABLE IF NOT EXISTS action_attempts (
                      action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                      incident_id INTEGER NOT NULL,
                      playbook_name TEXT NOT NULL,
                      action_type TEXT NOT NULL,
                      inputs_json TEXT NOT NULL,
                      result_json TEXT NOT NULL,
                      verification_json TEXT NOT NULL,
                      status TEXT NOT NULL DEFAULT 'completed',
                      error TEXT,
                      started_at TEXT NOT NULL,
                      completed_at TEXT NOT NULL,
                      FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                    );

                    CREATE TABLE IF NOT EXISTS incident_source_events (
                      source_event_id TEXT PRIMARY KEY NOT NULL,
                      incident_id INTEGER NOT NULL,
                      FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_incident_source_events_incident
                    ON incident_source_events (incident_id);

                    CREATE TABLE IF NOT EXISTS incident_jobs (
                      job_id INTEGER PRIMARY KEY AUTOINCREMENT,
                      source_event_id TEXT NOT NULL UNIQUE,
                      incident_id INTEGER NOT NULL,
                      incident_json TEXT NOT NULL,
                      enqueued_at TEXT NOT NULL,
                      completed_at TEXT,
                      FOREIGN KEY (source_event_id) REFERENCES incident_source_events (source_event_id),
                      FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_incident_jobs_incident
                    ON incident_jobs (incident_id);

                    CREATE TABLE IF NOT EXISTS teams_deliveries (
                      delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
                      incident_id INTEGER NOT NULL,
                      source_event_id TEXT NOT NULL,
                      phase TEXT NOT NULL,
                      thread_key TEXT NOT NULL,
                      payload_json TEXT NOT NULL,
                      status TEXT NOT NULL DEFAULT 'pending',
                      attempts INTEGER NOT NULL DEFAULT 0,
                      lease_until TEXT,
                      UNIQUE (source_event_id, phase),
                      FOREIGN KEY (incident_id) REFERENCES incidents (incident_id)
                    );

                    CREATE INDEX IF NOT EXISTS idx_teams_deliveries_thread
                    ON teams_deliveries (thread_key, delivery_id);

                    CREATE INDEX IF NOT EXISTS idx_teams_deliveries_incident
                    ON teams_deliveries (incident_id, delivery_id);

                    CREATE INDEX IF NOT EXISTS idx_incident_jobs_pending
                    ON incident_jobs (job_id) WHERE completed_at IS NULL;

                    INSERT OR IGNORE INTO incident_source_events (source_event_id, incident_id)
                    SELECT source_event_id, incident_id FROM incidents;

                    CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_source_event_id
                    ON incidents (source_event_id);
                    """
                )
                self._ensure_column(
                    connection,
                    table_name="incident_jobs",
                    column_name="started_at",
                    definition="TEXT",
                )
                self._ensure_column(
                    connection,
                    table_name="action_attempts",
                    column_name="source_event_id",
                    definition="TEXT",
                )
                self._ensure_column(
                    connection,
                    table_name="action_attempts",
                    column_name="status",
                    definition="TEXT NOT NULL DEFAULT 'completed'",
                )
                self._ensure_column(
                    connection,
                    table_name="action_attempts",
                    column_name="error",
                    definition="TEXT",
                )

    def _ensure_column(
        self,
        connection: sqlite3.Connection,
        table_name: str,
        column_name: str,
        definition: str,
    ) -> None:
        rows = connection.execute(f"PRAGMA table_info({table_name})").fetchall()
        existing_columns = {row["name"] for row in rows}
        if column_name not in existing_columns:
            connection.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")

    def _count_retained_action_attempts(
        self,
        connection: sqlite3.Connection,
        cutoff: str,
        incident_ids: List[int],
    ) -> int:
        query = """
            SELECT COUNT(*) AS count
            FROM action_attempts
            WHERE (COALESCE(NULLIF(completed_at, ''), started_at) < ?
        """
        params: List[Any] = [cutoff]
        if incident_ids:
            placeholders = ",".join("?" for _ in incident_ids)
            query += f" OR incident_id IN ({placeholders})"
            params.extend(incident_ids)
        query += ") AND status NOT IN ('started', 'uncertain')"
        row = connection.execute(query, tuple(params)).fetchone()
        return int(row["count"]) if row else 0

    def _count_retained_audit_events(
        self,
        connection: sqlite3.Connection,
        cutoff: str,
        incident_ids: List[int],
    ) -> int:
        query = """
            SELECT COUNT(*) AS count
            FROM audit_events
            WHERE created_at < ?
        """
        params: List[Any] = [cutoff]
        if incident_ids:
            placeholders = ",".join("?" for _ in incident_ids)
            query += f" OR incident_id IN ({placeholders})"
            params.extend(incident_ids)
        row = connection.execute(query, tuple(params)).fetchone()
        return int(row["count"]) if row else 0

    def _delete_retained_action_attempts(
        self,
        connection: sqlite3.Connection,
        cutoff: str,
        incident_ids: List[int],
    ) -> None:
        query = """
            DELETE FROM action_attempts
            WHERE (COALESCE(NULLIF(completed_at, ''), started_at) < ?
        """
        params: List[Any] = [cutoff]
        if incident_ids:
            placeholders = ",".join("?" for _ in incident_ids)
            query += f" OR incident_id IN ({placeholders})"
            params.extend(incident_ids)
        query += ") AND status NOT IN ('started', 'uncertain')"
        connection.execute(query, tuple(params))

    def _delete_retained_audit_events(
        self,
        connection: sqlite3.Connection,
        cutoff: str,
        incident_ids: List[int],
    ) -> None:
        query = """
            DELETE FROM audit_events
            WHERE created_at < ?
        """
        params: List[Any] = [cutoff]
        if incident_ids:
            placeholders = ",".join("?" for _ in incident_ids)
            query += f" OR incident_id IN ({placeholders})"
            params.extend(incident_ids)
        connection.execute(query, tuple(params))

    def health(self) -> Dict[str, str]:
        with self._connect() as connection:
            connection.execute("SELECT 1").fetchone()
        return {"database": "ok"}

    def cleanup_retention(
        self,
        retention_days: int,
        apply: bool = False,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        if retention_days <= 0:
            raise ValueError("retention_days must be greater than zero")
        effective_now = now or datetime.now(timezone.utc)
        cutoff = (effective_now - timedelta(days=retention_days)).replace(
            microsecond=0
        ).isoformat().replace("+00:00", "Z")

        with self._lock:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                incident_rows = connection.execute(
                    """
                    SELECT incident_id
                    FROM incidents
                    WHERE current_status IN ('resolved', 'escalated')
                      AND COALESCE(resolved_at, updated_at, created_at) < ?
                      AND NOT EXISTS (
                          SELECT 1 FROM incident_jobs
                          WHERE incident_jobs.incident_id = incidents.incident_id
                            AND completed_at IS NULL
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM teams_deliveries
                          WHERE teams_deliveries.incident_id = incidents.incident_id
                            AND status != 'delivered'
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM action_attempts
                          WHERE action_attempts.incident_id = incidents.incident_id
                            AND status IN ('started', 'uncertain')
                      )
                    """,
                    (cutoff,),
                ).fetchall()
                incident_ids = [int(row["incident_id"]) for row in incident_rows]
                action_count = self._count_retained_action_attempts(
                    connection,
                    cutoff,
                    incident_ids,
                )
                audit_count = self._count_retained_audit_events(
                    connection,
                    cutoff,
                    incident_ids,
                )
                result = {
                    "applied": apply,
                    "retention_days": retention_days,
                    "cutoff": cutoff,
                    "counts": {
                        "action_attempts": action_count,
                        "audit_events": audit_count,
                        "incidents": len(incident_ids),
                    },
                }
                if not apply:
                    return result

                self._delete_retained_action_attempts(connection, cutoff, incident_ids)
                self._delete_retained_audit_events(connection, cutoff, incident_ids)
                if incident_ids:
                    placeholders = ",".join("?" for _ in incident_ids)
                    connection.execute(
                        f"DELETE FROM teams_deliveries WHERE incident_id IN ({placeholders})",
                        tuple(incident_ids),
                    )
                    connection.execute(
                        f"DELETE FROM incident_jobs WHERE incident_id IN ({placeholders})",
                        tuple(incident_ids),
                    )
                    connection.execute(
                        f"DELETE FROM incident_source_events WHERE incident_id IN ({placeholders})",
                        tuple(incident_ids),
                    )
                    connection.execute(
                        f"DELETE FROM incidents WHERE incident_id IN ({placeholders})",
                        tuple(incident_ids),
                    )
                return result

    def claim_incident_event(
        self, payload: Dict[str, Any], classification: Dict[str, Any]
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        external_key = payload["external_incident_key"]
        betterstack = payload["betterstack"]
        teams = payload["teams"]
        raw_payload_json = json.dumps(redact_data(payload["raw_payload"]), sort_keys=True)
        normalized_severity = classification["normalized_severity"]
        incident_type = classification["incident_type"]
        current_status = classification["current_status"]

        with self._lock:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                duplicate = connection.execute(
                    """
                    SELECT incident_id
                    FROM incident_source_events
                    WHERE source_event_id = ?
                    """,
                    (payload["event_id"],),
                ).fetchone()
                if duplicate:
                    incident_id = int(duplicate["incident_id"])
                    self._insert_audit_event(
                        connection=connection,
                        incident_id=incident_id,
                        event_type="incident.duplicate_ignored",
                        summary="Duplicate workflow event ignored",
                        details={"event_id": payload["event_id"]},
                        created_at=now,
                    )
                    return {
                        "outcome": "duplicate",
                        "incident": self.get_incident(incident_id, connection=connection),
                    }

                existing = connection.execute(
                    """
                    SELECT incident_id, betterstack_check_timestamp
                    FROM incidents
                    WHERE external_incident_key = ?
                    """,
                    (external_key,),
                ).fetchone()

                if existing and event_timestamp(betterstack["check_timestamp"]) < event_timestamp(
                    existing["betterstack_check_timestamp"]
                ):
                    incident_id = int(existing["incident_id"])
                    connection.execute(
                        "INSERT INTO incident_source_events VALUES (?, ?)",
                        (payload["event_id"], incident_id),
                    )
                    self._insert_audit_event(
                        connection, incident_id, "incident.stale_ignored",
                        "Out-of-order event ignored", {"event_id": payload["event_id"]},
                    )
                    return {
                        "outcome": "stale",
                        "incident": self.get_incident(incident_id, connection=connection),
                    }

                if existing:
                    connection.execute(
                        """
                        UPDATE incidents
                        SET
                          source_event_id = ?,
                          betterstack_alert_id = ?,
                          betterstack_incident_id = ?,
                          betterstack_monitor_name = ?,
                          betterstack_monitor_url = ?,
                          betterstack_status = ?,
                          betterstack_alert_type = ?,
                          betterstack_check_timestamp = ?,
                          betterstack_severity = ?,
                          normalized_severity = ?,
                          incident_type = ?,
                          current_status = ?,
                          team_id = ?,
                          channel_id = ?,
                          root_message_id = ?,
                          reply_to_message_id = ?,
                          raw_payload_json = ?,
                          updated_at = ?
                        WHERE incident_id = ?
                        """,
                        (
                            payload["event_id"],
                            betterstack["alert_id"],
                            betterstack["incident_id"],
                            betterstack["monitor_name"],
                            betterstack["monitor_url"],
                            betterstack["status"],
                            betterstack["alert_type"],
                            betterstack["check_timestamp"],
                            betterstack["severity"],
                            normalized_severity,
                            incident_type,
                            current_status,
                            teams["team_id"],
                            teams["channel_id"],
                            teams["root_message_id"],
                            teams["reply_to_message_id"],
                            raw_payload_json,
                            now,
                            existing["incident_id"],
                        ),
                    )
                    incident_id = int(existing["incident_id"])
                    created = False
                else:
                    cursor = connection.execute(
                        """
                        INSERT INTO incidents (
                          external_incident_key,
                          source_system,
                          source_event_id,
                          betterstack_alert_id,
                          betterstack_incident_id,
                          betterstack_monitor_name,
                          betterstack_monitor_url,
                          betterstack_status,
                          betterstack_alert_type,
                          betterstack_check_timestamp,
                          betterstack_severity,
                          normalized_severity,
                          incident_type,
                          current_status,
                          team_id,
                          channel_id,
                          root_message_id,
                          reply_to_message_id,
                          raw_payload_json,
                          created_at,
                          updated_at,
                          resolved_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            external_key,
                            payload["source"],
                            payload["event_id"],
                            betterstack["alert_id"],
                            betterstack["incident_id"],
                            betterstack["monitor_name"],
                            betterstack["monitor_url"],
                            betterstack["status"],
                            betterstack["alert_type"],
                            betterstack["check_timestamp"],
                            betterstack["severity"],
                            normalized_severity,
                            incident_type,
                            current_status,
                            teams["team_id"],
                            teams["channel_id"],
                            teams["root_message_id"],
                            teams["reply_to_message_id"],
                            raw_payload_json,
                            now,
                            now,
                            None,
                        ),
                    )
                    incident_id = int(cursor.lastrowid)
                    created = True

                connection.execute(
                    """
                    INSERT INTO incident_source_events (source_event_id, incident_id)
                    VALUES (?, ?)
                    """,
                    (payload["event_id"], incident_id),
                )
                self._insert_audit_event(
                    connection=connection,
                    incident_id=incident_id,
                    event_type="incident.received" if created else "incident.updated",
                    summary="Incident payload stored from Teams workflow",
                    details={
                        "event_id": payload["event_id"],
                        "external_incident_key": external_key,
                        "betterstack_status": betterstack["status"],
                    },
                    created_at=now,
                )

                self._insert_audit_event(
                    connection=connection,
                    incident_id=incident_id,
                    event_type="incident.triaged",
                    summary=classification["summary"],
                    details={
                        "normalized_severity": normalized_severity,
                        "incident_type": incident_type,
                        "current_status": current_status,
                        "signals": classification["signals"],
                        "classifier_version": classification["classifier_version"],
                    },
                    created_at=now,
                )

                incident = self.get_incident(incident_id, connection=connection)
                assert incident is not None
                snapshot = {
                    key: value for key, value in incident.items()
                    if key not in {"action_attempts", "raw_payload"}
                }
                connection.execute(
                    """
                    INSERT INTO incident_jobs (
                        source_event_id, incident_id, incident_json, enqueued_at
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (payload["event_id"], incident_id, json.dumps(snapshot), now),
                )
                return {
                    "outcome": "created" if created else "updated",
                    "incident": incident,
                }

    def start_incident_job(self, source_event_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE incident_jobs SET started_at = ?
                WHERE source_event_id = ? AND started_at IS NULL
                """,
                (utc_now_iso(), source_event_id),
            )
            return cursor.rowcount == 1

    def start_next_incident_job(self) -> Optional[Dict[str, Any]]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            job = connection.execute(
                """
                SELECT job_id, source_event_id, incident_json, started_at
                FROM incident_jobs
                WHERE completed_at IS NULL
                ORDER BY job_id
                LIMIT 1
                """
            ).fetchone()
            if job is None:
                return None
            connection.execute(
                "UPDATE incident_jobs SET started_at = ? WHERE job_id = ?",
                (utc_now_iso(), job["job_id"]),
            )
            return {
                "source_event_id": job["source_event_id"],
                "incident": json.loads(job["incident_json"]),
                "interrupted": job["started_at"] is not None,
            }

    def incident_job_pending(self, source_event_id: str) -> bool:
        with self._connect() as connection:
            return connection.execute(
                """
                SELECT 1 FROM incident_jobs
                WHERE source_event_id = ? AND completed_at IS NULL
                """,
                (source_event_id,),
            ).fetchone() is not None

    def complete_incident_job(self, source_event_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE incident_jobs
                SET completed_at = ?
                WHERE source_event_id = ? AND completed_at IS NULL
                """,
                (utc_now_iso(), source_event_id),
            )

    def transition_incident_status(
        self,
        incident_id: int,
        new_status: str,
        summary: str,
        details: Dict[str, Any],
        resolved: bool = False,
        *,
        source_event_id: str,
    ) -> Dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self._transition_incident_status(
                connection, incident_id, source_event_id, new_status, summary, details, resolved
            )

    def _transition_incident_status(
        self,
        connection: sqlite3.Connection,
        incident_id: int,
        source_event_id: str,
        new_status: str,
        summary: str,
        details: Dict[str, Any],
        resolved: bool = False,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        resolved_at = now if resolved else None
        current = connection.execute(
            "SELECT current_status, source_event_id FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if current is None or current["source_event_id"] != source_event_id:
            raise SupersededIncidentEvent(source_event_id)
        if current["current_status"] == new_status:
            return self.get_incident(incident_id, connection=connection)
        connection.execute(
            """
            UPDATE incidents
            SET current_status = ?, updated_at = ?, resolved_at = COALESCE(?, resolved_at)
            WHERE incident_id = ?
            """,
            (new_status, now, resolved_at, incident_id),
        )
        self._insert_audit_event(
            connection=connection,
            incident_id=incident_id,
            event_type=f"incident.{new_status}",
            summary=summary,
            details=details,
            created_at=now,
        )
        return self.get_incident(incident_id, connection=connection)

    def count_action_attempts(
        self,
        incident_id: int,
        playbook_name: Optional[str] = None,
        within_seconds: Optional[int] = None,
    ) -> int:
        query = "SELECT COUNT(*) AS count FROM action_attempts WHERE incident_id = ?"
        params: List[Any] = [incident_id]
        if playbook_name is not None:
            query += " AND playbook_name = ?"
            params.append(playbook_name)
        if within_seconds is not None:
            threshold = (
                datetime.now(timezone.utc) - timedelta(seconds=within_seconds)
            ).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            query += " AND COALESCE(NULLIF(completed_at, ''), started_at) >= ?"
            params.append(threshold)

        with self._connect() as connection:
            row = connection.execute(query, tuple(params)).fetchone()
            return int(row["count"]) if row else 0

    def add_audit_event(
        self,
        incident_id: int,
        event_type: str,
        summary: str,
        details: Dict[str, Any],
    ) -> None:
        with self._lock:
            with self._connect() as connection:
                self._insert_audit_event(
                    connection=connection,
                    incident_id=incident_id,
                    event_type=event_type,
                    summary=summary,
                    details=details,
                )

    def record_teams_update(
        self,
        incident_id: int,
        source_event_id: str,
        event_type: str,
        summary: str,
        details: Dict[str, Any],
        *,
        transition: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            incident = None
            if transition is not None:
                incident = self._transition_incident_status(
                    connection, incident_id, source_event_id, **transition
                )
            if details["mode"] == "workflow":
                payload = details["payload"]
                teams = payload["teams"]
                thread_key = json.dumps([
                    teams["team_id"], teams["channel_id"], teams["root_message_id"]
                ])
                connection.execute(
                    """
                    INSERT INTO teams_deliveries (
                        incident_id, source_event_id, phase, thread_key, payload_json
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (source_event_id, phase) DO NOTHING
                    """,
                    (incident_id, source_event_id, payload["phase"], thread_key,
                     json.dumps(redact_data(payload))),
                )
            self._insert_audit_event(connection, incident_id, event_type, summary, details)
            return incident

    def _expire_teams_leases(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            UPDATE teams_deliveries SET status = 'uncertain', lease_until = NULL
            WHERE status = 'in_flight' AND lease_until <= ?
            """,
            (utc_now_iso(),),
        )

    def has_terminal_teams_update(self, source_event_id: str) -> bool:
        with self._connect() as connection:
            return connection.execute(
                """
                SELECT 1 FROM teams_deliveries
                WHERE source_event_id = ? AND phase IN ('resolved', 'escalated')
                """,
                (source_event_id,),
            ).fetchone() is not None

    def claim_teams_delivery(self) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_teams_leases(connection)
            row = connection.execute(
                """
                UPDATE teams_deliveries
                SET status = 'in_flight', attempts = attempts + 1, lease_until = ?
                WHERE delivery_id = (
                    SELECT candidate.delivery_id FROM teams_deliveries AS candidate
                    WHERE candidate.status = 'pending'
                      AND NOT EXISTS (
                          SELECT 1 FROM teams_deliveries AS earlier
                          WHERE earlier.thread_key = candidate.thread_key
                            AND earlier.delivery_id < candidate.delivery_id
                            AND earlier.status != 'delivered'
                      )
                    ORDER BY candidate.delivery_id LIMIT 1
                )
                RETURNING delivery_id, attempts, payload_json
                """,
                (expires,),
            ).fetchone()
            if row is None:
                return None
            return {
                "delivery_id": row["delivery_id"],
                "attempt": row["attempts"],
                "lease_until": expires,
                "payload": json.loads(row["payload_json"]),
            }

    def report_teams_delivery(
        self, delivery_id: int, attempt: int, status: str, *, reconcile: bool = False
    ) -> bool:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_teams_leases(connection)
            row = connection.execute(
                """
                SELECT incident_id, status, attempts FROM teams_deliveries WHERE delivery_id = ?
                """,
                (delivery_id,),
            ).fetchone()
            if row is None or row["attempts"] != attempt:
                return False
            current = row["status"]
            if current == status:
                return True
            allowed = {"failed", "uncertain"} if reconcile else {"in_flight"}
            if current not in allowed and not (current == "uncertain" and status == "delivered"):
                return False
            connection.execute(
                "UPDATE teams_deliveries SET status = ?, lease_until = NULL WHERE delivery_id = ?",
                (status, delivery_id),
            )
            self._insert_audit_event(
                connection, row["incident_id"], "teams.delivery_reported",
                "Teams delivery status recorded",
                {"delivery_id": delivery_id, "attempt": attempt, "status": status,
                 "operator_reconciled": reconcile},
            )
            return True

    def list_teams_deliveries(self, incident_id: int) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            self._expire_teams_leases(connection)
            rows = connection.execute(
                """
                SELECT delivery_id, source_event_id, phase, status, attempts, lease_until
                FROM teams_deliveries WHERE incident_id = ? ORDER BY delivery_id
                """,
                (incident_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def start_action_attempt(
        self,
        incident_id: int,
        playbook_name: str,
        action_type: str,
        inputs: Dict[str, Any],
    ) -> int:
        with self._lock:
            with self._connect() as connection:
                return self._insert_action_attempt(
                    connection, incident_id, playbook_name, action_type, inputs, None
                )

    def reserve_action_attempt(
        self,
        incident_id: int,
        playbook_name: str,
        action_type: str,
        inputs: Dict[str, Any],
        *,
        source_event_id: str,
        max_playbook_retries: int,
        max_remediation_attempts: int,
        cooldown_seconds: int,
    ) -> Optional[int]:
        threshold = (datetime.now(timezone.utc) - timedelta(seconds=cooldown_seconds))
        threshold_iso = threshold.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT source_event_id FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if current is None or current["source_event_id"] != source_event_id:
                raise SupersededIncidentEvent(source_event_id)
            attempts = connection.execute(
                """
                SELECT
                    COUNT(CASE WHEN status IN ('started', 'uncertain') THEN 1 END) AS unsettled_count,
                    COUNT(CASE WHEN playbook_name = ? THEN 1 END) AS playbook_count,
                    COUNT(CASE WHEN source_event_id = ? THEN 1 END) AS event_count,
                    COUNT(CASE WHEN source_event_id IS NOT ?
                        AND COALESCE(NULLIF(completed_at, ''), started_at) >= ?
                        THEN 1 END) AS cooldown_count
                FROM action_attempts
                WHERE incident_id = ?
                """,
                (playbook_name, source_event_id, source_event_id, threshold_iso, incident_id),
            ).fetchone()
            if (
                attempts["unsettled_count"] > 0
                or attempts["playbook_count"] >= max_playbook_retries
                or attempts["event_count"] >= max_remediation_attempts
                or (cooldown_seconds > 0 and attempts["cooldown_count"] > 0)
            ):
                return None
            return self._insert_action_attempt(
                connection, incident_id, playbook_name, action_type, inputs, source_event_id
            )

    def _insert_action_attempt(
        self,
        connection: sqlite3.Connection,
        incident_id: int,
        playbook_name: str,
        action_type: str,
        inputs: Dict[str, Any],
        source_event_id: Optional[str],
    ) -> int:
        cursor = connection.execute(
            """
            INSERT INTO action_attempts (
              incident_id,
              playbook_name,
              action_type,
              inputs_json,
              result_json,
              verification_json,
              status,
              error,
              started_at,
              completed_at,
              source_event_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                playbook_name,
                action_type,
                json.dumps(redact_data(inputs), sort_keys=True),
                json.dumps({}, sort_keys=True),
                json.dumps({}, sort_keys=True),
                "started",
                None,
                utc_now_iso(),
                "",
                source_event_id,
            ),
        )
        return int(cursor.lastrowid)


    def mark_interrupted_actions_uncertain(self, incident_id: Optional[int] = None) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                UPDATE action_attempts
                SET status = 'uncertain', error = 'Provider outcome unknown after interruption'
                WHERE status = 'started' AND (incident_id = ? OR ? IS NULL)
                RETURNING action_id, incident_id, playbook_name
                """,
                (incident_id, incident_id),
            ).fetchall()
            for row in rows:
                self._insert_audit_event(
                    connection, row["incident_id"], "action.outcome_uncertain",
                    "Interrupted action requires provider reconciliation",
                    {"action_id": row["action_id"], "playbook": row["playbook_name"]},
                )

    def reconcile_uncertain_action(self, action_id: int, outcome: str, evidence: str) -> bool:
        if outcome not in {"succeeded", "failed"} or not evidence.strip():
            raise ValueError("A confirmed provider outcome and evidence are required")
        with self._connect() as connection:
            row = connection.execute(
                """
                UPDATE action_attempts
                SET status = ?, result_json = ?, error = NULL, completed_at = ?
                WHERE action_id = ? AND status = 'uncertain'
                RETURNING incident_id
                """,
                (
                    outcome,
                    json.dumps(redact_data({"provider_outcome": outcome, "evidence": evidence})),
                    utc_now_iso(),
                    action_id,
                ),
            ).fetchone()
            if row is None:
                return False
            self._insert_audit_event(
                connection, row["incident_id"], "action.outcome_reconciled",
                "Operator confirmed the provider outcome",
                {"action_id": action_id, "provider_outcome": outcome, "evidence": evidence},
            )
            return True

    def complete_action_attempt(
        self,
        action_id: int,
        status: str,
        result: Dict[str, Any],
        verification: Dict[str, Any],
        error: Optional[str] = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            with self._connect() as connection:
                connection.execute(
                    """
                    UPDATE action_attempts
                    SET
                      status = ?,
                      result_json = ?,
                      verification_json = ?,
                      error = ?,
                      completed_at = ?
                    WHERE action_id = ? AND status = 'started'
                    """,
                    (
                        status,
                        json.dumps(redact_data(result), sort_keys=True),
                        json.dumps(redact_data(verification), sort_keys=True),
                        error,
                        now,
                        action_id,
                    ),
                )

    def record_action_attempt(
        self,
        incident_id: int,
        playbook_name: str,
        action_type: str,
        inputs: Dict[str, Any],
        result: Dict[str, Any],
        verification: Dict[str, Any],
    ) -> None:
        action_id = self.start_action_attempt(
            incident_id=incident_id,
            playbook_name=playbook_name,
            action_type=action_type,
            inputs=inputs,
        )
        final_status = self._derive_action_status(result, verification)
        self.complete_action_attempt(
            action_id=action_id,
            status=final_status,
            result=result,
            verification=verification,
            error=result.get("reason") if not result.get("ok") else None,
        )

    def list_action_attempts(self, incident_id: int) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM action_attempts
                WHERE incident_id = ?
                ORDER BY action_id ASC
                """,
                (incident_id,),
            ).fetchall()
        attempts: List[Dict[str, Any]] = []
        for row in rows:
            attempts.append(
                {
                    "action_id": row["action_id"],
                    "incident_id": row["incident_id"],
                    "playbook_name": row["playbook_name"],
                    "action_type": row["action_type"],
                    "inputs": json.loads(row["inputs_json"]),
                    "result": json.loads(row["result_json"]),
                    "verification": json.loads(row["verification_json"]),
                    "status": row["status"],
                    "error": row["error"],
                    "started_at": row["started_at"],
                    "completed_at": row["completed_at"],
                }
            )
        return attempts

    def _derive_action_status(
        self, result: Dict[str, Any], verification: Dict[str, Any]
    ) -> str:
        if not result.get("ok"):
            return "failed"
        if verification.get("outcome_status") == "resolved":
            return "verified"
        return "succeeded"

    def _insert_audit_event(
        self,
        connection: sqlite3.Connection,
        incident_id: int,
        event_type: str,
        summary: str,
        details: Dict[str, Any],
        created_at: Optional[str] = None,
    ) -> None:
        connection.execute(
            """
            INSERT INTO audit_events (incident_id, event_type, summary, details_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                event_type,
                summary,
                json.dumps(redact_data(details), sort_keys=True),
                created_at or utc_now_iso(),
            ),
        )

    def list_incidents(self) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM incidents
                ORDER BY updated_at DESC, incident_id DESC
                """
            ).fetchall()
            return [self._row_to_incident(row) for row in rows]

    def get_incident(
        self, incident_id: int, connection: Optional[sqlite3.Connection] = None
    ) -> Optional[Dict[str, Any]]:
        if connection is not None:
            row = connection.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            return self._row_to_incident(row) if row else None

        with self._connect() as local_connection:
            row = local_connection.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def get_incident_with_job_status(self, incident_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT incidents.*, EXISTS (
                    SELECT 1 FROM incident_jobs
                    WHERE incident_jobs.source_event_id = incidents.source_event_id
                      AND completed_at IS NULL
                ) AS processing_pending
                FROM incidents WHERE incident_id = ?
                """,
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        incident = self._row_to_incident(row)
        incident["processing_pending"] = bool(row["processing_pending"])
        return incident

    def list_audit_events(self, incident_id: int) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT event_id, incident_id, event_type, summary, details_json, created_at
                FROM audit_events
                WHERE incident_id = ?
                ORDER BY event_id ASC
                """,
                (incident_id,),
            ).fetchall()

        events: List[Dict[str, Any]] = []
        for row in rows:
            events.append(
                {
                    "event_id": row["event_id"],
                    "incident_id": row["incident_id"],
                    "event_type": row["event_type"],
                    "summary": row["summary"],
                    "details": json.loads(row["details_json"]),
                    "created_at": row["created_at"],
                }
            )
        return events

    def _row_to_incident(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "incident_id": row["incident_id"],
            "external_incident_key": row["external_incident_key"],
            "source_system": row["source_system"],
            "source_event_id": row["source_event_id"],
            "betterstack": {
                "alert_id": row["betterstack_alert_id"],
                "incident_id": row["betterstack_incident_id"],
                "monitor_name": row["betterstack_monitor_name"],
                "monitor_url": row["betterstack_monitor_url"],
                "status": row["betterstack_status"],
                "alert_type": row["betterstack_alert_type"],
                "check_timestamp": row["betterstack_check_timestamp"],
                "severity": row["betterstack_severity"],
            },
            "normalized_severity": row["normalized_severity"],
            "incident_type": row["incident_type"],
            "current_status": row["current_status"],
            "teams": {
                "team_id": row["team_id"],
                "channel_id": row["channel_id"],
                "root_message_id": row["root_message_id"],
                "reply_to_message_id": row["reply_to_message_id"],
            },
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "resolved_at": row["resolved_at"],
            "raw_payload": json.loads(row["raw_payload_json"]),
            "action_attempts": self.list_action_attempts(row["incident_id"]),
        }
