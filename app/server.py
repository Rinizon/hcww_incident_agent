from __future__ import annotations

import json
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from app.classifier import classify_incident
from app.config import Settings
from app.diagnostics import DiagnosticEngine
from app.escalation_guidance import select_escalation_guidance
from app.metrics import MetricsCollector
from app.notifier import AGENT_MESSAGE_MARKER, SUPPORTED_PHASES, TeamsNotifier
from app.redaction import redact_data
from app.remediation import RemediationEngine
from app.schema import PayloadValidationError, describe_webhook_schema, validate_webhook_payload
from app.store import IncidentStore, SupersededIncidentEvent
from app.structured_logging import StructuredLogger
from app.url_policy import URLPolicyError, validate_public_url


class IncidentAgentApplication:
    def __init__(
        self,
        settings: Optional[Settings] = None,
        diagnostics: Optional[DiagnosticEngine] = None,
        notifier: Optional[TeamsNotifier] = None,
        remediation: Optional[RemediationEngine] = None,
        logger: Optional[StructuredLogger] = None,
        metrics: Optional[MetricsCollector] = None,
    ) -> None:
        self.settings = settings or Settings()
        self.store = IncidentStore(self.settings.db_path)
        self.diagnostics = diagnostics or DiagnosticEngine(settings=self.settings)
        self.notifier = notifier or TeamsNotifier(settings=self.settings)
        self.logger = logger or StructuredLogger()
        self.metrics = metrics or MetricsCollector()
        self.remediation = remediation or RemediationEngine(
            settings=self.settings,
            diagnostics=self.diagnostics,
            store=self.store,
        )

    def handle_health(self) -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": self.settings.service_name,
            "environment": self.settings.env,
            "checks": self.store.health(),
            "auth": self._auth_status(),
            "request_policy": self._request_policy_status(),
            "url_policy": self._url_policy_status(),
            "remediation": self._remediation_status(),
            "metrics": self.metrics.summary(),
        }

    def handle_webhook(
        self, headers: Dict[str, str], body: bytes, *, enqueue_only: bool = False
    ) -> tuple[int, Dict[str, Any]]:
        try:
            self._validate_secret(headers)
        except PermissionError as exc:
            self.metrics.increment("webhook.rejected.auth")
            self.logger.warning("webhook.rejected", reason="auth_failed", error=str(exc))
            raise
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.metrics.increment("webhook.rejected.invalid_json")
            self.logger.warning("webhook.rejected", reason="invalid_json")
            raise PayloadValidationError("Request body must be valid JSON") from exc

        try:
            validated = validate_webhook_payload(payload)
            self._validate_webhook_urls(validated)
        except PayloadValidationError as exc:
            if "payload.betterstack.monitor_url" in str(exc):
                self.metrics.increment("webhook.rejected.url_policy")
            else:
                self.metrics.increment("webhook.rejected.payload_validation")
            self.logger.warning("webhook.rejected", reason="payload_validation_failed", error=str(exc))
            raise
        if self._is_self_generated_event(validated):
            self.metrics.increment("webhook.ignored.self_generated")
            self.logger.info(
                "webhook.ignored",
                reason="self_generated_agent_message",
                external_incident_key=validated["external_incident_key"],
            )
            return (
                HTTPStatus.ACCEPTED,
                {
                    "status": "accepted",
                    "ignored": True,
                    "reason": "self_generated_agent_message",
                },
            )
        classification = classify_incident(validated)
        self.metrics.increment("webhook.accepted")
        self.logger.info(
            "webhook.accepted",
            external_incident_key=validated["external_incident_key"],
            event_id=validated["event_id"],
            classification=classification,
        )
        claim = self.store.claim_incident_event(validated, classification)
        if claim["outcome"] == "duplicate":
            self.metrics.increment("incident.duplicate")
            duplicate_incident = claim["incident"] or {}
            self.logger.info(
                "incident.duplicate_ignored",
                incident_id=duplicate_incident.get("incident_id"),
                external_incident_key=validated["external_incident_key"],
                event_id=validated["event_id"],
            )
            return (
                HTTPStatus.ACCEPTED,
                {
                    "status": "accepted",
                    "duplicate": True,
                    "classification": None,
                    "incident": self._redact_incident(duplicate_incident) if enqueue_only else claim["incident"],
                    "processing_pending": self.store.incident_job_pending(validated["event_id"]),
                },
            )

        incident = claim["incident"]
        if claim["outcome"] == "stale":
            return HTTPStatus.ACCEPTED, {
                "status": "accepted",
                "ignored": True,
                "reason": "stale_event",
                "incident": self._redact_incident(incident),
                "processing_pending": False,
            }
        self.logger.info(
            "incident.claimed",
            incident_id=incident["incident_id"],
            outcome=claim["outcome"],
            current_status=incident["current_status"],
        )
        if enqueue_only:
            incident = self._redact_incident(incident)
        else:
            started = self.store.start_incident_job(validated["event_id"])
            incident = self._process_claimed_event(incident, interrupted=not started)
            self.store.complete_incident_job(validated["event_id"])
        return (
            HTTPStatus.ACCEPTED,
            {
                "status": "accepted",
                "classification": classification,
                "incident": incident,
                "processing_pending": enqueue_only,
            },
        )

    def process_next_job(self) -> bool:
        job = self.store.start_next_incident_job()
        if job is None:
            return False
        self._process_claimed_event(job["incident"], interrupted=job["interrupted"])
        self.store.complete_incident_job(job["source_event_id"])
        return True

    def run_worker(self, stop: Event) -> None:
        while not stop.is_set():
            try:
                if self.process_next_job():
                    continue
            except Exception:
                self.logger.warning("incident.worker_failed")
                stop.wait(5)
                continue
            stop.wait(0.25)

    def list_incidents(self) -> Dict[str, Any]:
        return {"incidents": self.store.list_incidents()}

    def get_incident(self, incident_id: int) -> Optional[Dict[str, Any]]:
        return self.store.get_incident(incident_id)

    def get_incident_audit(self, incident_id: int) -> Dict[str, Any]:
        return {"audit_events": self.store.list_audit_events(incident_id)}

    def handle_admin_list_incidents(self, headers: Dict[str, str]) -> Dict[str, Any]:
        self._validate_admin_secret(headers)
        return {
            "incidents": [
                self._redact_incident(incident)
                for incident in self.store.list_incidents()
            ]
        }

    def handle_admin_get_incident(
        self, headers: Dict[str, str], incident_id: int
    ) -> Optional[Dict[str, Any]]:
        self._validate_admin_secret(headers)
        incident = self.store.get_incident_with_job_status(incident_id)
        if incident is None:
            return None
        return self._redact_incident(incident)

    def handle_admin_get_incident_audit(
        self, headers: Dict[str, str], incident_id: int
    ) -> Optional[Dict[str, Any]]:
        self._validate_admin_secret(headers)
        if self.store.get_incident(incident_id) is None:
            return None
        return {
            "teams_deliveries": self.store.list_teams_deliveries(incident_id),
            "audit_events": [
                self._redact_audit_event(event)
                for event in self.store.list_audit_events(incident_id)
            ]
        }

    def handle_admin_metrics(self, headers: Dict[str, str]) -> Dict[str, Any]:
        self._validate_admin_secret(headers)
        return {"metrics": self.metrics.snapshot()}

    def handle_teams_delivery(
        self, operation: str, headers: Dict[str, str], body: bytes
    ) -> tuple[int, Dict[str, Any]]:
        reconcile = operation == "reconcile"
        if reconcile:
            self._validate_admin_secret(headers)
        else:
            if not self.settings.workflow_shared_secret:
                raise PermissionError("Workflow shared secret is not configured")
            self._validate_secret(headers)
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PayloadValidationError("Invalid JSON body") from exc
        if not isinstance(payload, dict):
            raise PayloadValidationError("Expected a JSON object")
        if operation == "claim":
            return HTTPStatus.OK, {"delivery": self.store.claim_teams_delivery()}

        delivery_id = payload.get("delivery_id")
        attempt = payload.get("attempt")
        status = payload.get("status")
        allowed = ("delivered", "pending") if reconcile else ("delivered", "failed", "uncertain")
        if (
            type(delivery_id) is not int or not 0 < delivery_id <= 2**63 - 1
            or type(attempt) is not int or not 0 < attempt <= 2**63 - 1
            or status not in allowed
        ):
            raise PayloadValidationError("Invalid delivery ID, attempt, or status")
        if not self.store.report_teams_delivery(delivery_id, attempt, status, reconcile=reconcile):
            return HTTPStatus.CONFLICT, {"error": "Delivery attempt is missing or no longer current"}
        return HTTPStatus.OK, {"delivery_id": delivery_id, "status": status}

    def schema_document(self) -> Dict[str, Any]:
        schema = describe_webhook_schema()
        schema["auth"] = self._auth_status()
        schema["request_policy"] = self._request_policy_status()
        schema["url_policy"] = self._url_policy_status()
        schema["remediation"] = self._remediation_status()
        schema["teams_posting"] = self._teams_posting_contract()
        return schema

    def _validate_secret(self, headers: Dict[str, str]) -> None:
        expected = self.settings.workflow_shared_secret
        if not expected:
            if self.settings.env == "development":
                return
            raise PermissionError("Workflow shared secret is not configured")

        actual = self._get_header(headers, self.settings.workflow_secret_header)
        if not hmac.compare_digest(actual, expected):
            raise PermissionError("Missing or invalid workflow shared secret")

    def _validate_admin_secret(self, headers: Dict[str, str]) -> None:
        expected = self.settings.admin_shared_secret
        if not expected:
            raise PermissionError("Admin shared secret is not configured")

        actual = self._get_header(headers, "X-HCWW-Admin-Secret")
        if not hmac.compare_digest(actual, expected):
            raise PermissionError("Missing or invalid admin shared secret")

    def _validate_webhook_urls(self, validated: Dict[str, Any]) -> None:
        try:
            validate_public_url(
                validated["betterstack"]["monitor_url"],
                self.settings.allowed_public_origin_values,
                "payload.betterstack.monitor_url",
            )
        except URLPolicyError as exc:
            raise PayloadValidationError(str(exc)) from exc

    def _get_header(self, headers: Dict[str, str], name: str) -> str:
        for key, value in headers.items():
            if key.lower() == name.lower():
                return value
        return ""

    def _remediation_status(self) -> Dict[str, Any]:
        effective_cache_purge = (
            self.settings.enable_cache_purge and not self.settings.remediation_disabled
        )
        effective_redeploy = (
            self.settings.enable_redeploy and not self.settings.remediation_disabled
        )
        return {
            "mode": (
                "disabled"
                if self.settings.remediation_disabled
                else "mutating"
                if effective_cache_purge or effective_redeploy
                else "diagnostics_only"
            ),
            "disabled": self.settings.remediation_disabled,
            "playbooks": {
                "cloudflare_cache_purge": effective_cache_purge,
                "known_good_redeploy": effective_redeploy,
            },
            "configured_playbooks": {
                "cloudflare_cache_purge": self.settings.enable_cache_purge,
                "known_good_redeploy": self.settings.enable_redeploy,
            },
        }

    def _auth_status(self) -> Dict[str, Any]:
        workflow_secret_configured = bool(self.settings.workflow_shared_secret)
        return {
            "workflow_webhook": {
                "required": workflow_secret_configured,
                "mode": (
                    "shared_secret"
                    if workflow_secret_configured
                    else "disabled_development_only"
                ),
                "header": self.settings.workflow_secret_header,
            },
            "admin_api": {
                "required": True,
                "mode": "shared_secret",
                "header": "X-HCWW-Admin-Secret",
                "configured": bool(self.settings.admin_shared_secret),
            },
        }

    def _url_policy_status(self) -> Dict[str, Any]:
        return {
            "allowed_public_origins": list(self.settings.allowed_public_origin_values),
            "https_required": True,
            "rejects_private_local_and_ip_literal_targets": True,
            "validates_redirect_targets": True,
        }

    def _request_policy_status(self) -> Dict[str, Any]:
        return {
            "webhook_max_body_bytes": self.settings.max_webhook_body_bytes,
            "webhook_content_type": "application/json",
            "content_length_required": True,
        }

    def _teams_posting_contract(self) -> Dict[str, Any]:
        return {
            "mode": self.settings.teams_post_mode,
            "v1_decision": "workflow_managed_threaded_replies",
            "fallback_mode": "webhook_non_threaded_adaptive_card",
            "supported_phases": SUPPORTED_PHASES,
            "workflow_delivery": {
                "claim": "/teams/updates/claim",
                "report": "/teams/updates/report",
                "reconcile": "/teams/updates/reconcile",
            },
            "workflow_reply_target": "reply_target_message_id",
            "agent_marker": AGENT_MESSAGE_MARKER,
        }

    def _redact_incident(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        redacted = redact_data(dict(incident))
        redacted.pop("raw_payload", None)
        return redacted

    def _redact_audit_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return redact_data(event)

    def _is_self_generated_event(self, validated: Dict[str, Any]) -> bool:
        betterstack = validated.get("betterstack", {})
        marker_fields = [
            betterstack.get("raw_body"),
            betterstack.get("monitor_name"),
            betterstack.get("status"),
            betterstack.get("alert_type"),
        ]
        metadata = betterstack.get("metadata") or {}
        marker_fields.append(json.dumps(metadata, sort_keys=True))
        haystack = " ".join(str(value) for value in marker_fields if value is not None)
        return AGENT_MESSAGE_MARKER in haystack

    def _process_claimed_event(
        self, incident: Dict[str, Any], *, interrupted: bool
    ) -> Dict[str, Any]:
        incident_id = incident["incident_id"]
        source_event_id = incident["source_event_id"]
        if interrupted:
            self.store.mark_interrupted_actions_uncertain(incident_id)
        try:
            current = self.store.get_incident(incident_id)
            if current is None or current["source_event_id"] != source_event_id:
                raise SupersededIncidentEvent(source_event_id)
            if interrupted and self.store.has_terminal_teams_update(source_event_id):
                return current
            return self._process_incident(incident, interrupted=interrupted)
        except SupersededIncidentEvent:
            self.store.add_audit_event(
                incident_id=incident_id,
                event_type="incident.superseded",
                summary="Stopped processing an event superseded by a newer alert",
                details={"source_event_id": source_event_id},
            )
            return self.store.get_incident(incident_id) or incident

    def _process_incident(self, incident: Dict[str, Any], *, interrupted: bool = False) -> Dict[str, Any]:
        source_event_id = incident["source_event_id"]
        acknowledged = self.notifier.send_incident_update(
            incident=incident,
            phase="acknowledged",
            message=(
                f"Incident {incident['incident_id']} acknowledged as "
                f"{incident['normalized_severity']} {incident['incident_type']}."
            ),
            details={"current_status": incident["current_status"]},
        )
        self.store.record_teams_update(
            source_event_id=source_event_id,
            incident_id=incident["incident_id"],
            event_type="teams.update.acknowledged",
            summary="Queued Teams acknowledgement update",
            details=acknowledged,
        )
        self.logger.info(
            "teams.update_queued",
            incident_id=incident["incident_id"],
            phase="acknowledged",
            mode=acknowledged["mode"],
            posted=acknowledged["posted"],
        )

        if incident["current_status"] != "resolved":
            incident = self.store.transition_incident_status(
                source_event_id=source_event_id,
                incident_id=incident["incident_id"],
                new_status="diagnosing",
                summary="Diagnostics started",
                details={"reason": "Running public HTTP and DNS checks"},
            )

        diagnostic_results = self.diagnostics.run(incident)
        self.metrics.increment(f"diagnostics.{diagnostic_results['outcome_status']}")
        self.logger.info(
            "incident.diagnostics_completed",
            incident_id=incident["incident_id"],
            outcome_status=diagnostic_results["outcome_status"],
            outcome_reason=diagnostic_results["outcome_reason"],
            target_url=diagnostic_results["target_url"],
        )
        self.store.add_audit_event(
            incident_id=incident["incident_id"],
            event_type="incident.diagnostics_completed",
            summary=diagnostic_results["summary"],
            details=diagnostic_results,
        )

        diagnosis_update = self.notifier.send_incident_update(
            incident=incident,
            phase="diagnosis",
            message=diagnostic_results["summary"],
            details=diagnostic_results,
        )
        self.store.record_teams_update(
            source_event_id=source_event_id,
            incident_id=incident["incident_id"],
            event_type="teams.update.diagnosis",
            summary="Queued Teams diagnosis update",
            details=diagnosis_update,
        )
        self.logger.info(
            "teams.update_queued",
            incident_id=incident["incident_id"],
            phase="diagnosis",
            mode=diagnosis_update["mode"],
            posted=diagnosis_update["posted"],
        )

        uncertain_action = any(
            attempt["status"] in {"started", "uncertain"}
            for attempt in self.store.list_action_attempts(incident["incident_id"])
        )
        if diagnostic_results["outcome_status"] != "resolved" or uncertain_action:
            if self.settings.remediation_disabled or interrupted or uncertain_action:
                if uncertain_action:
                    reason = "Provider action outcome is uncertain"
                elif interrupted:
                    reason = "Interrupted job requires operator review before remediation"
                else:
                    reason = "Global remediation kill switch is enabled"
                operator_guidance = select_escalation_guidance(
                    incident,
                    {
                        **diagnostic_results,
                        "remediation": {
                            "reason": reason,
                        },
                    },
                )
                disabled_details = {
                    "reason": reason,
                    "remediation_disabled": self.settings.remediation_disabled,
                    "interrupted": interrupted,
                    "uncertain_action": uncertain_action,
                    "operator_guidance": operator_guidance,
                }
                disabled_update = self.notifier.send_incident_update(
                    incident=incident,
                    phase="escalated",
                    message=(
                        f"{reason}. "
                        f"next step: {operator_guidance['recommended_next_step']}"
                    ),
                    details=disabled_details,
                )
                incident = self.store.record_teams_update(
                    source_event_id=source_event_id,
                    incident_id=incident["incident_id"],
                    event_type="teams.update.escalated",
                    summary="Queued Teams escalation update",
                    details=disabled_update,
                    transition={
                        "new_status": "escalated",
                        "summary": reason,
                        "details": disabled_details,
                    },
                )
                self.metrics.increment("incident.escalated")
                self.logger.warning(
                    "incident.escalated",
                    incident_id=incident["incident_id"],
                    reason=operator_guidance["failure_mode"],
                    recommended_next_step=operator_guidance["recommended_next_step"],
                )
                self.logger.info(
                    "teams.update_queued",
                    incident_id=incident["incident_id"],
                    phase="escalated",
                    mode=disabled_update["mode"],
                    posted=disabled_update["posted"],
                )
                return incident

            if self._is_in_remediation_cooldown(incident["incident_id"]):
                operator_guidance = select_escalation_guidance(
                    incident,
                    {
                        **diagnostic_results,
                        "remediation": {
                            "reason": "Recent remediation activity is still within cooldown window",
                        },
                    },
                )
                cooldown_details = {
                    "reason": "Recent remediation activity is still within cooldown window",
                    "cooldown_seconds": self.settings.remediation_cooldown_seconds,
                    "operator_guidance": operator_guidance,
                }
                cooldown_update = self.notifier.send_incident_update(
                    incident=incident,
                    phase="escalated",
                    message=(
                        "Remediation cooldown is active; "
                        f"next step: {operator_guidance['recommended_next_step']}"
                    ),
                    details=cooldown_details,
                )
                incident = self.store.record_teams_update(
                    source_event_id=source_event_id,
                    incident_id=incident["incident_id"],
                    event_type="teams.update.escalated",
                    summary="Queued Teams cooldown escalation update",
                    details=cooldown_update,
                    transition={
                        "new_status": "escalated",
                        "summary": "Remediation skipped due to cooldown",
                        "details": cooldown_details,
                    },
                )
                self.metrics.increment("incident.escalated")
                self.logger.warning(
                    "incident.escalated",
                    incident_id=incident["incident_id"],
                    reason="remediation_cooldown",
                    cooldown_seconds=self.settings.remediation_cooldown_seconds,
                    recommended_next_step=operator_guidance["recommended_next_step"],
                )
                self.logger.info(
                    "teams.update_queued",
                    incident_id=incident["incident_id"],
                    phase="escalated",
                    mode=cooldown_update["mode"],
                    posted=cooldown_update["posted"],
                )
                return incident

            self.logger.info(
                "remediation.started",
                incident_id=incident["incident_id"],
                incident_type=incident["incident_type"],
            )
            remediation_start_update = self.notifier.send_incident_update(
                incident=incident,
                phase="remediation_started",
                message="Automated remediation is starting.",
                details={"incident_type": incident["incident_type"]},
            )
            incident = self.store.record_teams_update(
                source_event_id=source_event_id,
                incident_id=incident["incident_id"],
                event_type="teams.update.remediation_started",
                summary="Queued Teams remediation start update",
                details=remediation_start_update,
                transition={
                    "new_status": "remediating",
                    "summary": "Automated remediation started",
                    "details": {"reason": "Initial diagnostics did not recover the incident"},
                },
            )
            self.logger.info(
                "teams.update_queued",
                incident_id=incident["incident_id"],
                phase="remediation_started",
                mode=remediation_start_update["mode"],
                posted=remediation_start_update["posted"],
            )

            remediation_result = self.remediation.execute(incident, diagnostic_results)
            if remediation_result["attempted"]:
                self.metrics.increment("remediation.attempted")
                if remediation_result["resolved"]:
                    self.metrics.increment("remediation.succeeded")
                else:
                    self.metrics.increment("remediation.failed")
            self.logger.info(
                "remediation.completed",
                incident_id=incident["incident_id"],
                attempted=remediation_result["attempted"],
                resolved=remediation_result["resolved"],
                reason=remediation_result["reason"],
                step_count=len(remediation_result["steps"]),
            )
            for step in remediation_result["steps"]:
                self.store.add_audit_event(
                    incident_id=incident["incident_id"],
                    event_type="incident.remediation_attempted",
                    summary=f"Attempted {step['playbook']}",
                    details=step,
                )

            verification_update = self.notifier.send_incident_update(
                incident=incident,
                phase="verifying",
                message="Verification is running after automated remediation.",
                details=remediation_result["final_verification"],
            )
            incident = self.store.record_teams_update(
                source_event_id=source_event_id,
                incident_id=incident["incident_id"],
                event_type="teams.update.verifying",
                summary="Queued Teams verifying update",
                details=verification_update,
                transition={
                    "new_status": "verifying",
                    "summary": "Verification started after remediation",
                    "details": {"attempt_count": len(remediation_result["steps"])},
                },
            )
            self.logger.info(
                "teams.update_queued",
                incident_id=incident["incident_id"],
                phase="verifying",
                mode=verification_update["mode"],
                posted=verification_update["posted"],
            )
            diagnostic_results = remediation_result["final_verification"]
            final_result_details = dict(diagnostic_results)
            final_result_details["remediation"] = {
                "attempted": remediation_result["attempted"],
                "resolved": remediation_result["resolved"],
                "reason": remediation_result["reason"],
                "step_count": len(remediation_result["steps"]),
            }

            remediation_complete_update = self.notifier.send_incident_update(
                incident=incident,
                phase="remediation_completed",
                message=remediation_result["reason"],
                details=remediation_result,
            )
            self.store.record_teams_update(
                source_event_id=source_event_id,
                incident_id=incident["incident_id"],
                event_type="teams.update.remediation_completed",
                summary="Queued Teams remediation completed update",
                details=remediation_complete_update,
            )
            self.logger.info(
                "teams.update_queued",
                incident_id=incident["incident_id"],
                phase="remediation_completed",
                mode=remediation_complete_update["mode"],
                posted=remediation_complete_update["posted"],
            )

        else:
            final_result_details = dict(diagnostic_results)

        final_status = diagnostic_results["outcome_status"]
        if final_status == "escalated":
            self.metrics.increment("incident.escalated")
            final_result_details["operator_guidance"] = select_escalation_guidance(
                incident,
                final_result_details,
            )
        final_update = self.notifier.send_incident_update(
            incident=incident,
            phase=final_status,
            message=self._final_update_message(final_status, diagnostic_results, final_result_details),
            details=final_result_details,
        )
        incident = self.store.record_teams_update(
            source_event_id=source_event_id,
            incident_id=incident["incident_id"],
            event_type=f"teams.update.{final_status}",
            summary=f"Queued Teams {final_status} update",
            details=final_update,
            transition={
                "new_status": final_status,
                "summary": f"Incident moved to {final_status}",
                "details": final_result_details,
                "resolved": final_status == "resolved",
            },
        )
        log_level = self.logger.info if final_status == "resolved" else self.logger.warning
        log_level(
            f"incident.{final_status}",
            incident_id=incident["incident_id"],
            outcome_reason=diagnostic_results["outcome_reason"],
            recommended_next_step=(
                final_result_details.get("operator_guidance", {}).get("recommended_next_step")
            ),
        )
        self.logger.info(
            "teams.update_queued",
            incident_id=incident["incident_id"],
            phase=final_status,
            mode=final_update["mode"],
            posted=final_update["posted"],
        )
        return incident

    def _final_update_message(
        self,
        final_status: str,
        diagnostic_results: Dict[str, Any],
        final_result_details: Dict[str, Any],
    ) -> str:
        message = diagnostic_results["outcome_reason"]
        if final_status != "escalated":
            return message
        guidance = final_result_details.get("operator_guidance") or {}
        next_step = guidance.get("recommended_next_step")
        if not next_step:
            return message
        return f"{message} Next step: {next_step}"

    def _is_in_remediation_cooldown(self, incident_id: int) -> bool:
        recent_attempts = self.store.count_action_attempts(
            incident_id=incident_id,
            within_seconds=self.settings.remediation_cooldown_seconds,
        )
        return recent_attempts > 0


def create_http_handler(app: IncidentAgentApplication):
    class Handler(BaseHTTPRequestHandler):
        server_version = "HCWWIncidentAgent/0.1"

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                if path == "/healthz":
                    self._send_json(HTTPStatus.OK, app.handle_health())
                    return
                if path == "/schema/webhooks/teams/betterstack":
                    self._send_json(HTTPStatus.OK, app.schema_document())
                    return
                if path == "/incidents":
                    self._send_json(
                        HTTPStatus.OK,
                        app.handle_admin_list_incidents(dict(self.headers)),
                    )
                    return
                if path == "/metrics":
                    self._send_json(
                        HTTPStatus.OK,
                        app.handle_admin_metrics(dict(self.headers)),
                    )
                    return
                if path.startswith("/incidents/") and path.endswith("/audit"):
                    incident_id = self._parse_incident_id(path, suffix="/audit")
                    audit = app.handle_admin_get_incident_audit(
                        dict(self.headers),
                        incident_id,
                    )
                    if audit is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident not found"})
                        return
                    self._send_json(HTTPStatus.OK, audit)
                    return
                if path.startswith("/incidents/"):
                    incident_id = self._parse_incident_id(path)
                    incident = app.handle_admin_get_incident(dict(self.headers), incident_id)
                    if incident is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"incident": incident})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})
            except PermissionError as exc:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid incident identifier"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            delivery_operations = {
                "/teams/updates/claim": "claim",
                "/teams/updates/report": "report",
                "/teams/updates/reconcile": "reconcile",
            }
            operation = delivery_operations.get(parsed.path)
            if parsed.path != "/webhooks/teams/betterstack" and operation is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})
                return

            content_type = self.headers.get("Content-Type", "")
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                app.metrics.increment("webhook.rejected.request_policy")
                app.logger.warning(
                    "webhook.rejected",
                    reason="unsupported_content_type",
                    content_type=content_type,
                )
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"error": "Content-Type must be application/json"},
                )
                return

            raw_content_length = self.headers.get("Content-Length")
            if raw_content_length is None:
                app.metrics.increment("webhook.rejected.request_policy")
                app.logger.warning("webhook.rejected", reason="missing_content_length")
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Missing Content-Length header"},
                )
                return
            try:
                content_length = int(raw_content_length)
            except ValueError:
                app.metrics.increment("webhook.rejected.request_policy")
                app.logger.warning(
                    "webhook.rejected",
                    reason="invalid_content_length",
                    content_length=raw_content_length,
                )
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Invalid Content-Length header"},
                )
                return
            if content_length < 0:
                app.metrics.increment("webhook.rejected.request_policy")
                app.logger.warning(
                    "webhook.rejected",
                    reason="invalid_content_length",
                    content_length=raw_content_length,
                )
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Invalid Content-Length header"},
                )
                return
            if content_length > app.settings.max_webhook_body_bytes:
                app.metrics.increment("webhook.rejected.request_policy")
                app.logger.warning(
                    "webhook.rejected",
                    reason="body_too_large",
                    content_length=content_length,
                    max_bytes=app.settings.max_webhook_body_bytes,
                )
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {
                        "error": "Request body is too large",
                        "max_bytes": app.settings.max_webhook_body_bytes,
                    },
                )
                return

            body = self.rfile.read(content_length)
            try:
                headers = dict(self.headers)
                if operation is None:
                    status_code, response = app.handle_webhook(headers, body, enqueue_only=True)
                else:
                    status_code, response = app.handle_teams_delivery(operation, headers, body)
                self._send_json(status_code, response)
            except PermissionError as exc:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except PayloadValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _parse_incident_id(self, path: str, suffix: str = "") -> int:
            trimmed = path[len("/incidents/") :]
            if suffix:
                trimmed = trimmed[: -len(suffix)]
            trimmed = trimmed.strip("/")
            return int(trimmed)

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            encoded = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return Handler


def run(settings: Optional[Settings] = None) -> None:
    app = IncidentAgentApplication(settings=settings)
    handler = create_http_handler(app)
    server = ThreadingHTTPServer((app.settings.host, app.settings.port), handler)
    print(
        f"HCWW incident agent listening on http://{app.settings.host}:{app.settings.port}",
        flush=True,
    )
    stop = Event()
    app.store.mark_interrupted_actions_uncertain()
    worker = Thread(target=app.run_worker, args=(stop,), name="incident-worker", daemon=True)
    worker.start()
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
        worker.join(timeout=5)
