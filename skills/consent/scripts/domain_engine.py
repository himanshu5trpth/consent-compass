"""Domain engine for Consent Compass (consent)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from evidence_store import EvidenceStore, SourceRecord, TenantIsolationError
from neurosymbolic import (
    GateDecision,
    GateInput,
    KGNode,
    KnowledgeHyperGraph,
    QualifiedRelation,
    WorkflowDAG,
    check_required_event,
    draft_gate,
    sanitize_untrusted_text,
)
from fhir_consent import ProvisionQuery, evaluate_consent
from ontology_io import export_jsonld, validate_graph_shapes

SKILL_NAME = 'Consent Compass'
SKILL_SLUG = 'consent-compass'
ALIAS = 'consent'
VERSION = "0.1.0"
QUIP = "Checking whether a 2022 faxed ROI actually covers today's behavioral health note before anyone clicks send."


def run_workflow(
    data: Dict[str, Any],
    subcommand: str = 'inspect',
    dry_run: bool = False,
    config: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    tenant_id = str(data.get("tenant_id") or (config or {}).get("tenant_id") or "")
    subject_id = str(data.get("subject_id") or "")
    policy_version = data.get("policy_version")
    feed_current = bool(data.get("feed_current", False))
    scope_complete = bool(data.get("scope_complete", False))

    if not tenant_id:
        raise TenantIsolationError("Missing tenant_id; cross-tenant guard blocked execution.")

    store = EvidenceStore(tenant_id=tenant_id)
    graph = KnowledgeHyperGraph(tenant_id=tenant_id)
    dag = WorkflowDAG()

    req = data.get("request", {})
    if not isinstance(req, dict):
        req = {}
    rid = req.get("id", "ROI-0")
    requested = set(req.get("requested_classes", []))
    authorized_cls = set(req.get("authorized_classes", []))
    uncovered = sorted(requested - authorized_cls)
    graph.add_node(KGNode(rid, "DisclosureRequest", f"{rid} -> {req.get('recipient')}", {"purpose": req.get("purpose", "unknown")}))
    findings = []
    blocked = False
    if req.get("revoked") or req.get("expired"):
        blocked = True
        findings.append({"kind": "invalid_authorization", "status": "conflicting", "item": rid, "detail": "Authorization is revoked or expired; stop and route to privacy officer.", "owner": "privacy-officer"})
    if not req.get("recipient_verified"):
        blocked = True
        findings.append({"kind": "unverified_recipient", "status": "unknown", "item": rid, "detail": "Recipient identity verification missing; deny-by-default gate triggered.", "owner": "roi-staff"})
    if uncovered:
        blocked = True
        findings.append({"kind": "scope_mismatch", "status": "not_observed", "item": rid, "detail": f"Requested data classes lack matching scope evidence ({', '.join(uncovered)}); exclude/redact pending privacy review.", "owner": "privacy-officer"})

    # Optional FHIR R4 Consent.provision tree. Deny blocks like a revoked
    # authorization; unknown is routed to review by draft_gate via
    # evidence_complete below, never treated as a permit. Tenant
    # isolation above still applies before any of this runs.
    fhir_raw: Any = None
    if data.get("resourceType") == "Consent":
        fhir_raw = data
    elif isinstance(data.get("fhir_consent"), dict):
        fhir_raw = data["fhir_consent"]
    elif isinstance(data.get("consent"), dict) and (
        data["consent"].get("resourceType") == "Consent" or "provision" in data["consent"]
    ):
        fhir_raw = data["consent"]
    fhir_evaluation = None
    fhir_unknown = False
    if fhir_raw is not None:
        query_data = dict(req)
        evaluated_at = (
            data.get("evaluated_at")
            or data.get("evaluation_time")
            or req.get("evaluated_at")
            or req.get("evaluation_time")
        )
        if evaluated_at and "at" not in query_data:
            query_data["at"] = evaluated_at
        fhir_evaluation = evaluate_consent(fhir_raw, ProvisionQuery.from_dict(query_data))
        if fhir_evaluation.decision == "deny":
            blocked = True
            findings.append({"kind": "fhir_provision_deny", "status": "conflicting", "item": rid, "detail": "FHIR Consent.provision denies this disclosure; stop and route to privacy officer.", "owner": "privacy-officer"})
        elif fhir_evaluation.decision == "unknown":
            fhir_unknown = True
            findings.append({"kind": "fhir_provision_unknown", "status": "unknown", "item": rid, "detail": "FHIR Consent.provision cannot be decided from available evidence (period, actor, or class); route to privacy review.", "owner": "privacy-officer"})
        else:
            findings.append({"kind": "fhir_provision_permit", "status": "observed", "item": rid, "detail": "FHIR Consent.provision permits this disclosure.", "owner": "privacy-officer"})
    graph.add_hyperedge(QualifiedRelation(f"roi-{rid}", "AuthorizationScope", {"request": rid, "recipient": req.get("recipient", "unknown"), "purpose": req.get("purpose", "unknown")}, (rid,), "privacy-roi", str(policy_version or "v1"), "conflicting" if blocked or fhir_unknown else "observed"))

    decision = draft_gate(GateInput(
        tenant_matches=True,
        subject_verified=bool(subject_id),
        authorized=not blocked and bool(req.get("signed")),
        source_current=feed_current,
        evidence_complete=scope_complete and not uncovered and not fhir_unknown,
        conflict_present=blocked,
        policy_version_known=bool(policy_version),
    ))

    repo_root = Path(__file__).resolve().parents[3]
    ctx_path = repo_root / "ontology" / "context.jsonld"
    if not ctx_path.exists():
        ctx_path = Path(__file__).resolve().parents[1] / "assets" / "context.jsonld"
    jsonld = export_jsonld(graph, ctx_path)
    shape_errors = validate_graph_shapes(jsonld)
    if shape_errors:
        decision = GateDecision.REVIEW

    return {
        "skill": SKILL_NAME,
        "slug": SKILL_SLUG,
        "alias": ALIAS,
        "version": VERSION,
        "subcommand": subcommand,
        "dry_run": dry_run,
        "tenant_id": tenant_id,
        "subject_id": subject_id,
        "decision": decision.value,
        "feed_current": feed_current,
        "scope_complete": scope_complete,
        "findings": findings,
        "fhir_consent_evaluation": fhir_evaluation.to_dict() if fhir_evaluation is not None else None,
        "shape_errors": shape_errors,
        "record_count": len(store.all_records()),
        "node_count": len(graph.nodes),
        "hyperedge_count": len(graph.hyperedges),
        "jsonld": jsonld,
    }
