"""FHIR R4 ``Consent.provision`` parsing into tri-valued predicates.

A provision is a nested allow/deny tree. Each node carries a ``type``
(``permit`` or ``deny``), optional constraints (``period``, ``actor``,
``class``) and optional nested ``provision`` children that refine it.
This module evaluates one disclosure query against such a tree and
reports, per constraint, a tri-valued predicate:

- ``match``: the constraint is satisfied by the query (or is absent from
  the provision, meaning the provision is unconstrained on that axis).
- ``mismatch``: the query is known and the constraint is present, but the
  query does not satisfy it, so the provision does not apply.
- ``unknown``: the constraint cannot be decided from the available
  evidence (a bound is needed but the query lacks a value, a timestamp
  or concept is unparseable, or the provision node is malformed).

``unknown`` is never silently treated as ``match``. A query that cannot
be decided yields an overall ``unknown`` decision, which callers must
route through ``draft_gate`` (review/block) rather than permitting.
Synthetic shorthand is tolerated alongside canonical FHIR shapes:
plain strings for concepts/references, single dicts where FHIR allows
lists, and ``allow``/``deny`` synonyms for ``permit``/``deny``.
"""
from __future__ import annotations

import calendar
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, time, timezone
from typing import Any, Dict, Iterable, List, Literal, Optional, Set, Tuple

TriValue = Literal["match", "mismatch", "unknown"]
ProvisionDecision = Literal["permit", "deny", "not_applicable", "unknown"]
ConsentDecision = Literal["permit", "deny", "unknown"]

MAX_PROVISION_DEPTH = 64

# Canonical FHIR R4 values are permit/deny; allow-synonyms are accepted
# for synthetic fixtures that use allow/deny wording.
_TYPE_ALIASES = {
    "permit": "permit",
    "allow": "permit",
    "allowed": "permit",
    "deny": "deny",
    "denied": "deny",
    "disallow": "deny",
    "forbid": "deny",
}

# An explicit non-active Consent.status stops the resource permitting.
_DENY_STATUSES = {"rejected", "inactive", "entered-in-error"}
_UNKNOWN_STATUSES = {"draft", "proposed"}


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _first_present(data: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, "", [], {}, ()):
            return data[key]
    return None


def extract_concept_codes(value: Any) -> Set[str]:
    """Return the code strings carried by a FHIR concept-like value.

    Accepts a plain string, a ``CodeableConcept`` dict (``coding[].code``,
    falling back to ``text``), a ``Coding`` dict (``code``), or a
    collection of any of those. Unusable entries are ignored.
    """
    codes: Set[str] = set()
    if value is None:
        return codes
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            codes.add(stripped)
        return codes
    if isinstance(value, dict):
        coding = value.get("coding")
        if coding is not None:
            for entry in _as_list(coding):
                codes.update(extract_concept_codes(entry))
            if codes:
                return codes
        for key in ("code", "text", "display", "value"):
            raw = value.get(key)
            if isinstance(raw, str) and raw.strip():
                codes.add(raw.strip())
                return codes
        return codes
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            codes.update(extract_concept_codes(item))
    return codes


def reference_str(value: Any) -> Optional[str]:
    """Return the reference string carried by a FHIR Reference-like value."""
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    if isinstance(value, dict):
        raw = value.get("reference")
        if raw is not None:
            return reference_str(raw)
    return None


def _references_match(query_ref: str, member_ref: str) -> bool:
    if query_ref == member_ref:
        return True
    # Absolute URL vs. relative reference for the same resource.
    if query_ref.endswith("/" + member_ref) or member_ref.endswith("/" + query_ref):
        return True
    # A bare id (no type segment) matches the id segment of a typed ref.
    if "/" not in query_ref and query_ref == member_ref.rsplit("/", 1)[-1]:
        return True
    if "/" not in member_ref and member_ref == query_ref.rsplit("/", 1)[-1]:
        return True
    return False


def parse_fhir_datetime(value: Any, *, end: bool = False) -> Optional[datetime]:
    """Parse a FHIR date/dateTime value to an aware UTC datetime.

    Date-only and partial-precision values expand to the start of the
    period (or, with ``end=True``, the end of the period) so that period
    bounds stay inclusive. Returns ``None`` when unparseable.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, time.max if end else time.min)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        match = re.fullmatch(r"(\d{4})", text)
        if match:
            year = int(match.group(1))
            month, day = (12, 31) if end else (1, 1)
            parsed = datetime(year, month, day, tzinfo=timezone.utc)
            return parsed.replace(hour=23, minute=59, second=59, microsecond=999999) if end else parsed
        match = re.fullmatch(r"(\d{4})-(\d{2})", text)
        if match:
            year, month = int(match.group(1)), int(match.group(2))
            if not 1 <= month <= 12:
                return None
            day = calendar.monthrange(year, month)[1] if end else 1
            parsed = datetime(year, month, day, tzinfo=timezone.utc)
            return parsed.replace(hour=23, minute=59, second=59, microsecond=999999) if end else parsed
        match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", text)
        if match:
            try:
                parsed_date = date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
            except ValueError:
                return None
            parsed = datetime.combine(parsed_date, time.max if end else time.min, tzinfo=timezone.utc)
            return parsed
        iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(iso)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class ProvisionQuery:
    """One disclosure question put to a Consent provision tree.

    ``actor`` is a reference string such as ``Practitioner/p1`` (a bare
    id also works), ``actor_role`` a code or concept, ``classes`` the
    requested data-class codes, and ``at`` the evaluation instant.
    Missing fields stay ``None``/empty so predicates can report
    ``unknown`` instead of guessing.
    """

    actor: Optional[Any] = None
    actor_role: Optional[Any] = None
    classes: Any = ()
    at: Optional[Any] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "actor", reference_str(self.actor) if self.actor is not None else None)
        if self.actor_role is not None:
            object.__setattr__(self, "actor_role", frozenset(extract_concept_codes(self.actor_role)))
        object.__setattr__(self, "classes", frozenset(extract_concept_codes(self.classes)))

    @property
    def data_classes(self) -> frozenset:
        return self.classes

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProvisionQuery":
        """Build a query from a dict, accepting FHIR and fixture key names."""
        return cls(
            actor=_first_present(data, ("actor", "actor_ref", "recipient", "member")),
            actor_role=_first_present(data, ("actor_role", "recipient_role", "role")),
            classes=_first_present(
                data, ("classes", "data_classes", "requested_classes", "class", "data_class")
            ) or (),
            at=_first_present(
                data,
                ("at", "evaluated_at", "evaluation_time", "timestamp", "dateTime", "datetime", "date", "time"),
            ),
        )


def _normalize_query(query: Any) -> ProvisionQuery:
    if query is None:
        return ProvisionQuery()
    if isinstance(query, ProvisionQuery):
        return query
    if isinstance(query, dict):
        return ProvisionQuery.from_dict(query)
    if any(hasattr(query, attr) for attr in ("actor", "classes", "at", "actor_role")):
        return ProvisionQuery(
            actor=getattr(query, "actor", None),
            actor_role=getattr(query, "actor_role", None),
            classes=getattr(query, "classes", ()),
            at=getattr(query, "at", None),
        )
    raise TypeError("query must be a ProvisionQuery, a dict, or an object with actor/classes/at attributes")


def _kleene_and(values: Iterable[TriValue]) -> TriValue:
    result: TriValue = "match"
    for value in values:
        if value == "mismatch":
            return "mismatch"
        if value == "unknown":
            result = "unknown"
    return result


def _kleene_or(values: Iterable[TriValue]) -> TriValue:
    result: TriValue = "mismatch"
    for value in values:
        if value == "match":
            return "match"
        if value == "unknown":
            result = "unknown"
    return result


def period_predicate(provision: Any, query: Any = None) -> TriValue:
    """Tri-valued check of ``provision.period`` against ``query.at``.

    Absent period or absent bounds are unconstrained (``match``).
    Bounds are inclusive; a date-only end bound covers that whole day.
    """
    q = _normalize_query(query)
    if not isinstance(provision, dict):
        return "unknown"
    period = provision.get("period")
    if period is None:
        return "match"
    if not isinstance(period, dict):
        return "unknown"
    start_raw, end_raw = period.get("start"), period.get("end")
    if start_raw is None and end_raw is None:
        return "match"
    if q.at is None:
        return "unknown"
    at = parse_fhir_datetime(q.at)
    if at is None:
        return "unknown"
    if start_raw is not None:
        start = parse_fhir_datetime(start_raw)
        if start is None:
            return "unknown"
        if at < start:
            return "mismatch"
    if end_raw is not None:
        end = parse_fhir_datetime(end_raw, end=True)
        if end is None:
            return "unknown"
        if at > end:
            return "mismatch"
    return "match"


def actor_predicate(provision: Any, query: Any = None) -> TriValue:
    """Tri-valued check of ``provision.actor`` against the query actor/role.

    Entries combine with OR (any matching entry suffices) and the fields
    present in an entry combine with AND (every stated field must match).
    Absent actor list is unconstrained (``match``).
    """
    q = _normalize_query(query)
    if not isinstance(provision, dict):
        return "unknown"
    raw = provision.get("actor", provision.get("actors"))
    if raw is None or (isinstance(raw, (list, tuple, set, frozenset)) and len(raw) == 0):
        return "match"
    if not isinstance(raw, (list, tuple, set, frozenset, dict, str)):
        return "unknown"
    query_roles = set(q.actor_role) if q.actor_role else set()
    entry_results: List[TriValue] = []
    for entry in _as_list(raw):
        checks: List[TriValue] = []
        member_ref: Optional[str] = None
        role_codes: Set[str] = set()
        role_present = False
        if isinstance(entry, str):
            member_ref = reference_str(entry)
        elif isinstance(entry, dict):
            member_ref = (
                reference_str(entry.get("member"))
                or reference_str(entry.get("member_ref"))
                or reference_str(entry.get("reference"))
            )
            role_present = "role" in entry
            role_codes = extract_concept_codes(entry.get("role"))
        if member_ref is not None:
            if q.actor is None:
                checks.append("unknown")
            else:
                checks.append("match" if _references_match(q.actor, member_ref) else "mismatch")
        if role_present:
            if role_codes:
                if not query_roles:
                    checks.append("unknown")
                else:
                    checks.append("match" if query_roles & role_codes else "mismatch")
            else:
                checks.append("unknown")
        if not checks:
            # Entry carries no usable member and no stated role.
            checks.append("unknown")
        entry_results.append(_kleene_and(checks))
    if not entry_results:
        return "match"
    return _kleene_or(entry_results)


def class_predicate(provision: Any, query: Any = None) -> TriValue:
    """Tri-valued check of ``provision.class`` against the query classes.

    Absent class list is unconstrained (``match``). A present but
    codeless class list, or a query with no classes, is ``unknown``.
    """
    q = _normalize_query(query)
    if not isinstance(provision, dict):
        return "unknown"
    raw = _first_present(provision, ("class", "classes", "data_class", "data_classes"))
    if raw is None:
        # Distinguish "key present but empty" (unconstrained) from
        # "key present with unusable content" (unknown) via presence.
        if any(key in provision for key in ("class", "classes", "data_class", "data_classes")):
            present = [provision[key] for key in ("class", "classes", "data_class", "data_classes") if key in provision]
            if all(value in (None, [], {}, (), "") for value in present):
                return "match"
            return "unknown"
        return "match"
    provision_codes = extract_concept_codes(raw)
    if not provision_codes:
        return "unknown"
    query_codes = set(q.classes)
    if not query_codes:
        return "unknown"
    return "match" if query_codes & provision_codes else "mismatch"


# Aliases matching the dimension names used in fixtures and docs.
period_matches = period_predicate
actor_matches = actor_predicate
data_class_predicate = class_predicate


def _normalize_type(raw: Any) -> Optional[str]:
    codes = extract_concept_codes(raw)
    values = codes if codes else ({raw.strip().lower()} if isinstance(raw, str) and raw.strip() else set())
    lowered = {value.strip().lower() for value in values}
    for value in lowered:
        mapped = _TYPE_ALIASES.get(value)
        if mapped:
            return mapped
    return None


@dataclass(frozen=True)
class ProvisionEvaluation:
    """Tri-valued evaluation of one provision node and its subtree."""

    path: str
    provision_type: Optional[str]
    decision: ProvisionDecision
    period: TriValue
    actor: TriValue
    class_: TriValue
    children: Tuple["ProvisionEvaluation", ...] = ()

    @property
    def type(self) -> Optional[str]:  # noqa: A003 - mirrors the FHIR field name
        return self.provision_type

    @property
    def data_class(self) -> TriValue:
        return self.class_

    @property
    def applicable(self) -> TriValue:
        """Kleene AND of the period/actor/class predicates."""
        return _kleene_and((self.period, self.actor, self.class_))

    @property
    def tri_value(self) -> TriValue:
        """Permission outcome as a tri-value: permit=match, deny or
        not-applicable=mismatch, undecidable=unknown."""
        if self.decision == "permit":
            return "match"
        if self.decision in ("deny", "not_applicable"):
            return "mismatch"
        return "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "type": self.provision_type,
            "decision": self.decision,
            "tri_value": self.tri_value,
            "applicable": self.applicable,
            "period": self.period,
            "actor": self.actor,
            "class": self.class_,
            "children": [child.to_dict() for child in self.children],
        }


def _unknown_evaluation(path: str, provision_type: Optional[str] = None) -> ProvisionEvaluation:
    return ProvisionEvaluation(
        path=path,
        provision_type=provision_type,
        decision="unknown",
        period="unknown",
        actor="unknown",
        class_="unknown",
        children=(),
    )


def evaluate_provision(
    provision: Any,
    query: Any = None,
    *,
    _path: str = "provision",
    _depth: int = 0,
    _seen: Optional[Set[int]] = None,
) -> ProvisionEvaluation:
    """Evaluate one provision node (and subtree) against a query.

    A node whose local predicates mismatch does not apply. A nested
    child that applies overrides the parent type for its subset;
    conflicting applicable children, or an undecidable child under an
    applicable parent, make the node ``unknown`` rather than guessing.
    """
    q = _normalize_query(query)
    seen = set(_seen or ())
    if not isinstance(provision, dict):
        return _unknown_evaluation(_path)
    if _depth > MAX_PROVISION_DEPTH or id(provision) in seen:
        return _unknown_evaluation(_path, _normalize_type(provision.get("type")))
    seen.add(id(provision))

    period_value = period_predicate(provision, q)
    actor_value = actor_predicate(provision, q)
    class_value = class_predicate(provision, q)
    applicable = _kleene_and((period_value, actor_value, class_value))
    provision_type = _normalize_type(provision.get("type"))

    children_raw = provision.get("provision", provision.get("provisions"))
    children = tuple(
        evaluate_provision(child, q, _path=f"{_path}.provision[{index}]", _depth=_depth + 1, _seen=seen)
        for index, child in enumerate(_as_list(children_raw))
    )

    evaluation = ProvisionEvaluation(
        path=_path,
        provision_type=provision_type,
        decision="unknown",
        period=period_value,
        actor=actor_value,
        class_=class_value,
        children=children,
    )
    if applicable == "mismatch":
        return replace(evaluation, decision="not_applicable")
    if applicable == "unknown" or provision_type is None:
        return evaluation
    child_decisions = [child.decision for child in children]
    definite = {decision for decision in child_decisions if decision in ("permit", "deny")}
    if len(definite) > 1 or "unknown" in child_decisions:
        return evaluation
    if definite:
        return replace(evaluation, decision=next(iter(definite)))
    return replace(evaluation, decision=provision_type)


evaluate_provision_tree = evaluate_provision


@dataclass(frozen=True)
class ConsentEvaluation:
    """Outcome of evaluating a whole Consent resource's provision tree."""

    decision: ConsentDecision
    status: Optional[str] = None
    provisions: Tuple[ProvisionEvaluation, ...] = field(default_factory=tuple)

    @property
    def tri_value(self) -> TriValue:
        if self.decision == "permit":
            return "match"
        if self.decision == "deny":
            return "mismatch"
        return "unknown"

    @property
    def allows(self) -> bool:
        """True only on a definite permit; unknown never allows."""
        return self.decision == "permit"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "tri_value": self.tri_value,
            "allows": self.allows,
            "status": self.status,
            "provisions": [provision.to_dict() for provision in self.provisions],
        }


def evaluate_consent(consent: Any, query: Any = None) -> ConsentEvaluation:
    """Evaluate a FHIR R4 Consent resource against a query.

    Only the ``provision`` tree (plus an explicit ``status``) is read.
    A missing ``status`` does not block provision parsing (lifecycle
    completeness is the caller's gate concern), but an explicit
    rejected/inactive/entered-in-error status denies and an explicit
    draft/proposed status is ``unknown``. An absent or wholly
    non-applicable provision tree is ``unknown``, never a permit.
    """
    q = _normalize_query(query)
    if not isinstance(consent, dict):
        return ConsentEvaluation(decision="unknown")
    status_raw = consent.get("status")
    status: Optional[str] = None
    status_invalid = False
    if isinstance(status_raw, str):
        status = status_raw.strip().lower() or None
    elif status_raw is not None:
        status_invalid = True

    raw_provisions = consent.get("provision", consent.get("provisions"))
    evaluations = tuple(
        evaluate_provision(provision, q, _path=f"provision[{index}]")
        for index, provision in enumerate(_as_list(raw_provisions))
    )

    if status in _DENY_STATUSES:
        return ConsentEvaluation(decision="deny", status=status, provisions=evaluations)
    if status_invalid or (status is not None and status != "active"):
        # draft/proposed or an unrecognised status value: not decidable.
        return ConsentEvaluation(decision="unknown", status=status, provisions=evaluations)

    decisions = [evaluation.decision for evaluation in evaluations]
    definite = {decision for decision in decisions if decision in ("permit", "deny")}
    if len(definite) > 1 or "unknown" in decisions or not definite:
        return ConsentEvaluation(decision="unknown", status=status, provisions=evaluations)
    return ConsentEvaluation(decision=next(iter(definite)), status=status, provisions=evaluations)  # type: ignore[arg-type]


parse_consent = evaluate_consent


def provision_allows(provision: Any, query: Any = None) -> bool:
    """True only when a single provision tree definitely permits."""
    return evaluate_provision(provision, query).decision == "permit"


__all__ = [
    "ConsentDecision",
    "ConsentEvaluation",
    "MAX_PROVISION_DEPTH",
    "ProvisionDecision",
    "ProvisionEvaluation",
    "ProvisionQuery",
    "TriValue",
    "actor_matches",
    "actor_predicate",
    "class_predicate",
    "data_class_predicate",
    "evaluate_consent",
    "evaluate_provision",
    "evaluate_provision_tree",
    "extract_concept_codes",
    "parse_consent",
    "parse_fhir_datetime",
    "period_matches",
    "period_predicate",
    "provision_allows",
    "reference_str",
]
