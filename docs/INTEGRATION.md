# Integration Matrix — Consent Compass

- **Public demo:** Synthetic JSON fixtures only.
- **Clinical pilot target:** Institution-approved read-only FHIR R4 (`CapabilityStatement` verified) + SMART App Launch STU 2.2.
- **Prohibited:** Browser scraping, generic SQL execution, wildcard OAuth scopes, consumer AI uploads with PHI.

## FHIR R4 Consent.provision parsing

`scripts/fhir_consent.py` evaluates a `Consent` resource (passed as the fixture itself, under `fhir_consent`, or under `consent`) against the request in the same payload. Each nested `provision` node's `period`, `actor`, and `class` constraints become tri-valued predicates (`match`, `mismatch`, `unknown`):

- An absent constraint is unconstrained (`match`); a present constraint that the query violates is `mismatch`; a constraint that cannot be decided from the available query or is malformed is `unknown`.
- A nested provision that applies overrides its parent `permit`/`deny` type for its subset. Conflicting applicable children or an undecidable child under an applicable parent yield overall `unknown`.
- `unknown` never permits: `run_workflow` routes it through `draft_gate()` as incomplete evidence (review), while a definite deny blocks. The serialized tree is returned as `fhir_consent_evaluation`.

Worked synthetic example: `fixtures/fhir_consent_provision.json` (parent permit narrowed by a nested deny for one data class).
