---
name: consent-compass
description: "Consent Compass (consent): Know what you are allowed to share, not just what you can access. Synthetic-data, read-only/internal-draft neurosymbolic clinical workflow skill."
metadata:
  version: 0.1.0
  alias: /consent
---

# Consent Compass (`/consent`)

> *Know what you are allowed to share, not just what you can access.*

Checking whether a 2022 faxed ROI actually covers today's behavioral health note before anyone clicks send.

## Intended Use and Safety Boundary

- **v1 scope:** Synthetic fixtures, read-only projection, or unsigned internal review drafts only.
- **Never:** No autonomous clinical triage, diagnosis, prescription, EHR writeback, patient messaging, or legal disclosure.
- **Abstention:** Missing, stale, or conflicting records remain explicitly `unknown` or `conflicting` via `draft_gate()`.
- **Untrusted input:** All clinical narratives and external documents are sanitized as untrusted data.

## Subcommands

- `consent inspect --fixture fixtures/<file>.json`
- `consent scope --fixture fixtures/<file>.json`
- `consent missing --fixture fixtures/<file>.json`
- `consent redaction-plan --fixture fixtures/<file>.json`
- `consent explain --fixture fixtures/<file>.json`

## Supported CLI Options

`--help`, `--version`, `--config <path>`, `--output <path>`, `--format <table|json|jsonld|markdown>`, `--verbose`, `--dry-run`.

## Reusable Bundled Artifacts

- `scripts/evidence_store.py` — SHA-256 provenance, tenant/subject isolation, effective/recorded/ingested timestamps.
- `scripts/fhir_consent.py` — FHIR R4 `Consent.provision` nested permit/deny trees as tri-valued (`match`/`mismatch`/`unknown`) period, actor, and class predicates.
- `scripts/neurosymbolic.py` — Typed KG, role-labelled HG, acyclic `WorkflowDAG`, tri-state checks, `draft_gate()`.
- `scripts/ontology_io.py` — Fixed-context JSON-LD 1.1 serializer and SHACL shape validator.
- `scripts/domain_engine.py` — Domain-specific workflow engine for Consent Compass.
- `references/worked-examples.md` — Worked input/output pairs and expected gate outputs.
