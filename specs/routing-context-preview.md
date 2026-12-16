# Routing, Repository Context, and Execution Preview Contract

## Routing

The router consumes the canonical `symptom_triggers`, `artifact_triggers`,
`anti_triggers`, and `example_prompts` fields from each registered specialist.
Legacy `intent_keywords` remain a compatibility input while registries migrate.
Routing is deterministic by default and combines exact phrases, extracted artifact
features, BM25 term relevance, and conservative fuzzy matching.

Every result uses schema version `cops.routing-decision/v2`, has either `routed` or
`clarification_required` status, and includes ranked candidates with reasons,
normalized confidence, purpose, permissions, and required authorization. A result
requires clarification when the leading confidence is below 0.65 or when the lead
over the next candidate is below 0.15. There is no implicit SOC fallback.

Default terminal text shows the interpretation, purpose and next step for a
clear route. When the goal is unclear, it asks one question and shows up to
three labels and short purposes. `--details` exposes the registered tools,
identifiers, scores and input tiers. JSON retains its existing fields and
includes the new guidance in `next_steps` and `clarification`. The Detection
Quality scope question lists fixture and local-data choices in
`clarification.scope_options`. The caller can declare evidence categories with
`--input-kind` on either router CLI or on `cops explain`. Recognized plain-language
evidence descriptions also guide weak matches. Supported categories have an
offline defensive shortlist with a specialist ID, purpose, suggested input,
registered tool names, and required permissions. Generic formats such as CSV
and JSON do not identify a specialist on their own.

Declared evidence must agree with an otherwise decisive automatic route.
Evidence categories alone and conflicts between the goal and evidence require
clarification, with no optional classifier override. An exact profile ID or
`--select <specialist-id>` supports intentional selection. The flag validates
the registered profile and preserves the original request without rescoring.
The router treats evidence categories as descriptions and does not read any
artifacts based on them.

An optional classifier receives only redacted feature names and counts plus the
registered specialist identifiers. The caller must specify its model, deadline,
and token budget. An unavailable classifier, invalid response, exceeded deadline,
or exhausted budget produces a clarification result.

Published catalog examples and held-out evaluation prompts are separate data sets.
The held-out suite contains at least ten clear prompts per registered specialist
and at least one hundred ambiguous or negative prompts. Its acceptance threshold
is 95 percent overall and 90 percent for every specialist.

## Repository context

Repository context collection is local and bounded. It reports paths and artifact
categories for dependency manifests, rendered Kubernetes or Helm resources,
Terraform plan JSON, and CI workflows. It never returns file contents. Descriptor
reads are anchored to verified regular-file descriptors and checked before and
after each bounded read.

Credential files, Kubernetes Secret documents, raw Terraform state, VCS history,
dependency caches, build output, and unrelated directories are excluded. Network
collection is a separate operation and this collector never performs it.

## Execution preview

`build_execution_preview` is a pure function. It reports ordered specialists and
actions, read and write effects, exact destinations, authorization requirements,
expected evidence, budget, noise, and unknown values. It does not invoke a
connector or worker, consume approval, write state, or inspect the filesystem.

Unknown metadata is represented explicitly rather than inferred. Preview callers
provide concrete output destinations and action metadata when those values are
known.

## Threat and abuse considerations

Untrusted prompts can contain credentials, identifiers, or instructions designed
to force an unsafe specialist. Extraction retains only feature categories and
counts for optional classification. Anti-triggers and ambiguity thresholds prevent
weak or conflicting evidence from authorizing a route. Context traversal rejects
symlinks and special files and never includes sensitive artifact contents. A
preview is descriptive only and cannot satisfy an execution authorization gate.

## Plain-language entry and drafting

Registry symptom triggers include everyday task phrases alongside technical
terms. Regression coverage must include paraphrased requests and retain ambiguous
requests as clarification cases. Routing and draft planning require no execution
receipt; neither authorizes execution. Profile authorization flags, routing
thresholds, exact-plan checks, and worker/scope gates remain unchanged.

Critical profiles and requests marked critical receive a proposed Triad review.
The primary drafts an offline evidence review. Independent skeptic and auditor
roles review assumptions and evidence provenance using the primary profile's
domain. Optional profile metadata can refine the primary role's focus.
Unverified claims stay unresolved. Routing and handoff receipts record decisions
within their own scope. Active execution and worker dispatch are retired.
