# Zero Trust Core (draft)

Reference: NIST SP 800-207, https://doi.org/10.6028/NIST.SP.800-207, sections 2.1, 3 and 3.3.

## Architecture and invariants

The policy engine is a transport-independent library. Policy administration and enforcement remain separate logical responsibilities. The evaluator is deterministic, uses exact matches for subject, resource, action and security domain, and denies by default. A malformed policy snapshot or an explicit matching denial takes precedence over all grants. No wildcard, implicit domain or normalization is supported.

All protocol identifiers must be nonempty, 1–256 ASCII characters from letters, digits, dot, underscore, hyphen and colon. These are canonical protocol identifiers, not necessarily native ERP business IDs or user-visible names; the future resource registry must map those identifiers explicitly without collisions.

For prototype evaluation, evidence must be bound to the exact subject, resource, action, domain, device and request ID. It must indicate authenticated identity and compliant device posture. The caller supplies trustworthy Unix seconds; the observation must not be in the future, the expiry is exclusive, and observation age must be below 300 seconds. This fixed limit is a conservative prototype choice, not a NIST requirement. No network client may supply trusted evidence or evaluation time directly. Request binding is not replay prevention: an authenticated adapter must enforce provenance, request/session uniqueness, secure time and revocation. A domain ID alone is not network isolation or cross-domain authorization.

The current data structures are trusted in-process inputs, not cryptographic proof. No authenticated adapter or enforcement point is implemented, so this library must not be used as a production security boundary. Do not retain mutable snapshots across concurrent writers: the caller must publish immutable or otherwise synchronized policy/evidence snapshots.

## Traceability

| Requirement | Status / test coverage |
|---|---|
| 2.1(1) Resource model | Canonical resource and domain identifiers; registry pending |
| 2.1(2) Secure transport | Pending |
| 2.1(3) Session lifecycle | Pending; request correlation only |
| 2.1(4) Dynamic policy | Exact matching; default deny, deny precedence, malformed snapshot and domain separation tested |
| 2.1(5) Asset posture | Placeholder from trusted adapter; missing or stale evidence rejected |
| 2.1(6) Continuous authorization | Time-window evaluation tested; event-driven revocation and enforcement pending |
| 2.1(7) Telemetry | Pending |
| 3.3 Criteria-based algorithm | Initial deterministic evaluator and negative-path regression tests |

## UIM reuse assessment (26 December 2026)

Reviewed the published tags [UIM Foundation v0.2.0](https://github.com/UIMSolutions/uim-foundation/tree/v0.2.0) and [UIM Framework v26.12.3](https://github.com/UIMSolutions/uim-framework/tree/v26.12.3). No runtime dependency is introduced in this core stabilization step.

- Foundation `uim.foundation.core.typedidentifier` / `StringId!Tag` is the candidate for domain-model identifiers. It is explicitly experimental at this tag; checked value extraction can throw, so it is not plugged directly into the current `@safe pure nothrow @nogc` evaluator. Reuse in model/adapters after contract tests and dependency pinning, rather than designing a duplicate generic identifier type.
- Foundation `uim.foundation.core.validation.ValidationResult` is suitable for future policy import diagnostics; `Result!(T,E)` is a candidate for adapter errors. Authorization denial is not an infrastructure error, and the evaluation default remains deny.
- Framework `uim.service.infrastructure.security.context.ITokenVerifier` is a candidate adapter contract, not an accepted source of trust by itself. At this reviewed tag, the context resolver supports unverified identification and header fallback; HS256 and RS256 verification only tests expiry when the claim is present and of the expected type; issuer validation is absent and RS256 audience validation is optional. Before reuse, require strict issuer/audience/expiry/subject/tenant checks, key rotation, explicit identity provenance, fail-closed behavior and negative integration tests. Never infer verified identity or posture from request headers or decoded unverified claims.
- Framework transport integration and vibe.d belong in adapters, not the policy domain. Do not add a dependency from Foundation or Framework to Neko Security.

## Phase 0.1.2: typed security domain model

The domain module reuses Foundation `StringId!Tag` from the exact DUB release `uim-foundation:core ==0.2.0` (published tag commit `82194d7d66cd80730dcd98143201b765f42ded7d`). Subject, resource, device, domain, action, request and credential IDs are distinct types. Leading zeros are preserved. The typed facade converts valid scoped entities into the existing canonical policy request, using the same validation function as the existing evaluator. It rejects missing IDs, invalid entity kinds and domain mismatches, and delegates to the original evaluator without loosening any rule. `Credential` contains registry metadata only, not secrets or verified credentials. `TrustEvidence` remains a placeholder, not a wire format or validated attestation. `PolicyDecision` is an internal diagnostic, never a reusable session token. The typed model is not a replacement for authenticated entity resolution, registry uniqueness or network isolation.

## Phase 0.1.3: scoped RBAC/ABAC and versioned policy

`neko.security.authorization` contains `PolicySnapshot`, `PolicyRequirement`, `AuthorizationRule`, `AuthorizationEvidence` and `evaluateSnapshot`. A rule selects exactly one subject or role plus an exact resource and action in the snapshot's domain. Optional equality predicates over subject, resource, device or environment attributes are conjunctive. The full snapshot must be valid; duplicates and unknown enums are rejected. Missing attributes on any applicable rule produce a denial even if another rule grants; a matching explicit denial always wins. The role set must be a complete authoritative domain-scoped set. All evidence, including roles and attributes, shares the original mandatory request-binding and freshness gate; the trusted adapter must derive the common validity window from all inputs, not accept client fields. Prototype complexity bounds constrain rules, conditions, roles and attributes. An empty policy denies all.

The snapshot's canonical policy ID, positive revision, and domain must match the trusted deployment requirement and request, and the current time must be in the snapshot's half-open validity window. Matching a required revision is not persistent anti-rollback or signature verification. Store the required revision and active policy securely outside the evaluator. `PolicyDecision` now includes internal reason, policy ID, revision and first matching rule ID where applicable; reason/rule details must not be exposed to untrusted clients. For each resource choose exactly one authoritative evaluator; never OR results or fall back to legacy grants after a versioned denial. The prototype does not implement a policy distribution service, trusted evidence, replay prevention, role hierarchy, dynamic expressions or enforcement.

## Phase 0.1.4: evidence acquisition ports and orchestration

The new server-side `EvidenceCollector` accepts only opaque presentations and a context already resolved by trusted registry adapters. Configured ports `IIdentityEvidenceVerifier`, `IDeviceEvidenceVerifier`, `IAuthorizationEvidenceProvider` and `ITrustedClock` must actually validate identity, device proof/posture, authoritative scoped roles/attributes and time. The collector does not implement JWT, TLS, device attestation, cryptography, revocation checking or a real clock adapter. No source result may be inferred from client headers or trusted solely because it parsed successfully. Observations must match the complete canonical request, contain true time windows and be checked against a trusted clock at each step and again at the end. Clock regression, collection duration of 300 seconds or more, missing source, malformed observations, expiration, incomplete or duplicate authorization data and ordinary adapter exceptions deny access. The combined observation is the oldest observation and earliest expiry of all providers; successful results copy role/attribute arrays. Provider ownership/synchronization and trusted composition are prerequisites. Do not refresh stale evidence by restamping it. `decide` is the proposed authoritative entry point; no legacy fallback is used. It passes the freshly collected evidence and local evaluation time to the versioned evaluator. No presented secrets or exception strings are logged; opaque presentations are limited to 65536 bytes each for this prototype. The fixture adapters are test-only, not deployable implementations.

Next: implement authenticated real adapter integrations, transactional policy publication, persistent anti-rollback and replay protection, session lifecycle and enforcement. No classified-system approval is implied.
