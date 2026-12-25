# Zero Trust Core (draft)
Reference: NIST SP 800-207, https://doi.org/10.6028/NIST.SP.800-207, sections 2.1, 3 and 3.3.

The policy engine is a transport-independent library. Policy administration and enforcement are separate logical responsibilities. The initial evaluator uses exact subject/resource/action matching, mandatory evidence, default deny and deny precedence.

Evidence is a test-only trust boundary until authenticated adapters validate provenance, freshness and binding to the request. This library is not a gateway, authentication system or production security control.

## Traceability
| Requirement | Status |
|---|---|
| 2.1(1) Resource model | Minimal identifier only |
| 2.1(2) Secure transport | Pending |
| 2.1(3) Session lifecycle | Pending |
| 2.1(4) Dynamic policy | Initial evaluator |
| 2.1(5) Asset posture | Evidence placeholder |
| 2.1(6) Continuous authorization | Pending |
| 2.1(7) Telemetry | Pending |
| 3.3 Criteria-based algorithm | Initial evaluator |

Next: review UIM Foundation/Framework releases and reuse appropriate APIs before adding dependencies; add verified evidence adapters, policy validation, session lifecycle and enforcement. No classified-system approval is implied.
