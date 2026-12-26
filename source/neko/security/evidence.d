module neko.security.evidence;

import neko.security.policy : AccessRequest, Decision, validObservation, maxEvidenceAgeSeconds;
import neko.security.domain : SecurityContext, TrustEvidence, PolicyDecision,
    DecisionReason, tryAccessRequest;
import neko.security.authorization : AuthorizationEvidence, Attribute, PolicySnapshot,
    PolicyRequirement, validAuthorizationEvidence, evaluateSnapshot, maxRoles, maxAttributes;

/// Opaque untrusted presentations. Only the respective verifier receives them.
/// Never persist or log them. This is not a secret-memory or wire-format type.
struct PresentedProofs {
    string identityProof;
    string deviceProof;
}

enum maxPresentedProofBytes = 65536;

/// Each trusted source reports the independently verified scope and true
/// observation/expiry times, not client-supplied values or refreshed timestamps.
/// Source identity is established by configured trusted adapter instances.
struct SourceObservation {
    AccessRequest boundRequest;
    long observedAt;
    long expiresAt;
}

struct AuthorizationObservation {
    SourceObservation observation;
    bool rolesComplete;
    string[] roles;
    Attribute[] attributes;
}

/// Unix seconds from a server-side trusted, monitored time source.
/// Return false if clock trust cannot be established; do not use client time.
interface ITrustedClock {
    bool tryNow(out long now) @safe;
}

/// Must verify the actual credential, issuer, audience, required validity,
/// subject and domain (or equivalent protocol guarantees), including required
/// revocation checks. Must bind its verified result to the complete context.
/// True means verification succeeded, not just parsing or identification.
interface IIdentityEvidenceVerifier {
    bool verifyIdentity(const ref SecurityContext context, string presentedProof,
                        out SourceObservation observation) @safe;
}

/// Must verify device identity, proof integrity, device/subject binding and
/// required compliant posture through authoritative sources.
interface IDeviceEvidenceVerifier {
    bool verifyDevice(const ref SecurityContext context, string presentedProof,
                      out SourceObservation observation) @safe;
}

/// Must derive complete current role memberships and attributes for the
/// already verified subject/device/resource/domain from authoritative data.
/// Attribute times must be included in the conservative observation window.
/// Returned arrays must be exclusively owned or synchronized until copied.
interface IAuthorizationEvidenceProvider {
    bool resolveAuthorization(const ref SecurityContext context,
                              out AuthorizationObservation observation) @safe;
}

enum EvidenceStatus : ubyte {
    unavailable, collected, invalidContext, invalidPresentation, invalidClock,
    identityRejected, deviceRejected, authorizationRejected,
    invalidObservation, incompleteAuthorization, sourceFailure
}

private bool observationValid(const ref AccessRequest request,
                              const ref SourceObservation observation,
                              long now) @safe pure nothrow @nogc {
    return validObservation(request, observation.boundRequest,
        observation.observedAt, observation.expiresAt, now);
}

/// Detect backwards time and bound the whole collection duration.
private bool advanceClock(ITrustedClock clock, long startedAt, ref long now) @safe {
    long next;
    if (!clock.tryNow(next) || next < now ||
        next - startedAt >= maxEvidenceAgeSeconds)
        return false;
    now = next;
    return true;
}

/// Server-side composition root must supply vetted implementations. A false,
/// missing, malformed, expired or failing source never creates positive evidence.
/// No cryptography or actual IDP/device connector is implemented by this class.
final class EvidenceCollector {
    private ITrustedClock clock;
    private IIdentityEvidenceVerifier identity;
    private IDeviceEvidenceVerifier device;
    private IAuthorizationEvidenceProvider authorization;

    this(ITrustedClock clock, IIdentityEvidenceVerifier identity,
         IDeviceEvidenceVerifier device, IAuthorizationEvidenceProvider authorization) @safe {
        this.clock = clock;
        this.identity = identity;
        this.device = device;
        this.authorization = authorization;
    }

    /// Outputs are default/empty unless all sources succeeded. Clock time and
    /// proof flags are generated here, not accepted from the request.
    EvidenceStatus collect(const ref SecurityContext context, const ref PresentedProofs proofs,
                           out AuthorizationEvidence evidence, out long evaluatedAt) @safe {
        evidence = AuthorizationEvidence.init;
        evaluatedAt = 0;
        AccessRequest request;
        if (!tryAccessRequest(context, request))
            return EvidenceStatus.invalidContext;
        if (!proofs.identityProof.length || !proofs.deviceProof.length ||
            proofs.identityProof.length > maxPresentedProofBytes ||
            proofs.deviceProof.length > maxPresentedProofBytes)
            return EvidenceStatus.invalidPresentation;
        if (clock is null || identity is null || device is null || authorization is null)
            return EvidenceStatus.unavailable;

        try {
            long startedAt;
            if (!clock.tryNow(startedAt) || startedAt <= 0)
                return EvidenceStatus.invalidClock;
            long now = startedAt;
            SourceObservation identityObservation, deviceObservation;
            AuthorizationObservation authObservation;

            if (!identity.verifyIdentity(context, proofs.identityProof, identityObservation))
                return EvidenceStatus.identityRejected;
            if (!advanceClock(clock, startedAt, now))
                return EvidenceStatus.invalidClock;
            if (!observationValid(request, identityObservation, now))
                return EvidenceStatus.invalidObservation;

            if (!device.verifyDevice(context, proofs.deviceProof, deviceObservation))
                return EvidenceStatus.deviceRejected;
            if (!advanceClock(clock, startedAt, now))
                return EvidenceStatus.invalidClock;
            if (!observationValid(request, deviceObservation, now))
                return EvidenceStatus.invalidObservation;

            if (!authorization.resolveAuthorization(context, authObservation))
                return EvidenceStatus.authorizationRejected;
            if (!advanceClock(clock, startedAt, now))
                return EvidenceStatus.invalidClock;

            // Revalidate all sources at the final clock observation.
            if (!observationValid(request, identityObservation, now) ||
                !observationValid(request, deviceObservation, now) ||
                !observationValid(request, authObservation.observation, now))
                return EvidenceStatus.invalidObservation;
            if (!authObservation.rolesComplete || authObservation.roles.length > maxRoles ||
                authObservation.attributes.length > maxAttributes)
                return EvidenceStatus.incompleteAuthorization;

            // The common lifetime cannot exceed any participating source.
            long observedAt = identityObservation.observedAt;
            if (deviceObservation.observedAt < observedAt)
                observedAt = deviceObservation.observedAt;
            if (authObservation.observation.observedAt < observedAt)
                observedAt = authObservation.observation.observedAt;
            long expiresAt = identityObservation.expiresAt;
            if (deviceObservation.expiresAt < expiresAt)
                expiresAt = deviceObservation.expiresAt;
            if (authObservation.observation.expiresAt < expiresAt)
                expiresAt = authObservation.observation.expiresAt;

            auto candidate = AuthorizationEvidence(
                TrustEvidence(context, true, true, observedAt, expiresAt),
                true, authObservation.roles.dup, authObservation.attributes.dup);
            if (!validAuthorizationEvidence(candidate))
                return EvidenceStatus.incompleteAuthorization;

            evidence = candidate;
            evaluatedAt = now;
            return EvidenceStatus.collected;
        } catch (Exception) {
            // Diagnostics must not include exceptions, credential or proof data.
            return EvidenceStatus.sourceFailure;
        }
    }

    /// Recommended application-facing entry point. The policy snapshot and
    /// requirement must be supplied by a trusted policy store, not clients.
    /// No legacy evaluator fallback and no externally supplied clock/evidence.
    PolicyDecision decide(const ref SecurityContext context, const ref PresentedProofs proofs,
                          const ref PolicySnapshot snapshot,
                          const ref PolicyRequirement required) @safe {
        AuthorizationEvidence evidence;
        long now;
        if (collect(context, proofs, evidence, now) != EvidenceStatus.collected)
            return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);
        return evaluateSnapshot(context, evidence, snapshot, required, now);
    }
}

@safe unittest {
    import neko.security.domain : Subject, SubjectId, SubjectKind, Resource, ResourceId,
        ResourceKind, Device, DeviceId, SecurityDomain, SecurityDomainId, ActionId, RequestId;
    import neko.security.authorization : AuthorizationRule, AttributeCondition, AttributeSource;

    // Fixtures implement only the contracts; never deploy these test adapters.
    class FixtureClock : ITrustedClock {
        long[] ticks = [1100L, 1101L, 1102L, 1103L];
        size_t index;
        bool tryNow(out long now) @safe {
            if (index >= ticks.length) return false;
            now = ticks[index++];
            return true;
        }
    }
    class FixtureSources : IIdentityEvidenceVerifier, IDeviceEvidenceVerifier,
                           IAuthorizationEvidenceProvider {
        bool identityOk = true, deviceOk = true, authorizationOk = true, complete = true;
        bool wrongDeviceBinding, wrongIdentityBinding, wrongAuthorizationBinding, raiseException;
        long identityExpiry = 1250, deviceExpiry = 1200, authorizationExpiry = 1150;
        long identityObserved = 1005, deviceObserved = 1000, authorizationObserved = 1010;
        string[] roles = ["logistics"];
        Attribute[] attributes = [Attribute(AttributeSource.subject, "unit", "supply")];
        uint deviceCalls, authorizationCalls;
        bool verifyIdentity(const ref SecurityContext ctx, string proof,
                            out SourceObservation obs) @safe {
            if (raiseException) throw new Exception("fixture");
            AccessRequest bound;
            if (!identityOk || proof != "test-identity" || !tryAccessRequest(ctx, bound))
                return false;
            if (wrongIdentityBinding) bound.subjectId = "other";
            obs = SourceObservation(bound, identityObserved, identityExpiry);
            return true;
        }
        bool verifyDevice(const ref SecurityContext ctx, string proof,
                          out SourceObservation obs) @safe {
            ++deviceCalls;
            AccessRequest bound;
            if (!deviceOk || proof != "test-device" || !tryAccessRequest(ctx, bound))
                return false;
            if (wrongDeviceBinding) bound.deviceId = "other-device";
            obs = SourceObservation(bound, deviceObserved, deviceExpiry);
            return true;
        }
        bool resolveAuthorization(const ref SecurityContext ctx,
                                  out AuthorizationObservation obs) @safe {
            ++authorizationCalls;
            AccessRequest bound;
            if (!authorizationOk || !tryAccessRequest(ctx, bound))
                return false;
            if (wrongAuthorizationBinding) bound.securityDomain = "other-domain";
            obs = AuthorizationObservation(SourceObservation(bound,
                authorizationObserved, authorizationExpiry), complete, roles, attributes);
            return true;
        }
    }

    auto domain = SecurityDomainId.fromValue("domain-a");
    auto ctx = SecurityContext(Subject(SubjectId.fromValue("alice"), domain, SubjectKind.human),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device-a"), domain), SecurityDomain(domain),
        ActionId.fromValue("read"), RequestId.fromValue("req-1"));
    auto proofs = PresentedProofs("test-identity", "test-device");
    auto clock = new FixtureClock;
    auto sources = new FixtureSources;
    auto collector = new EvidenceCollector(clock, sources, sources, sources);
    AuthorizationEvidence evidence;
    long now;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.collected);
    assert(now == 1103 && evidence.trust.observedAt == 1000 && evidence.trust.expiresAt == 1150);
    assert(evidence.trust.authenticated && evidence.trust.deviceCompliant && evidence.rolesComplete);
    sources.roles[0] = "changed";
    assert(evidence.roles[0] == "logistics");
    sources.roles[0] = "logistics";
    sources.attributes[0].value = "changed";
    assert(evidence.attributes[0].value == "supply");
    sources.attributes[0].value = "supply";

    auto grant = AuthorizationRule("role-grant", "", "logistics", "transport", "read",
        Decision.grant, [AttributeCondition(AttributeSource.subject, "unit", "supply")]);
    auto snapshot = PolicySnapshot("transport-policy", 2, "domain-a", 900, 1200, [grant]);
    auto required = PolicyRequirement("transport-policy", 2);
    clock.index = 0;
    assert(collector.decide(ctx, proofs, snapshot, required).effect == Decision.grant);

    // Prior success must not survive any unsuccessful collection.
    clock.index = 0;
    sources.identityOk = false;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.identityRejected);
    assert(now == 0 && !evidence.trust.authenticated && evidence.roles.length == 0);
    sources.identityOk = true;
    auto calls = sources.deviceCalls;
    sources.wrongIdentityBinding = true;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    assert(sources.deviceCalls == calls);
    sources.wrongIdentityBinding = false;
    sources.wrongDeviceBinding = true;
    calls = sources.authorizationCalls;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    assert(sources.authorizationCalls == calls);
    sources.wrongDeviceBinding = false;
    sources.deviceOk = false;
    clock.index = 0;
    assert(collector.decide(ctx, proofs, snapshot, required).effect == Decision.deny);
    sources.deviceOk = true;
    sources.authorizationOk = false;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.authorizationRejected);
    sources.authorizationOk = true;
    sources.wrongAuthorizationBinding = true;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    sources.wrongAuthorizationBinding = false;

    // Every source's lifetime and complete membership matter.
    sources.complete = false;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.incompleteAuthorization);
    sources.complete = true;
    sources.roles = ["logistics", "logistics"];
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.incompleteAuthorization);
    sources.roles = ["logistics"];
    sources.identityExpiry = 1103; // initially valid, expired at end
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    sources.identityExpiry = 1250;
    sources.deviceObserved = 800; // observes exact maximum age at first clock, later stale
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    sources.deviceObserved = 1000;
    sources.authorizationObserved = 1200;
    clock.index = 0;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidObservation);
    sources.authorizationObserved = 1010;

    // Clock errors, null adapters, exceptions and empty input all fail closed.
    clock.index = 0;
    clock.ticks = [1100L, 1099L];
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidClock);
    clock.index = 0;
    clock.ticks = [1100L, 1400L];
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidClock);
    clock.index = 0;
    clock.ticks = [1100L];
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.invalidClock);
    clock.ticks = [1100L, 1101L, 1102L, 1103L];
    clock.index = 0;
    sources.raiseException = true;
    assert(collector.collect(ctx, proofs, evidence, now) == EvidenceStatus.sourceFailure);
    assert(now == 0 && !evidence.trust.authenticated);
    sources.raiseException = false;
    auto incomplete = new EvidenceCollector(clock, null, sources, sources);
    assert(incomplete.collect(ctx, proofs, evidence, now) == EvidenceStatus.unavailable);
    PresentedProofs blank;
    assert(collector.collect(ctx, blank, evidence, now) == EvidenceStatus.invalidPresentation);
    SecurityContext blankContext;
    assert(collector.collect(blankContext, proofs, evidence, now) == EvidenceStatus.invalidContext);
}
