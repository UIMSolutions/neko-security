module neko.security.domain;

import uim.foundation.core.typedidentifier : StringId;
import neko.security.policy : AccessRequest, Evidence, Rule, Decision, validRequest, evaluate;

/// Domain-specific aliases of the shared Foundation identifier implementation.
/// They identify entities, not credentials or verification results.
alias SubjectId = StringId!"neko.security.subject";
alias ResourceId = StringId!"neko.security.resource";
alias DeviceId = StringId!"neko.security.device";
alias SecurityDomainId = StringId!"neko.security.domain";
alias ActionId = StringId!"neko.security.action";
alias RequestId = StringId!"neko.security.request";
alias CredentialId = StringId!"neko.security.credential";

enum SubjectKind : ubyte { unknown, human, workload, service, agent }
enum ResourceKind : ubyte { unknown, application, api, data, service }

struct SecurityDomain {
    SecurityDomainId id;
}

struct Subject {
    SubjectId id;
    SecurityDomainId domain;
    SubjectKind kind;
}

struct Resource {
    ResourceId id;
    SecurityDomainId domain;
    ResourceKind kind;
}

struct Device {
    DeviceId id;
    SecurityDomainId domain;
}

/// Registry metadata only: no passwords, private keys or bearer tokens.
/// Not proof of authentication and not consulted by the prototype evaluator.
struct Credential {
    CredentialId id;
    SubjectId subject;
    SecurityDomainId domain;
    long expiresAt;
}

/// All entities must already have been resolved by trusted local adapters.
/// Domain equality is deliberately structural, never federation or clearance.
struct SecurityContext {
    Subject subject;
    Resource resource;
    Device device;
    SecurityDomain domain;
    ActionId action;
    RequestId requestId;
}

/// Placeholder evidence snapshot, supplied only by trusted in-process callers.
/// No signature validation, identity or device attestation is performed here.
struct TrustEvidence {
    SecurityContext boundContext;
    bool authenticated;
    bool deviceCompliant;
    long observedAt;
    long expiresAt;
}

enum DecisionReason : ubyte {
    denied, granted, invalidContext, invalidEvidence, invalidPolicy,
    policyMismatch, incompleteAuthorization, explicitDeny, noMatchingRule
}

/// Internal diagnostic outcome, not a reusable access token or session grant.
struct PolicyDecision {
    Decision effect;
    DecisionReason reason;
    string policyId;
    ulong revision;
    string ruleId;
}

private bool validSubjectKind(SubjectKind kind) @safe pure nothrow @nogc {
    return kind == SubjectKind.human || kind == SubjectKind.workload ||
        kind == SubjectKind.service || kind == SubjectKind.agent;
}

private bool validResourceKind(ResourceKind kind) @safe pure nothrow @nogc {
    return kind == ResourceKind.application || kind == ResourceKind.api ||
        kind == ResourceKind.data || kind == ResourceKind.service;
}

/// Convert the typed model to the evaluator's canonical protocol identifiers.
/// Exact byte-level validation is owned by policy.validRequest; do not
/// normalize or coerce native ERP identifiers. Output stays empty on failure.
bool tryAccessRequest(const ref SecurityContext context, out AccessRequest request) @safe {
    request = AccessRequest.init;
    if (!validSubjectKind(context.subject.kind) || !validResourceKind(context.resource.kind) ||
        !context.domain.id.isAssigned || !context.subject.id.isAssigned ||
        !context.resource.id.isAssigned || !context.device.id.isAssigned ||
        !context.subject.domain.isAssigned || !context.resource.domain.isAssigned ||
        !context.device.domain.isAssigned || !context.action.isAssigned ||
        !context.requestId.isAssigned)
        return false;

    try {
        const domain = context.domain.id.value();
        if (context.subject.domain.value() != domain ||
            context.resource.domain.value() != domain ||
            context.device.domain.value() != domain)
            return false;

        auto candidate = AccessRequest(context.subject.id.value(),
            context.resource.id.value(), context.action.value(), domain,
            context.device.id.value(), context.requestId.value());
        if (!validRequest(candidate))
            return false;
        request = candidate;
        return true;
    } catch (Exception) {
        return false;
    }
}

/// Shared typed evidence conversion; the core must still validate binding and time.
bool tryCoreEvidence(const ref SecurityContext context, const ref TrustEvidence evidence,
                     out Evidence coreEvidence) @safe {
    AccessRequest boundRequest;
    if (!tryAccessRequest(evidence.boundContext, boundRequest) ||
        context.subject.kind != evidence.boundContext.subject.kind ||
        context.resource.kind != evidence.boundContext.resource.kind)
        return false;
    coreEvidence = Evidence(boundRequest, evidence.authenticated,
        evidence.deviceCompliant, evidence.observedAt, evidence.expiresAt);
    return true;
}

/// Typed facade: delegate all access, time-window and policy precedence checks
/// to the existing policy engine. Do not treat successful mapping as trust.
PolicyDecision evaluateContext(const ref SecurityContext context,
                              const ref TrustEvidence evidence,
                              const(Rule)[] rules,
                              long now) @safe {
    AccessRequest request;
    if (!tryAccessRequest(context, request))
        return PolicyDecision(Decision.deny, DecisionReason.invalidContext);

    Evidence coreEvidence;
    if (!tryCoreEvidence(context, evidence, coreEvidence))
        return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);

    auto decision = evaluate(request, coreEvidence, rules, now);
    return PolicyDecision(decision, decision == Decision.grant ?
        DecisionReason.granted : DecisionReason.denied);
}

@safe unittest {
    static assert(!is(SubjectId == ResourceId));
    static assert(!is(DeviceId == SecurityDomainId));
    static assert(!__traits(compiles, { SubjectId x; ResourceId y; x = y; }));
    static assert(!__traits(compiles, { RequestId x; CredentialId y; x = y; }));
    assert(PolicyDecision.init.effect == Decision.deny);

    auto domain = SecurityDomainId.fromValue("domain-a");
    auto context = SecurityContext(
        Subject(SubjectId.fromValue("000123"), domain, SubjectKind.human),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device-a"), domain),
        SecurityDomain(domain), ActionId.fromValue("read"), RequestId.fromValue("req-1"));
    AccessRequest request;
    assert(tryAccessRequest(context, request));
    assert(request.subjectId == "000123");
    assert(request.securityDomain == "domain-a");
    assert(request.resourceId == "transport");
    auto evidence = TrustEvidence(context, true, true, 1000, 1300);
    auto allow = Rule("000123", "transport", "read", "domain-a", Decision.grant);
    auto deny = Rule("000123", "transport", "read", "domain-a", Decision.deny);
    assert(evaluateContext(context, evidence, [], 1100).effect == Decision.deny);
    assert(evaluateContext(context, evidence, [allow], 1100).effect == Decision.grant);
    assert(evaluateContext(context, evidence, [allow, deny], 1100).effect == Decision.deny);
    assert(evaluateContext(context, evidence, [allow], 1300).effect == Decision.deny);

    // Every domain component must be assigned and agree; no implicit defaults.
    auto other = context;
    other.subject.domain = SecurityDomainId.fromValue("domain-b");
    assert(!tryAccessRequest(other, request));
    assert(request.subjectId.length == 0);
    assert(evaluateContext(other, evidence, [allow], 1100).reason == DecisionReason.invalidContext);
    other = context;
    other.resource.domain = SecurityDomainId.fromValue("domain-b");
    assert(!tryAccessRequest(other, request));
    other = context;
    other.device.domain = SecurityDomainId.fromValue("domain-b");
    assert(!tryAccessRequest(other, request));
    other = context;
    other.domain.id = SecurityDomainId.init;
    assert(!tryAccessRequest(other, request));

    // An alternate kind, request, resource or device cannot reuse the evidence.
    other = context;
    other.subject.kind = SubjectKind.workload;
    assert(evaluateContext(other, evidence, [allow], 1100).effect == Decision.deny);
    other = context;
    other.resource.kind = ResourceKind.data;
    assert(evaluateContext(other, evidence, [allow], 1100).effect == Decision.deny);
    other = context;
    other.requestId = RequestId.fromValue("req-2");
    assert(evaluateContext(other, evidence, [allow], 1100).effect == Decision.deny);
    other = context;
    other.device.id = DeviceId.fromValue("device-b");
    assert(evaluateContext(other, evidence, [allow], 1100).effect == Decision.deny);
    other = context;
    other.subject.id = SubjectId.fromValue("123");
    assert(evaluateContext(other, evidence, [allow], 1100).effect == Decision.deny);

    // Foundation checks assignment; canonical security syntax is stricter.
    other = context;
    other.resource.id = ResourceId.fromValue("invalid/resource");
    assert(!tryAccessRequest(other, request));
    other = context;
    other.action = ActionId.fromValue("*");
    assert(!tryAccessRequest(other, request));
    other = context;
    other.device.id = DeviceId.init;
    assert(!tryAccessRequest(other, request));
    other = context;
    other.subject.kind = cast(SubjectKind) 99;
    assert(!tryAccessRequest(other, request));
    SecurityContext emptyContext;
    TrustEvidence emptyEvidence;
    assert(!tryAccessRequest(emptyContext, request));
    assert(evaluateContext(context, emptyEvidence, [allow], 1100).effect == Decision.deny);

    evidence.deviceCompliant = false;
    assert(evaluateContext(context, evidence, [allow], 1100).effect == Decision.deny);
}
