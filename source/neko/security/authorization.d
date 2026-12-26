module neko.security.authorization;

import neko.security.policy : AccessRequest, Evidence, Decision, validToken, validEvidence;
import neko.security.domain : SecurityContext, TrustEvidence, PolicyDecision,
    DecisionReason, tryAccessRequest, tryCoreEvidence;

/// Only exact, scoped equality predicates are supported. Unknown is invalid.
enum AttributeSource : ubyte { unknown, subject, resource, device, environment }

struct Attribute {
    AttributeSource source;
    string name;
    string value;
}

struct AttributeCondition {
    AttributeSource source;
    string name;
    string expectedValue;
}

/// A rule selects precisely one subject OR one role. Conditions are ANDed.
/// Resource/action are always exact; domain is inherited from the snapshot.
struct AuthorizationRule {
    string ruleId;
    string subjectId;
    string roleId;
    string resourceId;
    string action;
    Decision effect;
    AttributeCondition[] conditions;
}

/// One policy per domain and logical policy ID. Trusted callers publish a
/// synchronized/immutable snapshot, never an externally supplied reference.
struct PolicySnapshot {
    string policyId;
    ulong revision;
    string securityDomain;
    long validFrom;
    long validUntil;
    AuthorizationRule[] rules;
}

/// Required policy identity and revision from the trusted deployment state.
/// Equality is checked; persistent rollback protection remains an adapter task.
struct PolicyRequirement {
    string policyId;
    ulong revision;
}

/// All fields, including the complete domain-scoped role set and attributes,
/// must originate in the same trusted observation as trust.boundContext.
/// Nothing here verifies a signature or may be deserialized from a client.
struct AuthorizationEvidence {
    TrustEvidence trust;
    bool rolesComplete;
    string[] roles;
    Attribute[] attributes;
}

// Conservative prototype complexity bounds (not NIST requirements).
enum maxRules = 512;
enum maxConditions = 16;
enum maxRoles = 128;
enum maxAttributes = 256;

private bool validSource(AttributeSource value) @safe pure nothrow @nogc {
    return value == AttributeSource.subject || value == AttributeSource.resource ||
        value == AttributeSource.device || value == AttributeSource.environment;
}

private bool validConditions(const(AttributeCondition)[] conditions) @safe pure nothrow @nogc {
    if (conditions.length > maxConditions)
        return false;
    foreach (i, ref condition; conditions) {
        if (!validSource(condition.source) || !validToken(condition.name) ||
            !validToken(condition.expectedValue))
            return false;
        foreach (ref prior; conditions[0 .. i])
            if (prior.source == condition.source && prior.name == condition.name)
                return false;
    }
    return true;
}

/// Validate the entire policy, including otherwise unrelated rules.
bool validSnapshot(const ref PolicySnapshot snapshot) @safe pure nothrow @nogc {
    if (!validToken(snapshot.policyId) || !validToken(snapshot.securityDomain) ||
        snapshot.revision == 0 || snapshot.validFrom <= 0 ||
        snapshot.validUntil <= snapshot.validFrom || snapshot.rules.length > maxRules)
        return false;

    foreach (i, ref rule; snapshot.rules) {
        const hasSubject = rule.subjectId.length != 0;
        const hasRole = rule.roleId.length != 0;
        if (hasSubject == hasRole || !validToken(rule.ruleId) ||
            (hasSubject && !validToken(rule.subjectId)) ||
            (hasRole && !validToken(rule.roleId)) ||
            !validToken(rule.resourceId) || !validToken(rule.action) ||
            (rule.effect != Decision.deny && rule.effect != Decision.grant) ||
            !validConditions(rule.conditions))
            return false;
        foreach (ref prior; snapshot.rules[0 .. i])
            if (prior.ruleId == rule.ruleId)
                return false;
    }
    return true;
}

/// Validate the complete role set and all attribute tuples before publication.
bool validAuthorizationEvidence(const ref AuthorizationEvidence evidence)
    @safe pure nothrow @nogc {
    if (!evidence.rolesComplete || evidence.roles.length > maxRoles ||
        evidence.attributes.length > maxAttributes)
        return false;
    foreach (i, role; evidence.roles) {
        if (!validToken(role))
            return false;
        foreach (prior; evidence.roles[0 .. i])
            if (prior == role)
                return false;
    }
    foreach (i, ref attribute; evidence.attributes) {
        if (!validSource(attribute.source) || !validToken(attribute.name) ||
            !validToken(attribute.value))
            return false;
        foreach (ref prior; evidence.attributes[0 .. i])
            if (prior.source == attribute.source && prior.name == attribute.name)
                return false;
    }
    return true;
}

private bool hasRole(const(string)[] roles, string expected) @safe pure nothrow @nogc {
    foreach (role; roles)
        if (role == expected)
            return true;
    return false;
}

private enum Match : ubyte { no, yes, unknown }

/// Missing attributes are unknown, not false. Even if another attribute is
/// unequal, missing information on an applicable candidate fails closed.
private Match matchConditions(const(AttributeCondition)[] conditions,
                              const(Attribute)[] attributes) @safe pure nothrow @nogc {
    bool mismatch;
    foreach (ref condition; conditions) {
        bool found;
        foreach (ref attribute; attributes)
            if (attribute.source == condition.source && attribute.name == condition.name) {
                found = true;
                mismatch = mismatch || attribute.value != condition.expectedValue;
                break;
            }
        if (!found)
            return Match.unknown;
    }
    return mismatch ? Match.no : Match.yes;
}

/// Authoritative evaluator for a versioned RBAC/ABAC snapshot.
/// The old exact-rule API remains available only for legacy prototype callers;
/// never combine grants from the two APIs. Select one active policy path.
PolicyDecision evaluateSnapshot(const ref SecurityContext context,
                               const ref AuthorizationEvidence evidence,
                               const ref PolicySnapshot snapshot,
                               const ref PolicyRequirement required,
                               long now) @safe {
    AccessRequest request;
    if (!tryAccessRequest(context, request))
        return PolicyDecision(Decision.deny, DecisionReason.invalidContext);
    Evidence coreEvidence;
    if (!tryCoreEvidence(context, evidence.trust, coreEvidence) ||
        !validEvidence(request, coreEvidence, now))
        return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);
    if (!validSnapshot(snapshot))
        return PolicyDecision(Decision.deny, DecisionReason.invalidPolicy);
    if (!validToken(required.policyId) || required.revision == 0 ||
        required.policyId != snapshot.policyId || required.revision != snapshot.revision ||
        request.securityDomain != snapshot.securityDomain ||
        now < snapshot.validFrom || now >= snapshot.validUntil)
        return PolicyDecision(Decision.deny, DecisionReason.policyMismatch);
    if (!validAuthorizationEvidence(evidence))
        return PolicyDecision(Decision.deny, DecisionReason.incompleteAuthorization,
            snapshot.policyId, snapshot.revision);

    string grantId, denyId;
    bool incomplete;
    foreach (ref rule; snapshot.rules) {
        if (rule.resourceId != request.resourceId || rule.action != request.action)
            continue;
        if (rule.subjectId.length != 0 ? rule.subjectId != request.subjectId :
            !hasRole(evidence.roles, rule.roleId))
            continue;

        final switch (matchConditions(rule.conditions, evidence.attributes)) {
            case Match.no: break;
            case Match.unknown:
                incomplete = true;
                break;
            case Match.yes:
                if (rule.effect == Decision.deny) {
                    if (denyId.length == 0) denyId = rule.ruleId;
                } else {
                    if (grantId.length == 0) grantId = rule.ruleId;
                }
                break;
        }
    }

    if (denyId.length)
        return PolicyDecision(Decision.deny, DecisionReason.explicitDeny,
            snapshot.policyId, snapshot.revision, denyId);
    if (incomplete)
        return PolicyDecision(Decision.deny, DecisionReason.incompleteAuthorization,
            snapshot.policyId, snapshot.revision);
    if (grantId.length)
        return PolicyDecision(Decision.grant, DecisionReason.granted,
            snapshot.policyId, snapshot.revision, grantId);
    return PolicyDecision(Decision.deny, DecisionReason.noMatchingRule,
        snapshot.policyId, snapshot.revision);
}

@safe unittest {
    import neko.security.domain : Subject, SubjectId, SubjectKind, Resource, ResourceId,
        ResourceKind, Device, DeviceId, SecurityDomain, SecurityDomainId, ActionId, RequestId;
    auto domain = SecurityDomainId.fromValue("domain-a");
    auto ctx = SecurityContext(Subject(SubjectId.fromValue("alice"), domain, SubjectKind.human),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device-a"), domain), SecurityDomain(domain),
        ActionId.fromValue("read"), RequestId.fromValue("request-a"));
    auto evidence = AuthorizationEvidence(TrustEvidence(ctx, true, true, 1000, 1300),
        true, ["logistics"], [Attribute(AttributeSource.subject, "unit", "supply"),
                              Attribute(AttributeSource.device, "managed", "yes")]);
    auto roleGrant = AuthorizationRule("role-grant", "", "logistics", "transport", "read",
        Decision.grant, [AttributeCondition(AttributeSource.subject, "unit", "supply")]);
    auto subjectDeny = AuthorizationRule("subject-deny", "alice", "", "transport", "read",
        Decision.deny, []);
    auto attrDeny = AuthorizationRule("attr-deny", "", "logistics", "transport", "read",
        Decision.deny, [AttributeCondition(AttributeSource.device, "managed", "no")]);
    auto snapshot = PolicySnapshot("transport-policy", 2, "domain-a", 900, 1200, [roleGrant]);
    auto required = PolicyRequirement("transport-policy", 2);
    assert(validSnapshot(snapshot));
    auto granted = evaluateSnapshot(ctx, evidence, snapshot, required, 1100);
    assert(granted.effect == Decision.grant && granted.revision == 2 &&
        granted.ruleId == "role-grant" && granted.policyId == "transport-policy");

    // RBAC and ABAC must both match; exact scope remains mandatory.
    auto otherEvidence = evidence;
    otherEvidence.roles = [];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);
    otherEvidence = evidence;
    otherEvidence.attributes = [Attribute(AttributeSource.subject, "unit", "other")];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);
    otherEvidence = evidence;
    otherEvidence.rolesComplete = false;
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);

    // Direct and role denials win irrespective of order.
    snapshot.rules = [roleGrant, subjectDeny];
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).reason == DecisionReason.explicitDeny);
    snapshot.rules = [subjectDeny, roleGrant];
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).effect == Decision.deny);
    snapshot.rules = [roleGrant, attrDeny];
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).effect == Decision.grant);
    otherEvidence = evidence;
    otherEvidence.attributes = [Attribute(AttributeSource.subject, "unit", "supply")];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).reason ==
        DecisionReason.incompleteAuthorization);
    snapshot.rules = [attrDeny, roleGrant];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);
    otherEvidence.attributes = [Attribute(AttributeSource.subject, "unit", "supply"),
        Attribute(AttributeSource.device, "managed", "no")];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).reason == DecisionReason.explicitDeny);

    // Scope, snapshot identity, revision and expiry cannot be substituted.
    snapshot.rules = [roleGrant];
    auto outdated = PolicyRequirement("transport-policy", 3);
    assert(evaluateSnapshot(ctx, evidence, snapshot, outdated, 1100).reason == DecisionReason.policyMismatch);
    auto wrongPolicy = PolicyRequirement("other", 2);
    assert(evaluateSnapshot(ctx, evidence, snapshot, wrongPolicy, 1100).effect == Decision.deny);
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1200).effect == Decision.deny);
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 999).effect == Decision.deny);
    snapshot.securityDomain = "domain-b";
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).effect == Decision.deny);
    snapshot.securityDomain = "domain-a";
    otherEvidence = evidence;
    otherEvidence.trust.deviceCompliant = false;
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).reason == DecisionReason.invalidEvidence);
    otherEvidence = evidence;
    otherEvidence.trust.boundContext.requestId = RequestId.fromValue("request-b");
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);

    // Full validation rejects ambiguous policies and evidence, not just matches.
    auto invalid = subjectDeny;
    invalid.subjectId = "bob";
    invalid.roleId = "logistics";
    snapshot.rules = [roleGrant, invalid];
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).reason == DecisionReason.invalidPolicy);
    snapshot.rules = [roleGrant, roleGrant];
    assert(!validSnapshot(snapshot));
    invalid = roleGrant;
    invalid.conditions = [AttributeCondition(AttributeSource.unknown, "unit", "supply")];
    snapshot.rules = [invalid];
    assert(!validSnapshot(snapshot));
    snapshot.rules = [roleGrant];
    otherEvidence = evidence;
    otherEvidence.roles = ["logistics", "logistics"];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);
    otherEvidence = evidence;
    otherEvidence.attributes = [Attribute(AttributeSource.subject, "unit", "supply"),
                                 Attribute(AttributeSource.subject, "unit", "other")];
    assert(evaluateSnapshot(ctx, otherEvidence, snapshot, required, 1100).effect == Decision.deny);
    snapshot.rules = [];
    assert(evaluateSnapshot(ctx, evidence, snapshot, required, 1100).reason == DecisionReason.noMatchingRule);
}
