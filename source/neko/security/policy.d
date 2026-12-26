module neko.security.policy;

/// Prototype policy input. A trusted adapter must resolve these canonical IDs,
/// verify identity/posture and obtain the timestamp; never deserialize Evidence
/// directly from a client. This module is not an authentication boundary.
enum Decision { deny, grant }

struct AccessRequest {
    string subjectId;
    string resourceId;
    string action;
    string securityDomain;
    string deviceId;
    string requestId;
}

struct Evidence {
    AccessRequest boundRequest;
    bool authenticated;
    bool deviceCompliant;
    long observedAt;
    long expiresAt;
}

struct Rule {
    string subjectId;
    string resourceId;
    string action;
    string securityDomain;
    Decision effect;
}

/// Prototype limit, not a NIST requirement. A future configuration must
/// select an approved freshness bound for each resource.
enum long maxEvidenceAgeSeconds = 300;

// Canonical protocol identifiers, not display names or ERP business keys.
// No automatic normalization, whitespace, path separators or wildcards.
/// Shared exact canonical token validation for policy inputs.
bool validToken(string value) @safe pure nothrow @nogc {
    if (value.length == 0 || value.length > 256)
        return false;
    foreach (char c; value)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-' || c == ':'))
            return false;
    return true;
}

/// Validate all canonical policy request identifiers without normalization.
bool validRequest(const ref AccessRequest request) @safe pure nothrow @nogc {
    return validToken(request.subjectId) && validToken(request.resourceId) &&
        validToken(request.action) && validToken(request.securityDomain) &&
        validToken(request.deviceId) && validToken(request.requestId);
}

private bool sameRequest(const ref AccessRequest a, const ref AccessRequest b)
    @safe pure nothrow @nogc {
    return a.subjectId == b.subjectId && a.resourceId == b.resourceId &&
        a.action == b.action && a.securityDomain == b.securityDomain &&
        a.deviceId == b.deviceId && a.requestId == b.requestId;
}

/// A malformed snapshot must never produce a successful decision, including
/// when an invalid entry is unrelated to the requested resource.
bool validPolicy(const(Rule)[] rules) @safe pure nothrow @nogc {
    foreach (ref rule; rules)
        if (!validToken(rule.subjectId) || !validToken(rule.resourceId) ||
            !validToken(rule.action) || !validToken(rule.securityDomain) ||
            (rule.effect != Decision.deny && rule.effect != Decision.grant))
            return false;
    return true;
}

/// Common correlation and time gate for independently verified observations.
/// The caller must establish provenance; this function verifies no proof.
bool validObservation(const ref AccessRequest request, const ref AccessRequest boundRequest,
                      long observedAt, long expiresAt, long now) @safe pure nothrow @nogc {
    if (!validRequest(request) || !sameRequest(request, boundRequest))
        return false;
    // Check bounds before subtracting to avoid negative/overflowing age.
    return now > 0 && observedAt > 0 &&
        observedAt <= now && expiresAt > now &&
        now - observedAt < maxEvidenceAgeSeconds;
}

/// Common mandatory gate for all evaluator variants. No implicit trust.
bool validEvidence(const ref AccessRequest request, const ref Evidence evidence,
                   long now) @safe pure nothrow @nogc {
    return evidence.authenticated && evidence.deviceCompliant &&
        validObservation(request, evidence.boundRequest, evidence.observedAt, evidence.expiresAt, now);
}

/// Evaluation time is Unix seconds supplied by a trusted local clock.
/// Request correlation is not replay prevention. The caller is responsible
/// for authenticated provenance, nonce/session uniqueness and enforcement.
Decision evaluate(const ref AccessRequest request,
                  const ref Evidence evidence,
                  const(Rule)[] rules,
                  long now) @safe pure nothrow @nogc {
    if (!validEvidence(request, evidence, now) || !validPolicy(rules))
        return Decision.deny;

    bool allowed;
    foreach (ref rule; rules) {
        if (rule.subjectId != request.subjectId ||
            rule.resourceId != request.resourceId ||
            rule.action != request.action ||
            rule.securityDomain != request.securityDomain)
            continue;
        if (rule.effect == Decision.deny)
            return Decision.deny;
        allowed = true;
    }
    return allowed ? Decision.grant : Decision.deny;
}

@safe unittest {
    auto request = AccessRequest("alice", "transport", "read", "domain-a", "device-a", "req-1");
    auto evidence = Evidence(request, true, true, 1000, 1300);
    auto allow = Rule("alice", "transport", "read", "domain-a", Decision.grant);
    auto deny = Rule("alice", "transport", "read", "domain-a", Decision.deny);
    assert(evaluate(request, evidence, [], 1100) == Decision.deny);
    assert(evaluate(request, evidence, [allow], 1100) == Decision.grant);
    assert(evaluate(request, evidence, [allow, deny], 1100) == Decision.deny);
    assert(evaluate(request, evidence, [deny, allow], 1100) == Decision.deny);
    Evidence emptyEvidence;
    AccessRequest emptyRequest;
    assert(evaluate(request, emptyEvidence, [allow], 1100) == Decision.deny);
    assert(evaluate(emptyRequest, evidence, [allow], 1100) == Decision.deny);

    // Every binding dimension is mandatory.
    auto other = request;
    other.subjectId = "bob";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.resourceId = "inventory";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.action = "write";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.deviceId = "device-b";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.requestId = "req-2";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.securityDomain = "domain-b";
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    evidence.boundRequest = other;
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    evidence.boundRequest = request;

    // Even correctly correlated evidence cannot extend an existing grant.
    other = request;
    other.subjectId = "bob";
    evidence.boundRequest = other;
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.resourceId = "inventory";
    evidence.boundRequest = other;
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    other = request;
    other.action = "write";
    evidence.boundRequest = other;
    assert(evaluate(other, evidence, [allow], 1100) == Decision.deny);
    evidence.boundRequest = request;

    // Deny even with matching rules if evidence is missing or stale.
    evidence.authenticated = false;
    assert(evaluate(request, evidence, [allow], 1100) == Decision.deny);
    evidence.authenticated = true;
    evidence.deviceCompliant = false;
    assert(evaluate(request, evidence, [allow], 1100) == Decision.deny);
    evidence.deviceCompliant = true;
    assert(evaluate(request, evidence, [allow], 999) == Decision.deny);
    assert(evaluate(request, evidence, [allow], 0) == Decision.deny);
    assert(evaluate(request, evidence, [allow], 1000) == Decision.grant);
    assert(evaluate(request, evidence, [allow], 1299) == Decision.grant);
    assert(evaluate(request, evidence, [allow], 1300) == Decision.deny);
    evidence.expiresAt = 1400;
    assert(evaluate(request, evidence, [allow], 1300) == Decision.deny);
    evidence.observedAt = long.min;
    assert(evaluate(request, evidence, [allow], 1100) == Decision.deny);
    evidence.observedAt = 1000;
    assert(evaluate(request, evidence, [allow], long.max) == Decision.deny);

    // No implicit wildcard, default domain, or invalid enum in a policy.
    auto malformed = allow;
    malformed.securityDomain = "";
    assert(!validPolicy([malformed]));
    assert(evaluate(request, evidence, [allow, malformed], 1100) == Decision.deny);
    malformed = allow;
    malformed.subjectId = "*";
    assert(evaluate(request, evidence, [allow, malformed], 1100) == Decision.deny);
    malformed = allow;
    malformed.subjectId = "bob";
    malformed.effect = cast(Decision) 42;
    assert(evaluate(request, evidence, [allow, malformed], 1100) == Decision.deny);
    auto invalidRequest = request;
    invalidRequest.requestId = "req 1";
    evidence.boundRequest = invalidRequest;
    assert(evaluate(invalidRequest, evidence, [allow], 1100) == Decision.deny);
}
