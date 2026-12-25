module neko.security.policy;

// Only trusted adapters may construct evidence for production evaluation.
enum Decision { deny, grant }
struct AccessRequest {
    string subjectId;
    string resourceId;
    string action;
}
struct Evidence {
    bool authenticated;
    bool deviceCompliant;
    bool fresh;
}
struct Rule {
    string subjectId;
    string resourceId;
    string action;
    Decision effect;
}
Decision evaluate(const ref AccessRequest request,
                  const ref Evidence evidence,
                  const(Rule)[] rules) @safe pure nothrow {
    if (!request.subjectId.length || !request.resourceId.length ||
        !request.action.length || !evidence.authenticated ||
        !evidence.deviceCompliant || !evidence.fresh)
        return Decision.deny;
    bool allowed;
    foreach (ref rule; rules) {
        if (rule.subjectId != request.subjectId ||
            rule.resourceId != request.resourceId ||
            rule.action != request.action) continue;
        if (rule.effect != Decision.grant) return Decision.deny;
        allowed = true;
    }
    return allowed ? Decision.grant : Decision.deny;
}
unittest {
    auto request = AccessRequest("alice", "transport", "read");
    auto evidence = Evidence(true, true, true);
    auto allow = Rule("alice", "transport", "read", Decision.grant);
    auto deny = Rule("alice", "transport", "read", Decision.deny);
    assert(evaluate(request, evidence, []) == Decision.deny);
    assert(evaluate(request, evidence, [allow]) == Decision.grant);
    assert(evaluate(request, evidence, [allow, deny]) == Decision.deny);
    assert(evaluate(request, evidence, [deny, allow]) == Decision.deny);
    request.action = "write";
    assert(evaluate(request, evidence, [allow]) == Decision.deny);
    request.action = "read";
    evidence.fresh = false;
    assert(evaluate(request, evidence, [allow]) == Decision.deny);
    evidence = Evidence(false, true, true);
    assert(evaluate(request, evidence, [allow]) == Decision.deny);
    evidence = Evidence(true, false, true);
    assert(evaluate(request, evidence, [allow]) == Decision.deny);
}
