"""Structural diff between two recordings of the SAME flow (e.g. before/after a deploy) - the deterministic
half of regression detection (see hypotheses.py's 'deploy_regression' category for the LLM half).

Comparing two snapshots (backend/profile.py:build_snapshot) catches exactly the kind of thing no single-session
scan, and no single-session LLM read, can: something that behaved one way in recording A and a DIFFERENT way in
recording B. That contradiction is the signature of a human change, not a static misconfiguration - nothing
about either recording alone looks wrong, only the fact that they disagree does.

Division of labour, same shape as everywhere else in this module: the obviously-bad subset of a diff (a NEW
secret in a response that wasn't there before, a field that's now echoed back unchanged when it wasn't before)
is reported as deterministic findings with no LLM needed at all - these are just as mechanical as the existing
single-session rules. Everything else goes into the profile as a compact 'diff' key for the model to reason
about: which of these changes looks like it was a deliberate, security-relevant regression, grounded in what the
diff actually shows (hypotheses.py's grounding check applies here exactly as it does everywhere else).
"""
import time


def diff_snapshots(old: dict, new: dict) -> dict:
    """Both snapshots come from profile.build_snapshot(). Returns a dict with only what actually changed -
    unchanged endpoints are never mentioned, so this stays small regardless of how big the two recordings are."""
    old_eps, new_eps = old.get("endpoints", {}), new.get("endpoints", {})
    added = sorted(set(new_eps) - set(old_eps))
    removed = sorted(set(old_eps) - set(new_eps))
    changed = []
    for key in sorted(set(old_eps) & set(new_eps)):
        a, b = old_eps[key], new_eps[key]
        delta = {
            "echo_added": sorted(set(b.get("echo", [])) - set(a.get("echo", []))),
            "echo_removed": sorted(set(a.get("echo", [])) - set(b.get("echo", []))),
            "secrets_added": sorted(set(b.get("secret_kinds", [])) - set(a.get("secret_kinds", []))),
            "secrets_removed": sorted(set(a.get("secret_kinds", [])) - set(b.get("secret_kinds", []))),
            "res_fields_added": sorted(set(b.get("res_fields", [])) - set(a.get("res_fields", []))),
            "res_fields_removed": sorted(set(a.get("res_fields", [])) - set(b.get("res_fields", []))),
            "status_codes_added": sorted(set(b.get("status_codes", [])) - set(a.get("status_codes", []))),
            "status_codes_removed": sorted(set(a.get("status_codes", [])) - set(b.get("status_codes", []))),
            "roles_added": sorted(set(b.get("roles", [])) - set(a.get("roles", []))),
        }
        if any(delta.values()):
            changed.append({"endpoint": key, "ex": b.get("ex", []), **delta})
    old_vd = {d["endpoint"]: set(d["versions"]) for d in old.get("version_drift", [])}
    new_vd = {d["endpoint"]: set(d["versions"]) for d in new.get("version_drift", [])}
    version_drift_added = sorted(ep for ep, vers in new_vd.items() if vers - old_vd.get(ep, set()))
    return {"endpoints_added": added[:20], "endpoints_removed": removed[:20], "changed": changed[:20],
            "version_drift_added": version_drift_added[:10]}


def has_changes(diff: dict) -> bool:
    return bool(diff["endpoints_added"] or diff["endpoints_removed"] or diff["changed"] or diff["version_drift_added"])


def deterministic_regression_findings(diff: dict) -> list:
    """The subset of a diff that is unambiguous enough to report WITHOUT any LLM: a secret that wasn't exposed
    before now is, or a field that wasn't trusted back to the client before now is. Severity caps at 'high' and
    status is always 'potential' (never 'confirmed') - a diff proves something CHANGED, not that it's
    exploitable or even unintended; a human still judges that."""
    out = []
    for c in diff["changed"]:
        ex = c.get("ex") or []
        if c["secrets_added"]:
            kinds = ", ".join(c["secrets_added"])
            out.append({"type": "REGRESSION_SECRET_EXPOSURE", "title": f"{c['endpoint']} now exposes {kinds} that an earlier recording of this flow did not",
                        "severity": "high", "status": "potential", "confidence": 0.7, "actor": None,
                        "resource": c["endpoint"], "endpoint": c["endpoint"], "action": None,
                        "event_ids": ex, "evidence_event_ids": ex,
                        "explanation": f"An earlier recording of this flow showed no {kinds} in responses from {c['endpoint']}; the current recording does.",
                        "impact": "A secret that was not reachable through this call before may now be reachable by anyone who can make it.",
                        "remediation": "Check what changed on this endpoint since the earlier recording and remove the exposed value from the response.",
                        "owner": None, "source": "diff", "ai_explanation": None})
        if c["echo_added"]:
            fields = ", ".join(c["echo_added"])
            out.append({"type": "REGRESSION_TRUST_INCREASE", "title": f"{c['endpoint']} now echoes back {fields} unchanged, which it did not in an earlier recording",
                        "severity": "medium", "status": "potential", "confidence": 0.5, "actor": None,
                        "resource": c["endpoint"], "endpoint": c["endpoint"], "action": None,
                        "event_ids": ex, "evidence_event_ids": ex,
                        "explanation": f"{fields} is now accepted from the client and returned unchanged by {c['endpoint']}; an earlier recording of this flow did not show this.",
                        "impact": "If this field affects price, quantity, or workflow state, this is new ground for a client-trusted-value issue that was not present before.",
                        "remediation": "Confirm the server still computes this value itself and only echoes it back for display, and check what changed since the earlier recording.",
                        "owner": None, "source": "diff", "ai_explanation": None})
    return out


def summary_for_profile(diff: dict) -> dict:
    """Compact form embedded into the site profile for the LLM (see llm_engine.py) - the deterministic findings
    above already cover the unambiguous cases, so this is really for the model to judge the AMBIGUOUS ones
    (a field removed, a status code that's new, a role that can newly reach something)."""
    return {k: v for k, v in diff.items() if v}
