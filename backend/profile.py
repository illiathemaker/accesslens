"""Deterministic "site profile": the compact, privacy-safe picture of an application that the LLM reasons over.

Why this exists
---------------
Sending raw request/response bodies to a model does not scale (one real recording was ~32k tokens, which a free
8k-TPM tier rejects with HTTP 413) and it is also the wrong abstraction: a model hunting for *human
misconfiguration* does not need the bytes of every response, it needs the SHAPE of the application - which
endpoints exist, who called them, which fields the client controls, which of those the server echoed back
unchanged, which values look like state/money/identifiers, which flows were walked, and where two accounts or two
API versions behave differently.

So the split of work is:

    deterministic code  = sensor + compressor (this module; auditable, reproducible, no network)
    LLM                 = hypothesis generator over the profile (llm_engine.py)
    deterministic code  = judge, on FRESH traffic recorded afterwards (hypotheses.py)

No values are sent except: short enum-like strings (status words, currencies), numeric min/max ranges, and a few
identifier-looking scalars (needed so the model can point at an object a second account could try). Everything is
passed through mask_pii and rejected if it still looks like a credential.
"""
import json
import re
from collections import Counter, defaultdict

from .redaction import detect_secret_kinds, mask_pii

CHARS_PER_TOKEN = 2.8  # deliberately pessimistic for JSON + non-Latin text; better to under-fill than to get a 413

_MONEY_RE = re.compile(r"(?i)price|amount|total|subtotal|discount|cost|fee|tax|shipping|balance|credit|points|"
                       r"refund|qty|quantity|limit|coupon|promo|voucher|gift|currency|stock|inventory")
_STATE_RE = re.compile(r"(?i)status|state|stage|step|paid|verified|approved|confirmed|role|is_[a-z_]+|has_[a-z_]+|"
                       r"debug|test|sandbox|staging|internal|feature|flag|mode|env")
# Values are disclosed (as enum) ONLY for fields that hold vocabulary words. Coupon/voucher/gift codes, names,
# references etc. are values someone could reuse, so for them only the SHAPE is described.
_ENUM_KEY_RE = re.compile(r"(?i)(^|[._\]])(status|state|stage|step|type|kind|mode|currency|method|role|level|tier|plan|"
                          r"env|environment|source|channel|carrier|country|lang|locale|payment_status|"
                          r"fulfil+ment_status|gateway|provider)$")
_ID_KEY_RE = re.compile(r"(?i)(^|_|\.)(id|ref|reference|number|no|code|uuid|sku)$|[a-z]Id$|[a-z]Ref$")
_EMAIL_RE = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.-]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}.*)?$")
_URL_RE = re.compile(r"^https?://", re.I)
_IDLIKE_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{2,39}$")
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)
_SENSITIVE_PATH_RE = re.compile(r"(?i)(^|/)(admin|debug|internal|staging|test|dev|actuator|graphql|swagger|openapi|"
                                r"metrics|health|config|export|backup|console|phpinfo)(/|$|\.)")
_AUTH_PATH_RE = re.compile(r"(?i)(^|/)(login|logout|auth|token|session|oauth|signin|signup|refresh)(/|$)")

# "Operator shortcut" vocabulary: not a vulnerability pattern, a HUMAN pattern - the kind of name someone types
# while shipping a fix under pressure and means to clean up later. Deliberately distinct from the
# debug/test/staging/admin words already caught by _SENSITIVE_PATH_RE (those mean "this is infrastructure for
# developers"; these mean "someone consciously worked around a check, here, once"). Matched against path
# segments and JSON field names only - never values - so nothing sensitive is ever disclosed by this scan.
_SHORTCUT_RE = re.compile(r"(?i)bypass|override|workaround|hot.?fix|quick.?fix|fixme|\btodo\b|\bhack(ish)?\b|"
                          r"deprecated|\blegacy\b|\btemp(orary)?[_-]?(fix)?\b|\bdraft\b|\bdisable[d]?\b|"
                          r"\bforce[d]?\b|ignore.?check|suppress|no.?auth|allow.?all|backdoor|\bunsafe\b|"
                          r"\binsecure\b|remove.?before|delete.?before|\bold[_-]|_old\b|\bdo.?not.?ship\b")


def estimate_tokens(text: str) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1


# ----------------------------------------------------------------------------- value shapes
class _FieldStat:
    __slots__ = ("name", "kinds", "values", "lo", "hi", "n")

    def __init__(self, name=""):
        self.name = name
        self.kinds, self.values, self.lo, self.hi, self.n = Counter(), set(), None, None, 0

    def add(self, v):
        self.n += 1
        if isinstance(v, bool):
            self.kinds["bool"] += 1
            self.values.add(str(v).lower())
        elif isinstance(v, (int, float)):
            self.kinds["num"] += 1
            self.lo = v if self.lo is None else min(self.lo, v)
            self.hi = v if self.hi is None else max(self.hi, v)
        elif v is None:
            self.kinds["null"] += 1
        elif isinstance(v, str):
            self.kinds[_str_kind(v)] += 1
            if len(self.values) < 6 and len(v) <= 20:
                self.values.add(v)
        elif isinstance(v, list):
            self.kinds[f"list[{min(len(v), 99)}]"] += 1
        else:
            self.kinds[type(v).__name__] += 1

    def describe(self):
        kinds = [k for k, _ in self.kinds.most_common(2)]
        out = "|".join(kinds)
        if self.lo is not None:
            out += f"[{_num(self.lo)}..{_num(self.hi)}]" if self.lo != self.hi else f"[{_num(self.lo)}]"
        if "str" in self.kinds and _ENUM_KEY_RE.search(self.name) and 1 <= len(self.values) <= 4 and self.n >= 1:
            safe = [v for v in sorted(self.values) if "@" not in v and sum(c.isdigit() for c in v) <= 4]
            if safe and len(safe) == len(self.values):
                out = "enum(" + "|".join(mask_pii(v, 24) for v in safe) + ")"
        elif "bool" in self.kinds and _STATE_RE.search(self.name):
            out = "bool(" + "|".join(sorted(self.values)) + ")"
        return out


def _num(x):
    return str(int(x)) if isinstance(x, float) and x.is_integer() else (f"{x:.4g}" if isinstance(x, float) else str(x))


def _str_kind(s: str) -> str:
    if _EMAIL_RE.match(s):
        return "email"
    if _UUID_RE.match(s):
        return "uuid"
    if _DATE_RE.match(s):
        return "date"
    if _URL_RE.match(s):
        return "url"
    if s.isdigit():
        return "numstr"
    if len(s) > 60:
        return "longstr"
    return "str"


def _walk(obj, prefix="", depth=0, out=None):
    """Flatten a JSON value into {dotted.path: scalar-or-list}. Lists contribute their first element under 'a[]'."""
    out = {} if out is None else out
    if len(out) >= 40 or depth > 3:
        return out
    if isinstance(obj, dict):
        # one-key wrapper such as {"order": {...}} is transparent
        for k, v in list(obj.items())[:30]:
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                _walk(v, path, depth + 1, out)
            elif isinstance(v, list):
                out[path] = v
                if v and isinstance(v[0], dict):
                    _walk(v[0], path + "[]", depth + 1, out)
            else:
                out[path] = v
    elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
        _walk(obj[0], prefix + "[]", depth + 1, out)
    return out


def _priority(field: str) -> int:
    return (3 if _MONEY_RE.search(field) else 0) + (2 if _STATE_RE.search(field) else 0) + (1 if _ID_KEY_RE.search(field) else 0)


# ----------------------------------------------------------------------------- per-endpoint accumulation
class _FieldMap(dict):
    def __missing__(self, key):
        self[key] = _FieldStat(key)
        return self[key]


class _Endpoint:
    def __init__(self, key):
        self.key, self.n = key, 0
        self.status, self.who, self.roles = Counter(), set(), set()
        self.req, self.res = _FieldMap(), _FieldMap()
        self.echo, self.ids, self.secrets = set(), {}, set()
        self.ex = []  # example event ids (first, and the first with a different status)

    def add(self, ev):
        self.n += 1
        self.status[ev["status"]] += 1
        self.who.add(ev["actor"])
        self.roles.add(ev["role_kind"])
        if ev["id"] not in self.ex and (len(self.ex) < 1 or (len(self.ex) < 2 and ev["status"] != self.status.most_common(1)[0][0])):
            self.ex.append(ev["id"])
        req = _walk(ev["req_json"]) if ev["req_json"] is not None else {}
        res = _walk(ev["res_json"]) if ev["res_json"] is not None and 200 <= ev["status"] < 300 else {}
        for k, v in req.items():
            self.req[k].add(v)
        for k, v in res.items():
            self.res[k].add(v)
            if _ID_KEY_RE.search(k) and isinstance(v, (str, int)) and not isinstance(v, bool) and len(self.ids) < 3:
                sv = str(v)
                if _IDLIKE_VALUE_RE.match(sv) and not detect_secret_kinds(sv):
                    self.ids.setdefault(k, sv)
        for k, v in req.items():  # client-supplied value accepted and reflected unchanged by the server
            if k in res and res[k] == v and isinstance(v, (int, float, str)) and not isinstance(v, bool) and _priority(k):
                self.echo.add(k)
        self.secrets.update(ev["res_secret_kinds"] or [])

    def method_path(self):
        method, _, path = self.key.partition(" ")
        return method, path

    def score(self, all_actors):
        method, path = self.method_path()
        s = 3 if method not in ("GET", "HEAD", "OPTIONS") else 0
        s += 2 * min(2, sum(1 for f in list(self.req) + list(self.res) if _MONEY_RE.search(f)))
        s += min(2, sum(1 for f in self.res if _STATE_RE.search(f)))
        s += 2 if any(c >= 400 for c in self.status) else 0
        s += 2 if self.ids else 0
        s += 2 if _SENSITIVE_PATH_RE.search(path) else 0
        s += 2 * len(self.echo) + (3 if self.secrets else 0)
        s += 2 if len(self.who) == 1 and len(all_actors) > 1 else 0
        return s

    def render(self, max_fields):
        method, path = self.method_path()
        d = {"e": self.key, "n": self.n, "st": ",".join(f"{c}x{k}" for c, k in sorted(self.status.items())),
             "by": sorted(self.who)[:4]}
        top = lambda stats: dict(sorted(((k, s.describe()) for k, s in stats.items()),
                                        key=lambda kv: (-_priority(kv[0]), kv[0]))[:max_fields])
        if self.req:
            d["req"] = top(self.req)
        if self.res:
            d["res"] = top(self.res)
        if self.echo:
            d["echo"] = sorted(self.echo)[:6]
        if self.ids:
            d["ids"] = {k: mask_pii(v, 40) for k, v in self.ids.items()}
        if self.secrets:
            d["secret_kinds"] = sorted(self.secrets)
        flags = []
        if _SENSITIVE_PATH_RE.search(path):
            flags.append("sensitive-path")
        if _AUTH_PATH_RE.search(path):
            flags.append("auth-path")
        if flags:
            d["flags"] = flags
        d["ex"] = self.ex[:2]
        return d


# ----------------------------------------------------------------------------- cross-cutting observations
def _version_drift(endpoints):
    """The same collection served under several API versions (/api/v1/orders vs /api/v2/orders): a classic place
    where an old version keeps weaker checks. Purely structural: no value is involved."""
    groups = defaultdict(set)
    for ep in endpoints.values():
        method, path = ep.method_path()
        segs = [s for s in path.split("/") if s]
        versions = [s for s in segs if _VERSION_SEG_RE.match(s)]
        if versions:
            base = "/" + "/".join("{v}" if _VERSION_SEG_RE.match(s) else s for s in segs)
            groups[(method, base)].add(versions[0].lower())
    return [{"endpoint": f"{m} {b}", "versions": sorted(v)} for (m, b), v in sorted(groups.items()) if len(v) > 1][:6]


def _status_divergence(events):
    """Same endpoint pattern answered differently for different roles - where authorization differences live."""
    by = defaultdict(lambda: defaultdict(set))
    for ev in events:
        by[ev["endpoint"]][ev["role_kind"]].add(ev["status"])
    out = []
    for ep, roles in sorted(by.items()):
        if len(roles) > 1 and len({tuple(sorted(s)) for s in roles.values()}) > 1:
            out.append({"endpoint": ep, **{r: sorted(s) for r, s in sorted(roles.items())}})
    return out[:8]


def _flows(events):
    per = defaultdict(list)
    for ev in events:
        seq = per[ev["session_id"] or ev["actor"]]
        step = ev["endpoint"]
        if not seq or seq[-1] != step:
            seq.append(step)
    return [{"session": k, "steps": v[:18]} for k, v in list(per.items())[:3]]


# ----------------------------------------------------------------------------- public API
def _operator_shortcuts(events, max_items=12):
    """Path segments and JSON field names that read like a human's ad-hoc workaround rather than a designed
    feature. Returned as compact, deduplicated hints (never values) so the model has something concrete to
    reason about instead of guessing - but the grounding check in hypotheses.py still requires its OWN
    reasoning text to reference a real token, so this doesn't replace that check, it feeds it."""
    found = {}
    for e in events:
        segs = [s for s in (e["endpoint_pattern"] or "").split("/") if s and s != "{id}"]
        keys = []
        for body in (e["req_json"], e["res_json"]):
            if isinstance(body, (dict, list)):
                keys.extend(k.rsplit(".", 1)[-1].replace("[]", "") for k in _walk(body))
        for token, where in [(s, "endpoint") for s in segs] + [(k, "field") for k in keys]:
            # \b treats "_" as a word char, so "legacy_mode" would never match \blegacy\b - normalize
            # separators to spaces for matching only; the original token (with underscores) is what's reported.
            if _SHORTCUT_RE.search(re.sub(r"[_\-]+", " ", token)):
                entry = found.setdefault(token.lower(), {"token": token.lower(), "where": set(), "ex": []})
                entry["where"].add(where)
                if e["id"] not in entry["ex"] and len(entry["ex"]) < 2:
                    entry["ex"].append(e["id"])
    out = sorted(found.values(), key=lambda d: d["token"])[:max_items]
    for d in out:
        d["where"] = sorted(d["where"])
    return out


def _inconsistency_signals(events, max_items=8):
    """Same actor, the exact same literal call (method + path + request shape/values), answered with BOTH a
    success and a failure status at different times. This is NOT explainable by "different resource" (the
    path is literal, not a pattern) or "different input" (the request fingerprint must match) - it is the
    structural signature of a flaky check: a race condition, a feature flag half rolled out, or a fix applied
    to one code path and not a parallel one. Purely structural, no LLM needed to notice the contradiction -
    only to judge whether it matters here."""
    groups = defaultdict(lambda: defaultdict(list))  # (method, path, actor) -> fingerprint -> [(status, id, ts)]
    for e in events:
        flat = _walk(e["req_json"]) if isinstance(e["req_json"], (dict, list)) else {}
        fp = tuple(sorted((k, str(v)[:40]) for k, v in flat.items() if not isinstance(v, (dict, list))))
        groups[(e["method"], e["path"], e["actor"])][fp].append((e["status"], e["id"], e["ts"] or 0))
    out = []
    for (method, path, actor), by_fp in groups.items():
        for fp, calls in by_fp.items():
            statuses = {c[0] for c in calls}
            if len(calls) > 1 and any(200 <= st < 300 for st in statuses) and any(st >= 400 for st in statuses):
                calls.sort(key=lambda c: c[2])
                out.append({"method": method, "path": path, "by": actor,
                            "sequence": [{"status": c[0], "ex": c[1]} for c in calls[:4]]})
    out.sort(key=lambda d: (d["path"], d["by"]))
    return out[:max_items]


def build_snapshot(events) -> dict:
    """Full-fidelity structural snapshot of ONE recording, for DIFFING TWO RECORDINGS OF THE SAME FLOW later
    (see diff.py). Unlike build_profile(), this is never trimmed to a token budget - it's stored locally
    (accesslens.db), never sent to a model directly - and it never carries VALUES, only shapes: field names,
    which are echoed, secret *kinds* (never the secret itself), and the status codes observed. Two snapshots
    taken minutes or months apart, of comparable size or wildly different ones, diff cleanly because every
    field here is a name or a small set, never a magnitude that would need normalizing."""
    endpoints = {}
    for ev in events:
        endpoints.setdefault(ev["endpoint"], _Endpoint(ev["endpoint"])).add(ev)
    out = {}
    for key, e in endpoints.items():
        out[key] = {"status_codes": sorted(e.status.keys()), "roles": sorted(e.roles),
                    "req_fields": sorted(e.req.keys()), "res_fields": sorted(e.res.keys()),
                    "echo": sorted(e.echo), "ids_keys": sorted(e.ids.keys()), "secret_kinds": sorted(e.secrets),
                    "ex": e.ex[:2]}
    return {"endpoints": out, "version_drift": _version_drift(endpoints),
            "roles": sorted({ev["role_kind"] for ev in events}), "taken_at": max([ev["ts"] or 0 for ev in events] or [0])}


def build_profile(events, budget_tokens=3600, rule_findings=None, known_candidates=None):
    """Return (profile_dict, info). `profile_dict` is JSON-serialisable and fits budget_tokens (estimated);
    info says what had to be dropped to fit so that the UI can be honest about it."""
    endpoints = {}
    for ev in events:
        endpoints.setdefault(ev["endpoint"], _Endpoint(ev["endpoint"])).add(ev)
    actors = sorted({e["actor"] for e in events})
    ranked = sorted(endpoints.values(), key=lambda e: (-e.score(actors), e.key))

    base = {
        "app": {"events": len(events), "actors": [{"actor": a, "role_kind": next(e["role_kind"] for e in events if e["actor"] == a)}
                                                  for a in actors][:6],
                "endpoints_total": len(endpoints)},
        "version_drift": _version_drift(endpoints),
        "status_divergence": _status_divergence(events),
        "flows": _flows(events),
        "already_reported": [{"type": f["type"], "resource": f["resource"], "status": f["status"]}
                             for f in (rule_findings or [])][:12],
        "already_known_objects": [c["resource"] for c in (known_candidates or [])][:10],
    }
    shortcuts = _operator_shortcuts(events)
    if shortcuts:
        base["operator_shortcuts"] = shortcuts
    inconsistencies = _inconsistency_signals(events)
    if inconsistencies:
        base["inconsistent_behavior"] = inconsistencies
    info = {"endpoints_total": len(endpoints), "endpoints_sent": 0, "dropped": []}
    max_fields, n_keep, drop_flows = 8, len(ranked), False

    def assemble():
        prof = dict(base)
        if drop_flows:
            prof["flows"] = []
        prof["endpoints"] = [e.render(max_fields) for e in ranked[:n_keep]]
        return prof

    def size(p):
        return estimate_tokens(json.dumps(p, ensure_ascii=False, separators=(",", ":")))

    prof = assemble()
    while size(prof) > budget_tokens:
        if max_fields > 4:
            max_fields -= 2
            info["dropped"].append(f"fields per endpoint -> {max_fields}")
        elif not drop_flows and base["flows"]:
            drop_flows = True
            info["dropped"].append("flows")
        elif n_keep > 3:
            n_keep = max(3, int(n_keep * 0.8))
        else:
            break
        prof = assemble()
    info["endpoints_sent"] = n_keep
    if n_keep < len(ranked):
        info["dropped"].append(f"{len(ranked) - n_keep} lowest-priority endpoints")
    prof["app"]["omitted_endpoints"] = len(ranked) - n_keep
    info["estimated_tokens"] = size(prof)
    return prof, info


def profile_event_ids(profile) -> set:
    return {i for e in profile.get("endpoints", []) for i in e.get("ex", [])}
