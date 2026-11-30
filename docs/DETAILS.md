# AccessLens — технічна документація (повна версія)

AccessLens passively observes how **different users** interact with the **same resources** of an application you are
authorized to test, compares who accessed what, and reports broken access control (IDOR/BOLA,
horizontal and vertical privilege escalation) with evidence. It is not a scanner: it sends no payloads, fuzzes nothing,
and the extension never modifies, blocks or replays a request.

```
Chrome extension (fetch/XHR capture) -> FastAPI -> SQLite -> deterministic graph + rules (+ optional LLM) -> vis-network graph
```

> Use only on systems you own or are explicitly authorized to test. The bundled demo target is intentionally vulnerable
> and must stay on localhost.

## 1. Setup (Windows PowerShell)

```powershell
cd accesslens
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
Copy-Item .env.example .env           # optional; the app works without editing it
```
macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt && cp .env.example .env`

Python 3.10+ is required (developed on 3.12).

## 2. What needs an LLM, and what doesn't

**Always on, no LLM required, work the instant you record two sessions (or even one):**
cross-account access matching, cross-account data-leak matching, secret exposure, excessive data exposure, weak
input validation, insecure configuration, predictable identifiers. These are deterministic for a reason: they
either need a hard cross-account comparison (which an LLM can't make more "true", only less auditable) or a fixed
pattern a regex already finds reliably and instantly. See section 5 for what each one needs.

**LLM-only, optional - a hypothesis engine for HUMAN misconfiguration, not another vuln scanner.**
Every check above looks for a *mechanism* (an ownership mismatch, a secret pattern, a header). None of them can
notice "the checkout trusts whatever total the client sends", "the v1 API was left without the v2 checks", or
"there's a debug/test-mode flag reachable in production" - that needs reading the *shape* of the application the
way a person would. That's what this does, as three tasks:

1. **Hypotheses** (the main task, section 6b). The model is shown a compact, deterministic **site profile** -
   endpoints, who called them, which fields the client controls and which of those the server echoed back
   unchanged, flows, API-version drift, per-role status differences - built by `backend/profile.py`, never raw
   request/response bodies. From that it proposes *"this looks like a human oversight"* hypotheses (trusted
   client-side price/total, a skippable workflow step, a stale API version, a debug flag, excessive data exposure,
   guessable order/document access, promo/credit reuse, a name that smells like an operator's own shortcut -
   `bypass_`, `temp_fix`, `legacy_`, `override_` - left in place, the exact same call answered inconsistently at
   different times, or something that behaved differently in an earlier recording of the same flow (see 3b/3c
   below), ...), each with a short **manual** test plan (no fuzzing,
   no brute force, no automation - one request at a time, by hand, with your own authorized account) and a
   **machine-checkable verifier**. You do the one or two manual requests it suggests; AccessLens then judges the
   verifier **deterministically, with no LLM at all**, against whatever you record afterwards. A hypothesis never
   becomes CONFIRMED - its lifecycle is `untested -> supported` (the suspected behaviour was reproduced; a human
   still decides whether it's a real issue) `| not_reproduced` (you tested it and the app behaved correctly).
   **Iterative loop:** the instant a hypothesis resolves (in the SAME analysis that re-evaluated it), a second,
   separate LLM call is made with only that result and asked for a next step: for `supported`, a *deepening*
   follow-up (does the same trust extend to a sibling field, endpoint, or an extreme value?); for
   `not_reproduced`, an *adjusted retry* with a genuinely different field/account/scenario, proposed only when
   the profile actually suggests one - never a mechanical repeat. Each follow-up cites the hypothesis it builds
   on (`parent_id`), so the Test Plan grows into a chain instead of a flat list, and this second call fails
   independently of the first: a problem proposing new root hypotheses never blocks following up on ones that
   just resolved, or vice versa.
2. **Business-logic review**: the same single-session semantic judgement the older design had, kept as a
   secondary output - "this price/quantity/workflow-state looks like the client controlled something it
   shouldn't have", read from the profile rather than raw bodies now.
3. **Semantic excessive-data-exposure / candidate-object hypotheses**: unchanged from before - a field in another
   language or project jargon (`ref_код`, `debugFlg`), or an identifier embedded in a JSON field rather than the
   URL path, that the fixed detectors can't see on their own.

All three are capped at POTENTIAL (findings) or require a verified, verbatim-matched value (candidates) - never
CONFIRMED, and every event id, field or value the model cites is checked against what was actually recorded
before anything is accepted. On top of that, `misconfiguration`/`why_suspected` must themselves reference
something real from THIS recording - a field or endpoint-path word actually seen in the profile - or the
hypothesis is dropped as "reasoning doesn't reference anything actually seen on this site... looks generic".
This is the difference between a generic scanner and a log-grounded one: the model cannot get away with
boilerplate ("this endpoint might be vulnerable to a common issue") dressed up with a real event id; its
*reasoning* has to be about this site's actual shape, not web-security platitudes. A suggested candidate is also rejected outright if its value still looks like a
credential (a second, independent safety net - by the time the model sees anything, real secrets are already
[REDACTED], so this mainly guards against the model paraphrasing something it shouldn't suggest at all). A
hypothesis is rejected outright if its text looks credential-shaped, or if its "manual" test plan actually asks
for brute force, fuzzing, enumeration or any other automation.

**Token budget, and why this matters.** Sending raw bodies does not scale: a single real recording session can
be 25-35k tokens, which a free tier (e.g. Groq's 8,000 tokens/minute) rejects outright with HTTP 413. The site
profile is built and trimmed to a token budget (`ACCESSLENS_LLM_PROMPT_TOKENS`, default 2800; the answer itself is
capped by `ACCESSLENS_LLM_MAX_TOKENS`, default 3000 - both sized to fit comfortably under an 8k/min free tier
together with the fixed system prompt). If a provider still answers 413/429 with "Limit N, Requested M" (as Groq
does), AccessLens reads N, recomputes a smaller budget, and retries once automatically - so a small tier degrades
to a smaller profile instead of failing. Raise both settings on a paid tier for a richer profile.

To enable it, set **either** key in `.env` (Claude is used if both are set, unless `LLM_PROVIDER` forces one):
```
ANTHROPIC_API_KEY=sk-ant-...     # Claude, via Anthropic's Messages API
# or
OPENAI_API_KEY=sk-...            # GPT, or any OpenAI-compatible provider via OPENAI_BASE_URL / OPENAI_MODEL
ACCESSLENS_ALLOW_EXTERNAL_AI=true  # explicit operator opt-in - required either way
```
**Use external LLM (misconfiguration hypotheses + business-logic review)** (Recorded Sessions -> Analysis setup)
is then ticked by default and covers all three tasks in one call per analysis. A confirmation names the endpoint
before the first call each session and says a *sanitized site profile* - not raw traffic - will be sent. Gemini
and other providers aren't wired up (different API shape again); PRs welcome.

## 3. Run

Terminal 1 (AccessLens, http://127.0.0.1:8000):
```powershell
python app.py
```
Terminal 2 (intentionally vulnerable demo target, http://127.0.0.1:8001):
```powershell
python demo_target\app.py
```
No extension needed for a first look: open http://127.0.0.1:8000 and press **Run Demo Analysis** (synthetic,
deterministic data, labelled as such).

For offline use, save vis-network 9.1.9 (`standalone/umd/vis-network.min.js`) to `static/vendor/`. Otherwise the page
loads it from cdnjs (and Tailwind/Google Fonts from their CDNs; layout falls back gracefully without them).

## 3b. Test Plan (hypotheses) in the UI

A new nav item, **Test Plan**, lists every hypothesis the model has proposed across analyses of the same
assessment (the ledger persists in `accesslens.db`, keyed by assessment, so it survives restarts and accumulates
across sessions). Each card shows the suspected misconfiguration, why it was suspected, the manual steps to try,
what a correct vs. vulnerable response looks like, the exact verifier AccessLens will check, and the latest verdict.
Re-running an analysis - with or without the LLM - re-evaluates every existing hypothesis against whatever new
events you recorded; only *new* hypotheses need the LLM.

## 3c. Human-factor signals a fixed rule set structurally cannot produce

Three deterministic scans (`backend/profile.py`) feed the model evidence that no automated scanner looks for,
because none of it is a vulnerability *pattern* - each is a trace of a PERSON:

- **Operator shortcuts** - every path segment and JSON field name actually seen in the recording is checked
  against a vocabulary of workaround language (`bypass`, `override`, `temp[orary]`, `legacy`, `hotfix`,
  `disable[d]`, `force[d]`, `no_auth`, `allow_all`, `backdoor`, `unsafe`, ...). A match is surfaced to the model
  as `operator_shortcuts` in the profile - never a value, just the name - because a field called
  `bypass_fraud_check` or `legacy_discount_mode` is something a person typed while working around a check, not
  something that emerges from "normal" application design.
- **Inconsistent enforcement** - the exact same actor, the exact same literal call (method + path + request
  shape and values), answered with BOTH a success and a failure status at different points in the recording.
  Not explainable by "different resource" (the path is literal) or "different input" (the fingerprint must
  match): this is what a race condition, a half-rolled-out feature flag, or a fix applied to one code path and
  not a parallel one looks like from the outside. Some of it is legitimate (state changed between calls, e.g.
  cancelling an already-cancelled order) - the model is told to use judgement, not flag every occurrence.
- **Deploy regression** - see 3b below: a diff against an earlier recording of the same flow.

## 3d. Diffing two recordings of the same flow (before/after a deploy)

The strongest evidence this tool can surface: something that behaved one way in an earlier recording of a flow
and a DIFFERENT way now. Nothing about either recording *alone* looks wrong - only the fact that they disagree
does, which is exactly the signature of a human change rather than a static misconfiguration.

1. Record a flow (cart → checkout → view order), then **Analysis setup → Compare against a saved baseline →
   "Save selected sessions as a new baseline"**. This stores a structural snapshot (`backend/profile.py:
   build_snapshot`) - field names, which are echoed, secret *kinds*, status codes - never values, so nothing
   sensitive sits in `accesslens.db` beyond what's already there from the recording itself.
2. Ship your change. Record the same flow again.
3. Pick that baseline in the dropdown and analyze. `backend/diff.py` compares the two snapshots:
   - Anything unambiguous - a secret that's newly exposed, a field that's newly echoed back unchanged - is
     reported immediately as a `REGRESSION_SECRET_EXPOSURE` / `REGRESSION_TRUST_INCREASE` finding, **no LLM
     needed**, capped at POTENTIAL severity high.
   - Everything else that changed (new/removed endpoints, new status codes, new API-version pairs, new roles
     that can reach something) is handed to the model, if enabled, as a `diff` key in the profile, grounding
     `deploy_regression` hypotheses specifically about what's different from before.

REST: `POST /api/baselines {assessment, label, session_ids?}`, `GET /api/baselines?assessment=...`,
`DELETE /api/baselines/{id}?assessment=...`; `POST /api/analyze` takes an optional `baseline_id`.

## 4. Real capture with the Chrome extension

1. `chrome://extensions` -> enable **Developer mode** -> **Load unpacked** -> select the `extension/` folder.
2. **Account 1 session (lab user "alice"):** open http://127.0.0.1:8001, sign in as *Alice*, click *Load my invoices*
   and *View invoice* (101). Then open the AccessLens popup: assessment `Invoice lab`, role `Account 1`, actor id `alice`,
   press **START LOGGING HTTP ACTIVITY**. Chrome asks for access to `127.0.0.1:8001` only: allow. (Recording starts
   from that moment; requests made earlier are not seen.) Now use the app: view invoice 101 with endpoint *vulnerable*,
   edit it (e.g. amount 550), view with endpoint *secure*, view document 50. Press **STOP & ANALYZE**.
3. **Account 2 session (lab user "bob"):** back on the lab, sign in as *Bob*. Start a new recording: same assessment
   name, role `Account 2`, actor `bob`. View invoice 202, then **invoice 101** and **edit invoice 101 (amount 0)** with
   the *vulnerable* endpoint; repeat both with the *secure* endpoint (403); view document 50; press *Open admin users*.
   Press **STOP & ANALYZE**.
4. The dashboard opens with the assessment loaded. Go to **Recorded Sessions**, tick both sessions, tick
   *Enforce the authorization policy* (the strict-ownership template is prefilled: you are declaring that only owners and
   admins may access owned objects), and press **Analyze selected sessions**. (The STOP & ANALYZE shortcut uses the
   same saved settings.)
5. Expected result with the strict-ownership template: Bob reading invoice 101 -> CONFIRMED (high); Bob modifying
   invoice 101 -> CONFIRMED (critical, pulsing red edge); Bob reading document 50 -> CONFIRMED too (the template's default
   rule denies non-owners; the built-in synthetic demo policy only covers invoices, so there it is POTENTIAL). The *secure*
   endpoint calls and the admin-users 403 show green "denied" edges and no finding. Untick the policy and the same
   behaviour is only POTENTIAL: an HTTP 200 alone never confirms anything.

Click any edge for the HTTP operation, status, risk, verification status, explanation, evidence and remediation.

## 5. What a SINGLE session already finds (no second account needed)

Record just one account browsing normally and run the analysis - these five run automatically, deterministically,
every time, with no manual step and no LLM:

- **Secret exposure.** A response contains a pattern matching a JWT, API key, AWS access key, private-key block,
  bearer/basic credential, or a `password`/`token`/`api_key`-named field with a value - on an endpoint that isn't
  itself issuing credentials. A login/token endpoint returning its own session token is normal and is excluded on
  purpose. CONFIRMED; the matched value is never stored or shown, only its *kind* (e.g. "a JWT").
- **Excessive data exposure.** A response includes field names that read as internal/business-sensitive
  (`is_admin`, `cost_price`, `ssn`, `internal_notes`, `password_hash`, ...). Always POTENTIAL - only the API owner
  can say a field is unintentional - and only the names are reported, never the values.
- **Weak input validation.** Either an HTTP 5xx response whose body matches a stack-trace/unhandled-exception
  pattern (CONFIRMED), or the same field on the same endpoint accepted as incompatible types (e.g. number then
  string) across different accepted requests (POTENTIAL).
- **Insecure configuration.** `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials:
  true` (CONFIRMED - browsers forbid this combination for a reason); a login/admin-path response missing basic
  hardening headers (`X-Content-Type-Options`, `X-Frame-Options`) is reported too, but only as an informational
  note (status `observed`, severity `info`) since a missing header alone proves nothing. Checked only on
  same-origin responses - that's all this passive capture method can see; true cross-origin CORS behaviour isn't
  claimed here (see limitations below).
- **Predictable identifiers.** Three or more nearly-consecutive integer ids for the same resource type. Purely
  informational (`observed`/`info`) - sequential ids are a design-risk signal, never proof that anything is
  actually reachable without authorization.

## 6. What TWO "ordinary browsing" sessions add

Record Account 1 using the app normally (profile, orders, settings), then Account 2 doing the same for its own
data. Two things happen automatically, with **no manual ID-guessing and no fuzzing**:

- **Objects to Test Next** (nav item): resources AccessLens saw Account 1 own that Account 2 has not touched yet —
  e.g. "Order 4821, belongs to Account 1, try GET /api/orders/4821". AccessLens never opens these itself. You open
  one of them, by hand, under Account 2, while recording continues, the same way an ordinary user would navigate
  there. Re-run the analysis; a successful access is reported as CONFIRMED with full evidence (which request, what
  was returned, why it's a violation).
- **Cross-account data-leak matching** (automatic, no manual step): if a value Account 1 supplied about *itself*
  (its own email, phone, address, full name — collected from its profile/account responses) turns up in *any*
  response Account 2 receives, that's reported as a `CROSS_ACCOUNT_DATA_LEAK` finding. This needs no IDs, no
  declared policy and no manual cross-check: the match is the evidence. Severity and CONFIRMED/POTENTIAL depend on
  how distinctive the value is (an exact email/phone match in a single-object response is CONFIRMED; a value also
  present in a list response is POTENTIAL, since a public listing could legitimately show it).

Both appear in `stats.candidates` / `stats.leak_findings`, in the findings list (type `CROSS_ACCOUNT_DATA_LEAK`),
and as graph edges you can click for evidence. Values are masked in the UI/explanations (e.g. `al…@example.com`);
the full value is never written into a finding's text.

## 7. How a finding becomes CONFIRMED

All must hold: (1) ownership established by explicit evidence (owner field in a response, or the policy), (2) actor is
neither owner nor privileged, (3) the declared policy explicitly denies the operation, (4) behaviour proves the outcome:
data returned (read), or response echoes the submitted values **and** earlier state differed / a later read shows it
(write), or the object subsequently 404s (delete). Missing evidence -> POTENTIAL or INSUFFICIENT EVIDENCE.
Colours: green `#00FF66` legitimate, yellow `#FFE600` informational, orange `#FF6600` suspicious/read, red `#FF0055` critical.

## 8. Capture limitations (documented, not hidden)

Observed: page-originated `fetch()` and `XMLHttpRequest` to the approved origin. Not observed: top-level navigations and
form posts, Web/Service Workers, WebSockets, EventSource, `sendBeacon`, cross-origin calls, binary/opaque bodies. A hostile
page could forge capture messages (same-world instrumentation), so only record sites you trust. `chrome.debugger` is not
used. More browsing gives more context but does not guarantee more findings. Ownership/policy inference is deliberately
conservative: AccessLens reports what it can prove and says what is missing.

## 9. Tests

```powershell
python -m pytest -v
```
Expected: all tests pass (redaction, graph, analyzer, API). The analyzer/graph/redaction tests need only the standard
library plus pytest; `test_api.py` needs FastAPI + httpx (both in `requirements.txt`).

## 10. Layout

`app.py` API+dashboard · `backend/` config, database, models, schemas, capture, redaction, graph_builder,
analyzer (cross-account rules), passive_rules (single-session rules), profile (deterministic site-profile
builder + operator-shortcut/inconsistency scans + build_snapshot for diffing), diff (snapshot diffing +
deterministic regression findings), hypotheses (validation incl. grounding check, deterministic verifier,
ledger), llm_engine (optional Claude/GPT hypothesis + follow-up + business-logic review) · `static/` dashboard ·
`extension/` MV3 extension · `demo_target/` vulnerable lab · `samples/demo_sessions.json` synthetic dataset ·
`tests/`.

REST: `GET /api/health`, `POST /api/sessions`, `POST /api/sessions/{id}/events`, `POST /api/sessions/{id}/stop`,
`GET /api/sessions[/{id}]`, `POST /api/analyze` (optional `baseline_id`), `GET /api/analyses[/{id}]`,
`GET /api/hypotheses?assessment=...`, `DELETE /api/hypotheses/{id}?assessment=...`,
`POST /api/baselines {assessment, label, session_ids?}`, `GET /api/baselines?assessment=...`,
`DELETE /api/baselines/{id}?assessment=...`, `POST /api/demo/run[?use_llm=true]`
(+ `/api/config`, `/api/policy/template`, `/api/extension/*`, `/api/events/recent`). Interactive docs: `/docs`.
Local protections: binds to 127.0.0.1, Host-header allow-list, CORS only for chrome extensions, cross-site POSTs rejected,
2 MB request cap, 200 events/batch, 5000 events/session, double redaction, safe DOM rendering of captured data.
