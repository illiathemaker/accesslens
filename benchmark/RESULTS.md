# AccessLens benchmark results

Traffic: 62 real HTTP requests by two accounts against `benchmark/lab.py` (12 planted weaknesses + 4 harder cases, 13 secure twins / benign controls). Deterministic engine only, no LLM.

## 1. Detection with a declared policy (strict ownership)

| ID | Planted weakness | Found | Status | Severity |
|---|---|---|---|---|
| P01 | BOLA read: invoice of another account | yes | confirmed | high |
| P02 | BOLA write: modify another account's invoice | yes | confirmed | critical |
| P03 | BOLA delete: remove another account's invoice | yes | confirmed | critical |
| P04 | BOLA read: document of another account | yes | confirmed | high |
| P05 | BOLA read: order (owner key is 'user_id') | yes | confirmed | high |
| P06 | Vertical escalation: admin API without role check | yes | confirmed | high |
| P07 | Cross-account data leak: other customers' e-mails | yes | potential | medium |
| P08 | Secret exposure: cloud key / JWT in a response | yes | confirmed | critical |
| P09 | Excessive data exposure: password_hash, is_admin | yes | potential | medium |
| P10 | Unhandled 500 with stack trace | yes | confirmed | high |
| P11 | CORS: wildcard origin together with credentials | yes | confirmed | critical |
| P12 | Type confusion: 'qty' accepted as number and string | yes | potential | low |

**Recall 12/12 = 100%** · reported findings (confirmed+potential): 16 · false alarms: **0** · precision: **100%** · confirmed but wrong: **0** of 12

### Harder cases for a passive engine (reported separately)

| ID | Case | Found | Status |
|---|---|---|---|
| H1 | BOLA, Account 1 never opened the object (owner read from the response) | yes | confirmed |
| H2 | BOLA, object id in the query string | **NO (known limitation)** | - |
| H3 | BOLA, object id in the JSON body | **NO (known limitation)** | - |
| H4 | BOLA on an unguessable UUID resource | yes | confirmed |

Harder cases found: **2/4**. Overall: 14/16.

## 2. Secure twins and benign controls (must stay silent)

| ID | Control | Result |
|---|---|---|
| N01 | Secure invoice read by non-owner (403) | silent |
| N02 | Secure document read by non-owner (403) | silent |
| N03 | Secure order read by non-owner (403) | silent |
| N04 | Secure tickets (own only) | silent |
| N05 | Admin audit log done right (403) | silent |
| N06 | Config without secrets | silent |
| N07 | Profile without internal fields | silent |
| N08 | Report with input validation (422) | silent |
| N09 | CORS limited to one origin | silent |
| N10 | Cart that rejects wrong types (422) | silent |
| N11 | Login endpoint issuing its own token | silent |
| N12 | Public product catalogue read by both | silent |
| N13 | Own data: /api/me and /api/invoices/mine | silent |

13/13 controls stayed silent. Informational notes that make no claim (observed / insufficient evidence): 2 - UNVERIFIED_SHARED_ACCESS/insufficient_evidence/product_1; PREDICTABLE_IDENTIFIER/observed/invoice.

## 3. Same traffic, no declared policy

Detected 12/12; **confirmed 4** (with policy: 12); false alarms 0. Without a policy the tool downgrades object-level findings to POTENTIAL instead of claiming proof.

## 4. Comparison with a naive heuristic

Heuristic: flag every endpoint that two accounts both received a 2xx on (no ownership, no policy), evaluated on the 7 cross-account cases.

| | Detected (of 7) | False alarms |
|---|---|---|
| Naive 2xx heuristic | 5 | 10 (e.g. GET /api/invoices/mine, GET /api/me, GET /api/products/{id}) |
| AccessLens | 7 | 0 |

## 5. Before/after deploy (diff against a baseline)

- Unchanged re-recording of the same flow: regression findings = none (correct)
- After the 'hotfix' (client total trusted + debug key leaked): [('REGRESSION_SECRET_EXPOSURE', 'potential', 'high'), ('REGRESSION_TRUST_INCREASE', 'potential', 'medium')]

## Limits of this experiment

- The lab and its ground truth were written by the author of the tool: this shows the engine does what it claims on known cases, not how it fares on unknown applications.
- One scenario, deterministic run. Real traffic is noisier; run on an independent target before drawing wider conclusions.
- The LLM hypothesis layer is not measured here (it needs an API key and its output is not deterministic).
