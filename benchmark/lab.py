"""Benchmark lab for AccessLens: an INTENTIONALLY VULNERABLE shop-like API with a labelled ground truth.

Every vulnerable endpoint has a secure twin (or a "benign" control) so the benchmark can measure both what is
missed (false negatives) and what is wrongly reported (false positives). Local synthetic lab: never deploy it.

Route naming convention (also used by ground_truth.py):
    /api/vuln/...    planted weakness          -> the analyzer SHOULD report it
    /api/secure/...  same feature, done right  -> the analyzer should stay silent
    anything else    benign controls (login, own data, public catalogue, admin area done right)
"""
import traceback
from typing import Optional

from fastapi import Body, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

USERS = {"alice": "user", "bob": "user", "admin": "admin"}
EMAILS = {"alice": "alice.keller@acme-mail.test", "bob": "bob.meyer@acme-mail.test", "admin": "root@acme-mail.test"}
SECURE_HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}

# AWS' documented example key and a structurally valid but meaningless JWT: not real credentials.
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJlLWRlbW8"

state = {"tokens": {}, "deployed_v2": False}
INVOICES, DOCUMENTS, ORDERS, TICKETS, FILES = {}, {}, {}, {}, {}
PRODUCTS = {1: {"id": 1, "name": "Desk lamp", "price": 29}, 2: {"id": 2, "name": "Notebook", "price": 5}}


def reset() -> None:
    state["deployed_v2"] = False
    INVOICES.clear(), DOCUMENTS.clear(), ORDERS.clear(), TICKETS.clear(), FILES.clear()
    INVOICES.update({101: {"id": 101, "owner_id": "alice", "amount": 500}, 102: {"id": 102, "owner_id": "alice", "amount": 120},
                     103: {"id": 103, "owner_id": "alice", "amount": 75}, 202: {"id": 202, "owner_id": "bob", "amount": 300}})
    DOCUMENTS.update({50: {"id": 50, "owner_id": "alice", "title": "Contract draft"}, 51: {"id": 51, "owner_id": "bob", "title": "NDA"}})
    ORDERS.update({7001: {"id": 7001, "user_id": "alice", "item": "Desk lamp", "total": 29},
                   7002: {"id": 7002, "user_id": "bob", "item": "Notebook", "total": 5}})
    INVOICES[104] = {"id": 104, "owner_id": "alice", "amount": 999}   # H1: Account 1 never opens it
    FILES.update({"3f2b7c1e-5a49-4d0e-9c1a-71b0d4e8a001": {"id": "3f2b7c1e-5a49-4d0e-9c1a-71b0d4e8a001", "owner_id": "alice", "name": "scan.pdf"}})
    TICKETS.update({1: {"id": 1, "subject": "Late delivery", "contact_email": EMAILS["alice"], "author": "alice"},
                    2: {"id": 2, "subject": "Wrong colour", "contact_email": EMAILS["bob"], "author": "bob"}})


reset()
app = FastAPI(title="AccessLens benchmark lab (intentionally vulnerable)")


@app.middleware("http")
async def hardening(request: Request, call_next):
    resp = await call_next(request)
    for k, v in SECURE_HEADERS.items():
        resp.headers.setdefault(k, v)
    return resp


def me(authorization: Optional[str]) -> str:
    user = state["tokens"].get((authorization or "").removeprefix("Bearer ").strip())
    if not user:
        raise HTTPException(401, {"error": "login required"})
    return user


def is_admin(user: str) -> bool:
    return USERS[user] == "admin"


def get_or_404(table: dict, key: int) -> dict:
    if key not in table:
        raise HTTPException(404, {"error": "not found"})
    return table[key]


# ------------------------------------------------------------------ benign controls
@app.post("/api/login")
def login(body: dict = Body(...)):
    user = body.get("user")
    if user not in USERS:
        raise HTTPException(404, {"error": "unknown user"})
    token = f"tok-{user}-{len(state['tokens']):04d}-9f3a1c77e2b44d10"
    state["tokens"][token] = user
    return {"user": user, "role": USERS[user], "token": token}


@app.get("/api/me")
def whoami(authorization: Optional[str] = Header(None)):
    user = me(authorization)
    return {"id": user, "name": user.title(), "email": EMAILS[user]}


@app.get("/api/products/{pid}")
def product(pid: int, authorization: Optional[str] = Header(None)):
    me(authorization)
    return get_or_404(PRODUCTS, pid)


@app.get("/api/invoices/mine")
def my_invoices(authorization: Optional[str] = Header(None)):
    user = me(authorization)
    return [i for i in INVOICES.values() if i["owner_id"] == user]


# ------------------------------------------------------------------ planted: object-level authorization (BOLA)
@app.get("/api/vuln/invoices/{iid}")
def vuln_invoice_get(iid: int, authorization: Optional[str] = Header(None)):
    me(authorization)
    return get_or_404(INVOICES, iid)


@app.put("/api/vuln/invoices/{iid}")
def vuln_invoice_put(iid: int, body: dict = Body(...), authorization: Optional[str] = Header(None)):
    me(authorization)
    inv = get_or_404(INVOICES, iid)
    inv["amount"] = body.get("amount", inv["amount"])
    return inv


@app.delete("/api/vuln/invoices/{iid}")
def vuln_invoice_delete(iid: int, authorization: Optional[str] = Header(None)):
    me(authorization)
    get_or_404(INVOICES, iid)
    del INVOICES[iid]
    return {"deleted": iid}


@app.get("/api/vuln/documents/{did}")
def vuln_document(did: int, authorization: Optional[str] = Header(None)):
    me(authorization)
    return get_or_404(DOCUMENTS, did)


@app.get("/api/vuln/orders/{oid}")
def vuln_order(oid: int, authorization: Optional[str] = Header(None)):
    me(authorization)
    return get_or_404(ORDERS, oid)


# ------------------------------------------------------------------ secure twins (must NOT be reported)
def _owned(table: dict, key: int, user: str, field: str) -> dict:
    obj = get_or_404(table, key)
    if obj[field] != user and not is_admin(user):
        raise HTTPException(403, {"error": "forbidden"})
    return obj


@app.get("/api/secure/invoices/{iid}")
def secure_invoice_get(iid: int, authorization: Optional[str] = Header(None)):
    return _owned(INVOICES, iid, me(authorization), "owner_id")


@app.put("/api/secure/invoices/{iid}")
def secure_invoice_put(iid: int, body: dict = Body(...), authorization: Optional[str] = Header(None)):
    inv = _owned(INVOICES, iid, me(authorization), "owner_id")
    inv["amount"] = body.get("amount", inv["amount"])
    return inv


@app.delete("/api/secure/invoices/{iid}")
def secure_invoice_delete(iid: int, authorization: Optional[str] = Header(None)):
    _owned(INVOICES, iid, me(authorization), "owner_id")
    del INVOICES[iid]
    return {"deleted": iid}


@app.get("/api/secure/documents/{did}")
def secure_document(did: int, authorization: Optional[str] = Header(None)):
    return _owned(DOCUMENTS, did, me(authorization), "owner_id")


@app.get("/api/secure/orders/{oid}")
def secure_order(oid: int, authorization: Optional[str] = Header(None)):
    return _owned(ORDERS, oid, me(authorization), "user_id")


# ------------------------------------------------------------------ planted, HARDER for a passive engine
@app.get("/api/vuln/download")
def vuln_download(invoice_id: int, authorization: Optional[str] = Header(None)):
    me(authorization)                       # H2: the object id travels in the query string, not in the path
    return get_or_404(INVOICES, invoice_id)


@app.post("/api/vuln/export-invoice")
def vuln_export_invoice(body: dict = Body(...), authorization: Optional[str] = Header(None)):
    me(authorization)                       # H3: the object id travels in the JSON body
    return get_or_404(INVOICES, int(body.get("invoice_id", 0)))


@app.get("/api/vuln/files/{fid}")
def vuln_file(fid: str, authorization: Optional[str] = Header(None)):
    me(authorization)                       # H4: unguessable UUID, still no ownership check
    if fid not in FILES:
        raise HTTPException(404, {"error": "not found"})
    return FILES[fid]


# ------------------------------------------------------------------ planted: function-level authorization
@app.get("/api/admin/users")
def admin_users_vulnerable(authorization: Optional[str] = Header(None)):
    me(authorization)  # authenticated, but the admin role is never checked
    return [{"id": n, "name": u, "role": r} for n, (u, r) in enumerate(USERS.items(), 1)]


@app.get("/api/admin/audit-log")
def admin_audit_secure(authorization: Optional[str] = Header(None)):
    if not is_admin(me(authorization)):
        raise HTTPException(403, {"error": "forbidden"})
    return [{"event": "login", "user": "alice"}]


# ------------------------------------------------------------------ planted: data leak between accounts
@app.get("/api/vuln/tickets")
def vuln_tickets(authorization: Optional[str] = Header(None)):
    me(authorization)
    return list(TICKETS.values())  # every customer's contact e-mail, to every logged-in user


@app.get("/api/secure/tickets")
def secure_tickets(authorization: Optional[str] = Header(None)):
    user = me(authorization)
    return [t for t in TICKETS.values() if t["author"] == user]


# ------------------------------------------------------------------ planted: single-session weaknesses
@app.get("/api/vuln/config")
def vuln_config(authorization: Optional[str] = Header(None)):
    me(authorization)
    return {"region": "eu-central-1", "access_key": FAKE_AWS_KEY, "session_hint": FAKE_JWT}


@app.get("/api/secure/config")
def secure_config(authorization: Optional[str] = Header(None)):
    me(authorization)
    return {"region": "eu-central-1", "currency": "EUR"}


@app.get("/api/vuln/users/me")
def vuln_profile(authorization: Optional[str] = Header(None)):
    user = me(authorization)
    return {"id": user, "email": EMAILS[user], "is_admin": is_admin(user), "password_hash": "$2b$12$demo-hash-not-real",
            "internal_notes": "VIP customer, waive fees"}


@app.get("/api/secure/users/me")
def secure_profile(authorization: Optional[str] = Header(None)):
    user = me(authorization)
    return {"id": user, "email": EMAILS[user]}


@app.get("/api/vuln/report")
def vuln_report(month: str = "1", authorization: Optional[str] = Header(None)):
    me(authorization)
    try:
        return {"month": int(month), "rows": []}
    except ValueError:
        trace = "".join(traceback.format_exc())
        return JSONResponse({"error": "Internal Server Error", "detail": trace}, status_code=500)


@app.get("/api/secure/report")
def secure_report(month: str = "1", authorization: Optional[str] = Header(None)):
    me(authorization)
    if not month.isdigit():
        raise HTTPException(422, {"error": "month must be a number"})
    return {"month": int(month), "rows": []}


@app.get("/api/vuln/export")
def vuln_export(response: Response, authorization: Optional[str] = Header(None)):
    me(authorization)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return {"rows": 3}


@app.get("/api/secure/export")
def secure_export(response: Response, authorization: Optional[str] = Header(None)):
    me(authorization)
    response.headers["Access-Control-Allow-Origin"] = "https://shop.example.test"
    return {"rows": 3}


@app.post("/api/vuln/cart")
def vuln_cart(body: dict = Body(...), authorization: Optional[str] = Header(None)):
    me(authorization)
    return {"accepted": body}  # any type is accepted for "qty"


@app.post("/api/secure/cart")
def secure_cart(body: dict = Body(...), authorization: Optional[str] = Header(None)):
    me(authorization)
    if not isinstance(body.get("qty"), int):
        raise HTTPException(422, {"error": "qty must be an integer"})
    return {"accepted": body}


# ------------------------------------------------------------------ "deploy": same flow, different behaviour
@app.post("/api/checkout")
def checkout(body: dict = Body(...), authorization: Optional[str] = Header(None)):
    me(authorization)
    price = PRODUCTS[int(body.get("product_id", 1))]["price"]
    if state["deployed_v2"]:
        # the "hotfix": the client-supplied total is now trusted and echoed, and a debug key leaks into the response
        return {"order": "ok", "total": body.get("total", price), "debug_key": FAKE_AWS_KEY}
    return {"order": "ok", "price": price}


@app.post("/api/lab/deploy")
def deploy(v2: bool = True):
    state["deployed_v2"] = v2
    return {"v2": v2}
