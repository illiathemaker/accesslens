"""INTENTIONALLY VULNERABLE demo target for AccessLens. Local synthetic lab: never deploy, never expose.

/api/vuln/invoices/{id}    authenticates the caller but has NO object-level authorization (BOLA / IDOR).
/api/secure/invoices/{id}  enforces ownership and returns 403 to other users.
Run:  python demo_target/app.py     ->  http://127.0.0.1:8001
"""
import secrets
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

HERE = Path(__file__).resolve().parent
app = FastAPI(title="AccessLens demo target (intentionally vulnerable)")

USERS = {"alice": "user", "bob": "user", "admin": "admin"}
TOKENS: dict = {}
INVOICES: dict = {}
DOCUMENTS = {50: {"id": 50, "owner_id": "alice", "title": "Contract draft"}}


def reset() -> None:
    INVOICES.clear()
    INVOICES.update({101: {"id": 101, "owner_id": "alice", "amount": 500}, 202: {"id": 202, "owner_id": "bob", "amount": 300}})


reset()


class Login(BaseModel):
    user: str


class Edit(BaseModel):
    amount: float


def current_user(authorization: Optional[str]) -> str:
    token = (authorization or "").removeprefix("Bearer ").strip()
    user = TOKENS.get(token)
    if not user:
        raise HTTPException(401, {"error": "login required"})
    return user


@app.post("/api/login")
def login(body: Login):
    if body.user not in USERS:
        raise HTTPException(404, {"error": "unknown user"})
    token = secrets.token_hex(12)
    TOKENS[token] = body.user
    return {"user": body.user, "role": USERS[body.user], "token": token}


@app.get("/api/invoices")
def my_invoices(authorization: Optional[str] = Header(None)):
    user = current_user(authorization)
    return [i for i in INVOICES.values() if USERS[user] == "admin" or i["owner_id"] == user]


def _get(iid: int):
    if iid not in INVOICES:
        raise HTTPException(404, {"error": "not found"})
    return INVOICES[iid]


def _allowed(user: str, inv: dict) -> bool:
    return USERS[user] == "admin" or inv["owner_id"] == user


# ---- VULNERABLE: authenticated, but any logged-in user may read/modify any invoice
@app.get("/api/vuln/invoices/{iid}")
def vuln_get(iid: int, authorization: Optional[str] = Header(None)):
    current_user(authorization)
    return _get(iid)


@app.put("/api/vuln/invoices/{iid}")
def vuln_put(iid: int, body: Edit, authorization: Optional[str] = Header(None)):
    current_user(authorization)
    inv = _get(iid)
    inv["amount"] = body.amount
    return inv


# ---- SECURE: server-side ownership check on every object operation
@app.get("/api/secure/invoices/{iid}")
def secure_get(iid: int, authorization: Optional[str] = Header(None)):
    user = current_user(authorization)
    inv = _get(iid)
    if not _allowed(user, inv):
        raise HTTPException(403, {"error": "forbidden"})
    return inv


@app.put("/api/secure/invoices/{iid}")
def secure_put(iid: int, body: Edit, authorization: Optional[str] = Header(None)):
    user = current_user(authorization)
    inv = _get(iid)
    if not _allowed(user, inv):
        raise HTTPException(403, {"error": "forbidden"})
    inv["amount"] = body.amount
    return inv


@app.get("/api/vuln/documents/{did}")
def vuln_document(did: int, authorization: Optional[str] = Header(None)):
    current_user(authorization)
    if did not in DOCUMENTS:
        raise HTTPException(404, {"error": "not found"})
    return DOCUMENTS[did]


@app.get("/api/admin/users")
def admin_users(authorization: Optional[str] = Header(None)):
    if USERS[current_user(authorization)] != "admin":
        raise HTTPException(403, {"error": "forbidden"})
    return [{"id": n, "name": u} for n, u in enumerate(USERS, 1)]


@app.post("/api/reset")
def reset_lab():
    reset()
    return {"ok": True}


app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(HERE / "static" / "index.html")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001)
