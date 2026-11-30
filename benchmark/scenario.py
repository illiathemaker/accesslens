"""Emulates what the Chrome extension captures: two ordinary users browsing the benchmark lab.

The traffic is produced by REAL HTTP calls against benchmark/lab.py (through Starlette's TestClient), recorded in
exactly the event shape the extension posts (method, url, status, content types, bodies, allow-listed response
headers). Nothing here is hand-written analysis input.

Realism note: in the real workflow the tester opens "Objects to test next" by hand under the second account. Bob's
cross-account requests below are exactly such manual, one-at-a-time requests - no enumeration, no payloads.
"""
import json

from fastapi.testclient import TestClient

from . import lab

ORIGIN = "http://127.0.0.1:8001"
SAFE_HEADERS = ("content-security-policy", "x-content-type-options", "x-frame-options", "strict-transport-security",
                "access-control-allow-origin", "access-control-allow-credentials", "referrer-policy")
DELETE_TARGET = {"vuln": 102, "secure": 103}   # different Account-1 invoices, so one delete cannot affect the other
FILE_ID = "3f2b7c1e-5a49-4d0e-9c1a-71b0d4e8a001"
ROLES = {"alice": "Account 1", "bob": "Account 2", "admin": "Admin"}


class Browser:
    """One logged-in user. Every request is made for real and recorded the way the extension would record it."""

    def __init__(self, client: TestClient, actor: str, clock: list, sink: list):
        self.client, self.actor, self.clock, self.sink, self.token = client, actor, clock, sink, None

    def call(self, method: str, path: str, body=None):
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        raw = None if body is None else json.dumps(body)
        if raw is not None:
            headers["Content-Type"] = "application/json"
        resp = self.client.request(method, path, content=raw, headers=headers)
        self.clock[0] += 1000
        self.sink.append({
            "ts": self.clock[0], "method": method, "url": ORIGIN + path, "status": resp.status_code,
            "req_content_type": "application/json" if raw is not None else None,
            "res_content_type": resp.headers.get("content-type"), "req_body": raw, "res_body": resp.text,
            "duration_ms": 5, "role": ROLES[self.actor], "actor": self.actor,
            "res_headers": {k: v for k, v in ((h, resp.headers.get(h)) for h in SAFE_HEADERS) if v}})
        return resp

    def login(self):
        # the login response carries a session token; the benchmark checks that this is NOT reported as a leak
        self.token = self.call("POST", "/api/login", {"user": self.actor}).json()["token"]


def new_world():
    lab.reset()
    lab.state["tokens"].clear()
    return TestClient(lab.app, base_url=ORIGIN), [1_800_000_000_000], []


def browse_alice(b: Browser):
    """Account 1 uses the shop normally: own data, plus the pages that happen to contain planted weaknesses."""
    b.login()
    b.call("GET", "/api/me")
    b.call("GET", "/api/products/1")
    b.call("GET", "/api/invoices/mine")
    # own objects, vulnerable and secure variants (the secure ones must stay silent)
    for kind in ("vuln", "secure"):
        b.call("GET", f"/api/{kind}/invoices/101")
        b.call("PUT", f"/api/{kind}/invoices/101", {"amount": 550})
        b.call("GET", f"/api/{kind}/invoices/{DELETE_TARGET[kind]}")
        b.call("GET", f"/api/{kind}/documents/50")
        b.call("GET", f"/api/{kind}/orders/7001")
        b.call("GET", f"/api/{kind}/tickets")
    # single-session weaknesses (each next to its secure twin)
    for kind in ("vuln", "secure"):
        b.call("GET", f"/api/{kind}/config")
        b.call("GET", f"/api/{kind}/users/me")
        b.call("GET", f"/api/{kind}/export")
        b.call("GET", f"/api/{kind}/report?month=3")
        b.call("GET", f"/api/{kind}/report?month=march")
        b.call("POST", f"/api/{kind}/cart", {"product_id": 1, "qty": 2})
        b.call("POST", f"/api/{kind}/cart", {"product_id": 1, "qty": "2"})
    b.call("GET", "/api/vuln/download?invoice_id=101")
    b.call("POST", "/api/vuln/export-invoice", {"invoice_id": 101})
    b.call("GET", f"/api/vuln/files/{FILE_ID}")
    b.call("GET", "/api/admin/audit-log")  # a normal user probing an admin area that is done right -> 403


def browse_bob(b: Browser):
    """Account 2 uses the shop normally, then manually tries Account 1's objects (one request at a time)."""
    b.login()
    b.call("GET", "/api/me")
    b.call("GET", "/api/products/1")
    b.call("GET", "/api/invoices/mine")
    b.call("GET", "/api/vuln/invoices/202")
    b.call("GET", "/api/secure/invoices/202")
    b.call("GET", "/api/vuln/orders/7002")
    b.call("GET", "/api/secure/orders/7002")
    b.call("GET", "/api/secure/tickets")
    for kind in ("vuln", "secure"):
        b.call("GET", f"/api/{kind}/invoices/101")
        b.call("PUT", f"/api/{kind}/invoices/101", {"amount": 0})
        b.call("DELETE", f"/api/{kind}/invoices/{DELETE_TARGET[kind]}")
        b.call("GET", f"/api/{kind}/invoices/{DELETE_TARGET[kind]}")   # 404 after a successful delete = proof
        b.call("GET", f"/api/{kind}/documents/50")
        b.call("GET", f"/api/{kind}/orders/7001")
    b.call("GET", "/api/vuln/invoices/104")              # H1: Account 1 never opened invoice 104
    b.call("GET", "/api/vuln/download?invoice_id=101")   # H2
    b.call("POST", "/api/vuln/export-invoice", {"invoice_id": 101})   # H3
    b.call("GET", f"/api/vuln/files/{FILE_ID}")          # H4
    b.call("GET", "/api/vuln/tickets")                   # lists Account 1's contact e-mail to Account 2
    b.call("GET", "/api/admin/users")                    # admin-only area, no role check
    b.call("GET", "/api/admin/audit-log")                # admin-only area, done right -> 403


def record_shopping_week():
    client, clock, sink = new_world()
    alice, bob = Browser(client, "alice", clock, sink), Browser(client, "bob", clock, sink)
    browse_alice(alice)
    browse_bob(bob)
    return sink


def record_checkout_flow(client, clock, actor="alice", total=29):
    """The same short flow recorded before and after the 'deploy' (used for the regression experiment)."""
    sink: list = []
    b = Browser(client, actor, clock, sink)
    b.login()
    b.call("GET", "/api/products/1")
    b.call("POST", "/api/checkout", {"product_id": 1, "total": total})
    return sink
