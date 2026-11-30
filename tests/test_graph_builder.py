from helpers import base_story, ev, invoice, run
from backend.graph_builder import normalize_event, normalize_path


def test_path_normalisation_identifies_resources():
    p = normalize_path("/api/vuln/invoices/101")
    assert p["pattern"] == "/api/vuln/invoices/{id}" and (p["resource_type"], p["resource_id"]) == ("invoice", "101")
    assert normalize_path("/api/invoices")["collection_type"] == "invoice"
    u = normalize_path("/api/documents/3f2504e0-4f89-11d3-9a0c-0305e82c3301/pay")
    assert u["resource_type"] == "document" and u["pattern"].endswith("/{id}/pay")


def test_graph_nodes_edges_and_shared_resource_node():
    events = base_story() + [ev("bob", "GET", "/api/vuln/invoices/101", 200, res=invoice(550)),
                             ev("bob", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 0}, res=invoice(0))]
    g = run(events)["graph"]
    kinds = {n["id"]: n["kind"] for n in g["nodes"]}
    assert kinds["actor:alice"] == kinds["actor:bob"] == "actor"
    assert [n for n in g["nodes"] if n["kind"] == "resource"] == [n for n in g["nodes"] if n["id"] == "resource:invoice_101"]
    assert "endpoint:GET /api/vuln/invoices/{id}" in kinds
    inter = {e["id"]: e for e in g["edges"] if e["kind"] == "interaction"}
    assert inter["edge:bob|resource:invoice_101|PUT|200"]["risk"] == "critical"
    assert inter["edge:alice|resource:invoice_101|PUT|200"]["risk"] == "normal"
    assert any(e["kind"] == "ownership" and e["from"] == "actor:alice" for e in g["edges"])
    colors = {e["color"] for e in g["edges"] if e["kind"] == "interaction"}
    assert colors <= {"#00FF66", "#FFE600", "#FF6600", "#FF0055"}


def test_multi_session_events_correlate_to_same_actor_and_resource():
    a = ev("alice", "GET", "/api/vuln/invoices/101", 200, res=invoice(500), role="User A")
    b = ev("alice", "GET", "/api/vuln/invoices/101", 200, res=invoice(500), role="User A")
    a["session_id"], b["session_id"] = "s1", "s2"
    result = run([a, b])
    assert result["stats"]["actors"] == 1 and result["stats"]["resources"] == 1
    assert len([e for e in result["graph"]["edges"] if e["kind"] == "interaction"]) == 1
    assert normalize_event(a)["resource_key"] == "invoice_101"
