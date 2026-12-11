# API tests

from pathlib import Path


def test_health(client):
    assert client.get("/api/health").json()["ok"] is True


def test_login_and_me(client, analyst):
    me = client.get("/api/auth/me", headers=analyst).json()
    assert me == {"username": "analyst", "role": "analyst"}


def test_wrong_password(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": "nope"})
    assert r.status_code == 401


def test_requires_login(client):
    assert client.get("/api/jobs").status_code == 401


def test_analyst_blocked_from_admin(client, analyst, admin):
    limits = client.get("/api/admin/safety-limits", headers=admin).json()
    assert client.get("/api/admin/safety-limits", headers=analyst).status_code == 403
    assert client.put("/api/admin/safety-limits", headers=analyst, json=limits).status_code == 403
    assert client.get("/api/admin/audit", headers=analyst).status_code == 403
    assert client.post("/api/policies/1/activate", headers=analyst).status_code == 403
    assert client.post("/api/auth/users", headers=analyst, json={"username": "bob", "password": "secret1"}).status_code == 403


def test_admin_can_update_limits(client, admin):
    limits = client.get("/api/admin/safety-limits", headers=admin).json()
    limits["max_duration_s"] = 200
    r = client.put("/api/admin/safety-limits", headers=admin, json=limits)
    assert r.status_code == 200 and r.json()["version"] >= 2


def test_reject_non_executable(client, analyst):
    r = client.post("/api/jobs", headers=analyst, files={"file": ("notes.txt", b"hello world")})
    assert r.status_code == 400
    assert "Not a PE or ELF" in r.json()["detail"]


def test_benign_binary_end_to_end(client, analyst):
    data = Path("/bin/ls").read_bytes()
    r = client.post("/api/jobs", headers=analyst, files={"file": ("ls", data)}, data={"duration_sec": "9999"})
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["format"] == "ELF" and len(job["sha256"]) == 64
    assert job["duration_s"] <= 300

    job = client.get(f"/api/jobs/{job['id']}", headers=analyst).json()
    assert job["state"] == "REPORTED", job
    assert client.get(f"/api/jobs/{job['id']}/static", headers=analyst).json()["imports"]
    report = client.get(f"/api/jobs/{job['id']}/report", headers=analyst).json()
    assert report["verdict"] == "LIKELY_BENIGN", report
    assert not any(c["status"] == "hidden" for c in report["can_vs_did"])


def test_network_sample_end_to_end(client, analyst, network_sample):
    r = client.post("/api/jobs", headers=analyst, files={"file": ("sample", network_sample)})
    jid = r.json()["id"]
    assert client.get(f"/api/jobs/{jid}", headers=analyst).json()["state"] == "REPORTED"

    events = client.get(f"/api/jobs/{jid}/events", headers=analyst).json()
    assert any(e["type"] == "net.connect" for e in events)
    assert client.get(f"/api/jobs/{jid}/events?after_seq=2", headers=analyst).json()[0]["seq"] == 3

    alerts = client.get(f"/api/jobs/{jid}/alerts", headers=analyst).json()
    assert any(a["title"] == "NETWORK_CONFIRMED" for a in alerts)

    graph = client.get(f"/api/jobs/{jid}/graph", headers=analyst).json()
    assert graph["nodes"] and graph["edges"]

    report = client.get(f"/api/jobs/{jid}/report", headers=analyst).json()
    statuses = {c["capability"]: c["status"] for c in report["can_vs_did"]}
    assert statuses["network"] == "confirmed"
    assert report["risk"] > 0 and report["why"]

    again = client.post("/api/jobs", headers=analyst, files={"file": ("sample", network_sample)}).json()
    assert again["duplicate_of"] == jid


def test_controls_and_notes(client, analyst):
    data = Path("/bin/ls").read_bytes()
    jid = client.post("/api/jobs", headers=analyst, files={"file": ("ls", data)}).json()["id"]
    r = client.post(f"/api/jobs/{jid}/control", headers=analyst, json={"action": "pause"})
    assert r.status_code == 409
    r = client.post(f"/api/jobs/{jid}/control", headers=analyst, json={"action": "note", "note": "looks clean"})
    assert r.status_code == 200
    r = client.post(f"/api/jobs/{jid}/label", headers=analyst, json={"true_label": "BENIGN"})
    assert r.status_code == 200 and r.json()["state"] == "RELABELED"


def test_policies_and_rules(client, admin, analyst):
    active = client.get("/api/policies/active", headers=analyst).json()
    assert active["is_active"] and active["version"] == 1
    r = client.post("/api/policies", headers=analyst, json={"body": active["body"], "activate": True})
    assert r.status_code == 403
    r = client.post("/api/policies", headers=admin, json={"body": active["body"], "activate": True})
    assert r.status_code == 201 and r.json()["is_active"]

    assert client.get("/api/rules", headers=analyst).json()
    bad = client.post("/api/rules/validate", headers=analyst, json={"source_dsl": "rule lower {"}).json()
    assert bad["ok"] is False
    good = 'rule NEW_RULE {\n  category: network\n  when:\n    exists event(type == "net.connect")\n}'
    assert client.post("/api/rules/validate", headers=analyst, json={"source_dsl": good}).json()["ok"]
    r = client.post("/api/rules", headers=admin, json={"source_dsl": good, "activate": True})
    assert r.status_code == 201 and r.json()["name"] == "NEW_RULE"


def test_audit_chain_detects_tampering(client, admin):
    assert client.get("/api/admin/audit/verify", headers=admin).json()["valid"] is True
    entries = client.get("/api/admin/audit?limit=5", headers=admin).json()
    assert entries and "entry_hash" in entries[0]

    from app.database import SessionLocal
    from app.models import AuditEntry

    db = SessionLocal()
    row = db.get(AuditEntry, 1)
    original = row.action
    row.action = "tampered"
    db.commit()
    assert client.get("/api/admin/audit/verify", headers=admin).json()["valid"] is False
    row.action = original
    db.commit()
    db.close()
    assert client.get("/api/admin/audit/verify", headers=admin).json()["valid"] is True


def test_websocket_rejects_bad_token(client):
    import pytest
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/jobs/j_x?token=bad") as ws:
            ws.receive_json()


def test_upload_limits_for_analyst(client, analyst):
    limits = client.get("/api/jobs/limits", headers=analyst).json()
    assert limits["max_duration_s"] > 0 and limits["max_upload_mb"] > 0


def test_policy_numbers_are_checked(client, admin):
    body = client.get("/api/policies/active", headers=admin).json()["body"]
    bad_weight = {**body, "category_weights": {**body["category_weights"], "network": 50}}
    r = client.post("/api/policies", headers=admin, json={"body": bad_weight})
    assert r.status_code == 422 and "between 0 and 1" in r.json()["detail"]
    bad_order = {**body, "cutoffs": {**body["cutoffs"], "malicious_risk": 0.1}}
    r = client.post("/api/policies", headers=admin, json={"body": bad_order})
    assert r.status_code == 422 and "ordered" in r.json()["detail"]


def test_upload_rate_limit(client, admin, monkeypatch):
    from app import config
    from app.services import ratelimit

    ratelimit._hits.clear()
    monkeypatch.setattr(config, "UPLOADS_PER_MINUTE", 2)
    data = Path("/bin/ls").read_bytes()
    codes = [client.post("/api/jobs", headers=admin, files={"file": ("ls", data)}).status_code for _ in range(3)]
    assert codes == [201, 201, 429]
    ratelimit._hits.clear()


def test_static_isolation_timeout(client, analyst, monkeypatch):
    from app import config
    from app.services import isolate

    monkeypatch.setattr(isolate, "WORKER_MODULE", "tests.slow_worker")
    monkeypatch.setattr(config, "STATIC_TIMEOUT_S", 2)
    jid = client.post("/api/jobs", headers=analyst, files={"file": ("ls", Path("/bin/ls").read_bytes())}).json()["id"]
    assert client.get(f"/api/jobs/{jid}", headers=analyst).json()["state"] == "REPORTED"
    assert "timed out" in client.get(f"/api/jobs/{jid}/static", headers=analyst).json()["error"]


def test_static_isolation_memory_limit(client, analyst, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "STATIC_MEMORY_MB", 30)
    jid = client.post("/api/jobs", headers=analyst, files={"file": ("ls", Path("/bin/ls").read_bytes())}).json()["id"]
    assert client.get(f"/api/jobs/{jid}", headers=analyst).json()["state"] == "REPORTED"
    assert "memory" in client.get(f"/api/jobs/{jid}/static", headers=analyst).json()["error"]
