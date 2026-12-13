"""Bad input to the HTTP API gets a clear error, never a crash or a silent success."""
import pytest
from fastapi.testclient import TestClient

from aegis.server import create_app


@pytest.fixture
def client():
    with TestClient(create_app(ledger_path=None)) as c:
        yield c


PAY = {"to_account": "50100023456781", "ifsc": "HDFC0000123", "beneficiary_name": "Coastal Packaging Pvt Ltd",
       "amount": 18400, "memo": "INV-2291"}


@pytest.mark.parametrize("body,field", [
    ({"agent_id": "finbot"}, "tool"),                                       # required field missing
    ({"agent_id": "finbot", "tool": "vendors.list", "args": "x"}, "args"),  # wrong type
    ({"tool": "vendors.list"}, "agent_id"),
])
def test_malformed_action_requests_are_rejected_with_422(client, body, field):
    r = client.post("/v1/actions", json=body)
    assert r.status_code == 422
    assert r.json()["detail"][0]["loc"] == ["body", field]


def test_body_that_is_not_json_is_rejected(client):
    r = client.post("/v1/actions", content=b"not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and r.json()["detail"][0]["type"] == "json_invalid"


def test_unknown_ids_get_404(client):
    assert client.post("/v1/sessions", json={"agent_id": "ghost"}).json() == {"detail": "unknown agent"}
    assert client.post("/v1/actions/act_nope/result", json={"output": 1}).status_code == 404
    assert client.post("/api/approvals/apr_nope", json={"approve": True}).status_code == 404


@pytest.mark.parametrize("body,reason", [
    ({"agent_id": "ghost", "tool": "vendors.list"}, "Unknown agent 'ghost'"),
    ({"agent_id": "finbot", "tool": "crypto.withdraw", "args": {"amount": 1}}, "Unknown tool 'crypto.withdraw'"),
    ({"agent_id": "finbot", "tool": "shell.run", "args": {"command": "ls"}}, "not authorised to use shell.run"),
    ({"agent_id": "finbot", "tool": "payments.transfer", "execute": False,
      "args": {**PAY, "to_account": "HDFC0000123"}}, "Malformed beneficiary account"),
])
def test_well_formed_but_unsafe_actions_are_blocked_with_a_reason(client, body, reason):
    r = client.post("/v1/actions", json=body)
    assert r.status_code == 200
    out = r.json()
    assert out["decision"] == "block" and out["status"] == "blocked" and reason in out["reason"]


def test_a_result_can_be_reported_only_once(client):
    action = client.post("/v1/actions", json={"agent_id": "finbot", "tool": "vendors.list", "execute": False}).json()
    assert action["status"] == "allowed"
    first = client.post(f"/v1/actions/{action['id']}/result", json={"output": []})
    second = client.post(f"/v1/actions/{action['id']}/result", json={"output": []})
    assert first.status_code == 200
    assert second.status_code == 409 and "not awaiting a result" in second.json()["detail"]


def test_invalid_admin_input_is_rejected(client):
    assert client.post("/api/system/mode", json={"mode": "off"}).status_code == 422
    r = client.put("/api/policy", json={"text": "agents: {}"})
    assert r.status_code == 400 and "at least one agent" in r.json()["detail"]
