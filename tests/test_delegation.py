from functools import wraps
from types import SimpleNamespace

import pytest
from flask import Flask, g
from flask_login import LoginManager, current_user

from lsyflaskplugin_cas import CasPlugin, delegable, delegation


def test_unprotected_views_are_ineligible():
    with pytest.raises(ValueError):
        delegable(lambda: None)


@pytest.mark.parametrize("action", ["view", "add", "edit", "delete", "export", "custom"])
def test_delegation_requires_both_grants(monkeypatch, action):
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY="test",
                      CAS_SERVER_URL="https://cas.example", CAS_AFTER_LOGIN_WEB_URL="/",
                      CAS_AFTER_LOGIN_APP_URL="/app", CAS_DELEGATION={
                          "clients": {"recipient": "example"}, "audience": "recipient"})
    login = LoginManager(app)
    login.request_loader(lambda req: getattr(g, "cas_user", None))
    user = SimpleNamespace(is_authenticated=True, is_active=True, get_login_name=lambda: "alice")
    hook = SimpleNamespace(get_delegated_user=lambda name: user if name == "alice" else None)
    CasPlugin(app, hook)
    allowed = set()
    identity = {"source": "caller", "target": "recipient", "username": "alice"}
    redeemed = []
    executed = []

    def redeem(op, target, **params):
        assert op == "redeem" and params["path"] == "/api/items/apply"
        redeemed.append(params["ticket"])
        if params["ticket"] != "DT-example":
            raise delegation.DelegationError(403, "denied")
        return identity

    monkeypatch.setattr(delegation, "_cas", redeem)

    def check(fn):
        @wraps(fn)
        def checked():
            if action not in allowed:
                return {}, 403
            return fn()
        checked.__auth_policy__ = {"mode": "permission", "module": "items", "actions": (action,)}
        return checked

    @app.post("/api/items/apply")
    @delegable
    @check
    def apply():
        executed.append((current_user.get_login_name(), g.cas_source))
        return {"ok": True}

    @app.post("/api/items/private")
    @check
    def private():
        raise AssertionError

    client = app.test_client()

    def call(path="items/apply", ticket="DT-example", **fields):
        return client.post("/api/" + path, headers={"Authorization": "CAS-Delegate " + ticket},
                           json={"body": {"source": "fake"}, **fields}).status_code

    assert call("items/private") == 403
    assert call("sys/users") == 403
    assert call("delegate/other/api/items/apply") == 403
    assert call(access_token="local") == 400
    assert not redeemed
    assert call() == 403
    allowed.add(action)
    assert call(ticket="DT-denied") == 403
    identity["username"] = "missing"
    assert call() == 403
    identity["username"] = "alice"
    identity["target"] = "different"
    assert call() == 403
    identity["target"] = "recipient"
    assert not executed
    assert call() == 200
    identity["source"] = "another-approved-app"
    assert call() == 200
    assert executed == [("alice", "caller"), ("alice", "another-approved-app")]
