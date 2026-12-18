from functools import wraps
from types import SimpleNamespace

import pytest
from flask import Flask, g
from flask_login import LoginManager, current_user

from lsyflaskplugin_cas import CasPlugin, delegation


@pytest.mark.parametrize("policy", [
    None, {}, "view", {"mode": "admin", "module": "items", "actions": ("edit",)},
    {"mode": "logined", "module": "items", "actions": ("view",)},
    {"mode": "permission", "actions": ("view",)},
    {"mode": "permission", "module": "items", "actions": ()},
    {"mode": "permission", "module": "items", "actions": "view"},
    {"mode": "permission", "module": "items", "actions": ("",)},
])
def test_unprotected_views_are_ineligible(policy):
    assert not delegation.has_business_permission(SimpleNamespace(__auth_policy__=policy))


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
    user.get_cas_user_id = lambda: "uid"
    hook = SimpleNamespace(get_access_token_from_identity=lambda _: None,
                           get_delegated_user_from_identity=lambda identity: user)
    CasPlugin(app, hook)
    allowed = set()
    identity = {"source": "caller", "target": "recipient", "username": "alice", "userId": "uid"}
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
    @check
    def apply():
        executed.append((current_user.get_login_name(), g.cas_source))
        return {"ok": True}

    @app.post("/api/items/private")
    def private():
        raise AssertionError

    for mode in ("logined", "admin"):
        def restricted():
            raise AssertionError("restricted route ran")
        restricted.__auth_policy__ = {"mode": mode, "module": "items", "actions": ("view",)}
        app.add_url_rule("/api/items/" + mode, mode, restricted, methods=["POST"])

    for namespace in ("sys", "sae", "sso", "internal", "license"):
        app.add_url_rule("/api/" + namespace + "/apply", namespace, apply, methods=["POST"])

    client = app.test_client()

    def call(path="items/apply", ticket="DT-example", **fields):
        return client.post("/api/" + path, headers={"Authorization": "CAS-Delegate " + ticket},
                           json={"body": {"source": "fake"}, **fields}).status_code

    assert call("items/private") == 403
    assert call("items/logined") == 403
    assert call("items/admin") == 403
    for namespace in ("sys", "sae", "sso", "internal", "license"):
        assert call(namespace + "/apply") == 403
    assert call("delegate/other/api/items/apply") == 403
    assert call(access_token="local") == 400
    assert not redeemed
    assert call() == 403
    allowed.add(action)
    assert call(ticket="DT-denied") == 403
    identity["userId"] = "recreated"
    assert call() == 403
    identity["userId"] = "uid"
    identity["username"] = "renamed"
    identity["target"] = "different"
    assert call() == 403
    identity["target"] = "recipient"
    assert not executed
    assert call() == 200
    identity["source"] = "another-approved-app"
    assert call() == 200
    assert executed == [("alice", "caller"), ("alice", "another-approved-app")]
