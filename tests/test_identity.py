from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask, g
from flask_login import LoginManager

from lsyflaskplugin_cas import CasIdentity, CasPlugin, CasPluginHooks, delegation
from lsyflaskplugin_cas.views import cas


def _app(hooks, redis_connection=None, **config):
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY="test", CAS_SERVER_URL="https://sso.example",
                      CAS_AFTER_LOGIN_WEB_URL="/#/Cas", CAS_AFTER_LOGIN_APP_URL="/app", **config)
    CasPlugin(app, hooks, internal_url_prefix=None, redis_connection=redis_connection)
    return app


class Hooks(CasPluginHooks):
    def __init__(self):
        self.calls = []

    def get_access_token_from_identity(self, identity):
        self.calls.append(identity)
        if identity.user_id == "u1":
            return "temporary"

    def on_ticket_validated(self, ticket, identity, token):
        self.calls.append((ticket, identity, token))
        super().on_ticket_validated(ticket, identity, token)


def _payload(attrs):
    return {"serviceResponse": {"authenticationSuccess": {"user": "alice", "attributes": attrs}}}


def test_identity_available_before_token_and_preserves_slo_hook(monkeypatch):
    hooks = Hooks()
    app = _app(hooks)
    attrs = {"userId": ["u1"], "displayName": ["张三"], "org": ["a", "b"], "delegationGrant": ["ignored"]}
    monkeypatch.setattr(cas.requests, "get", lambda *a, **kw: SimpleNamespace(
        status_code=200, headers={"Content-Type": "application/json"}, text="{}", json=lambda: _payload(attrs)))
    result = app.test_client().get("/api/sso/cas/web/callback?ticket=ST-demo")
    assert result.status_code == 302 and result.location == "/#/Cas?token=temporary"
    identity, bound = hooks.calls
    assert isinstance(identity, CasIdentity)
    assert (identity.user_id, identity.username, identity.display_name) == ("u1", "alice", "张三")
    assert identity.attributes == {"userId": "u1", "displayName": "张三", "org": ["a", "b"]}
    assert bound == ("ST-demo", identity, "temporary")


@pytest.mark.parametrize("attrs", [
    {}, {"userId": []}, {"userId": ["u1", "u2"]}, {"userId": [False]},
    {"userId": ["  "]}, {"userId": ["u1"], "username": ["bob"]},
])
def test_missing_or_ambiguous_id_never_uses_legacy_login(monkeypatch, attrs):
    hooks = Hooks()
    hooks.get_access_token = lambda name: pytest.fail("unexpected fallback")
    monkeypatch.setattr(cas, "validate_ticket", lambda *a: cas._parse_cas_json_response(_payload(attrs)))
    assert _app(hooks).test_client().get("/api/sso/cas/web/callback?ticket=ST-x").status_code == 401
    assert not hooks.calls


def test_xml_and_rejected_binding(monkeypatch):
    hooks = Hooks()
    hooks.get_access_token = lambda name: pytest.fail("unexpected fallback")
    xml = """<serviceResponse><authenticationSuccess><user>alice</user>
        <attributes><userId>recreated</userId></attributes></authenticationSuccess></serviceResponse>"""
    monkeypatch.setattr(cas, "validate_ticket", lambda *a: cas._parse_cas_xml_response(xml))
    result = _app(hooks).test_client().get("/api/sso/cas/web/callback?ticket=ST-x")
    assert result.status_code == 403 and len(hooks.calls) == 1
    assert hooks.calls[0].user_id == "recreated" and hooks.calls[0].display_name == "alice"


def test_username_only_hooks_and_old_protocol_rejected_at_startup():
    with pytest.raises(TypeError):
        CasPluginHooks()
    with pytest.raises(TypeError, match="get_access_token_from_identity"):
        _app(SimpleNamespace(get_access_token=lambda name: "old"))
    with pytest.raises(ValueError, match="userId"):
        _app(Hooks(), CAS_PROTOCOL_VERSION="2")


def test_unavailable_validation_does_not_trigger_401_or_log_ticket(monkeypatch, caplog):
    hooks = Hooks()
    client = _app(hooks).test_client()
    monkeypatch.setattr(cas.requests, "get", Mock(side_effect=cas.requests.Timeout("ST-private")))
    assert client.get("/api/sso/cas/web/callback?ticket=ST-private").status_code == 503
    assert not hooks.calls and "ST-private" not in caplog.text
    failure = {"serviceResponse": {"authenticationFailure": {"description": "ST-private"}}}
    assert cas._parse_cas_json_response(failure) is None
    assert "ST-private" not in caplog.text


def test_unconfigured_slo_never_reports_success():
    xml = "<LogoutRequest><SessionIndex>ST-demo</SessionIndex></LogoutRequest>"
    client = _app(Hooks()).test_client()
    assert client.post("/api/sso/cas/slo", data={"logoutRequest": xml}).status_code == 503


def test_delegation_login_keeps_grant_on_backend(monkeypatch):
    hooks = Hooks()
    app = _app(hooks, CAS_DELEGATION={"clients": {"source": "test"}, "callbacks": {"web": "source"}})
    monkeypatch.setattr(delegation, "_cas", lambda *a, **kw: _payload(
        {"userId": ["u1"], "delegationSource": ["source"], "delegationGrant": ["DG-private"]}))
    result = app.test_client().get("/api/sso/cas/web/callback?ticket=ST-x")
    assert result.location == "/#/Cas?token=temporary"
    identity, bound = hooks.calls
    assert identity.user_id == "u1" and "DG-private" not in repr(identity)
    assert bound[1].attributes["delegationGrant"] == "DG-private"


def test_delegated_identity_from_redeem_only(monkeypatch):
    hooks = Hooks()

    def resolve(identity):
        hooks.calls.append(identity)
        if identity.user_id == "u1":
            return SimpleNamespace(is_authenticated=True, is_active=True, get_cas_user_id=lambda: "u1")

    hooks.get_delegated_user_from_identity = resolve
    app = _app(hooks, CAS_DELEGATION={"clients": {"dest": "test"}, "audience": "dest"})
    login = LoginManager(app)
    login.request_loader(lambda req: getattr(g, "cas_user", None))

    @app.post("/api/items/list")
    def items():
        return {"source": g.cas_source}

    items.__auth_policy__ = {"mode": "permission", "module": "items", "actions": ("view",)}
    data = {"username": "alice", "source": "web", "target": "dest"}
    monkeypatch.setattr(delegation, "_cas", lambda *a, **kw: data)

    def call():
        return app.test_client().post("/api/items/list", json={"userId": "u1"},
                                      headers={"Authorization": "CAS-Delegate DT-test"})

    assert call().status_code == 403 and not hooks.calls
    data["userId"] = "other"
    assert call().status_code == 403
    data["userId"] = "u1"
    assert call().json == {"source": "web"}
    assert [i.user_id for i in hooks.calls] == ["other", "u1"]


def test_redis_hook_binds_user_id_and_receives_slo(monkeypatch):
    redis = Mock()
    redis.eval.return_value = 1
    app = _app(Hooks(), redis_connection=lambda: redis)
    monkeypatch.setattr(cas, "validate_ticket", lambda *a: {"username": "alice", "attributes": {"userId": "u1"}})
    client = app.test_client()
    assert client.get("/api/sso/cas/web/callback?ticket=ST-demo").status_code == 302
    _, count, token, slo_key, uid, source, grant = redis.eval.call_args.args
    assert (count, token, uid, source, grant) == (2, "temporary", "u1", "", "")
    xml = "<LogoutRequest><SessionIndex>ST-demo</SessionIndex></LogoutRequest>"
    assert client.post("/api/sso/cas/slo", data={"logoutRequest": xml}).status_code == 200
    assert redis.eval.call_args.args[2] == slo_key
    redis.eval.return_value = 0
    assert client.get("/api/sso/cas/web/callback?ticket=ST-expired").status_code == 503


@pytest.mark.parametrize("bound", [None, ("different", "web", "DG-1"), ("u1", "", "")])
def test_source_requires_same_user_id_and_grant(monkeypatch, bound):
    hooks = Hooks()
    hooks.can_delegate = lambda _: True
    app = _app(hooks, CAS_DELEGATION={"targets": {"dest": "https://dest.example"}})
    login = LoginManager(app)
    login.request_loader(lambda _: SimpleNamespace(is_authenticated=True, is_active=True,
                                                   get_cas_user_id=lambda: "u1"))
    monkeypatch.setattr(delegation, "get_binding", lambda _: bound)
    monkeypatch.setattr(delegation, "_cas", lambda *a, **kw: pytest.fail("unexpected issue"))
    response = app.test_client().post("/api/delegate/dest/api/items/list", json={})
    assert response.status_code == 403
