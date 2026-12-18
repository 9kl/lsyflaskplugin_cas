from types import SimpleNamespace

import pytest
import requests
from flask import Flask

from lsyflaskplugin_cas import (
    CasDirectoryClient, CasDirectoryError, CasPlugin, CasPluginHooks, get_directory,
)


def _row(**changes):
    return dict({"userId": "id1", "username": "zhangsan", "displayName": "张三", "status": "active",
                 "phoneMasked": "138****0000"}, **changes)


def _response(*items, **changes):
    data = dict({"items": list(items), "page": 1, "page_size": 20, "has_more": False}, **changes)
    return SimpleNamespace(status_code=200, json=lambda: {"code": 0, "data": data})


@pytest.fixture()
def client():
    return CasDirectoryClient("https://cas.example/", "project", "sensitive-key")


def test_directory_flask_and_cli(monkeypatch):
    app = Flask(__name__)
    app.config.update(CAS_SERVER_URL="https://public.example", CAS_SERVER_INTERNAL_URL="http://127.0.0.1:8443/",
                      CAS_AFTER_LOGIN_WEB_URL="/", CAS_AFTER_LOGIN_APP_URL="/app", CAS_VALIDATE_TIMEOUT=8)
    class Hooks(CasPluginHooks):
        def get_access_token_from_identity(self, identity):
            return None

    plugin = CasPlugin(app, Hooks(), internal_url_prefix=None)
    assert all("directory" not in rule.rule for rule in app.url_map.iter_rules())
    with pytest.raises(ValueError):
        plugin.directory
    app.config.update(CAS_APP_KEY="project", CAS_APP_SECRET="sensitive-key")
    calls = []

    def post(url, *, json, timeout, allow_redirects):
        assert url == "http://127.0.0.1:8443/cas/directory/users/search"
        assert timeout == (3, 8) and not allow_redirects
        assert json.pop("app_code") == "project" and json.pop("app_secret") == "sensitive-key"
        calls.append(json)
        return _response(_row(phone="13812340000"), page=json["page"], page_size=json["page_size"])

    monkeypatch.setattr(requests, "post", post)
    with app.app_context():
        page = get_directory().search_users(" 张三 ", page=2, page_size=5)
        assert page.page == 2 and page.page_size == 5 and not page.has_more
        assert page.items[0].phone is None and page.items[0].phone_masked == "138****0000"
    user = plugin.directory.get_by_username("ZHANGSAN")
    assert user.user_id == "id1" and user.phone is None and user.display_name == "张三"
    detail = plugin.directory.get_by_user_id("id1")
    assert detail.phone == "13812340000" and detail.phone not in repr(detail)
    assert calls == [{"keyword": "张三", "page": 2, "page_size": 5},
                     {"username": "ZHANGSAN", "page": 1, "page_size": 20},
                     {"userId": "id1", "page": 1, "page_size": 20}]


def test_empty_and_disabled_distinct_from_errors(client, monkeypatch):
    monkeypatch.setattr(requests, "post", lambda *a, **kw: _response())
    assert client.get_by_username("nobody") is None
    assert client.get_by_user_id("missing") is None
    monkeypatch.setattr(requests, "post", lambda *a, **kw: _response(_row(status="disabled", phone="private")))
    user = client.get_by_user_id("id1")
    assert user.status == "disabled" and user.phone is None


@pytest.mark.parametrize("url", [
    "http://cas.example", "https://user@cas.example", "https://cas.example/?s=1",
    "https://cas.example/#secret", "https://", "http://127.0.0.1:invalid/",
])
def test_reject_untrusted_service_address(url):
    with pytest.raises(ValueError):
        CasDirectoryClient(url, "app", "secret")


@pytest.mark.parametrize("args", [
    {}, {"keyword": ""}, {"keyword": "x"}, {"username": "a", "user_id": "b"},
    {"user_id": "x" * 33}, {"keyword": "Alice", "page_size": 51},
    {"keyword": "Alice", "page": True}, {"username": "alice", "page": 2},
])
def test_selector_validation_before_request(monkeypatch, client, args):
    monkeypatch.setattr(requests, "post", lambda *a, **kw: pytest.fail("unexpected call"))
    with pytest.raises(ValueError):
        client.search_users(**args)


@pytest.mark.parametrize("response", [
    _response(_row(userId="different")), _response(_row(), _row()), _response(_row(), has_more=True),
    _response(_row(status="other")), _response(_row(username=None)), _response(_row(), page=3),
    SimpleNamespace(status_code=200, json=lambda: {"code": -1, "data": None}),
    SimpleNamespace(status_code=200, json=lambda: "sensitive-key"),
])
def test_invalid_identity_or_response_rejected(client, monkeypatch, response):
    monkeypatch.setattr(requests, "post", lambda *a, **kw: response)
    with pytest.raises(CasDirectoryError) as exc:
        client.get_by_user_id("id1")
    assert exc.value.status == 502 and "sensitive-key" not in str(exc.value)


@pytest.mark.parametrize("status,expected", [(302, 502), (400, 400), (403, 403), (429, 429), (503, 503)])
def test_directory_errors(client, monkeypatch, status, expected):
    monkeypatch.setattr(requests, "post", lambda *a, **kw: SimpleNamespace(
        status_code=status, headers={"Retry-After": "5"}, text="sensitive-key"))
    with pytest.raises(CasDirectoryError) as exc:
        client.search_users("alice")
    assert exc.value.status == expected and "sensitive-key" not in str(exc.value)
    assert exc.value.retry_after == (5 if status == 429 else None)


def test_directory_unavailable(client, monkeypatch):
    def fail(*a, **kw):
        raise requests.Timeout("sensitive-key")

    monkeypatch.setattr(requests, "post", fail)
    with pytest.raises(CasDirectoryError) as exc:
        client.search_users("alice")
    assert exc.value.status == 503 and "sensitive-key" not in str(exc.value)
