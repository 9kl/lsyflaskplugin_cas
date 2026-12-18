"""Use a loopback test Redis with CAS_TEST_REDIS_PORT set. Only touch random test keys."""
import os
from concurrent.futures import ThreadPoolExecutor
from secrets import token_hex
from threading import Barrier
from types import SimpleNamespace

import pytest
from flask import Flask

from lsyflaskplugin_cas import CasIdentity, create_session, load_session, revoke_session, rotate_session
from lsyflaskplugin_cas.bindings import ROTATE_LINK, bind_session, get_binding, logout_ticket


@pytest.fixture
def linked():
    port = os.getenv("CAS_TEST_REDIS_PORT")
    if not port:
        pytest.skip("Set CAS_TEST_REDIS_PORT for local Redis tests")
    redis = pytest.importorskip("redis")
    conn = redis.Redis(host="127.0.0.1", port=int(port), password=os.getenv("CAS_TEST_REDIS_PASSWORD"),
                       socket_timeout=4, **({"protocol": 2} if redis.VERSION >= (5,) else {}))
    app = Flask(__name__)
    app.extensions["cas_manager"] = SimpleNamespace(redis_connection=lambda: conn)
    old, new, ticket = token_hex(24), token_hex(24), "ST-" + token_hex(24)
    identity = CasIdentity.from_cas("test", {"userId": "U1", "delegationSource": "web", "delegationGrant": "demo"})
    profile = {"cas_user_id": "U1", "local_key": "A", "version": 2}
    with app.app_context():
        try:
            assert create_session(old, profile, ttl=120)
            assert load_session(old) is None
            bind_session(ticket, identity, old)
            assert load_session(old) == profile
            yield app, conn, ticket, old, new, profile
        finally:
            logout_ticket(ticket)
            conn.delete(old, new)
            conn.close()


@pytest.mark.parametrize("ttl", [True, 0, -1, 1.5, 2**31])
def test_invalid_ttl_never_reaches_redis(ttl):
    with pytest.raises(ValueError):
        rotate_session("one", "two", {"cas_user_id": "U"}, ttl=ttl)


def test_mismatch_collision_and_revoke(linked):
    _, conn, ticket, old, new, profile = linked
    assert not create_session(old, {"cas_user_id": "U2"}, ttl=60)
    for key, changed in [("cas_user_id", "U2"), ("local_key", "B"), ("version", 3)]:
        assert not rotate_session(old, new, {**profile, key: changed}, ttl=60, match_fields=("local_key", "version"))
    assert load_session(old) == profile
    assert create_session(new, profile, ttl=90)
    assert not rotate_session(old, new, profile, ttl=60)
    assert not revoke_session(new) and conn.exists(new)
    assert revoke_session(old)
    assert not revoke_session(old) and not logout_ticket(ticket)
    assert not conn.exists(old) and load_session(old) is None


def test_mismatched_link_cannot_issue_a_session(linked):
    _, conn, _, old, new, profile = linked
    conn.set(old, '{"cas_user_id":"U2"}', ex=100)
    assert load_session(old) is None
    assert not rotate_session(old, new, {"cas_user_id": "U2"}, ttl=60)
    assert not conn.exists(new)


def test_rotate_preserves_delegation_and_slo(linked):
    _, conn, ticket, old, new, profile = linked
    assert rotate_session(old, new, profile, ttl=600)
    assert not rotate_session(old, token_hex(24), profile, ttl=600)
    assert not revoke_session(old)
    assert load_session(new) == profile and not conn.exists(old)
    assert get_binding(new) == ("U1", "web", "demo")
    assert 590 <= conn.ttl(new) <= 600
    assert logout_ticket(ticket) == 1 and not conn.exists(new)


def test_legacy_rotate_link(linked):
    _, conn, ticket, old, new, profile = linked
    conn.eval(ROTATE_LINK + """
        rotate_link(KEYS[1], KEYS[2], 120)
        redis.call('RENAME', KEYS[1], KEYS[2])
    """, 2, old, new)
    assert load_session(new) == profile
    assert logout_ticket(ticket) == 1 and not conn.exists(new)


def test_refresh_racing_single_logout(linked):
    app, conn, ticket, old, new, profile = linked
    barrier = Barrier(2)

    def race(operation, *args, **kwargs):
        with app.app_context():
            barrier.wait(timeout=4)
            return operation(*args, **kwargs)

    with ThreadPoolExecutor(max_workers=2) as pool:
        exchange = pool.submit(race, rotate_session, old, new, profile, ttl=120)
        logout = pool.submit(race, logout_ticket, ticket)
        exchange.result()
        assert logout.result() == 1
    assert not conn.exists(old) and not conn.exists(new)
