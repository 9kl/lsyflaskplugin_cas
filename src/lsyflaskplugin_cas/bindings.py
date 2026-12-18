"""Redis-only CAS linkage, never included in the browser's business token or user profile."""
import hashlib
import json

from flask import current_app


def _redis():
    provider = current_app.extensions["cas_manager"].redis_connection
    if provider is None:
        raise RuntimeError("A Redis connection provider is required for CAS session linkage")
    return provider()


def _slo_key(ticket):
    return "cas:slo:v2:" + hashlib.sha256(ticket.encode()).hexdigest()


def bind_session(ticket, identity, token):
    attrs = identity.attributes
    # Both keys expire with the actual session. Redis hashes cannot be read as
    # JSON tokens by the legacy GET-based authentication loader.
    linked = _redis().eval("""
        local ttl = redis.call('TTL', KEYS[1])
        if ttl <= 0 then return 0 end
        local link = 'cas:link:' .. redis.sha1hex(KEYS[1])
        redis.call('HMSET', link, 'slo', KEYS[2], 'uid', ARGV[1], 'source', ARGV[2], 'grant', ARGV[3])
        redis.call('EXPIRE', link, ttl)
        redis.call('HSET', KEYS[2], 'token', KEYS[1])
        redis.call('EXPIRE', KEYS[2], ttl)
        return 1
    """, 2, token, _slo_key(ticket), identity.user_id, attrs.get("delegationSource", ""),
        attrs.get("delegationGrant", ""))
    if not linked:
        raise RuntimeError("CAS session expired before binding")


def get_binding(token):
    if not token:
        return None
    result = _redis().eval("""
        if redis.call('EXISTS', KEYS[1]) == 0 then return nil end
        local link = 'cas:link:' .. redis.sha1hex(KEYS[1])
        local slo = redis.call('HGET', link, 'slo')
        if not slo or redis.call('HGET', slo, 'token') ~= KEYS[1] then return nil end
        return redis.call('HMGET', link, 'uid', 'source', 'grant')
    """, 1, token)
    if result and result[0]:
        return tuple(v.decode() if isinstance(v, bytes) else v for v in result)
    return None


def _validate_session(token, profile, ttl):
    if not isinstance(token, str) or not token:
        raise ValueError("A non-empty session token is required")
    if type(ttl) is not int or not 1 <= ttl <= 2**31 - 1:
        raise ValueError("Session TTL must be a positive integer in seconds")
    uid = profile.get("cas_user_id") if isinstance(profile, dict) else None
    if not isinstance(uid, str) or not uid.strip():
        raise ValueError("Session profile must contain a valid cas_user_id")


def create_session(token: str, profile: dict, *, ttl: int) -> bool:
    """Store a new JSON session. The CAS callback binds it before it can be loaded."""
    _validate_session(token, profile, ttl)
    return bool(_redis().set(token, json.dumps(profile, allow_nan=False), ex=ttl, nx=True))


def load_session(token: str) -> dict | None:
    """Read a JSON session only when its CAS user and both directions of the link agree."""
    if not isinstance(token, str) or not token:
        return None
    result = _redis().eval("""
        local link = 'cas:link:' .. redis.sha1hex(KEYS[1])
        local slo = redis.call('HGET', link, 'slo')
        if not slo or redis.call('HGET', slo, 'token') ~= KEYS[1] then return nil end
        return {redis.call('GET', KEYS[1]), redis.call('HGET', link, 'uid')}
    """, 1, token)
    if not result or not all(result):
        return None
    raw, uid = result
    try:
        profile = json.loads(raw)
        if isinstance(uid, bytes):
            uid = uid.decode()
    except (ValueError, TypeError):
        return None
    if isinstance(profile, dict) and profile.get("cas_user_id") == uid:
        return profile
    return None


# Shared by the JSON session API and the legacy rotate_link Lua entry point.
_MOVE_LINK = """
local function move_link(old, new, ttl, expected_uid)
    local link = 'cas:link:' .. redis.sha1hex(old)
    local slo = redis.call('HGET', link, 'slo')
    local uid = redis.call('HGET', link, 'uid')
    if not slo or not uid then return false, 'CAS session missing' end
    if expected_uid and uid ~= expected_uid then return false, 'CAS identity changed' end
    if redis.call('HGET', slo, 'token') ~= old then return false, 'CAS session revoked' end
    local next_link = 'cas:link:' .. redis.sha1hex(new)
    if redis.call('EXISTS', next_link) == 1 then return false, 'CAS link already exists' end
    redis.call('RENAME', link, next_link)
    redis.call('EXPIRE', next_link, ttl)
    redis.call('HSET', slo, 'token', new)
    redis.call('EXPIRE', slo, ttl)
    return true
end
"""

ROTATE_LINK = _MOVE_LINK + """
local function rotate_link(old, new, ttl)
    local moved, reason = move_link(old, new, ttl)
    if not moved then error(reason) end
end
"""

# Check all preconditions before the first write. A concurrent SLO sees either
# the old or the new token, never a gap between the two sessions.
_ROTATE_SESSION = _MOVE_LINK + """
    local raw = redis.call('GET', KEYS[1])
    if not raw or redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
    local ok, old = pcall(cjson.decode, raw)
    if not ok or type(old) ~= 'table' then return 0 end
    local expected = cjson.decode(ARGV[3])
    for field, value in pairs(expected) do
        if old[field] ~= value then return 0 end
    end
    if not move_link(KEYS[1], KEYS[2], ARGV[2], expected.cas_user_id) then return 0 end
    redis.call('SETEX', KEYS[2], ARGV[2], ARGV[1])
    redis.call('DEL', KEYS[1])
    return 1
"""


def rotate_session(old_token: str, new_token: str, profile: dict, *, ttl: int,
                   match_fields: tuple[str, ...] = ()) -> bool:
    """Replace one linked JSON session, preserving its CAS identity and delegation.

    Require the old and new profiles to agree on cas_user_id and any additional
    business keys in match_fields. An expired, stale or consumed token returns False.
    """
    _validate_session(new_token, profile, ttl)
    if not isinstance(old_token, str) or not old_token or old_token == new_token:
        return False
    expected = {"cas_user_id": profile["cas_user_id"]}
    for field in match_fields:
        value = profile.get(field)
        if type(value) not in (str, int) or (type(value) is int and abs(value) >= 2**53):
            raise ValueError("Session comparison fields must be strings or safe integers")
        expected[field] = value
    return bool(_redis().eval(
        _ROTATE_SESSION, 2, old_token, new_token, json.dumps(profile, allow_nan=False), ttl,
        json.dumps(expected),
    ))


def revoke_session(token: str) -> bool:
    """Drop a linked business session without signing out of the CAS portal."""
    if not isinstance(token, str) or not token:
        return False
    return bool(_redis().eval("""
        local link = 'cas:link:' .. redis.sha1hex(KEYS[1])
        local slo = redis.call('HGET', link, 'slo')
        if not slo then return 0 end
        if redis.call('HGET', slo, 'token') == KEYS[1] then redis.call('DEL', slo) end
        redis.call('DEL', KEYS[1], link)
        return 1
    """, 1, token))


def logout_ticket(ticket, index_prefix=""):
    return _redis().eval("""
        local token = redis.call('HGET', KEYS[1], 'token')
        if not token then return 0 end
        local link = 'cas:link:' .. redis.sha1hex(token)
        if redis.call('HGET', link, 'slo') ~= KEYS[1] then return 0 end
        local raw = redis.call('GET', token)
        if raw and ARGV[1] ~= '' then
            local user = cjson.decode(raw)
            redis.call('ZREM', ARGV[1] .. user.id, token)
        end
        redis.call('DEL', token, link, KEYS[1])
        return 1
    """, 1, _slo_key(ticket), index_prefix)
