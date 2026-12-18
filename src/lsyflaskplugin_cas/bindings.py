"""Redis-only CAS linkage, never included in the browser's business token or user profile."""
import hashlib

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


# Called inside each application's existing session rotation transaction.
# A concurrent SLO sees either the old or the new token, never a gap.
ROTATE_LINK = """
local function rotate_link(old, new, ttl)
    local link = 'cas:link:' .. redis.sha1hex(old)
    local slo = redis.call('HGET', link, 'slo')
    if not slo or not redis.call('HGET', link, 'uid') then error('CAS session missing') end
    if redis.call('HGET', slo, 'token') ~= old then error('CAS session revoked') end
    local next_link = 'cas:link:' .. redis.sha1hex(new)
    redis.call('RENAME', link, next_link)
    redis.call('EXPIRE', next_link, ttl)
    redis.call('HSET', slo, 'token', new)
    redis.call('EXPIRE', slo, ttl)
end
"""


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
