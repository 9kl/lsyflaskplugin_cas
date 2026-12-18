"""CAS back-channel delegation. Only an authenticated local session can start a hop."""
import hashlib
import re

import requests
from flask import Blueprint, Response, current_app, g, request
from flask_login import current_user

from .bindings import get_binding
from .identity import CasIdentity
from .utils import credential_base_url

API_PATH = re.compile(r"/api/(?!internal/|delegate/|sso/|sae/|sys/|license/)[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)+")
AUTH_SCHEME = "CAS-Delegate "


def has_business_permission(view):
    """Only handlers protected by the host application's module/action checks qualify."""
    policy = getattr(view, "__auth_policy__", None)
    if not isinstance(policy, dict) or policy.get("mode") != "permission":
        return False
    module, actions = policy.get("module"), policy.get("actions")
    return (isinstance(module, str) and bool(module.strip())
            and isinstance(actions, (tuple, list)) and bool(actions)
            and all(isinstance(a, str) and a.strip() for a in actions))


class DelegationError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _error(exc):
    return {"code": -1, "error": True, "data": None, "message": str(exc)}, exc.status


def _config():
    return current_app.config.get("CAS_DELEGATION") or {}


def _base(value):
    try:
        return credential_base_url(value)
    except ValueError:
        raise DelegationError(503, "跨系统服务地址配置无效") from None


def _cas(operation, code, **fields):
    from .views.cas import _get_cas_internal_base
    secret = _config().get("clients", {}).get(code)
    if not code or not secret:
        raise DelegationError(403, "未配置应用凭据")
    try:
        response = requests.post(
            _base(_get_cas_internal_base()) + "/cas/delegation/" + operation,
            json=dict(fields, app_code=code, app_secret=secret),
            timeout=(3, float(current_app.config.get("CAS_VALIDATE_TIMEOUT") or 10)),
            allow_redirects=False,
        )
        if response.status_code in (401, 403):
            raise DelegationError(response.status_code, "跨系统会话失效或未授权")
        if response.status_code == 200:
            result = response.json()
            if isinstance(result, dict):
                return result
    except (requests.RequestException, ValueError):
        pass
    raise DelegationError(503, "统一认证服务暂不可用")


def validate_login(sys_name, ticket, service):
    from .views.cas import _parse_cas_json_response, validate_ticket
    source = _config().get("callbacks", {}).get(sys_name.lower())
    if not source:
        result = validate_ticket(ticket, service)
        if result:
            # A standard CAS login is never a delegation credential.
            attrs = result.get("attributes") or {}
            attrs.pop("delegationGrant", None)
            attrs.pop("delegationSource", None)
        return result
    result = _parse_cas_json_response(_cas("serviceValidate", source, ticket=ticket, service=service))
    if not result:
        return None
    attrs = result["attributes"]
    if attrs.get("delegationSource") != source or not attrs.get("delegationGrant"):
        return None
    return result


def _payload():
    if (request.method != "POST" or request.query_string or request.mimetype != "application/json"
            or request.content_length is None or request.content_length > 1024 * 1024):
        raise DelegationError(400, "仅支持 JSON POST 请求")
    data = request.get_data(cache=True)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "access_token" in payload:
        raise DelegationError(400, "跨系统请求格式无效")
    return data, hashlib.sha256(data).hexdigest()


def _forward(hook, target, path):
    url = _config().get("targets", {}).get(target)
    if not url or not API_PATH.fullmatch(path) or len(path) > 255 or getattr(g, "cas_user", None):
        raise DelegationError(403, "未开放该目标服务")
    base = _base(url)
    data, digest = _payload()
    link = get_binding(getattr(g, "access_token", None))
    if not link or link[0] != _user_id(current_user) or not link[1] or not link[2]:
        raise DelegationError(403, "请从统一认证门户进入获授权的应用")
    if not hook.can_delegate(current_user):
        raise DelegationError(403, "来源用户已停用或被锁定")
    _, source, grant = link
    result = _cas("issue", source, grant=grant, target=target, path=path, body_hash=digest)
    ticket = result.get("ticket")
    if not isinstance(ticket, str) or not re.fullmatch(r"DT-[A-Za-z0-9_-]+", ticket):
        raise DelegationError(502, "委托票据签发失败")
    try:
        upstream = requests.post(
            base + path, data=data, timeout=(3, 20), allow_redirects=False,
            headers={"Content-Type": "application/json", "Authorization": AUTH_SCHEME + ticket},
        )
    except requests.RequestException:
        raise DelegationError(502, "目标系统暂不可用") from None
    if upstream.status_code in (401, 403):
        raise DelegationError(upstream.status_code, "目标系统拒绝访问")
    if upstream.status_code >= 500 or 300 <= upstream.status_code < 400:
        raise DelegationError(502, "目标系统请求失败")
    if upstream.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
        raise DelegationError(502, "目标系统响应格式无效")
    return Response(upstream.content, status=upstream.status_code, mimetype="application/json",
                    headers={"Cache-Control": "no-store"})


def _user_id(user):
    getter = getattr(user, "get_cas_user_id", None)
    return getter() if callable(getter) else None


def register_delegation(app, hook):
    config = app.config.get("CAS_DELEGATION") or {}
    if not isinstance(config, dict):
        raise ValueError("CAS_DELEGATION must be a mapping")
    for section in ("clients", "callbacks", "targets"):
        entries = config.get(section, {})
        if not isinstance(entries, dict) or not all(
            isinstance(key, str) and key and isinstance(val, str) and val.strip()
            for key, val in entries.items()
        ):
            raise ValueError(f"CAS_DELEGATION.{section} must map names to nonempty strings")
    unsupported = set(config) - {"clients", "targets", "callbacks", "audience"}
    if unsupported:
        raise ValueError(f"Unsupported CAS_DELEGATION keys: {sorted(unsupported)}")
    clients = config.get("clients", {})
    if any(code not in clients for code in config.get("callbacks", {}).values()):
        raise ValueError("A CAS delegation callback is missing credentials")
    if "audience" in config and config["audience"] not in clients:
        raise ValueError("CAS delegation audience is missing credentials")
    for url in config.get("targets", {}).values():
        _base(url)
    if not config:
        return
    bp = Blueprint("cas_delegate", __name__)

    @bp.route("/<target>/api/<path:operation>", methods=["POST"])
    def forward(target, operation):
        if not current_user.is_authenticated or not current_user.is_active:
            return _error(DelegationError(401, "请先登录"))
        try:
            return _forward(hook, target, "/api/" + operation)
        except DelegationError as exc:
            return _error(exc)

    forward.__auth_policy__ = {"mode": "logined", "module": bp.name, "actions": (),
                               "import_name": __name__}
    app.register_blueprint(bp, url_prefix="/api/delegate")

    @app.before_request
    def consume_ticket():
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith(AUTH_SCHEME):
            return None
        try:
            config = _config()
            target = config.get("audience")
            view = app.view_functions.get(request.endpoint)
            if not target or not API_PATH.fullmatch(request.path) or not has_business_permission(view):
                raise DelegationError(403, "该接口未开放委托访问")
            _, digest = _payload()
            identity = _cas("redeem", target, ticket=authorization[len(AUTH_SCHEME):],
                            path=request.path, body_hash=digest)
            source = identity.get("source")
            if (identity.get("target") != target or not identity.get("username")
                    or not isinstance(source, str) or not source.strip() or source == target):
                raise DelegationError(403, "委托身份无效")
            try:
                verified = CasIdentity.from_cas(identity["username"], identity)
            except ValueError:
                raise DelegationError(403, "委托身份缺少有效用户 ID") from None
            user = hook.get_delegated_user_from_identity(verified)
            if not user or not user.is_active or not user.is_authenticated or _user_id(user) != verified.user_id:
                raise DelegationError(403, "用户无权访问目标系统")
            g.cas_user = user
            g.cas_source = identity["source"]
            if current_user._get_current_object() is not user:
                raise DelegationError(403, "请求身份冲突")
        except DelegationError as exc:
            return _error(exc)
        return None
