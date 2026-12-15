# -*- coding: utf-8 -*-

"""
供 CAS（auth.provider: external_http）调用的内部签名认证接口：
  - POST /api/internal/cas/verify
  - POST /api/internal/cas/user-state
  - POST /api/internal/cas/change-password
"""

import logging

from flask import current_app, jsonify, request

from lsyflaskplugin_cas.hooks import CasPluginHooks, get_hook
from lsyflaskplugin_cas.utils import verify_internal_signature
from flask import Blueprint

logger = logging.getLogger(__name__)

internal_bp = Blueprint("cas_internal_auth", __name__)


@internal_bp.after_request
def _disable_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response

HEADER_TIMESTAMP = "X-CAS-Timestamp"
HEADER_SIGNATURE = "X-CAS-Signature"


def _verify_internal_request():
    secret = str(current_app.config.get("CAS_INTERNAL_AUTH_SECRET") or "").strip()
    if len(secret.encode("utf-8")) < 16:
        return jsonify({"code": -1, "message": "未启用 CAS 内部认证源接口"}), 404

    ts = request.headers.get(HEADER_TIMESTAMP, "")
    sig = request.headers.get(HEADER_SIGNATURE, "")
    raw_body = request.get_data(cache=True) or b""
    if not verify_internal_signature(secret, ts, request.method, request.path, raw_body, sig):
        logger.warning("拒绝未通过签名校验的 CAS 内部认证请求: path=%s remote=%s", request.path, request.remote_addr)
        return jsonify({"code": -1, "message": "签名校验失败或请求已过期"}), 401
    return None


@internal_bp.route("/verify", methods=["POST"])
def internal_verify():
    denied = _verify_internal_request()
    if denied is not None:
        return denied

    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    client_ip = str(payload.get("client_ip") or "").strip()
    if not username or not password:
        return jsonify({"code": -1, "authenticated": False, "reason": "invalid_credentials", "message": "请输入用户名和密码"}), 400

    hook: CasPluginHooks = get_hook()
    result = hook.verify_credentials(username, password, client_ip=client_ip)
    if result.get("authenticated"):
        return jsonify({"code": 0, "authenticated": True, "user": result.get("user")}), 200
    status = int(result.get("http_status") or 401)
    return (
        jsonify(
            {
                "code": -1,
                "authenticated": False,
                "reason": result.get("reason") or "invalid_credentials",
                "message": result.get("message") or "用户名或密码不正确",
            }
        ),
        status,
    )


@internal_bp.route("/user-state", methods=["POST"])
def internal_user_state():
    denied = _verify_internal_request()
    if denied is not None:
        return denied

    payload = request.get_json(silent=True) or {}
    user_id = str(payload.get("user_id") or "").strip()
    username = str(payload.get("username") or "").strip()
    try:
        cred_ver = int(payload.get("credential_version") or 0)
    except (TypeError, ValueError):
        return jsonify({"code": 0, "valid": False, "reason": "invalid_version"}), 200

    hook: CasPluginHooks = get_hook()
    result = hook.validate_user_state(user_id, username, cred_ver)
    if result.get("valid"):
        body = {"code": 0, "valid": True}
        if result.get("user") is not None:
            body["user"] = result["user"]
        return jsonify(body), 200
    return jsonify({"code": 0, "valid": False, "reason": result.get("reason") or "credential_revoked"}), 200


@internal_bp.route("/change-password", methods=["POST"])
def internal_change_password():
    denied = _verify_internal_request()
    if denied is not None:
        return denied

    payload = request.get_json(silent=True) or {}
    user_id = str(payload.get("user_id") or "").strip()
    username = str(payload.get("username") or "").strip()
    old_password = str(payload.get("old_password") or "")
    new_password = str(payload.get("new_password") or "")
    try:
        cred_ver = int(payload.get("credential_version") or 0)
    except (TypeError, ValueError):
        cred_ver = 0

    if not old_password or not new_password:
        return jsonify({"code": -1, "changed": False, "message": "原密码与新密码不能为空"}), 400

    hook: CasPluginHooks = get_hook()
    result = hook.change_password(user_id, username, old_password, new_password, cred_ver)
    if result.get("changed"):
        body = {
            "code": 0,
            "changed": True,
            "credential_version": int(result.get("credential_version") or 0),
        }
        if result.get("user") is not None:
            body["user"] = result["user"]
        return jsonify(body), 200
    return jsonify({"code": -1, "changed": False, "message": result.get("message") or "修改密码失败"}), 400
