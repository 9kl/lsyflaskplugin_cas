# -*- coding: utf-8 -*-

"""
CAS 3.0 单点登录、授权查询与单点登出（SLO）视图
"""

import logging
import xml.etree.ElementTree as ET
from typing import Any, Dict, Optional
from urllib.parse import unquote

import requests
from flask import current_app, redirect, request, url_for
from werkzeug.exceptions import InternalServerError

from lsyflaskplugin_cas.hooks import CasPluginHooks, get_hook
from lsyflaskplugin_cas.utils import add_url_params, build_url, extract_slo_ticket, strip_query_param
from flask import Blueprint, jsonify

logger = logging.getLogger(__name__)

bp = Blueprint("cas", __name__)

CAS_LOGIN_ROUTE = "/cas/login"
CAS_LOGOUT_ROUTE = "/cas/logout"
CAS_VALIDATE_P3_ROUTE = "/cas/p3/serviceValidate"
CAS_VALIDATE_V2_ROUTE = "/cas/serviceValidate"
CAS_AUTHORIZED_ROUTE = "/cas/authorized"
DEFAULT_VALIDATE_TIMEOUT = 10.0


def _get_cas_public_base() -> str:
    return str(current_app.config["CAS_SERVER_URL"]).strip().rstrip("/")


def _get_cas_internal_base() -> str:
    internal = str(current_app.config.get("CAS_SERVER_INTERNAL_URL") or "").strip().rstrip("/")
    return internal or _get_cas_public_base()


def _get_validate_route() -> str:
    protocol = str(current_app.config.get("CAS_PROTOCOL_VERSION") or "p3").strip().lower()
    if protocol in {"v2", "2", "2.0"}:
        return CAS_VALIDATE_V2_ROUTE
    return CAS_VALIDATE_P3_ROUTE


def _external_callback_base(sys_name: str) -> str:
    callback_url = url_for("cas.cas_callback", sys=sys_name, _external=True)
    forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
    if forwarded_proto in {"http", "https"} and "://" in callback_url:
        _, rest = callback_url.split("://", 1)
        callback_url = f"{forwarded_proto}://{rest}"
    return callback_url


def _handle_slo_post():
    logout_xml = request.form.get("logoutRequest") or ""
    ticket = extract_slo_ticket(logout_xml)
    if not ticket:
        logger.warning("CAS SLO 回调未包含有效 SessionIndex")
        return "invalid logoutRequest", 400
    try:
        hook: CasPluginHooks = get_hook()
        hook.on_cas_logout(ticket)
        logger.info("CAS SLO 注销处理完成")
    except Exception:
        logger.exception("CAS SLO 钩子处理异常")
    return "ok", 200


@bp.route("/login", methods=["GET"])
def cas_login():
    sys_name = request.args.get("sys", "web")
    redirect_url = request.args.get("redirect_url")

    cas_callback_url = _external_callback_base(sys_name)
    if redirect_url:
        cas_callback_url = build_url(cas_callback_url, {"redirect_url": redirect_url})

    params: Dict[str, str] = {"service": cas_callback_url}
    if request.args.get("renew"):
        params["renew"] = request.args.get("renew")
    if request.args.get("gateway"):
        params["gateway"] = request.args.get("gateway")

    login_url = build_url(f"{_get_cas_public_base()}{CAS_LOGIN_ROUTE}", params)
    return redirect(login_url)


@bp.route("/logout", methods=["GET"])
def cas_logout():
    service = (request.args.get("service") or request.args.get("redirect_url") or "").strip()
    logout_base = f"{_get_cas_public_base()}{CAS_LOGOUT_ROUTE}"
    logout_url = build_url(logout_base, {"service": service}) if service else logout_base
    return redirect(logout_url)


@bp.route("/slo", methods=["POST"])
def cas_slo():
    return _handle_slo_post()


@bp.route("/<sys>/callback", methods=["GET", "POST"])
def cas_callback(sys):
    if request.method == "POST" and "logoutRequest" in request.form:
        return _handle_slo_post()

    ticket = (request.args.get("ticket") or "").strip()
    if not ticket:
        return "ticket为空", 401

    callback_base = _external_callback_base(sys)
    raw_qs = request.query_string.decode("utf-8", errors="replace")
    full_callback_url = f"{callback_base}?{raw_qs}" if raw_qs else callback_base
    service_url = strip_query_param(full_callback_url, "ticket")

    from lsyflaskplugin_cas.delegation import validate_login, DelegationError
    try:
        cas_user = validate_login(sys, ticket, service_url)
    except DelegationError as exc:
        return str(exc), exc.status
    if not cas_user or not cas_user.get("username"):
        return "ticket无效，无权限访问", 401

    sys_upper = (sys or "").strip().upper()
    user_name = cas_user["username"]
    destinations = current_app.config.get("CAS_LOGIN_DESTINATIONS", {})
    after_login_url = destinations.get(sys_upper) or current_app.config[
        "CAS_AFTER_LOGIN_WEB_URL" if sys_upper == "WEB" else "CAS_AFTER_LOGIN_APP_URL"
    ]

    hook: CasPluginHooks = get_hook()
    access_token = hook.get_access_token(user_name)
    if not access_token:
        return "无权访问目标系统", 401

    try:
        hook.on_ticket_validated(ticket, user_name, access_token, cas_user.get("attributes"))
    except Exception:
        logger.exception("CAS on_ticket_validated 钩子执行失败: user=%s", user_name)
        return "登录会话关联失败", 503

    params = {"token": access_token}
    redirect_url = request.args.get("redirect_url")
    if redirect_url:
        params["redirect_url"] = unquote(redirect_url)
    url = add_url_params(after_login_url, params)
    return redirect(url)


def _flatten_cas_attributes(raw_attrs: Any) -> Dict[str, Any]:
    if not isinstance(raw_attrs, dict):
        return {}
    result: Dict[str, Any] = {}
    for key, val in raw_attrs.items():
        if isinstance(val, list):
            result[key] = val[0] if len(val) == 1 else val
        else:
            result[key] = val
    return result


def _parse_cas_json_response(payload: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(payload, dict):
        return None
    svc_resp = payload.get("serviceResponse")
    if not isinstance(svc_resp, dict):
        return None
    failure = svc_resp.get("authenticationFailure")
    if failure is not None:
        if isinstance(failure, dict):
            logger.warning(
                "CAS 票据校验失败: code=%s, description=%s",
                failure.get("code"),
                failure.get("description"),
            )
        else:
            logger.warning("CAS 票据校验失败: %s", failure)
        return None
    success = svc_resp.get("authenticationSuccess")
    if not isinstance(success, dict):
        return None
    username = str(success.get("user") or "").strip()
    if not username:
        return None
    return {
        "username": username,
        "attributes": _flatten_cas_attributes(success.get("attributes")),
    }


def _parse_cas_xml_response(xml_text: str) -> Optional[Dict[str, Any]]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        logger.warning("CAS 票据校验返回非法的 XML 内容")
        return None

    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    for child in root:
        local = _local(child.tag)
        if local == "authenticationFailure":
            logger.warning(
                "CAS 票据校验失败: code=%s, description=%s",
                child.attrib.get("code"),
                (child.text or "").strip(),
            )
            return None
        if local == "authenticationSuccess":
            username = ""
            attributes: Dict[str, Any] = {}
            for node in child:
                node_name = _local(node.tag)
                if node_name == "user" and node.text:
                    username = node.text.strip()
                elif node_name == "attributes":
                    for attr in node:
                        attr_name = _local(attr.tag)
                        attr_val = (attr.text or "").strip()
                        if attr_name in attributes:
                            prev = attributes[attr_name]
                            attributes[attr_name] = prev + [attr_val] if isinstance(prev, list) else [prev, attr_val]
                        else:
                            attributes[attr_name] = attr_val
            if username:
                return {"username": username, "attributes": attributes}
    return None


def validate_ticket(ticket: str, cas_callback_url: str) -> Optional[Dict[str, Any]]:
    """按标准 CAS 3.0 协议调用 `/cas/p3/serviceValidate` 校验一次性服务票据（ST）。"""
    params = {
        "ticket": ticket,
        "service": cas_callback_url,
        "format": "JSON",
    }
    validate_url = build_url(f"{_get_cas_internal_base()}{_get_validate_route()}", params)
    timeout = float(current_app.config.get("CAS_VALIDATE_TIMEOUT") or DEFAULT_VALIDATE_TIMEOUT)

    try:
        response = requests.get(validate_url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        logger.error("CAS validation failed (%s)", type(exc).__name__)
        return None

    if response.status_code != 200:
        logger.warning("CAS validation HTTP %s", response.status_code)
        return None

    content_type = (response.headers.get("Content-Type") or "").lower()
    body_text = (response.text or "").strip()
    if "json" in content_type or body_text.startswith("{"):
        try:
            return _parse_cas_json_response(response.json())
        except ValueError:
            logger.warning("CAS 校验接口返回非法的 JSON 内容")
            return None

    if "xml" in content_type or body_text.startswith("<"):
        return _parse_cas_xml_response(body_text)

    logger.warning("CAS 校验接口返回未识别的响应格式: content_type=%s", content_type)
    return None


@bp.route("/authorized", methods=["POST", "GET"])
def validate_authorized():
    if not current_app.config.get("CAS_APP_KEY") or not current_app.config.get("CAS_APP_SECRET"):
        return {"code": -1, "message": "CAS authorization is disabled"}, 404
    params = {
        "app_id": current_app.config.get("CAS_APP_KEY", ""),
        "app_secret": current_app.config.get("CAS_APP_SECRET", ""),
    }
    validate_url = f"{_get_cas_internal_base()}{CAS_AUTHORIZED_ROUTE}"
    timeout = float(current_app.config.get("CAS_VALIDATE_TIMEOUT") or DEFAULT_VALIDATE_TIMEOUT)
    try:
        response = requests.post(validate_url, json=params, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        logger.error("请求 CAS 授权校验接口失败: url=%s, error=%s", validate_url, exc)
        raise InternalServerError()
    if response.status_code in {200, 403}:
        return jsonify(code=200, data=response.json(), message="success", error=False)
    raise InternalServerError()
