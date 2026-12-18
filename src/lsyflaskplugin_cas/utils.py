# -*- coding: utf-8 -*-

import hashlib
import hmac
import re
import time
import xml.etree.ElementTree as ET
from typing import Dict, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_DOCTYPE_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


def credential_base_url(value: str) -> str:
    """Allow application secrets over HTTPS, or HTTP on the loopback interface."""
    if not isinstance(value, str) or not value.isprintable() or "\\" in value:
        raise ValueError("Invalid CAS service address")
    url = urlsplit(value)
    loopback = url.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or url.port == 0
            or not (url.scheme == "https" or (loopback and url.scheme == "http"))):
        raise ValueError("Invalid CAS service address")
    return value.rstrip("/")


def build_url(base_url: str, params: Dict[str, str]) -> str:
    """构建带有查询参数的 URL，保留原有查询参数并覆盖同名参数。"""
    parts = urlsplit(base_url)
    existing = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    for key, value in params.items():
        if value is not None:
            existing.append((key, value))
    query = urlencode(existing)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def strip_query_param(url: str, param_name: str = "ticket") -> str:
    """移除 URL 中指定查询参数（默认 ticket），保留其余参数顺序与路径。"""
    parts = urlsplit(url)
    filtered = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param_name]
    query = urlencode(filtered)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def add_url_params(url: str, params: Dict[str, str]) -> str:
    """添加 URL 参数（兼容前端 hash 路由，如 `/#/Cas`）。"""
    if not params:
        return url
    encoded = urlencode(params, doseq=True)
    if "?" in url:
        return f"{url}&{encoded}"
    return f"{url}?{encoded}"


def extract_slo_ticket(logout_request_xml: str) -> Optional[str]:
    """从 CAS 3.0 单点登出（SLO）SAML LogoutRequest XML 中安全提取 SessionIndex（ST 票据）。"""
    raw = (logout_request_xml or "").strip()
    if not raw or _DOCTYPE_RE.search(raw):
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1] if "}" in elem.tag else elem.tag
        if tag == "SessionIndex" and elem.text and elem.text.strip():
            return elem.text.strip()
    return None


def compute_internal_signature(
    shared_secret: str,
    timestamp: str,
    method: str,
    path: str,
    raw_body: bytes,
) -> str:
    """计算与 CAS 外部认证源一致的 HMAC-SHA256 请求签名。"""
    body_sha256 = hashlib.sha256(raw_body or b"").hexdigest()
    signing_str = f"{timestamp}.{method.upper()}.{path}.{body_sha256}".encode("utf-8")
    return hmac.new(shared_secret.encode("utf-8"), signing_str, hashlib.sha256).hexdigest()


def verify_internal_signature(
    shared_secret: str,
    timestamp: str,
    method: str,
    path: str,
    raw_body: bytes,
    signature: str,
    *,
    max_skew_seconds: int = 60,
    now_ts: Optional[float] = None,
) -> bool:
    """校验来自 CAS 外部认证源的 HMAC-SHA256 签名与时间戳新鲜度。"""
    if not shared_secret or not timestamp or not signature:
        return False
    try:
        ts_val = int(str(timestamp).strip())
    except (TypeError, ValueError):
        return False
    current = time.time() if now_ts is None else now_ts
    if abs(current - ts_val) > max_skew_seconds:
        return False
    expected = compute_internal_signature(shared_secret, str(ts_val), method, path, raw_body)
    return hmac.compare_digest(expected, str(signature).strip().lower())
