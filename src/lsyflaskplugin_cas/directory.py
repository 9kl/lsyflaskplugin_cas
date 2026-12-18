"""Server-side client for the lnwork_cas 1.4 user directory."""
from dataclasses import dataclass, field
from math import isfinite

import requests
from flask import current_app

from .utils import credential_base_url


class CasDirectoryError(Exception):
    """Safe for application error handling. Never includes credentials or response bodies."""

    def __init__(self, status: int, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


@dataclass(frozen=True, slots=True)
class CasDirectoryUser:
    user_id: str
    username: str
    display_name: str
    status: str
    phone_masked: str = field(repr=False)
    phone: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class CasDirectoryPage:
    items: tuple[CasDirectoryUser, ...]
    page: int
    page_size: int
    has_more: bool


def _parse_user(row, mode, value):
    if not isinstance(row, dict) or row.get("status") not in ("active", "disabled"):
        raise ValueError
    uid, username = row.get("userId"), row.get("username")
    if not all(isinstance(v, str) and v.strip() == v and v and v.isprintable() for v in (uid, username)):
        raise ValueError
    if (mode == "username" and username.lower() != value.lower()
            or mode == "userId" and uid != value
            or mode == "keyword" and row["status"] != "active"):
        raise ValueError
    display = row.get("displayName", username)
    masked = row.get("phoneMasked", "")
    phone = row.get("phone") if mode == "userId" and row["status"] == "active" else None
    if not isinstance(display, str) or not isinstance(masked, str) or (phone is not None and not isinstance(phone, str)):
        raise ValueError
    return CasDirectoryUser(uid, username, display or username, row["status"], masked, phone)


class CasDirectoryClient:
    """Flask-independent client. Use CasPlugin.directory to load application configuration."""

    def __init__(self, server_url: str, app_code: str, app_secret: str, *, timeout: float = 10):
        self._url = credential_base_url(server_url) + "/cas/directory/users/search"
        if not all(isinstance(v, str) and v.strip() for v in (app_code, app_secret)):
            raise ValueError("用户目录需要 CAS_APP_KEY 和 CAS_APP_SECRET")
        self._code = app_code.strip()
        self._secret = app_secret
        self._timeout = float(timeout)
        if not isfinite(self._timeout) or self._timeout <= 0:
            raise ValueError("CAS_VALIDATE_TIMEOUT 必须为正数")

    def search_users(self, keyword: str | None = None, *, username: str | None = None,
                     user_id: str | None = None, page: int = 1, page_size: int = 20) -> CasDirectoryPage:
        """Pass exactly one of keyword, username or user_id. Disabled users can match exact lookups."""
        queries = [(k, v) for k, v in (("keyword", keyword), ("username", username), ("userId", user_id))
                   if v is not None]
        if len(queries) != 1:
            raise ValueError("请只提供 keyword、username 或 user_id 中的一项")
        mode, value = queries[0]
        if not isinstance(value, str) or not value.isprintable() or not value.strip():
            raise ValueError("查询条件必须是非空文本")
        value = value.strip()
        if len(value) > {"keyword": 128, "username": 64, "userId": 32}[mode] or (mode == "keyword" and len(value) < 2):
            raise ValueError("查询条件长度无效")
        if (type(page) is not int or not 1 <= page <= 100 or type(page_size) is not int
                or not 1 <= page_size <= 50 or mode != "keyword" and page != 1):
            raise ValueError("用户目录分页参数无效")
        payload = {"app_code": self._code, "app_secret": self._secret, mode: value,
                   "page": page, "page_size": page_size}
        try:
            response = requests.post(self._url, json=payload, timeout=(3, self._timeout), allow_redirects=False)
        except requests.RequestException:
            raise CasDirectoryError(503, "CAS 用户目录暂不可用") from None
        if response.status_code == 429:
            delay = response.headers.get("Retry-After", "")
            retry = int(delay) if delay.isdecimal() and len(delay) <= 9 else None
            raise CasDirectoryError(429, "CAS 用户目录查询过于频繁", retry_after=retry)
        if response.status_code in (400, 401, 403):
            raise CasDirectoryError(response.status_code, "CAS 拒绝查询，请检查参数、应用凭据和目录授权")
        if response.status_code != 200:
            raise CasDirectoryError(503 if response.status_code >= 500 else 502, "CAS 用户目录服务响应异常")
        try:
            result = response.json()
            if type(result["code"]) is not int or result["code"] != 0:
                raise ValueError
            data = result["data"]
            rows, more = data["items"], data["has_more"]
            if (not isinstance(rows, list) or len(rows) > page_size or type(more) is not bool
                    or type(data["page"]) is not int or data["page"] != page
                    or type(data["page_size"]) is not int or data["page_size"] != page_size
                    or mode != "keyword" and (len(rows) > 1 or more)):
                raise ValueError
            users = tuple(_parse_user(row, mode, value) for row in rows)
        except (KeyError, TypeError, ValueError):
            raise CasDirectoryError(502, "CAS 用户目录响应格式无效") from None
        return CasDirectoryPage(users, page, page_size, more)

    def get_by_username(self, username: str) -> CasDirectoryUser | None:
        result = self.search_users(username=username)
        return result.items[0] if result.items else None

    def get_by_user_id(self, user_id: str) -> CasDirectoryUser | None:
        result = self.search_users(user_id=user_id)
        return result.items[0] if result.items else None


def get_directory() -> CasDirectoryClient:
    """Get the directory client in a Flask application or Flask CLI context."""
    return current_app.extensions["cas_manager"].directory
