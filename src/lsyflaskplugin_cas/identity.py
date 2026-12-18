"""Identity from a validated service or delegation ticket, never from request fields."""
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class CasIdentity:
    user_id: str
    username: str
    display_name: str
    attributes: Mapping[str, Any] = field(repr=False)

    @classmethod
    def from_cas(cls, username, attributes):
        """Require one stable ID. Login attributes have already been flattened."""
        if not isinstance(attributes, dict):
            raise ValueError("缺少 CAS 身份属性")
        uid = attributes.get("userId")
        if not all(isinstance(v, str) and v.strip() and v.isprintable() for v in (username, uid)):
            raise ValueError("CAS 身份缺少唯一有效的用户 ID 或账号")
        if attributes.get("username", username) != username:
            raise ValueError("CAS 账号与身份属性不一致")
        display = attributes.get("displayName")
        name = display.strip() if isinstance(display, str) else ""
        return cls(uid.strip(), username.strip(), name or username.strip(), MappingProxyType(dict(attributes)))
