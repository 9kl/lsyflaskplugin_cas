# -*- coding: utf-8 -*-

from abc import ABCMeta, abstractmethod
from typing import Any, Dict, Optional

from flask import current_app


class CasPluginHooks(metaclass=ABCMeta):
    """CAS 客户端及外部认证源钩子基类"""

    @abstractmethod
    def get_access_token(self, login_name: str) -> Optional[str]:
        """
        获取访问令牌

        :param login_name: 用户登录名
        :return: 访问令牌
        """
        pass

    def can_delegate(self, user) -> bool:
        """The source application must explicitly permit this local session."""
        return False

    def get_delegated_user(self, login_name: str):
        """Build a request-only identity with the destination's own permissions."""
        return None

    def on_ticket_validated(
        self,
        ticket: str,
        login_name: str,
        access_token: str,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> None:
        """CAS 3.0 票据校验并签发业务令牌后的可选回调（用于记录 ST 映射以支持 SLO）。"""
        return None

    def on_cas_logout(self, ticket: str) -> None:
        """CAS 3.0 单点登出（SLO）反向通道通知回调。"""
        return None

    # ---- 可选：供 CAS external_http 外部认证源调用的 3 个钩子 ----
    def verify_credentials(self, username: str, password: str, client_ip: str = "") -> Dict[str, Any]:
        """校验业务账号与密码，返回 {authenticated, user/reason/message}。"""
        raise NotImplementedError("verify_credentials is not implemented")

    def validate_user_state(self, user_id: str, username: str, credential_version: int) -> Dict[str, Any]:
        """校验外部账号状态与凭证版本，返回 {valid, user/reason}。"""
        raise NotImplementedError("validate_user_state is not implemented")

    def change_password(
        self,
        user_id: str,
        username: str,
        old_password: str,
        new_password: str,
        credential_version: int,
    ) -> Dict[str, Any]:
        """代理执行外部账号修改密码，返回 {changed, credential_version, user/message}。"""
        raise NotImplementedError("change_password is not implemented")


def get_hook() -> CasPluginHooks:
    """获取 CAS 钩子实例"""
    cas_manager = current_app.extensions.get("cas_manager")
    if not cas_manager:
        raise RuntimeError("CAS manager not found in app.extensions")
    return cas_manager.hook
