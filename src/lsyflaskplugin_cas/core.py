# -*- coding: utf-8 -*-

from lsyflaskplugin_cas.directory import CasDirectoryClient
from lsyflaskplugin_cas.hooks import CasPluginHooks
from lsyflaskplugin_cas.views import cas, internal_auth


class Interface(object):
    """CAS 插件接口类"""

    # 定义配置键为常量
    CAS_SERVER_URL_KEY = "CAS_SERVER_URL"
    CAS_SERVER_INTERNAL_URL_KEY = "CAS_SERVER_INTERNAL_URL"
    CAS_INTERNAL_AUTH_SECRET_KEY = "CAS_INTERNAL_AUTH_SECRET"
    CAS_AFTER_LOGIN_WEB_URL_KEY = "CAS_AFTER_LOGIN_WEB_URL"
    CAS_AFTER_LOGIN_APP_URL_KEY = "CAS_AFTER_LOGIN_APP_URL"
    CAS_VALIDATE_TIMEOUT_KEY = "CAS_VALIDATE_TIMEOUT"

    def __init__(
        self,
        app,
        hook: CasPluginHooks,
        root_url_prefix="/api/sso",
        internal_url_prefix="/api/internal",
        *, redis_connection=None,
    ):
        self._app = app
        self._root_url_prefix = root_url_prefix.rstrip("/")
        self.redis_connection = redis_connection
        self.hook = hook
        self._validate_config(app.config)
        if not callable(getattr(hook, "get_access_token_from_identity", None)):
            raise TypeError("CAS 3.0 requires get_access_token_from_identity(identity)")
        app.extensions["cas_manager"] = self
        app.register_blueprint(cas.bp, url_prefix=f"{self._root_url_prefix}/cas")
        if internal_url_prefix is not None:
            app.register_blueprint(internal_auth.internal_bp,
                                   url_prefix=internal_url_prefix.rstrip("/") + "/cas")
        from .delegation import register_delegation
        register_delegation(app, hook)

    @property
    def directory(self) -> CasDirectoryClient:
        """Read credentials on use so SSO-only apps work without directory access."""
        config = self._app.config
        internal = (config.get(self.CAS_SERVER_INTERNAL_URL_KEY) or "").strip()
        return CasDirectoryClient(
            internal or config[self.CAS_SERVER_URL_KEY],
            config.get("CAS_APP_KEY"), config.get("CAS_APP_SECRET"),
            timeout=config.get(self.CAS_VALIDATE_TIMEOUT_KEY, 10),
        )

    def _validate_config(self, config):
        if config.get("CAS_PROTOCOL_VERSION", "p3") not in ("p3", "3", "3.0"):
            raise ValueError("CAS 3.0 service validation with userId is required")
        for key in (self.CAS_SERVER_URL_KEY, self.CAS_AFTER_LOGIN_WEB_URL_KEY,
                    self.CAS_AFTER_LOGIN_APP_URL_KEY):
            if not config.get(key):
                raise ValueError(f"{key} is required")
