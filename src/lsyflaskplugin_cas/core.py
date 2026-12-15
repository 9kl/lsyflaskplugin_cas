# -*- coding: utf-8 -*-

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
    CAS_PROTOCOL_VERSION_KEY = "CAS_PROTOCOL_VERSION"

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
        app.extensions["cas_manager"] = self
        app.register_blueprint(cas.bp, url_prefix=f"{self._root_url_prefix}/cas")
        if internal_url_prefix is not None:
            app.register_blueprint(internal_auth.internal_bp,
                                   url_prefix=internal_url_prefix.rstrip("/") + "/cas")
        from .delegation import register_delegation
        register_delegation(app, hook)

    def _validate_config(self, config):
        for key in (self.CAS_SERVER_URL_KEY, self.CAS_AFTER_LOGIN_WEB_URL_KEY,
                    self.CAS_AFTER_LOGIN_APP_URL_KEY):
            if not config.get(key):
                raise ValueError(f"{key} is required")
