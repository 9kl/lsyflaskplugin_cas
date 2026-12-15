# lsyflaskplugin-cas

适用于 Python 3.10+ 的 Flask CAS 客户端，支持 CAS 3.0 登录、单点退出及可选的单次跨系统委托。

## 安装

```sh
python -m pip install lsyflaskplugin-cas
```

## 接入登录

```python
from flask import Flask
from lsyflaskplugin_cas import CasPlugin, CasPluginHooks

class Hooks(CasPluginHooks):
    def get_access_token(self, login_name):
        # 由业务系统检查本地用户状态并签发短期登录凭证
        return issue_local_session(login_name)

app = Flask(__name__)
app.config.update(
    CAS_SERVER_URL="https://sso.example.org",
    CAS_AFTER_LOGIN_WEB_URL="/#/Cas",
    CAS_AFTER_LOGIN_APP_URL="/app/#/Cas",
)
CasPlugin(app, Hooks(), internal_url_prefix=None)
```

应用自行实现 `issue_local_session`。登录入口为 `/api/sso/cas/login?sys=web`，
回调为 `/api/sso/cas/web/callback`。登录目标由服务端配置指定，
其他入口可通过 `CAS_LOGIN_DESTINATIONS` 按大写入口名映射。
如需单点退出，实现 `on_ticket_validated` 和 `on_cas_logout`，
在应用会话过期或刷新时同步清理或迁移关联。只在受信的 HTTPS 网络使用。
外部身份源签名接口按需启用，未配置签名密钥时不可用。

## 可选委托

委托依赖认证中心的扩展协议。普通 CAS 服务票据仅用于登录。
接入方须安装 Flask-Login 的用户加载器，配置 `CAS_DELEGATION`，
将应用密钥存放在受保护的外部配置中。

- `clients` 保存本服务持有的应用标识和密钥。
- `callbacks` 将本地登录入口映射到发起方应用标识。
- `targets` 指定出站请求允许访问的目标标识及 HTTPS 服务地址。
- `audience` 指定本服务接收委托时的目标应用标识。

发起方在 Flask 的 `g.access_token` 提供当前业务会话标识，实现
`can_delegate` 并在登录成功时调用 `bindings.bind_session`。
使用内置 Redis 绑定时，向 CasPlugin 传入 `redis_connection` 连接工厂。
Redis 会话键应有过期时间。令牌轮换时在同一事务内调用
`ROTATE_LINK` 提供的 Lua 函数，退出时调用 `logout_ticket`。

目标服务在 `get_delegated_user` 中返回已检查状态的本地用户。
用户加载器应优先读取当前请求的 `g.cas_user`，不可为此用户新建持久登录会话。
从 2.0 起只需保留业务系统原有的模块和操作权限装饰器。升级时删除旧版的委托装饰器及其导入，并复核 CAS 中已有的授权路径。

```python
@app.post("/api/items/update")
@require_permission("items", "edit")
def update():
    return update_authorized_item()
```

业务方实现的 `require_permission` 必须执行用户和数据范围校验，且在包装函数上声明
`__auth_policy__ = {"mode": "permission", "module": "items", "actions": ("edit",)}`。
认证中心必须逐个授权来源应用、目标应用和精确路径。只要求登录、要求管理员身份、缺少权限信息的接口和保留的系统路径均不接受委托。
业务权限声明必须与实际执行的操作一致。授权新路径前请检查目标端的功能与数据权限。
发起方使用 `POST /api/delegate/<target>/api/items/update`，只支持无查询参数的 JSON。
接收方核销一次性票据后执行原有业务权限检查。禁止二次转委托。

委托扩展需要认证中心提供 `/cas/delegation/serviceValidate`、`issue`、`redeem`
三个操作，校验应用身份、登录会话、目标、接口路径和请求体摘要，核销时重新检查授权。
支持标准 CAS 的第三方应用仍需适配此扩展才能使用委托。
