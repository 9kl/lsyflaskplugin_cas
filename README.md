# lsyflaskplugin-cas

适用于 Python 3.10+、Flask 2.3+ 和 lnwork_cas 1.4.1。插件负责 CAS 3.0 验票、目录查询、单点退出和单次跨系统委托。业务应用负责人员状态、角色、数据范围与业务会话。配套文档位于 CAS **开放平台 → Flask 插件接入**（`/ui/#/admin/open-platform?topic=flask`）。

```sh
python -m pip install lsyflaskplugin-cas==3.1.0
```

**3.0 是破坏性升级。** 先把本地人员唯一绑定到 CAS `userId`，再改造钩子和会话刷新，切换时撤销旧业务会话并重新登录。普通登录和委托统一按 ID 识别人员。移除 2.x 的用户名钩子与 CAS 2.0 验票。请勿通过同名账号自动绑定或授予管理员权限。

## 登录与会话

在 CAS 登记 Web 回调 `https://app.example.com/api/sso/cas/web/callback` 和 SLO 地址 `https://app.example.com/api/sso/cas/slo`。代理应传递正确的外部 Host 和协议。只允许来自受信任代理的转发头。业务登录页保留「统一身份认证登录」按钮，链接到 `/api/sso/cas/login?sys=web`，也支持从 CAS 门户进入。

下例中的 `people`、`sessions` 及 `redis_factory` 由宿主应用实现。若使用跨系统委托，须在创建插件前完成下文配置。

```python
import os
from flask import Flask
from lsyflaskplugin_cas import CasIdentity, CasPlugin, CasPluginHooks

app = Flask(__name__)
app.config.update(
    CAS_SERVER_URL="https://sso.example.com",
    CAS_AFTER_LOGIN_WEB_URL="https://app.example.com/#/Cas",
    CAS_AFTER_LOGIN_APP_URL="https://app.example.com/app/#/Cas",
    CAS_APP_KEY="project-web",
    CAS_APP_SECRET=os.environ["CAS_APP_SECRET"],
    CAS_VALIDATE_TIMEOUT=10,
)

class Hooks(CasPluginHooks):
    def get_access_token_from_identity(self, identity: CasIdentity):
        person = people.find_active_by_cas_id(identity.user_id)
        if person is None:
            return None
        return sessions.issue_one_time(person, ttl=120)

cas = CasPlugin(app, Hooks(), internal_url_prefix=None,
                redis_connection=redis_factory)
```

- `CAS_SERVER_URL` 为 CAS 根地址。可另设后端专用 `CAS_SERVER_INTERNAL_URL`。携带密钥的请求使用 HTTPS，本机调试可用回环 HTTP。Web 与 App 登录落点都需配置，额外入口通过 `CAS_LOGIN_DESTINATIONS` 按大写入口名指定。
- 验票结果中 `attributes.userId` 必须是唯一非空值，插件将它传给 `identity.user_id`。显示可用 `username` 与 `display_name`。`attributes` 可能含委托凭证，禁止下发或写入日志。
- 票据无效或缺少身份返回 401。人员未绑定、停用或钩子拒绝时返回 403。上游连接失败或会话关联失败时返回 503。
- 前端回调立即清除 URL 中的 `token`，向业务后端一次性兑换正式会话。临时令牌不可用于普通业务接口。业务会话过期时访问 `/api/sso/cas/login?sys=web&renew=true`，主动退出时先撤销本地令牌，再访问 `/api/sso/cas/logout`，省略回跳参数即可停留在 CAS 登录页。
- `internal_url_prefix=None` 关闭外部认证源接口。单纯接入 CAS 的业务应用无需提供密码校验。

### Redis 与单点退出

`redis_factory()` 返回支持 Lua 脚本的 Redis 连接。签发时先以令牌原文为键写入带有效期的业务会话。默认 `on_ticket_validated(ticket, identity, access_token)` 关联 ST、用户 ID 和令牌。`POST /api/sso/cas/slo` 通过 `on_cas_logout(ticket)` 撤销关联令牌。限制通知来源并检查通知送达情况。

### 3.1 新增的 JSON 会话接口

以下接口在 Flask 应用上下文中使用同一个 `redis_connection`。宿主生成不可预测的令牌，决定有效期、人员状态和业务权限。会话是包含 `cas_user_id` 字符串的字典。这个值来自已验票的 `identity.user_id`。只把需要的业务字段写入会话，委托凭证由插件单独维护。

```python
from secrets import token_urlsafe
from lsyflaskplugin_cas import create_session, load_session, rotate_session, revoke_session

# 在 get_access_token_from_identity 钩子内调用，返回后插件自动关联票据。
def issue(person, identity):
    token = token_urlsafe(32)
    profile = dict(id=person.id, cas_user_id=identity.user_id,
                   session_version=person.session_version, temporary=True)
    return token if create_session(token, profile, ttl=120) else None

# 只在换票接口接受临时令牌。由宿主查询当前有效人员并构造最新业务资料。
def exchange(old_token, profile):
    new_token = token_urlsafe(32)
    if rotate_session(old_token, new_token, profile, ttl=86400,
                      match_fields=("id", "session_version")):
        return new_token
    return None
```

- `create_session` 只写入不存在的键。未完成票据关联前，`load_session(token)` 返回 `None`。认证加载器应拒绝普通业务请求中的临时令牌，再复核人员状态和权限版本。
- `rotate_session` 同时校验新旧会话与 CAS 关联中的 `cas_user_id`。可用 `match_fields` 增加必须一致的顶层字段（字符串或绝对值小于 2⁵³ 的整数）。原令牌已使用、关联失效、字段不一致或新令牌已存在时返回 `False`。成功时原子替换令牌，同步更新委托关联和单点退出索引。有效期单位为秒。
- `revoke_session(token)` 注销当前业务会话，重复注销返回 `False`。应用可另行发起 CAS 门户退出。Redis 服务异常由调用方处理。
- 使用自定义索引的现有应用仍可使用 `lsyflaskplugin_cas.bindings.ROTATE_LINK` 在自己的 Lua 脚本中调用 `rotate_link(old, new, ttl)`。自定义存储应同时实现验票关联和退出钩子。

## 用户目录

在 CAS「接入子系统」中为应用授权，默认关闭。`CAS_APP_KEY` 对应 `app_code`。插件在服务端通过 `POST /cas/directory/users/search` 查询，应用应先校验操作者的人员管理权限。禁止将应用密钥交给浏览器。

```python
from lsyflaskplugin_cas import get_directory

directory = get_directory()  # Flask 应用上下文中，也可使用 cas.directory
page = directory.search_users(keyword="张三", page=1, page_size=20)
choices = [(u.user_id, u.username, u.display_name, u.phone_masked)
           for u in page.items]
has_more = page.has_more

def confirm_binding(selected_id):
    user = directory.get_by_user_id(selected_id)
    if user is None or user.status != "active":
        raise ValueError("账号不存在或已停用")
    return user.user_id

candidate = directory.get_by_username("zhangsan")
```

- `search_users` 接受 `keyword`、`username`、`user_id` 三选一。关键词长 2–128 个字符，只列启用账号，页码 1–100，每页 1–50 条。返回 `CasDirectoryPage`，含 `items`、`page`、`page_size`、`has_more`。
- 精确查找返回 `CasDirectoryUser` 或 `None`，可能查到已停用人员。部署命令可按完整账号查找首位管理员，复核状态和 ID 后由业务端写入唯一绑定。仅在获手机号权限、按 ID 复核启用人员时可读取 `phone`。
- 参数错误抛出 `ValueError`。请求失败抛出 `CasDirectoryError`，查看 `status` 区分拒绝、限流与上游异常。429 可读取 `retry_after` 秒数。服务故障时暂停绑定，保留已有人员数据。
- 无 Flask 上下文时可实例化 `CasDirectoryClient(server_url, app_code, app_secret, timeout=10)`。应用密钥应来自受保护的后端配置。

## 跨系统委托

在 CAS 中授权来源应用、目标应用及精确路径。例如允许 `project-web` 访问 `dispatch-ops` 的 `/api/qweather/now`。双方配置各自的密钥。来源端插件使用扩展验票端点取得委托凭证，同一张票据只能验证一次。更改配置后重新登录来源系统。

```python
# 来源应用，创建 CasPlugin 之前
app.config["CAS_DELEGATION"] = {
    "clients": {"project-web": app.config["CAS_APP_SECRET"]},
    "callbacks": {"web": "project-web"},
    "targets": {"dispatch-ops": "https://dispatch.example.com"},
}

class SourceHooks(Hooks):
    def can_delegate(self, user):
        return user.is_active and people.can_delegate(user)
```

来源端以 `SourceHooks()` 初始化插件并配置 Redis 关联。Flask-Login 用户对象实现 `get_cas_user_id()`，加载业务会话时设置 `g.access_token`。向来源端 `POST /api/delegate/dispatch-ops/api/qweather/now`，请求体为不超过 1 MiB 的 JSON 对象，不带查询串和 `access_token`。插件核对来源会话绑定后申请票据，再转发原始请求体。

```python
# 目标应用，创建 CasPlugin 之前
app.config["CAS_DELEGATION"] = {
    "clients": {"dispatch-ops": app.config["CAS_APP_SECRET"]},
    "audience": "dispatch-ops",
}

class TargetHooks(Hooks):
    def get_delegated_user_from_identity(self, identity):
        return people.find_active_by_cas_id(identity.user_id)
```

目标端以 `TargetHooks()` 初始化插件，在 Flask-Login 的 `request_loader` 中优先返回 `g.cas_user`。插件通过 `/cas/delegation/redeem` 兑换一次性身份，并核对启用状态和用户对象的 `get_cas_user_id()`。身份仅在本次请求生效，不建立持久会话或二次委托。

目标视图的权限装饰器必须实际执行操作与数据范围校验，并在包装函数上声明如 `__auth_policy__ = {"mode": "permission", "module": "qweather", "actions": ("view",)}`。只要求登录、仅管理员可用、缺少权限声明的接口以及保留的系统路径均不接受委托。
