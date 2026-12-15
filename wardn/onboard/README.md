# Wardn 应用注册与上线前检查

新增 Web 服务默认通过 Wardn 管理界面或管理 API 注册。自动化运维可选用 `wardn-onboard`；无需安装到业务服务。应用自身只需要 Wardn SDK 和专用客户端配置，不能携带 Wardn 管理员凭据。业务会话、项目数据和用户权限仍由应用负责。

## 两种回调地址

| 用途 | 地址 |
|---|---|
| GitHub、飞书等第三方身份提供方回到 Wardn | `https://wardn.bxf.me/identity/callback` |
| Wardn 完成统一登录后回到业务应用 | 该应用登记的精确 HTTPS 地址，如 `https://kao.bxf.me/auth/wardn/callback` |

各区域使用 `/cn/identity` 或 `/global/identity` 的 discovery、授权和换码接口，但 issuer 和第三方回调仍使用规范 `/identity`。不要把区域前缀拼到第三方回调。GitHub OAuth 应用的已有回调必须登记上述规范地址；本工具不管理 GitHub、飞书后台。

## 一次注册

在业务仓库保存公开的应用规格文件，参考 [application.example.json](application.example.json)。新客户端必须有独立名称、Client ID、密钥和精确的业务回调列表。服务端按组织策略选择登录 provider，不需要模板应用。旧规格中的 `template` 字段仍可读取，但不再使用。

使用已发布的 SDK 子 module：

```sh
go install github.com/saker-ai/saker-common/wardn/cmd/wardn-onboard@v0.5.0
mkdir -m 700 -p "$HOME/.config/example-app"
wardn-onboard --spec deploy/wardn-app.json \
  --admin-password-file "$HOME/.config/wardn/admin-password" \
  --apply --config-out "$HOME/.config/example-app/wardn.json"
```

密码文件必须是普通文件，权限 0600 或更严，不得使用命令行参数传密码。输出目录要求 0700，SDK 配置由工具以 0600 写入新文件，不覆盖已有配置。输出中的 ClientSecret 仅供服务端使用，不能提交到 Git。

默认只检查。使用 `--apply` 时，工具先检查匿名 discovery 是否声明 `wardn_managed_web_registration`，然后只提交公开应用字段和 `wardnManagedWeb: true`。Wardn 服务端生成随机密钥，设置 provider、签名证书、规范回调及登录策略。旧服务不会被写入。经管理员接口读回后检查身份、回调、grant、provider、签名证书和密钥，再匿名访问每个业务回调所对应的登录页面配置。网络错误或未知写入结果不自动重试，不自动删除可能已经创建的应用。

`required_providers` 是管理端需要启用的登录方法；`required_public_providers` 是匿名登录配置中必须公开启用的第三方登录方法。邮件等非公开 provider 会在匿名响应中被隐藏，所以应在管理端验证邮件，在匿名端验证 GitHub 等 OAuth provider。缺少任一要求项就返回非零状态。

## 已有应用检查与修复

原有运行配置无需迁移，可以在部署前无管理员身份执行：

```sh
wardn-onboard --spec deploy/wardn-app.json \
  --runtime-config "$HOME/.config/example-app/wardn.json"
```

此命令不登录管理员、不修改 Wardn，不发送 ClientSecret 给匿名端点。通过同一 SDK 验证 discovery、构造 S256 授权请求，检查 Wardn 的实际匿名登录配置中应用 ID、组织、规范第三方回调及公开 provider。每个业务回调都分别检查。管理端检查还核对实际客户端密钥、完整回调列表、grant 和已授权 provider；匿名预检无法证明现有密钥正确或用户同意成功。

如果旧应用像最初的 Kao 一样缺少规范第三方回调，仅使用明确修复选项：

```sh
wardn-onboard --spec deploy/wardn-app.json \
  --admin-password-file "$HOME/.config/wardn/admin-password" \
  --apply --repair-provider-origin
```

仅当原值为空或误用了同一 Wardn 域名的区域前缀，并且其他配置与规格匹配时，工具才通过指定列更新 `forcedRedirectOrigin`，然后比较读回的其他字段。不会改变客户端密钥、业务回调、组织和 provider，不修复不存在的应用、不自动覆盖未知来源地址。其他配置差异需要运营人员单独确认。修复后重复执行只读检查，无需重启下游服务。该修复仅用于旧应用；托管应用由服务端控制规范回调。

新应用的 homepage 与业务回调应同源；已有应用可登记现有 homepage，例如 Peek 仍使用 Wardn 首页，但全部业务回调必须同属一个应用域名。此工具仅支持 HTTPS 浏览器 OAuth 客户端（authorization_code，可选 refresh_token），桌面原生或移动端私有协议应单独注册。

## 上线验证范围

工具输出只包含公开的应用名、配置操作、规范回调及检查结果，不能输出管理员密码、ClientSecret、cookie、state 或令牌。返回成功表示注册配置和实际匿名授权入口验证成功。真实 GitHub/飞书登录、用户同意、业务回调换码和业务会话仍须用授权测试账号单独验证，不能用预检代替。

```sh
cd wardn
GOWORK=off go test -race ./...
GOWORK=off go vet ./...
GOWORK=off go build ./...
```

SDK API 内的 `onboard.Run` 适合受控的运维工具，`onboard.CheckRuntime` 可直接用于 Go 部署检查。业务 HTTP handler 不应调用管理端注册接口。
