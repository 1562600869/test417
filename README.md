# OAuth2 授权服务器 (Authorization Code Flow)

一个使用 Go 标准库实现的完整 OAuth2 授权服务器，支持标准的授权码流程。

## 功能特性

- ✅ 客户端管理（注册 confidential/public 客户端）
- ✅ 授权端点 `/oauth/authorize`（带 Web 授权页面）
- ✅ 令牌端点 `/oauth/token`（支持授权码和刷新令牌）
- ✅ 令牌撤销端点 `/oauth/revoke`
- ✅ 令牌内省端点 `/oauth/introspect`（RFC 7662）
- ✅ PKCE 支持（Proof Key for Code Exchange, RFC 7636）
- ✅ 令牌过期自动清理
- ✅ 纯 Go 标准库实现，无外部依赖

## 快速开始

### 启动服务器

```bash
go run main.go
```

服务器将在 `http://localhost:8080` 启动。

访问首页 `http://localhost:8080/` 查看可用端点和示例。

---

## OAuth2 标准授权码流程

### 1. 注册客户端

首先需要注册一个 OAuth2 客户端。

**请求:**
```bash
curl -X POST http://localhost:8080/oauth/register \
  -H "Content-Type: application/json" \
  -d '{
    "redirect_uris": ["http://localhost:8080/callback"],
    "scopes": ["read", "write"],
    "client_type": "confidential"
  }'
```

**参数说明:**
- `redirect_uris`: 允许的重定向 URI 列表（必需）
- `scopes`: 允许的权限范围列表（可选）
- `client_type`: 客户端类型，`confidential`（需要密钥）或 `public`（不需要密钥）

**响应:**
```json
{
  "client_id": "xxx...",
  "client_secret": "yyy...",
  "client_type": "confidential",
  "redirect_uris": ["http://localhost:8080/callback"],
  "scopes": ["read", "write"],
  "client_id_issued_at": 1714567890,
  "client_secret_expires_at": 0
}
```

> **注意:** `public` 类型客户端不会返回 `client_secret`，且必须使用 PKCE。

---

### 2. 获取授权码 (Authorization Code)

在浏览器中访问授权端点，引导用户进行授权。

**授权 URL:**
```
http://localhost:8080/oauth/authorize?
  response_type=code&
  client_id=YOUR_CLIENT_ID&
  redirect_uri=http://localhost:8080/callback&
  scope=read%20write&
  state=random_state_value
```

**参数说明:**
- `response_type`: 必须为 `code`
- `client_id`: 客户端 ID（注册时获得）
- `redirect_uri`: 重定向 URI，必须与注册时一致
- `scope`: 请求的权限范围，空格分隔（可选）
- `state`: 用于防止 CSRF 攻击的随机值（推荐）

**PKCE 参数（public 客户端必需）:**
- `code_challenge`: 代码挑战值
- `code_challenge_method`: 挑战方法，`plain` 或 `S256`（默认 `plain`）

**流程:**
1. 用户在浏览器中打开授权 URL
2. 服务器显示授权页面，显示客户端信息和请求的权限
3. 用户点击"授权"或"拒绝"
4. 如果授权成功，浏览器重定向到 `redirect_uri`，附带 `code` 和 `state` 参数

**成功重定向示例:**
```
http://localhost:8080/callback?code=AUTHORIZATION_CODE&state=random_state_value
```

**错误重定向示例:**
```
http://localhost:8080/callback?error=access_denied&error_description=User+denied+the+request&state=random_state_value
```

---

### 3. 用授权码换取访问令牌

使用上一步获得的授权码，向令牌端点请求访问令牌。

**请求:**
```bash
curl -X POST http://localhost:8080/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "grant_type=authorization_code" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=http://localhost:8080/callback"
```

**PKCE 请求（public 客户端）:**
```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=authorization_code" \
  -d "client_id=PUBLIC_CLIENT_ID" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=http://localhost:8080/callback" \
  -d "code_verifier=YOUR_CODE_VERIFIER"
```

**参数说明:**
- `grant_type`: 必须为 `authorization_code`
- `code`: 上一步获得的授权码
- `redirect_uri`: 必须与授权请求时一致
- `code_verifier`: PKCE 代码验证器（如果使用了 PKCE）

**客户端认证方式:**
1. **Basic Auth:** `-u "CLIENT_ID:CLIENT_SECRET"`
2. **Form 参数:** `client_id=xxx&client_secret=yyy`

**响应:**
```json
{
  "access_token": "xxx...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "yyy...",
  "scope": "read write"
}
```

**令牌有效期:**
- Authorization Code: 10 分钟（一次性使用）
- Access Token: 1 小时
- Refresh Token: 30 天

---

### 4. 使用刷新令牌获取新的访问令牌

当访问令牌过期时，使用刷新令牌获取新的访问令牌。

**请求:**
```bash
curl -X POST http://localhost:8080/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=REFRESH_TOKEN"
```

**参数说明:**
- `grant_type`: 必须为 `refresh_token`
- `refresh_token`: 刷新令牌
- `scope`: 可选，请求的权限范围（不能超过原范围）

**响应:**
```json
{
  "access_token": "new_access_token...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "new_refresh_token...",
  "scope": "read write"
}
```

> **注意:** 使用刷新令牌后，原刷新令牌会失效，返回新的刷新令牌。

---

### 5. 验证令牌 (Introspection)

资源服务器可以使用内省端点验证令牌的有效性。

**请求:**
```bash
curl -X POST http://localhost:8080/oauth/introspect \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=ACCESS_TOKEN_OR_REFRESH_TOKEN"
```

**参数说明:**
- `token`: 要验证的令牌
- `token_type_hint`: 可选，`access_token` 或 `refresh_token`

**有效令牌响应:**
```json
{
  "active": true,
  "scope": "read write",
  "client_id": "your_client_id",
  "username": "test-user",
  "token_type": "Bearer",
  "exp": 1714571490,
  "iat": 1714567890,
  "user_id": "test-user"
}
```

**无效令牌响应:**
```json
{
  "active": false
}
```

---

### 6. 撤销令牌

撤销不再需要的访问令牌或刷新令牌。

**请求:**
```bash
curl -X POST http://localhost:8080/oauth/revoke \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=TOKEN_TO_REVOKE"
```

**参数说明:**
- `token`: 要撤销的令牌
- `token_type_hint`: 可选，`access_token` 或 `refresh_token`

**响应:**
- 成功: HTTP 200 OK（无响应体）

---

## PKCE 使用说明

PKCE (Proof Key for Code Exchange) 是为 public 客户端设计的安全扩展，防止授权码被拦截。

### PKCE 流程

**1. 生成 code_verifier**

生成一个 43-128 字符的随机字符串，包含 `[A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"`。

示例（Go）:
```go
codeVerifier := generateRandomString(43)
```

**2. 生成 code_challenge**

- **plain 模式:** `code_challenge = code_verifier`
- **S256 模式:** `code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`

示例（Go）:
```go
// S256 模式
h := sha256.New()
h.Write([]byte(codeVerifier))
codeChallenge := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(h.Sum(nil))
```

**3. 授权请求**

```
http://localhost:8080/oauth/authorize?
  response_type=code&
  client_id=PUBLIC_CLIENT_ID&
  redirect_uri=http://localhost:8080/callback&
  code_challenge=CODE_CHALLENGE&
  code_challenge_method=S256
```

**4. 令牌请求**

```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=authorization_code" \
  -d "client_id=PUBLIC_CLIENT_ID" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=http://localhost:8080/callback" \
  -d "code_verifier=ORIGINAL_CODE_VERIFIER"
```

服务器会验证 `code_verifier` 是否与 `code_challenge` 匹配。

---

## 端点总结

| 端点 | 方法 | 说明 |
|------|------|------|
| `/oauth/register` | POST | 注册客户端 |
| `/oauth/authorize` | GET/POST | 授权端点 |
| `/oauth/token` | POST | 获取/刷新令牌 |
| `/oauth/revoke` | POST | 撤销令牌 |
| `/oauth/introspect` | POST | 验证令牌 |

---

## 错误码说明

| 错误码 | 说明 |
|--------|------|
| `invalid_request` | 请求参数缺失或无效 |
| `invalid_client` | 客户端认证失败 |
| `invalid_grant` | 授权码或刷新令牌无效/过期 |
| `unauthorized_client` | 客户端无权限执行此操作 |
| `unsupported_grant_type` | 不支持的授权类型 |
| `invalid_scope` | 请求的权限范围无效 |
| `access_denied` | 用户拒绝授权 |
| `unsupported_response_type` | 不支持的响应类型 |

---

## 安全说明

1. **生产环境注意:**
   - 本实现使用内存存储，重启后数据会丢失
   - 生产环境应使用持久化存储（数据库）
   - 应使用 HTTPS 协议
   - 应添加用户认证系统（目前使用简单的 user_id 输入）

2. **安全特性:**
   - 使用 `crypto/rand` 生成安全随机数
   - 使用 `crypto/subtle.ConstantTimeCompare` 防止时序攻击
   - PKCE 支持防止授权码拦截攻击
   - 令牌自动过期和清理机制
   - 授权码一次性使用

---

## 完整示例流程

```bash
# 1. 启动服务器
go run main.go

# 2. 注册客户端（新开终端）
RESPONSE=$(curl -s -X POST http://localhost:8080/oauth/register \
  -H "Content-Type: application/json" \
  -d '{
    "redirect_uris": ["http://localhost:8080/callback"],
    "scopes": ["read", "write"],
    "client_type": "confidential"
  }')

CLIENT_ID=$(echo $RESPONSE | jq -r '.client_id')
CLIENT_SECRET=$(echo $RESPONSE | jq -r '.client_secret')

echo "Client ID: $CLIENT_ID"
echo "Client Secret: $CLIENT_SECRET"

# 3. 在浏览器中打开授权页面
# http://localhost:8080/oauth/authorize?response_type=code&client_id=$CLIENT_ID&redirect_uri=http://localhost:8080/callback&scope=read%20write&state=test123

# 4. 授权后，从浏览器地址栏获取 code，然后:
CODE="YOUR_AUTHORIZATION_CODE_FROM_REDIRECT"

# 5. 换取令牌
TOKEN_RESPONSE=$(curl -s -X POST http://localhost:8080/oauth/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "grant_type=authorization_code" \
  -d "code=$CODE" \
  -d "redirect_uri=http://localhost:8080/callback")

ACCESS_TOKEN=$(echo $TOKEN_RESPONSE | jq -r '.access_token')
REFRESH_TOKEN=$(echo $TOKEN_RESPONSE | jq -r '.refresh_token')

echo "Access Token: $ACCESS_TOKEN"
echo "Refresh Token: $REFRESH_TOKEN"

# 6. 验证令牌
curl -s -X POST http://localhost:8080/oauth/introspect \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "token=$ACCESS_TOKEN" | jq

# 7. 刷新令牌
NEW_TOKENS=$(curl -s -X POST http://localhost:8080/oauth/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=$REFRESH_TOKEN")

echo $NEW_TOKENS | jq

# 8. 撤销令牌
curl -X POST http://localhost:8080/oauth/revoke \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "token=$ACCESS_TOKEN"
```

---

## 技术实现

- **Go 标准库**: 仅使用标准库，无第三方依赖
- **并发安全**: 使用 `sync.RWMutex` 保护共享数据
- **内存存储**: 使用 `map` 存储客户端、授权码和令牌
- **自动清理**: 每 5 分钟清理过期的授权码和令牌
- **HTML 模板**: 内置授权页面和错误页面模板

## License

MIT
