# cs-farmer — CS 1.6 Steam Idler

## 概述

`cs-farmer` 是一个用 Go 语言实现的轻量级 Steam 客户端 idler，专门为 CS 1.6 (GoldSource) 服务器设计。

### 解决的问题

CS 1.6 客户端的 Internet 浏览器中，只有经过 Steam 认证的在线玩家才会计入在线人数。盗版玩家和 bot 即使通过 ReUnion 等插件连接，Steam 侧也不会将其计为在线玩家。`cs-farmer` 使用正版 Steam 账号以真实认证玩家身份连接到你的 ReHLDS 服务器，让 Internet 浏览器显示至少 1 个在线玩家。

## 架构

```
┌─────────────────────┐    TCP 加密通道         ┌──────────────┐
│  cs-farmer          │◄───────────────────────►│  Steam CM    │
│  (idler 进程)       │                         │  (CM Server) │
│                     │                         └──────┬───────┘
│  1. Steam 认证      │                                │
│  2. 获取 auth ticket│                                │
│  3. 保持连接心跳     │                                │
│  4. 监测玩家状态     │     GoldSource UDP             │
│  5. 断线自动重连     │◄─────────────────────────────►│  ReHLDS      │
└─────────────────────┘                               │  游戏服务器   │
                                                       └──────────────┘
```

## 技术栈

- **语言**: Go 1.22+
- **Steam CM 通信**: TCP + Valve 加密通道 (AES-256-CBC + HMAC-SHA1)
- **GoldSource 通信**: UDP (getchallenge → connect → A2S_PLAYER 监测)
- **认证**: Steam Authentication 服务 (GetPasswordRSAPublicKey → BeginAuthSessionViaCredentials)
- **依赖**: `github.com/gorilla/websocket` (仅用于 WebSocket 传输层)

## 项目结构

```
cs-farmer/
├── go.mod
├── go.sum
├── cmd/
│   └── fake-player/
│       └── main.go              # 入口：解析参数 → Steam 认证 → auth ticket → GoldSource 连接
├── internal/
│   ├── steam/
│   │   ├── client.go            # Steam 客户端：认证流程 + token 管理 + 游戏会话
│   │   ├── tcptransport.go      # TCP 传输层：加密通道握手 + AES 加密/解密
│   │   ├── transport.go         # WebSocket 传输层（备用）+ 代理检测 + 工具函数
│   │   ├── cmlist.go            # CM 地址管理：配置文件 → API → 回退列表
│   │   ├── protobuf.go          # 手动实现的 protobuf 编码/解码器
│   │   └── proto.go             # Steam 协议常量 (EMsg)
│   └── goldsource/
│       ├── connect.go           # GoldSource UDP 连接 + A2S_PLAYER 检测 + 自动重连
│       └── const.go             # GoldSource 协议常量
├── cm_servers.txt               # CM 服务器地址配置文件（可选）
├── token.json                   # refresh token 持久化文件（自动生成）
└── README.md
```

## 快速开始

### 前提

- 一个购买过 CS 1.6 (Half-Life) 的正版 Steam 账号
- 能正常运行的 ReHLDS 服务器
- Go 1.22+ 开发环境

### 编译

```bash
git clone <仓库地址>
cd cs-farmer
go build -o fake-player ./cmd/fake-player
```

### 首次运行

```bash
./fake-player -user <steam账号> -pass <steam密码> -addr <服务器IP> -port <服务器端口>
```

程序会提示输入 Steam 邮箱验证码（或 2FA 验证码），输入后按回车即可。

```
fetched 81 TCP CM addresses
connecting TCP to ...:27017
encrypted channel established
getting RSA key for account xxx...
rsa key: mod_len=512 exp=010001
beginning auth session...
auth session started, steamid=7656119xxxxxxxxx, need confirmations=[{2 qq.com}]
email auth code required (check qq.com): <输入验证码>
login successful! account: xxx
token saved to token.json
set game played (appid=10)
ownership ticket received: 10 bytes
auth ticket ready, size=39 bytes
requesting challenge from <服务器IP>:<端口>...
challenge received: xxxxxxxxxx
sending connect packet...
server response: ...
connected, monitoring player status every 30s...
```

### 后续运行

认证成功后 `token.json` 已自动保存，下次不需要输入密码：

```bash
./fake-player -addr <服务器IP> -port <服务器端口> -name "IdlePlayer"
```

## 命令参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-user` | "" | Steam 账号名 |
| `-pass` | "" | Steam 密码 |
| `-tfc` | "" | 手机令牌 2FA 验证码 |
| `-ac` | "" | 邮箱验证码 |
| `-token` | "token.json" | Refresh token 文件路径 |
| `-addr` | "127.0.0.1" | CS 1.6 服务器地址 |
| `-port` | 27015 | CS 1.6 服务器端口 |
| `-name` | "IdlePlayer" | 游戏内玩家名称 |
| `-cm` | "cm_servers.txt" | CM 服务器配置文件路径 |

## 完整流程

### 1. Steam 认证
1. **TCP 连接** Steam CM 服务器（端口 27017）
2. **加密通道握手**：RSA-OAEP 密钥交换 → AES-256-CBC 会话加密
3. **ClientHello** 发送协议版本
4. **GetPasswordRSAPublicKey** 获取账号的 RSA 公钥
5. **RSA 加密** 密码（PKCS#1 v1.5）
6. **BeginAuthSessionViaCredentials** 发起认证会话
7. **验证码处理**：邮箱验证码 / 2FA / 手机确认
8. **PollAuthSessionStatus** 轮询认证结果 → 获取 refresh_token

### 2. 游戏会话
9. 保存 refresh_token 到 `token.json`
10. 关闭认证连接 → 新建 TCP 连接
11. **CMsgClientLogon** 用 access_token 登录
12. **CMsgClientHeartBeat** 定时心跳保活
13. **CMsgClientGamesPlayed** 设置游戏状态 (appid=10)
14. **CMsgClientGameConnectTokens** 接收 GC tokens
15. **CMsgClientGetAppOwnershipTicket** 获取所有权票据
16. 构建 auth session ticket
17. **CMsgClientAuthList** 注册 ticket 到 Steam

### 3. GoldSource 连接
18. UDP getchallenge → connect 连接到 ReHLDS
19. 每 30 秒 **A2S_PLAYER** 查询检测玩家状态
20. 被踢出 → 自动重连

## 保活机制

| 连接 | 保活方式 | 间隔 |
|------|---------|------|
| Steam CM | CMsgClientHeartBeat | 5-60 秒（由 Steam 指定） |
| CS 1.6 服务器 | A2S_PLAYER 查询检测 | 30 秒 |
| 重连（被踢） | 检测到不在玩家列表 → 5 秒后重连 | 按需 |
| 优雅退出 | Ctrl+C 捕获 SIGINT/SIGTERM | — |

## CM 地址获取优先级

1. **配置文件** (`cm_servers.txt`)：手动指定的 CM 地址
2. **Steam Web API**：动态获取最新 CM 地址列表
3. **硬编码回退**：香港/东京 CM 服务器

## 参考资源

| 资源 | 说明 |
|------|------|
| `docs/参考代码/node-steam-user-master/` | Node.js Steam 客户端实现 |
| `docs/参考代码/tiny-steam-client/` | C++ Steam 客户端参考 |
| `docs/参考代码/tiny-csgo-server/` | CS:GO 虚假服务器参考 |
| `docs/参考代码/ReUnion/` | GoldSource 认证插件 |
| `docs/cs1.6正版的wireshark-log.txt` | 正版 CS 1.6 抓包 |
| `docs/开发文档/开发需求.md` | 原始需求文档 |
| `docs/开发文档/调研情况.md` | 技术调研报告 |
| `docs/开发文档/00-初步实现.md` | 实现方案文档 |
