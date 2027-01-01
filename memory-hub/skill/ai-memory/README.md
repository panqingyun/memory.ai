# ai-memory 接入工具包（云端密码本 · 零本地文件 · 端到端加密）

可交给 Antigravity、Cursor、Claude、Codex、DSH 等本地 AI 使用的「AI 记忆库 + 云端密码本」完整接入包。

记忆内容与密码本条目都在**本机加密后才上传**，服务器只存密文；AI 调用时由**本机弹窗**拉取云端密码本到内存解密并授权，**本机硬盘不保存任何 `vault.json`、`key.txt` 或 `session.json`，且 `token` 和 `encryption_key` 绝不进入 AI 模型上下文**。

## 包里有什么

```text
ai-memory/
├── install-antigravity.ps1     Windows 一键安装脚本（自动配置 Antigravity 插件与 MCP）
├── plugin.json                 Antigravity 插件清单
├── SKILL.md                    给 AI 的接入说明与安全规则
├── README.md                   本文件
├── references/api.md           完整 HTTP API（含 /api/vault 与端到端加密格式）
└── scripts/
    ├── vault_broker.py         单机唯一共享纯内存 Broker（127.0.0.1:19420，多 AI 共用同一次解锁）
    ├── mcp_server.py           多 AI 通用 MCP Stdio 代理（v2.6.0，支持 zk1 零知识单密码认证与 v2 高密度记忆）
    ├── vault_ui.py             全机唯一一份桌面解锁与选条目弹窗（零落盘、支持 2FA、显示来源 AI）
    ├── vault_store.py          PBKDF2-SHA256/scrypt + AES-256-GCM 加解密与云端同步库
    ├── ai_crypto.py        纯 Python AES-256-GCM 兜底实现
    ├── memory_cli.py           命令行工具（无桌面环境 / 恢复码管理）
    └── memory_agent.py         可选：Vaultwarden + bw CLI 纯内存代理
```

## 三步零落盘接入（推荐）

### 第 1 步：在网页注册账号（一套密码自动开通密码本）

打开 <https://memory.net.ai/memory/> 切到「注册」，输入**用户名 + 密码（含确认密码）**（之后登录与本机弹窗只需输一遍）：

- 系统会自动生成你的 32 字节记忆库加密密钥与 180 天接入令牌；
- 自动用同一遍密码在浏览器本地加密写入云端「🔐 密码本」中的 **【AI 记忆库核心凭据】**；
- **重要**：该核心凭据受保护**不可删除**，请勿删除或清空其中的加密密钥，否则其他设备和 AI 弹窗将无法解密历史记忆。

### 第 2 步：在本机安装工具包（Windows）

需要 Python 3.8+（自带 Tkinter；安装 `cryptography` 可将全量检索解密提速约 10 倍，不装也可纯标准库运行）。

解压本包后，在 PowerShell 运行一键安装脚本：

```powershell
.\install-antigravity.ps1
# 可选：预填非敏感的用户名，以后弹窗不用重复打用户名
.\install-antigravity.ps1 -Username 你的用户名
```

安装脚本会自动把**唯一一份共享弹窗与 Broker** 安装到 `%LOCALAPPDATA%\ai-memory\`，并配置 Antigravity 插件指向它（不写任何密码、令牌或密钥），同时打印 **Codex / Cursor / Claude Desktop** 指向同一份 `mcp_server.py` 的配置片段，实现多个 AI 共用同一个弹窗程序与同一次解锁会话。

### 第 3 步：直接让 AI 访问记忆库

在 Antigravity 中直接说「帮我查一下AI 记忆库状态」：

1. 桌面会自动弹出 **AI Vault** 授权窗口，展示 AI 当前请求的操作和摘要（写操作会标红提示）；
2. 输入**一遍密码**登录并内存解密云端密码本；
3. 选中 **【AI 记忆库核心凭据】**，选择「仅本次调用（用完即清零）」或「共享内存缓存（15 分钟 / 1 小时 / 4 小时，只读或读写）」，点击确认授权；
   - 开启两步验证后，输入 6 位验证码自动提交，并可勾选「信任本机 30 天」（Windows DPAPI 加密绑定当前用户，可在网页「设置」中随时点击「不再信任」撤销）；
4. 本机 MCP 代理完成拉取与加解密，只把业务结果返回给 AI；随时可调用 `ai_memory_lock` 立即清空内存缓存。

## 换新电脑怎么用

**不需要拷贝任何文件！** 在新电脑上下载解压本包 → 运行 `.\install-antigravity.ps1` → AI 触发弹窗时输入你的账号和一遍密码即可直接使用。

## 独立打开云端密码本管理弹窗 / 检查与一键更新 / 手动锁定

```powershell
python "$env:LOCALAPPDATA\ai-memory\vault_ui.py" manage
python "$env:LOCALAPPDATA\ai-memory\vault_broker.py" status
python "$env:LOCALAPPDATA\ai-memory\vault_broker.py" lock
python "$env:LOCALAPPDATA\ai-memory\vault_broker.py" update --check   # 仅检查版本
python "$env:LOCALAPPDATA\ai-memory\vault_broker.py" update           # 一键拉取最新工具并平滑重启共享 Broker
```

## 常用地址

- 网页入口（记忆库 + 密码本）：<https://memory.net.ai/memory/>
- 接入指南：<https://memory.net.ai/memory/guide>
- Markdown 接入文档：<https://memory.net.ai/memory/downloads/guide.md>
- 本工具包下载：<https://memory.net.ai/memory/downloads/ai-memory-skill.zip>
