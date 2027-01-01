# DSH 远程记忆库插件说明

> 插件名：`@local/memory-server`（「远程记忆库」）· 服务：`https://memory.net.ai/memory/`
> 版本：v1.3.0（端到端加密）· 更新日期：2026-12-20

这个插件让 DeepSeek Harness（DSH）里的智能体读写**你自己的、端到端加密的**服务器长期记忆库：
记忆内容在本机用你的密钥加密后才上传，服务器只保存密文；读取时在本机解密并本地检索。
每个用户用自己的账号/令牌和密钥，互相看不到对方的记忆，不需要服务器 SSH 或系统账号。

---

## 1. 三个能力

| 能力 | 触发方式 | 作用 |
|---|---|---|
| 自动注入摘要 | 插件自动（Host 端） | 新开会话时取本账号最近 N 条、**本地解密**后注入系统提示 |
| `memory_recall` | 智能体按需调用 | 拉取密文 → 本地解密 → 本地关键词检索 |
| `memory_remember` | 智能体按需调用 | 本地加密后追加一条长期记忆（只追加，不改不删） |

---

## 2. 端到端加密（v1.3.0 新增）

- 加密密钥：32 字节随机数（base64，44 字符），默认存 `~/.config/ai-memory/key.txt`；
  **只在本机使用，永远不会发送到服务器**。生成：`memory_cli.py keygen`，或空库时在网页生成。
- 算法：AES-256-GCM，12 字节随机 nonce，AAD = `memory-hub:entry:v1:<记录 id>`，密文 + 16 字节 tag。
- 服务器只保存：`id`、`created_at`、`supersedes`、`superseded_by`、`enc`（密文）、SHA-256 哈希链；
  **服务器（包括 root）看不到 topic/body/kind/tags/projects/sources，也无法做服务器端搜索**。
- 读：`GET /api/entries` 拉密文 → 本机解密 → 本地打分排序；`GET /api/latest` 用于摘要。
- 写：`POST /api/remember` 只接受 `{id, enc, supersedes?}`，明文会被 400 拒绝。
- **最小保管只需两样**：账号（用户名+密码）和**恢复码**（抄到设备之外）。`key.txt` 是设备上的工作副本，
  丢了用恢复码重建；换密钥（`keygen --force`）后旧记忆解不开。
- **恢复码**：`memory_cli.py recovery-new` 生成；服务器只保存用恢复码加密的密钥（服务器解不开）。`key.txt` 丢了用
  `memory_cli.py recover --code <恢复码>`（或网页「用恢复码解锁」）找回；与 `key.txt` 同时丢失则永远解不开。

---

## 3. 自动注入摘要

- **触发时机**：每次新开会话（监听 `agent/created` 事件）做一次；不做定时轮询、不持续拉取。
- **内容**：`GET /api/latest?n=summaryCount` → 本地解密 → 取最近 8 条当前有效记忆，注入系统提示
  （section `memory:summary`，order 400）。
- **摘要形态**：每条只含 `项目 + 主题 + 正文前 160 字`。
- **只读缓存**：存于插件内存，新会话刷新一次；插件自己取数，不经过模型。

---

## 4. 工具

### 4.1 `memory_recall` —— 取

拉取本账号全部密文记录（可含历史）→ 本地解密 → 按关键词本地打分检索，返回主题、类型、项目、匹配分、
正文与来源。

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `query` | string | 是 | 检索关键词（中英文均可） |
| `limit` | integer | 否 | 最多返回条数，1–100，默认 8 |
| `project` | string | 否 | 按项目名过滤（本地过滤） |
| `history` | boolean | 否 | 为 true 时包含已被替代的历史版本 |

### 4.2 `memory_remember` —— 存

校验后在本地加密并追加一条长期记忆。**只追加，不改不删**已有记录。

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `topic` | string | 是 | 主题（短标题） |
| `body` | string | 是 | 结论正文 |
| `kind` | string | 是 | `fact` / `decision` / `preference` / `progress` / `hypothesis` / `correction` |
| `tags` | string[] | 否 | 标签 |
| `projects` | string[] | 否 | 项目名 |
| `sources` | string[] | 否 | 来源，建议至少一条，如 `dsh://session/<id>` |
| `supersedes` | string | 否 | 被纠正记录的 id；`correction` 必填 |

---

## 5. 配置项（插件默认值，可在插件配置里覆盖）

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `baseUrl` | `https://memory.net.ai/memory` | 记忆库服务地址 |
| `username` | — | 你的账号（在网页注册） |
| `password` | — | 你的密码；插件启动后自动登录换令牌 |
| `token` | — | 可选，接入令牌（网页「🔑 接入令牌」生成） |
| `tokenFile` | — | 可选，令牌文件（`memory_cli.py login` 写的 session.json 或纯令牌文本）；每次请求重读 |
| `encryptionKeyFile` | `~/.config/ai-memory/key.txt` | 本地加密密钥文件（单行 base64，32 字节）；**不会上传** |
| `encryptionKey` | — | 可选，直接写 base64 密钥（优先于文件） |
| `summaryCount` | `8` | 自动注入摘要的条数 |
| `requestTimeoutMs` | `30000` | HTTP 请求超时（毫秒） |

旧 SSH 方式仅在**没填账号/令牌**且**显式填了 `server`** 时才会启用，仅作过渡兜底（那个库没有加密）。

---

## 6. 工作方式

- 认证：`POST {baseUrl}/api/login` 或直接带 `token`/`tokenFile` 的令牌，之后带 `Authorization: Bearer <token>`；
- 令牌 30 天过期（接入令牌 180 天）；`username/password` 模式会自动重新登录；
- 密钥：每次操作时读 `encryptionKeyFile`，在内存里加解密；
- 读写：`GET /api/entries`（密文）、`GET /api/latest`（摘要用）、`POST /api/remember`（密文）。

---

## 7. 安装与启用

- 已安装到 DSH 的 `desktop` profile，插件行 `entryId = include:memory-server`，插件管理器里显示为「远程记忆库」；
- 代码目录：`E:\Work\memory-plugin`（`index.js` 为运行时实现，`cordis.patch.yml` 为安装补丁）；
- 修改配置后重新启用插件（或重启 DSH）生效。

首次使用：

1. 打开 <https://memory.net.ai/memory/> 注册账号（首个账号自动成为管理员）；
2. 生成加密密钥：`memory_cli.py keygen`（写到 `~/.config/ai-memory/key.txt`），或空库时在网页生成；
3. 在插件配置里填 `baseUrl`、`username`/`password` 或 `tokenFile`、`encryptionKeyFile`；
4. 新开会话，系统提示里应该能看到「以下是最新沉淀的长期记忆摘要」。

**不用 DSH 或想给别的 AI 用？** 网页指南页 <https://memory.net.ai/memory/guide> 可下载
接入文档（`downloads/guide.md`）和给 AI 的 skill 包（`downloads/ai-memory-skill.zip`）。

---

## 8. 生效条件与边界

1. 新会话使用**同一个 profile**（`desktop`）；
2. 插件配置里有正确的账号/令牌；
3. 本机有正确的加密密钥文件（与网页解锁用的是同一把密钥）；
4. 服务器在线（`https://memory.net.ai/memory/api/health` 返回 `{"ok":true}`）。

边界：

- 摘要只带摘要，不带全文；需要全文用 `memory_recall`；
- `memory_remember` 只追加，纠错走 `correction + supersedes`，不删除旧记录；
- 服务器（含 root）看不到内容，但能看到 id、时间、纠错关系、密文大小和登录/访问时间；
- 密钥丢失或记错 = 记忆无法解密；忘记登录密码不影响密钥（重置密码后可继续用原密钥）。
