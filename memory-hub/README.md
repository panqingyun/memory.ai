# memory-hub

多用户、**端到端加密**的长期记忆库服务：**用户名 + 密码登录，每个账号一个独立的只追加记忆库**，
记忆内容在客户端用每个用户自己的密钥加密后才上传，**服务器只保存密文**（root 也看不到内容）。

- 网页：<https://memory.net.ai/memory/>（注册/登录、🔐 加密解锁、看/搜/加记忆、🔑 接入令牌、管理）
- 接入指南：<https://memory.net.ai/memory/guide>（可下载 `guide.md` 与 `ai-memory-skill.zip`）
- 健康检查：`https://memory.net.ai/memory/api/health`
- 服务位置：`/opt/memory-hub`（代码）、`/srv/memory-hub`（数据）、systemd `memoryhub.service`、监听 `127.0.0.1:3190`、nginx `/memory/` 反代
- 用户不需要服务器 SSH / 系统账号；加密密钥 `~/.config/ai-memory/key.txt` 只在用户设备上

## 目录

```
server.py                  HTTP 服务 + 账号/会话/令牌 + CLI（仅标准库）
encstore.py                密文记录存储：哈希链、entries/latest、import-encrypted、verify
web/index.html             登录/我的记忆/🔐 加密解锁/🔑 接入令牌/管理
web/guide.html             接入指南页
guide/integration.md       可下载的接入文档（v2.0，端到端加密）
skill/ai-memory/       给 AI 的 skill 包（SKILL.md + CLI + 纯 Python AES-GCM + API 参考）
tools/                     从 /opt/memory/tools 复制的 memory.py 等（复用 schema/哈希函数）
deploy/memoryhub.service   systemd 单元
deploy/patch-nginx.py      幂等地给站点加 /memory/ location
deploy-memory-hub.ps1      同步代码 → 装用户/服务 → 补 nginx → 健康检查
```

## 数据布局

```
/srv/memory-hub/
├── hub.sqlite3              账号（密码 scrypt 哈希）与会话/接入令牌（只存 SHA-256）
└── users/<用户名>/
    ├── memory.sqlite3       只追加记忆库：条目 payload =
    │                        {"id","created_at","supersedes","enc":{"v":1,"alg":"AES-256-GCM","nonce","ct"}}
    │                        + SHA-256 哈希链 + 不可改删触发器
    ├── Assets/              空（E2E 模式不支持附件）
    └── Backups/             加密库快照（仍是密文）
```

**服务器看不到的内容**：topic / body / kind / tags / projects / sources（全在 `enc.ct` 密文里）。
**服务器能看到的元数据**：id、created_at、supersedes/superseded_by、密文长度、seq/hash、访问与登录时间。

## 加密（客户端实现）

- 密钥：32 字节随机数（base64，44 字符），本机 `~/.config/ai-memory/key.txt`；**永不上传**；
  多设备复制同一文件；网页「🔐 端到端加密」粘贴同一串密钥解锁（localStorage，不发给服务器）。
- 算法：AES-256-GCM，随机 12 字节 nonce，16 字节 tag；AAD = `memory-hub:entry:v1:<id>`；
  `ct = base64(ciphertext||tag)`。
- 明文：`{"topic","body","kind","tags","projects","sources"}`；`id` 客户端生成 uuid v4；
  `created_at` 服务器写入；`supersedes` 由服务端校验。
- 搜索：服务器不搜索；客户端拉 `GET /api/entries` 后本地解密打分（插件/CLI/网页都这样）。
- 密钥丢失 / `key.txt` 和恢复码同时丢失 = 记忆不可恢复；换密钥后旧记忆解不开。
- 客户端实现：`memory-plugin/index.js`（Node crypto）、`skill/ai-memory/scripts/ai_crypto.py`
  （纯 Python，已与 Node 互验）、网页 `web/index.html` 的 WebCrypto。

### 最小保管清单（要告诉每个使用者）：只记两样

- **① 账号（用户名 + 密码）**（忘了可让管理员/CLI 重置，不影响密钥）；
- **② 恢复码**：`memory_cli.py recovery-new` 或网页解锁后「生成恢复码」；**抄到设备之外**（密码管理器/纸上/另一台设备）；
  服务器只存用恢复码加密的密钥（解不开）；再次生成会替换旧恢复码；
- **`key.txt` 是设备上的工作副本**（Windows `C:\Users\<你>\.config\ai-memory\key.txt`；macOS/Linux `~/.config/ai-memory/key.txt`），
  丢了用恢复码 `memory_cli.py recover --code <恢复码>` 或网页「用恢复码解锁」重建（也顺手存一份到密码管理器更好，但不是必须）；
- 接入令牌/`session.json` 不是必须的（换电脑用密码重新 `login` 或网页生成新令牌即可）；
- 换电脑：装 skill/插件 → 用原账号登录/新令牌 → 有 `key.txt` 就复制过去，没有就用恢复码 `recover` 重建 → 配置 `encryptionKeyFile`；
- 多设备共用同一个 `key.txt`，不要 `keygen --force`；服务器上的密文库不用拷到新电脑。

## 部署 / 更新

```powershell
.\deploy-memory-hub.ps1          # 从本目录执行
.\deploy-memory-hub.ps1 -DryRun  # 只看计划
```

账号与迁移用 CLI（以 `memoryhub` 用户执行，保证数据文件属主正确）：

```bash
# 创建管理员（不给 --password 会自动生成并打印）
printf '%s\n' '强密码' | runuser -u memoryhub -- python3 /opt/memory-hub/server.py create-user alice --admin --password-stdin

# 旧明文数据迁移（一次性；输入是客户端加密好的 [{id,created_at,supersedes,enc}]）
runuser -u memoryhub -- python3 /opt/memory-hub/server.py import-encrypted alice --input /tmp/encrypted.json

# 其它
runuser -u memoryhub -- python3 /opt/memory-hub/server.py list-users
printf '%s\n' '新密码' | runuser -u memoryhub -- python3 /opt/memory-hub/server.py set-password alice --password-stdin
```

迁移流程（本地执行，服务器全程拿不到明文/密钥）：
1. 从服务器导出旧的明文 `entries.payload`（一次性）；
2. 本地 Node/Python 用该用户的密钥逐条加密成 `enc`，保留原 `id/created_at/supersedes`；
3. 上传 `encrypted.json` 到服务器 `/tmp`，运行 `import-encrypted`：重建加密库 → verify → 原子替换 →
   删除旧明文库、`Backups/`、`staging/retention`；
4. 删除服务器上其它旧明文副本（例如 `/opt/memory` 旧共享库）与本地临时明文文件、服务器 `/tmp` 输入；
5. 用插件/网页验证：能解密、内容正确、服务端只有 `enc`。

## 账号 / 令牌规则

- 用户名 3–32 位字母/数字/`._-`，密码 8–200 位；默认开放自助注册（`MEMORY_HUB_ALLOW_REGISTER=0` 可关）；
- 第一个账号是管理员；管理员可停用/启用/重置密码；
- 会话令牌 30 天；**接入令牌** 180 天（`MEMORY_HUB_API_TOKEN_DAYS`），每人最多 20 个，网页生成/吊销，
  原文只显示一次（当前标签页 sessionStorage 暂存）；改密码/停用/重置会吊销全部令牌。

## API 摘要

除 `health`、`register`、`login` 外都要 `Authorization: Bearer <token>`：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/me` | 当前账号 + 记忆条数 |
| GET | `/api/latest?n=8` | 最近 n 条当前有效记录（密文）→ `{items}` |
| GET | `/api/entries?limit=200&offset=0&history=0` | 分页拉全部记录（密文） |
| POST | `/api/remember` | `{id,enc,supersedes?}`（只收密文） |
| POST | `/api/search` | 已停用（400）→ 本地检索 |
| POST | `/api/password` | `{currentPassword,newPassword}` |
| GET/POST | `/api/tokens`、`/api/tokens/revoke` | 接入令牌管理 |
| GET/POST | `/api/recovery` | 恢复码包裹的密钥（服务器无法解密；key.txt 丢了用它找回） |
| GET/POST | `/api/admin/users` | 管理员：列表 / `disable` / `enable` / `reset-password` |

完整说明与示例见 [memory-plugin/docs/接入文档.md](../memory-plugin/docs/接入文档.md)。

## DSH 插件

`memory-plugin`（v1.3.0）配置：

```yaml
baseUrl: https://memory.net.ai/memory
username: <用户名>            # 或 tokenFile: ~/.config/ai-memory/session.json
encryptionKeyFile: ~/.config/ai-memory/key.txt
summaryCount: 8
```

插件每次请求读密钥文件；`memory_recall` / `memory_remember` 在本地加解密，摘要也在本地解密后注入。

## 运维

```bash
systemctl status memoryhub
journalctl -u memoryhub -n 100 --no-pager
systemctl restart memoryhub
```

- nginx 补丁幂等，改动前留 `*.bak-memoryhub-*` 备份；
- 备份 `/srv/memory-hub`（库是密文；`hub.sqlite3` 含密码/令牌哈希，注意保护）；
- `memoryhub` 是 nologin 系统用户，单元含 `ProtectSystem=strict`、`ReadWritePaths=/srv/memory-hub`、`MemoryMax=512M`；
- 明文边界：迁移后服务器上不应再有明文记忆；root 只能看到密文与元数据；在线 root 可在进程内存中抓到正在处理的明文/密钥（短时）。
