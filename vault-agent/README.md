# Vault Agent

Windows 交互式单次代理。固定访问 https://memory.net.ai/vault 和 https://memory.net.ai/memory。无需 SSH。构建产物没有代码签名，使用前应核实程序、依赖和运行环境可信。

## 绑定

1. 在自己的 Vault 中建一个名为 ai-memory 的个人登录条目。密码字段保存记忆库访问令牌，名为 key 的隐藏字段保存 32 字节密钥的 Base64 文本。不要填恢复码。建议使用可单独撤销的访问令牌。
2. 运行 VaultAgent.exe verify。在本机窗口输入 Vault 邮箱和 Vault 主密码。首次绑定请粘贴指定条目详情链接或 UUID。窗口会提取并显示 ID。仅使用 TOTP 双因素的用户需要勾选验证器。没有实现邮件验证码、SSO 和硬件密钥登录。
3. 首次只读验证必须成功解密一条现有记录。程序仅向 %LOCALAPPDATA%\VaultAgent\binding.json 写入邮箱、条目 ID 和设备 ID。绑定后不能由调用者选择其他 ID。更换账号或条目前须自行移走绑定文件并重新验证。
4. 在切换调用入口前验证取消、只读验证和真实查询。不要为了测试向真实记忆库写入。原凭据和恢复码的移除单独处理，先确保有可用的异机备份。

## 调用协议

使用受信任的启动器创建一次性子进程 VaultAgent.exe request，通过标准输入管道传入单个 UTF-8 JSON 对象并关闭写端。按次弹窗，成功时从标准输出读取 JSON。退出码 1 表示取消，2 表示无效请求或程序异常，3 表示未绑定，4 表示操作未确认。不要重试未确认的写入。skill/scripts/memory_cli.py 是调用示例，要求可执行文件和依赖位于 skill/agent。没有常驻监听端口、命名管道或凭据导出命令。

~~~json
{"action":"verify"}
{"action":"latest","limit":5}
{"action":"search","query":"项目","project":"my-project","limit":8}
{"action":"remember","content":{"topic":"示例","body":"内容","kind":"fact"}}
~~~

检索按子串匹配，默认不含被纠正的记忆。写入会先检查最新记忆能否解密。库为空时无法验证和写入。关闭授权窗口取消本次操作，提交后等待结果。

## 信任边界

- 直接使用 HTTPS 接口。禁跳转、禁 Cookie。只接受个人登录条目和唯一隐藏字段 key。旧账号使用类型 2 密文。V2 账号通过官方 Bitwarden SDK 在独立 Node.js 进程内验证账户状态并解密，匿名管道只连接本机代理，进程禁用文件写入。支持 PBKDF2 与 Argon2id、可选独立条目密钥。首次及后续访问均只按指定 ID 请求，不获取条目列表。V2 整条加密格式会在本机解密该指定条目。代理使用完整账号登录，服务器没有限制账号只能读该条目。要实现账号隔离可将该条目独自放在一个专用个人账号。
- 程序在进程内接触主密码、会话、记忆库密钥和令牌。不会写入应用日志、命令行、配置、剪贴板或临时凭据文件。关键字节数组在结束时清除。托管字符串、操作系统换页、休眠、崩溃转储、同权限进程和恶意程序不在此保证内。进程退出丢弃会话，未调用服务端吊销接口。正常登录可能产生服务器设备记录或通知。
- 只向调用者返回记忆内容或写入 ID。查询所得正文会进入调用者上下文，不能在记忆中保存秘密。输出检查仅拦截已知凭据的字面值。不要授权不认识的请求。当前接入不会阻止其他进程读取原先留下的凭据。
- 使用 .NET 8 Windows Desktop 运行时。建议在受支持且已更新的 Windows 和 .NET 安全补丁上运行。代理不替代安全桌面或独立权限账户。

## 离线验证

在本目录运行，测试需要 Python cryptography 包。假服务仅存在于测试程序集。Python 使用随机模拟凭据生成测试样本，并独立校验 .NET 写入的 AES-GCM 数据。

~~~powershell
.\Get-Sdk.ps1 -TestFixtures
dotnet restore --locked-mode
dotnet build -c Release --no-restore
dotnet build tests/Offline.csproj -c Release
python tests/test.py
~~~

## 全机安装

仅从可信来源获取并核对安装包，解压后使用 64 位 PowerShell。需要 .NET 8 Desktop Runtime、Program Files 下的 Node.js 24 及 Python 3。安装程序不会自动提升权限。

1. 管理员在解压目录运行 `.\Install.ps1 -MachineOnly`，将程序与技能安装到 Program Files 下的 Vault Agent。已有相同文件会跳过，版本或散列不一致时停止。
2. 普通用户在解压目录运行 `.\Install.ps1`，默认在用户 .agents\skills 创建目录联接。其他 AI 使用 `.\Install.ps1 -SkillsDir '该 AI 的技能目录'`。重复运行不会复制程序。遇到已有独立技能会停止，先保留旧接入，验证后再手动迁移。注册表、开机启动和系统服务均不需要。
3. 运行安装目录 agent 下的 VaultAgent.exe 完成首次验证。一个 Windows 用户绑定一个条目。所有 AI 共用一个授权窗口互斥锁，并发请求直接拒绝。机器级唯一性适用于这个安装程序管理的安装，不禁止人为复制可执行文件。
4. 注册记忆库时可填邀请邮箱，管理员审核后需单独在 Vault 后台发送邀请。已有账号跳过此步。新建个人「登录」条目后打开条目详情，复制浏览器地址栏链接到代理窗口绑定。

安装包内的 manifest.json 检查文件完整性，不是发布者数字签名。要清除程序可在停止使用后解除各 AI 的目录联接，再由管理员卸载共享目录。不要递归删除联接内的内容。



V2 依赖 @bitwarden/sdk-internal 0.2.0-main.1390。安装包保留上游 LICENSE、VERSION。上游源码 https://github.com/bitwarden/sdk-internal/tree/1de9a6a8fa3a2839601cf5b0789cde2611406f2b 。运行 Package.ps1 可打包本机测试版。发布前需核验分发许可、准备对应源代码及签名。未配置自动公开发布。
