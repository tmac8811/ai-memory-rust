# Hermes 专属 TG 一次性审批桥

本目录只负责 Hermes 的 TG 通道与一次性审批转发，不修改共享 Rust 后端、审批库、风险规则或其他智能体接入。

当前运行链路为 Hermes → agent-hook-cli → TG 桥接 → 统一策略后端，通过 `policy_hook_path=/hermes/pre-tool` 和已有 `POST /approve` 对接。统一后端部署与回退见 `../hermes-unified/README.md`；本目录安装脚本负责 TG 桥接本身。

## 行为

- 后端 Allow：直接返回，TG 不发审批消息。
- 后端 Hard Block：保留拦截，不发允许按钮。
- 后端返回现有一次性确认模板：保存原始工具、参数、工作目录、目标与原会话，向唯一账号的 TG 私聊发详情、原因、“允许这一次”和“拒绝”。验证码不交给 Hermes，也不要求用户输入。
- 每条消息独立绑定请求、账号、聊天与消息 ID。按钮一次有效，等待最多 180 秒。过期、重启、通知失败、认证失败、网络失败或无效后端响应均阻止执行。
- `/approve` 只有一条请求时批准；有多条时列出请求，点击后展开该条详情，再点允许或拒绝。`all`、`session`、`always` 都不提供授权。
- 同会话的请求等待时不占后端锁；用户选中后，持会话锁重新提交完全相同的快照、取新验证码、调用 `/approve`、再提交同一快照消费授权。只返回后端最后的 Allow。其他待审批记录保留且不能复用该授权。
- 原生审批 `approvals.mode=off` 保持，外部后端检查仍然执行。

## 信任边界

独立 `hermes-approval-bridge.service` 使用已有 `hermes-guard` 系统账号。真实 TG token、独立审批凭据及后端 hook 凭据位于 root 拥有、仅该服务账号组可读的配置。Hermes 仅持有桥接 hook 凭据和本地 Bot API 代理凭据。

桥接进程直接从 Telegram HTTPS 获取 updates，再把普通消息交给 Hermes。Hermes 可以调用普通发送接口，但不能注入审批 update、操作 webhook、直接调用审批接口或编辑桥接审批消息。用户 ID 来自 Telegram，不能由 Hermes 请求参数代替。

Bot API 代理保留普通文字、照片、文件、音视频传输；上线后仍需验证当前 PTB 版本和实际媒体使用。TG 代理只是专属通道的认证隔离，不是新的工具白名单。工具原始参数全部转发到后端。

独立发送与 cron 复用 Hermes 已配置的 `telegram.extra.base_url` 和 `base_file_url`。安装脚本只适配 Hermes 的 TG 发送函数和 TG 插件；先校验已部署源码形状，未知版本停止，修改前保留原文件快照。真实 TG 凭据仍只在桥接服务。

文件下载路由兼容 PTB 将代理凭据中的 `:` 编码为 `%3A`，同时保留原始地址兼容、路径穿越检查与凭据隔离。此路由供照片、普通文档、语音和视频等附件共同使用。

当前本机端点是公共 Telegram Bot API 的认证代理，不是自建的 `telegram-bot-api` 文件服务器。因此用户发给 Hermes 的附件仍受公共 API 的 [20 MB 下载限制](https://core.telegram.org/bots/api#getfile)，不能因配置了本机 `base_url` 就按 2 GB 接收能力理解。Hermes 发给用户的新文件按公共 API 的 [50 MB 发送限制](https://core.telegram.org/bots/api#senddocument)处理：已认证的媒体上传接口允许最多 51 MiB 的 multipart 请求体（含元数据；媒体组为整个请求合计），文件类型本身的限制仍由 Telegram 校验。审批 hook、普通 JSON/form 请求和其他接口保持原有 20,000,000 字节上限。

按钮点击先回复正在检查，再留下最终结果消息。日志只记录审批结果、固定 API 方法和错误类型，不记录操作参数、验证码、token 或带凭据 URL。

普通 TG 消息在确认给 Telegram 之前与上游游标一起写入专属 SQLite 暂存队列，Hermes 回报接收游标后才移除。磁盘写入失败时不推进上游游标、不发布未保存消息。审批请求仍仅存于内存，重启会失效，不持久保存验证码或长期授权。

## 本地验证

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/hermes-bridge -p 'test_*.py'
```

测试包括按钮、拒绝、备用命令、多请求选择、同会话并发、过期、重复授权、非本人账号、错误消息锚点、冻结参数、审批异常、HTTP 鉴权与 TG 更新隔离。模拟测试不等于真实 TG 点击；部署后必须由账号本人完成实际按钮与 `/approve` 验证。

文件回归测试覆盖原始/编码凭据下载、文档与音视频路径、multipart 二进制内容和请求头原样转发、超过旧 20 MB 上限的文件发送、请求大小边界以及审批消息保护。这些测试模拟 Telegram 上游；实际大文件传输仍需上线后验证。

## 上线与回退

由 root 使用系统 Python 执行，服务器需已有 PyYAML。先执行 `install.py --check` 核对服务器配置中的唯一数字用户 ID，以及已有独立审批凭据；不输出 token。若有多账号、缺凭据、webhook、异常重复 token 或多个外部 hook，停止并说明缺口。

安装前自动创建 root-only 的配置快照，保留 `.env`、原 hook、服务配置与权限用于回退。安装只改 Hermes 配置、当前服务认证凭据及专属桥服务：

```sh
python3 /root/hermes-bridge-stage/install.py --check
python3 /root/hermes-bridge-stage/install.py --source /root/hermes-bridge-stage
```

快照可能含凭据，禁止下载、提交或输出其内容。安装失败自动恢复原配置并重启原服务。

```sh
python3 /opt/hermes-approval-bridge/current/install.py --rollback /var/lib/hermes-approval-bridge/backups/SNAPSHOT
```

完成实际线上验证后移除上传暂存目录。保留当前发行目录和 root-only 回退快照；不删除共享镜像、容器、Qdrant 或其他人的构建产物。

后续桥接版本升级使用 `install.py --upgrade --source RELEASE_DIR`，要求旧版本已有消息暂存队列。停下 gateway 和 bridge 后，新旧版本使用同一队列与游标；升级失败恢复旧桥接版本再启动 gateway。没有持久队列的旧桥接版本不能通过此入口自动升级。


线上验收：普通请求应直接放行；由本人验证 TG 按钮、单条 `/approve`、多请求逐条选择、180 秒过期和重复按钮不能再次授权。验收使用不执行实际工具的策略请求，不保留一次性探针脚本。
