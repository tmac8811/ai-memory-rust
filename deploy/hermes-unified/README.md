# Hermes 接入统一 agent-cli

链路为 Hermes → `agent-hook-cli hook-http` → 专属 TG 桥接 → `agent-hook-cli serve --policy-only`。客户端与 TG 桥接只校验传输和身份，不保留工具白名单。工具风险、真实文件目标、敏感配置和一次性授权均由后端判断。TG 按钮及 `/approve` 继续复用原审批库。

策略后端代码独立于 `crates/hermes-guard`（仅共享 `crates/policy-core` 中的公共协议与规则，不依赖 `memory-server` / Qdrant / Ollama），既提供独立 `hermes-guard` 二进制，也由 `agent-hook-cli serve --policy-only` 复用以无缝兼容现有 `--upgrade` 升级链路。其他主机和智能体使用的配置、服务及公共风险规则不随此部署调整。

Hermes 专属后端归一化保留完整原参数供授权绑定：技能操作按照实际技能目录定位；V4A patch 检查所有源和目标；任意 Python 与 `terminal python3 -c` 使用同级检查。Python、交互进程输入及第三方工具无法由静态路径解析证明全部副作用，其实际系统权限仍为 Hermes 普通用户。没有长期全放行开关。

服务器技能目录原为用户私有 700；部署为后端补上目录遍历/枚举权限，保留凭据文件权限不变，并记录原目录模式用于回退。Hermes 启动会重新收紧目录，专属启动补丁只对 `/home/hermes/.hermes` 保留组遍历、对其 `skills` 保留组读取/遍历，其他目录和文件的安全处理不变。源码结构改变时补丁拒绝应用。原生源码及启动 drop-in 一并纳入回退快照。支持当前固定的技能根；服务器没有配置外部技能根，扩展前需同步后端的可信目录配置。

## 构建和验收

在本地 ARM64 Rust 构建容器内执行测试和静态 `aarch64-unknown-linux-musl` release build（`./scripts/build-hermes-arm64.sh <out-dir> <build-id>`，基于 `deploy/hermes-unified/Dockerfile` + BuildKit `--output type=local`，零动态库依赖，无 glibc/OpenSSL 版本耦合，且不遗留临时容器或镜像）。构建后校验架构、无动态库依赖和 build ID。SG 策略部署与本地 memory/Qdrant 交付分开执行。

SG 上传包包含本目录 `install.py`、`skill_access.py` 和 `agent-hook-policy.service`、测试过的 `agent-hook-cli`，以及 TG 桥接的 `bridge.py`、`hermes-approval-bridge.service`、重命名为 `bridge_install.py` 的 TG `install.py`。TG 已安装的 `telegram_transport.py` 保留。

```sh
python3 /root/hermes-unified-stage/install.py --source /root/hermes-unified-stage
```

安装创建 root-only 配置快照，保留旧 guard binary/environment 和原 TG 桥发行。失败自动恢复。成功后旧 `hermes-guard.service` 停止并禁用，新服务仅运行策略后端，不启动记忆数据库。真实 TG 按钮、`/approve`、多请求、过期和消费验证在迁移后的链路重跑。

本地不再提供本次旧 guard 迁移专用的手动回退入口。安装失败时仍自动恢复原服务和配置。历史源码由 Git 保留，线上旧 binary 和私有配置快照保留在服务器。

本次临时目标目录、测试/构建容器、上传暂存和新拉取且仅供本次使用的镜像在验收后删除。凭据不下载、不打印、不提交。

## 已迁移主机的日常升级

已在运行 `agent-hook-policy` 的主机使用 `--upgrade`，不要再次执行初次 cutover。暂存目录包含已验收的 `agent-hook-cli`、本目录 `install.py` / `skill_access.py`，以及桥接安装器的 `bridge_install.py`。

```sh
python3 /root/hermes-unified-stage/install.py --upgrade --source /root/hermes-unified-stage
```

升级只切换 policy 的独立 release，不重写环境文件、凭据、gateway 配置或技能权限补丁。先记录原 release/build 和服务活动状态，短暂停止原本活动的 gateway/bridge/policy，切换后按 policy → bridge polling → gateway 顺序恢复，并核对新 build ID。异常自动恢复原 release；手动恢复使用输出的 `rollback_snapshot`：

```sh
python3 /opt/agent-hook-policy/current/install.py --rollback /opt/agent-hook-policy/snapshots/<snapshot>
```

TG bridge 单独使用 `deploy/hermes-bridge/install.py --upgrade`，保留现有 durable spool。新桥支持旧文案和新结构化审批元数据；先升级桥，再升级 policy。发布后在服务器用 `scripts/test-experience.py --policy-only --cli <binary> --bridge-dir <bridge-dir>` 启动临时端口验证，测试不连接 Telegram、不执行载荷命令、不写真实会话/记忆。

只清理核对过的本项目旧 release/暂存包，保留当前版本及一份可用回滚快照与它引用的版本；不要清除共享队列、凭据或生产记忆。
