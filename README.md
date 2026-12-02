# ZTONET — 高性能原生 ZeroTierOne 控制器管理平台

ZTONET 是一款面向自建 **ZeroTierOne** 私有控制器的高性能 Web 管理平台，采用 **Go 单二进制 + 嵌入式 SQLite (WAL) + 内嵌静态前端 (`go:embed`)** 架构，以 **GPL-3.0** 协议开源。

本项目针对传统控制器面板（如旧版 `ztnet`）在实际运维中的痛点进行了底层重构：

| 对比项 | 传统 Node/Next.js + PostgreSQL 方案 | ZTONET（Go + SQLite 单二进制） |
| --- | --- | --- |
| **常驻内存占用** | 500 MB – 1 GB+ | **约 15 – 35 MB** |
| **原生部署依赖** | Node.js、Docker、PostgreSQL、外部 `ztmkworld` | **零外部依赖，单一可执行文件 + `systemd`** |
| **默认界面语言** | 英文为主、中文翻译不全 | **纯原生简体中文** |
| **最高权限模型** | 多名 `ADMIN` 平级，无唯一所有者 | **数据库级唯一 `SUPER_ADMIN` → `ADMIN` → `USER` → `READ_ONLY`** |
| **设备在线与离线时长** | 忽略 `path.lastReceive`，把 243–500s 离线僵尸状态误判为中继且时间偏差 8–18 分钟 | **高频轻量后台状态机 + 精确追踪 `lastReceive` + 可选控制器心跳补丁** |
| **界面风格** | 单一固定样式 | **一键切换新版 ZeroTier Central 标签布局 ⇄ 经典旧版 `my.zerotier.com` 单页布局** |

---

## 核心特性

1. **精准的设备连接状态与离线时长追踪（双模式兼容）**
   - **默认标准模式（100% 兼容任何未修改的 ZeroTierOne）**：
     - 后台轻量协程每 10–15 秒自动采集 `/status` 与 `/peer`，并通过 **SSE (Server-Sent Events)** 实时推送至浏览器。
     - 直接读取 ZeroTierOne 每个活跃路径的真实数据包时间戳 `path.lastReceive`，精准区分 **控制器本机 / 直连·内网 (LAN) / 直连·公网 (WAN) / 中继 (Relay) / 离线**。
     - 通过状态机自动识别 ZeroTierOne 在设备断开后 135s–243s 路径静默期与 243s–500s 拓扑淘汰窗口，**彻底杜绝离线设备误报“中继”或虚假刷新最后在线时间**。
     - 离线设备实时显示 **“已离线 X 分钟 / X 小时 Y 分 / X 天”**，悬停展示精确时间戳。
   - **可选扩展心跳模式（ZeroTierOne 1.16.2 可选补丁）**：
     - 仓库附带约 30 行的轻量补丁 [`patches/zerotier-one-telemetry.patch`](patches/zerotier-one-telemetry.patch)，只读暴露控制器内部 `_memberStatus.lastRequestTime`。
     - ZTONET 自动检测该扩展字段：启用后，即便是**纯中继节点**也可实现按网络区分、约 2 分钟内精准判定离线并锁定精确心跳时间；未打补丁时无缝回退至标准精确状态机。

2. **严格的唯一超级管理员权限体系**
   - **超级管理员（`SUPER_ADMIN`）**：通过 SQLite 部分唯一索引 `idx_users_single_super_admin` 从数据库层强制保证全系统仅存在一位；首次启动向导创建，不可被任何人删除或降级；**唯一有权**提升普通用户为管理员、撤销管理员降为普通用户，或通过密码校验将所有权原子转让给其他账号。
   - **管理员（`ADMIN`）**：管理普通用户、只读用户、邀请链接、网络运维、日志与备份创建，无权干预超级管理员及其他管理员或核心底层配置。
   - **普通用户（`USER`）与只读用户（`READ_ONLY`）**：管理个人网络（受用户组配额限制）或参与组织协作。

3. **双风格 UI 一键切换（新版 + 经典旧版 ZeroTier Central）**
   - **新版 ZeroTier Central 风格**：左侧固定导航栏 + 网络内多标签页（成员设备 / 路由与 IP / 流量规则 / 基本与高级设置）。
   - **经典旧版 `my.zerotier.com` 风格**：顶部简洁水平导航 + 全宽单页折叠分区（设置 / 路由与 IP / 成员列表 + 扳手高级抽屉 / 流量规则 / 高级管理），支持快速锚点定位与明暗主题切换。

4. **全功能内置（零外部工具链依赖）**
   - **纯 Go ZeroTier Flow Rules 编译器**：内置完整规则编译器（支持 `macro`/`tag`/`cap`/`ethertype`/`ipprotocol`/`sport`/`dport`/`chr`/`tee`/`redirect` 等全部语法）、实时语法校验、常用中文模板与成员 Tag/Capability 可视化分配。
   - **纯 Go Planet / Moon 构建器**：无需外部 `ztmkworld` 二进制，在线配置多根服务器 IPv4/IPv6 端点并完成 ZeroTier C25519 签名，支持下载 `planet` / `000000xxxx.moon` 或一键备份并应用至本地 ZeroTierOne。
   - **组织与多用户协作**：组织网络、组织内角色（所有者 / 管理员 / 成员 / 只读）、组织邀请链接与组织操作审计。
   - **完整安全与运维套件**：TOTP 二次验证（含 8 组恢复码）、OIDC / SSO 单点登录、SMTP 邮件通知（支持邀请/密码重置/新设备告警）、设备上下线历史记录、系统操作审计日志、事件 Webhook、REST API (`/api/v1/*`) 与 API Token、一致性 `.tar.gz` 一键备份与恢复。
   - **ZTNET PostgreSQL 无缝迁移**：支持 Web 界面与命令行 (`ztonet migrate-ztnet`) 直接从旧 `ztnet` 的 PostgreSQL 数据库导入用户（**完整保留原 bcrypt 登录密码无需重置**）、组织、网络、流量规则、路由备注、成员名称/备注/自定义标签等数据。

---

## 快速构建与原生部署

### 1. 编译单二进制（需要 Go 1.24+ 与 Node.js 20+，运行时零依赖）

```bash
git clone https://github.com/KingwithQueen/ZTONET.git
cd ZTONET
make build
```

跨平台编译（纯 Go 无 CGO 依赖）：

```bash
make build-linux-amd64   # 生成 dist/ztonet-linux-amd64
make build-linux-arm64   # 生成 dist/ztonet-linux-arm64
```

### 2. 原生 Linux (`systemd`) 一键安装

兼容 RHEL / CentOS Stream / Rocky / AlmaLinux / openSUSE / SLES / Debian / Ubuntu：

```bash
chmod +x deploy/install.sh
sudo ./deploy/install.sh
```

默认监听 `http://<服务器IP>:3000`，首次打开浏览器将自动进入**唯一超级管理员初始化向导**。
若已安装本地 `zerotier-one`，ZTONET 会自动读取 `/var/lib/zerotier-one/authtoken.secret` 完成对接。

**原生平滑升级（保留现有 `/var/lib/ztonet` 数据与 `/etc/ztonet/ztonet.env` 配置）：**

```bash
cd /path/to/ZTONET
git pull origin 主要
make build
sudo ./deploy/install.sh
```

### 3. 从现有 ZTNET (PostgreSQL) 迁移

可在超级管理员 Web 后台 **「系统管理 → 备份与 ZTNET 迁移」** 中可视化预览并导入，也可在终端运行：

```bash
# 仅预览可迁移数量（不写入）
ztonet migrate-ztnet --dry-run --dsn "postgres://postgres:password@127.0.0.1:5432/ztnet?sslmode=disable"

# 执行正式迁移（幂等操作，保留用户原密码）
ztonet migrate-ztnet --dsn "postgres://postgres:password@127.0.0.1:5432/ztnet?sslmode=disable"
```

### 4. 可选：应用 ZeroTierOne 扩展心跳补丁

若您自行编译 ZeroTierOne `1.16.2`（例如自定义 Planet 发行版），可按需应用补丁以获得纯中继设备的按网络精确心跳时间：

```bash
cd /path/to/ZeroTierOne
git apply /path/to/ZTONET/patches/zerotier-one-telemetry.patch
# 重新编译并重启 zerotier-one 后，ZTONET 将自动识别并切换为“扩展心跳精确模式”
```

### 5. 常用命令行维护工具

```bash
ztonet serve                                  # 启动 Web 服务
ztonet backup --include-controller            # 创建数据库 + controller.d 一致性备份
ztonet restore --file /path/to/backup.tar.gz  # 从备份恢复数据库
ztonet reset-superadmin --password 'NewPass!' # 忘记密码时重置唯一超级管理员密码
ztonet version                                # 查看版本号
```

---

## REST API (`/api/v1`)

在「个人设置」中生成 API Token 后，通过 `Authorization: Bearer <TOKEN>` 或 `X-API-Key: <TOKEN>` 调用：

- `GET /api/v1/status` — 控制器健康状态与当前用户
- `GET /api/v1/network` / `POST /api/v1/network` — 获取 / 创建网络
- `GET /api/v1/network/{nwid}` / `POST /api/v1/network/{nwid}` / `DELETE /api/v1/network/{nwid}` — 查询 / 更新 / 删除网络
- `GET /api/v1/network/{nwid}/member` — 获取网络成员及精确连接状态、最后在线时间
- `GET /api/v1/network/{nwid}/member/{nodeId}` / `POST ...` / `DELETE ...` — 查询 / 授权与配置 / 删除成员
- `GET /api/v1/org` — 获取所属组织列表

---

## 开源协议

本项目基于 **GNU General Public License v3.0 (GPL-3.0)** 协议发布，详情见 [LICENSE](LICENSE)。
