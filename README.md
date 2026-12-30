<div align="center">

# Concord for Root

**Android 双栈透明代理模块 · Rust 控制器与 Concord 核心 · 单 ZIP 安装**

[![Platform](https://img.shields.io/badge/Android-arm64%20%7C%20API%2024%2B-3DDC84?logo=android&logoColor=white)](#环境要求与已知边界)
[![Root](https://img.shields.io/badge/Root-KernelSU%20%7C%20Magisk%20%7C%20APatch-0A66C2)](#快速开始)
[![Version](https://img.shields.io/badge/Release-0.2.0--beta.2-orange)](#快速开始)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

[界面预览](#界面预览) · [核心亮点](#核心亮点) · [快速开始](#快速开始) · [数据面架构](#数据面架构) · [从源码构建](#从源码构建) · [已知边界](#环境要求与已知边界)

</div>

---

**Concord for Root** 可通过 KernelSU / SukiSU、Magisk 或 APatch 管理器安装。一个 ZIP 内含 [Concord](https://github.com/concord-net/concord) 代理核心、Rust 控制器 `ctl`、离线 WebUI 和地理分流数据。首次安装默认关闭。

> [!NOTE]
> 当前处于 **`beta` 公开测试阶段**。本版已在 Android 15 模拟器（KernelSU）上验证，尚未在真机验证。详见[更新日志](CHANGELOG.md)。
>
> 此前版本已在 Android 17（Linux 6.12 / HyperOS / SukiSU Ultra）完成全链路真机闭环验收（双栈 TPROXY 数据 + DNS、纯 5G IPv6、小米双开多用户、开机自启与 `netd` 重启秒级自愈）；跨机型与更多 ROM 适配正在持续推进，欢迎提 Issue 反馈设备环境。

## 界面预览

离线面板内置于模块 ZIP，界面交互参考 FlClash 习惯，直接通过 KernelSU WebUI 打开，支持亮/暗色主题与手机端直接点选应用（无需手填包名）。

<table>
  <tr>
    <td align="center" width="25%">
      <img src="docs/images/dashboard.png" alt="仪表盘" width="210" /><br />
      <b>仪表盘</b><br />
      <sub>运行态、核心内存、快捷控制与出站模式</sub>
    </td>
    <td align="center" width="25%">
      <img src="docs/images/proxies.png" alt="策略组与测速" width="210" /><br />
      <b>策略组与测速</b><br />
      <sub>随订阅生成策略组、延迟测速与排序</sub>
    </td>
    <td align="center" width="25%">
      <img src="docs/images/apps.png" alt="应用访问控制" width="210" /><br />
      <b>应用访问控制</b><br />
      <sub>白/黑名单、多用户与双开直接点选</sub>
    </td>
    <td align="center" width="25%">
      <img src="docs/images/network.png" alt="网络与设备 DNS" width="210" /><br />
      <b>网络与设备 DNS</b><br />
      <sub>双栈 IPv4/IPv6、透明设备 DNS 与异常阻断</sub>
    </td>
  </tr>
</table>

> 想先在电脑浏览器里体验完整交互？可从 Release 附件下载独立的 `Concord-Preview.html`（内置虚拟演示数据，完全离线运行）。

## 核心亮点

- **双栈纯 TPROXY 数据 + 设备级透明 DNS**
  - 原生支持 IPv4 / IPv6 TCP & UDP 透明转发，无 `xt_addrtype` 和 `CONFIG_NF_CONNTRACK_ZONES` 的新内核也能直接跑通。
  - 默认使用 **系统 DNS**。**设备 DNS** 接管双栈明文 53，使用 `redir-host` 和加密上游。仅在代理全部应用时可选 **fake-ip**，系统进程和应用访问临时地址时都由核心按原域名分流。Wi-Fi 和蜂窝网络直连设置也适用于明文 DNS。
  - 自动处理 Android `tcp_fwmark_accept=1` 回环（每会话 `mangle INPUT` 私链精确清标）与 `pref 9000` 优先级（确保局域网路由器 DNS 不会被 `lookup main` 截胡）。
- **多用户与分身/双开原生支持**
  - 按 `user:package` 保存应用名单（向后兼容裸包名即机主 user 0），自动枚举工作资料与小米/HyperOS 双开用户（如 `99910xxx`）的完整 UID，合并连续 UID 段减少 iptables 规则条数。
- **贴近 FlClash 的日常管理深度**
  - **多配置管理**：支持 Clash YAML、分享链接与 Base64 导入，原地更新订阅、经当前代理更新、一键回滚上一版；原生保留订阅里的 `select / url-test / fallback / load-balance / smart` 策略组，不强拆 AI 与 Google。
  - **宽容的协议与规则集兼容**：支持 `ss / vmess / vless / trojan / hysteria2 / tuic / anytls / mieru / ssr / snell / naive / socks5 / http` 等核心原生协议及 `port-range`、`filter / exclude-filter`、`HTTPS / inline / file` `rule-providers` 与 `RULE-SET`。
  - **可视化排障**：活动连接列表（一键加分流覆写规则）、独立区分的 Data / DNS 双栈内核命中计数、回环 SOCKS5 诊断自检、运行事件日志与私人 DNS / VPN 冲突提示。
- **事件驱动的切网与自愈**
  - 监督进程通过 `NETLINK_ROUTE` 监听地址与路由规则变更，切网时清理失效旧 IP 连接，发现策略路由丢失时尝试重建。

## 快速开始

### 1. 下载并校验模块
前往 [Releases](../../releases) 下载最新 `Concord-for-Root-*-arm64.zip` 与 `SHA256SUMS`，核对哈希一致。

支持 `updateJson` 的管理器可通过 [update.json](update.json) 检查更新。预发布版也使用对应标签的下载地址。发布工作流在附件上传成功后才更新 main 上的版本信息。

> 刷入前请先停止并关闭手机上的 VPN 及其他透明代理模块（如 Surfing / Box4Magisk），避免 TPROXY 端口或策略路由冲突。

### 2. 刷入并重启
在 KernelSU / SukiSU、Magisk 或 APatch 管理器中安装 ZIP 并重启手机。按 [Magisk 官方安装规范](https://topjohnwu.github.io/Magisk/guides.html#magisk-module-installer)，管理器安装无需 `META-INF`，此包不支持 recovery 刷入。
- 安装或升级会把 `geoip.metadb` 和 `GeoSite.dat` 移到 `/data/adb/concord_root/runtime/`，首次使用 GEOIP、GEOSITE 规则无需从 GitHub 下载这两份数据。
- 可选安装同一发布页的 `Concord-版本号.apk`。给 Concord 授予 Root 权限后，从桌面打开模块面板，在系统快捷设置中添加 Concord 磁贴即可查看状态、一键启停。APK 读取已安装应用的名称和图标，不申请联网权限。卸载 APK 不影响模块。
- Magisk 本身不提供模块 WebUI，可以使用上述 APK 或兼容的第三方 WebUI 应用。
- 配置就绪后，可用管理器的操作按钮执行 `action.sh`。服务已运行时停止，否则启动，结果以一行中文显示。

### 3. 导入配置并启动
1. 从 Concord 桌面图标、管理器或第三方 WebUI 应用打开 **Concord for Root**。
2. 在首页或「配置」页导入订阅链接（HTTPS）、配置文件或节点链接。若提示跳过了本地规则集，在该配置的「更多 → 本地规则集」中补充文件。
3. 按需进入「应用访问控制」配置白名单或黑名单。在「设置 → 网络与 DNS」选择 DNS 和 IPv6 处理方式，也可限定接管的 Wi-Fi 名称。新安装默认拒绝被接管应用的公网 IPv6，让支持回退的应用改走 IPv4，也可选择代理或直连。
4. 返回首页点击启动。首次启动时选「推荐」会启用设备 DNS 并拒绝公网 IPv6。进入「设置 → 诊断与自检」确认内核计数增长与回环自检通过即可日用。

## 数据面架构

应用流量采用单 fwmark（`0x6000000/0xf000000`）、单路由表（`table 17892`）和 `pref 9000`。系统 DNS 模式使用 4 条 mangle 私链，设备 DNS 和 fake-ip 模式各使用 5 条。开启热点共享代理后再增加 1 条。

```mermaid
flowchart TD
    OUT[mangle OUTPUT] -->|设备 DNS 或 fake-ip · TCP/UDP 53| D[CFR_id_D · 豁免核心 / 回环 / tun / 直连接口]
    OUT -->|应用业务流量| U[CFR_id_U · 多用户完整 UID 名单]
    U --> O[CFR_id_O · 豁免 0:3005 / lo / 私网与过滤规则]
    D -->|MARK 0x6000000| R[ip rule pref 9000 -> table 17892 local dev lo]
    O -->|!dport 53 MARK 0x6000000| R
    R --> PRE[mangle PREROUTING -i lo]
    PRE --> I[CFR_id_I · 按规则独立计数]
    I -->|dport 53| DNS[TPROXY :11053 -> Concord type:dns]
    I -->|!dport 53| DATA[TPROXY :17892 -> Concord 透明代理]
    DNS --> L[mangle INPUT -i lo · CFR_id_L 清除本模块 mark 位]
    DATA --> L
    L --> CORE[Concord Core · UID 0 / GID 3005 net_admin]
```

更多设计与恢复机制请阅读：
- [架构、事务与崩溃恢复设计](docs/ARCHITECTURE.md)
- [测试矩阵与真机验证方法](TESTING.md)
- [版本路线图](PLAN.md)
- [上游版本与工具链锁定清单](sources.lock.json)

## 从源码构建

在 Ubuntu 24.04 x86_64 或 WSL 的 Linux 文件系统下构建。按 [sources.lock.json](sources.lock.json) 准备 Rust `1.100.0`（含 `aarch64-linux-android` 目标）、Android NDK `r28c`、Clang 21、CMake、Ninja、Python 3 和 Cargo 依赖。

同版 `-source.zip` 已包含 `work/src.tgz`、`work/geoip.metadb` 和 `work/GeoSite.dat`。从仓库检出时，GitHub Actions 在联网准备阶段用 [ci_setup.sh](tools/ci_setup.sh) 下载并校验这些输入。准备完成后离线执行以下命令。

```bash
# 全量构建（核心 + 控制器 + 单测 + 双端 Clippy + 模块 ZIP + 源码包 + 校验清单）
bash tools/build.sh

# 验证产出物完整性与构建边界
python3 -B tools/release_guard.py
(cd dist && sha256sum -c SHA256SUMS)
```

只改控制器代码时的快速回归：
```bash
bash tools/controller.sh
```

[CI](.github/workflows/ci.yml) 在 Ubuntu 24.04 上分别用 nft 和 legacy 两种 iptables 后端运行模块、订阅、网络、保护和恢复测试。复测步骤见 [TESTING.md](TESTING.md)。

[上游同步](.github/workflows/sync-upstream.yml) 每天检查 Concord，构建和测试通过后提交注明上游版本和提交的 PR。维护者审核合并后，推送与模块版本一致的 `v` 标签触发[发布](.github/workflows/release.yml)。

## 环境要求与已知边界

### 可安装的最低版本与运行要求
- 安装脚本要求 `arm64-v8a`、Android 7.0（API 24）及以上。该门槛仅表示允许安装，已验证的设备另列如下。
- 管理器需提供 BusyBox。接管流量需要 `iptables` 的 `mangle` 表、`owner`、`mark`、`TPROXY` 和策略路由（`0: lookup local` 优先）。代理 IPv6 或接管设备 DNS 还需 `ip6tables` 和 IPv6 策略路由。拒绝 IPv6 需要 `ip6tables` 的 `filter` 表支持 `REJECT`。

### 此前版本的真机验证环境
- Redmi `25102RKBEC` · Android 17 / HyperOS · Linux `6.12.69` · SukiSU Ultra (`ksud 4.1.3`) · SELinux Enforcing
  - 已实测通过：Wi-Fi 双栈 TPROXY 数据 & 设备 DNS、局域网路由器 DNS、纯 5G IPv6 HTTPS & DNS、小米双开多用户（`99910xxx`）、Wi-Fi ↔ 5G 切网恢复、开机自动接管与模拟 `netd` 清规则自动自愈。

### 已知边界（规划中 / 暂未包含）
- CI 的 nft 测试使用 `iptables-nft` 兼容接口。模块仍需 `iptables` 命令，不能直接使用只有 `nft` 命令的环境。
- 暂未内置 `proxy-providers`、`TUN` 模式及 Android 原生下拉磁贴。
- **关于私人 DNS（DoT / DoH3）**：模块不会修改系统私人 DNS 设置或暴力封堵 `853` 端口，若开启私人 DNS 可能绕过本机 53 透明接管，面板会如实展示当前状态；
- **安全提醒**：运行数据存放在 `/data/adb/concord_root`（目录 `0700`、凭据与配置 `0600`），包含明文订阅与节点密钥。**反馈 Issue 时请务必脱敏，切勿粘贴订阅链接、节点地址或此目录内容。**

## 许可证与致谢

- 两份地理数据来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)，安装包附带其 [GPL-3.0 许可证](https://github.com/MetaCubeX/meta-rules-dat/blob/1c2632157e3aa3e80c66d0ac74a9bc620a61e18d/LICENSE)（`licenses/meta-rules-dat/LICENSE`）。
- 本项目遵循 **GNU GPL-3.0-or-later** 开源协议（见根目录 [LICENSE](LICENSE)）；打包产物内同步保留上游 Concord 许可证及完整的第三方依赖声明（`licenses/concord/`），同版 `-source.zip` 附带锁定构建脚本、锁文件与校验过的上游归档。
- 感谢 [Concord](https://github.com/concord-net/concord) 提供高性能纯 Rust 代理核心，感谢 [KernelSU](https://github.com/tiann/KernelSU) 生态，也感谢 FlClash、Surfing 等优秀社区项目在交互设计与 Android 透明代理实践上的启发。
