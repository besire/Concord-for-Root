<div align="center">

# Concord for Root

**纯 Rust 控制器 · 纯 Rust 核心 · 单 ZIP 零伴侣 APK 的 Android KernelSU 双栈透明代理模块**

[![Platform](https://img.shields.io/badge/Android-arm64%20%7C%20API%2024%2B-3DDC84?logo=android&logoColor=white)](#环境要求与已知边界)
[![Root](https://img.shields.io/badge/Root-KernelSU%20%7C%20SukiSU-0A66C2)](#快速开始)
[![Runtime](https://img.shields.io/badge/Stack-Pure%20Rust%20%7C%20Zero%20APK-DEA584?logo=rust&logoColor=white)](#为什么做-concord-for-root)
[![Version](https://img.shields.io/badge/Release-0.1.0--alpha.9-orange)](#快速开始)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

[界面预览](#界面预览) · [核心亮点](#核心亮点) · [对比传统方案](#为什么做-concord-for-root) · [快速开始](#快速开始) · [数据面架构](#数据面架构) · [从源码构建](#从源码构建) · [已知边界](#环境要求与已知边界)

</div>

---

**Concord for Root** 是一个为 KernelSU / SukiSU 设计的单机 Root 透明代理模块：一个 ZIP 包内集成独立的纯 Rust 代理核心（[Concord](https://github.com/concord-net/concord)）、纯 Rust 原生控制器 `ctl` 与零外链离线 WebUI。

无需安装伴侣 APK，无需维护脆弱的 Shell 规则脚本，首装默认关闭、卸载干净无残留。

> [!NOTE]
> 当前处于 **`alpha` 公开测试阶段**。已在 Android 17（Linux 6.12 / HyperOS / SukiSU Ultra）完成全链路真机闭环验收（双栈 TPROXY 数据 + DNS、纯 5G IPv6、小米双开多用户、开机自启与 `netd` 重启秒级自愈）；跨机型与更多 ROM 适配正在持续推进，欢迎提 Issue 反馈设备环境。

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

## 为什么做 Concord for Root？

市面上主流 Root 透明代理模块大多采用「Shell 脚本 + Go 核心」的架构。在 Android 15–17 新内核与魔改 ROM 上，Shell 脚本容易遇到冻结器挂死、规则半吊子残留、多用户双开漏抓和 `netd` 重启掉规则等问题。**Concord for Root 选择用纯 Rust 从底重写整个控制面：**

| 维度 | 传统 Shell + Go 核心模块 | Concord for Root |
|---|---|---|
| **控制面实现** | `sh / awk / grep` 拼装规则，异常退出易留脏规则 | 纯 Rust 单一静态二进制 `ctl`，带预写日志（journal）与逐级逆操作回滚 |
| **代理核心与占用** | Go 运行时核心（mihomo / sing-box） | 纯 Rust Concord 核心，无 Go 运行时，真机稳态约 `18–25 MB` RSS |
| **管理界面** | 纯手改配置或额外安装伴侣 APK | 模块 ZIP 内置原生风格离线 WebUI，零 APK、零外部静态资源 |
| **无 `xt_addrtype` / CT zone 的透明 DNS** | 常退回 `nat REDIRECT` 或干脆全局禁 IPv6 | 纯双栈 `TPROXY 53` → Concord 原生 `type: dns` + `0:3005` 隔离，**零 `nat` 表依赖、保留完整 IPv6** |
| **Android 冻结器与 `netd` 重启** | 后台常被 cgroup v2 冻结，`zygote/netd` 重启后规则易丢 | 启动自动脱离 `apps/uid_*` 冻结组；Netlink 监听 `netd` 规则重置，**秒级自动重建恢复** |
| **防泄流与异常恢复** | 核心崩溃后多需手工排查或重跑脚本 | 独立 `guardian` 进程自动清理；支持白名单可选「异常阻断（fail-closed）」 |

## 核心亮点

- **双栈纯 TPROXY 数据 + 设备级透明 DNS**
  - 原生支持 IPv4 / IPv6 TCP & UDP 透明转发，无 `xt_addrtype` 和 `CONFIG_NF_CONNTRACK_ZONES` 的新内核也能直接跑通。
  - 提供 **系统 DNS**（默认兼容 + 嗅探覆写）与 **设备 DNS**（全机双栈 `TPROXY 53` → `redir-host`，节点域名走独立国内 IP DoH 杜绝自举死锁，海外域名走代理 DoH，严禁运营商明文 DNS 进入竞速池）两档。
  - 自动处理 Android `tcp_fwmark_accept=1` 回环（每会话 `mangle INPUT` 私链精确清标）与 `pref 9000` 优先级（确保局域网路由器 DNS 不会被 `lookup main` 截胡）。
- **多用户与分身/双开原生支持**
  - 按 `user:package` 保存应用名单（向后兼容裸包名即机主 user 0），自动枚举工作资料与小米/HyperOS 双开用户（如 `99910xxx`）的完整 UID，合并连续 UID 段减少 iptables 规则条数。
- **贴近 FlClash 的日常管理深度**
  - **多配置管理**：支持 Clash YAML、分享链接与 Base64 导入，原地更新订阅、经当前代理更新、一键回滚上一版；原生保留订阅里的 `select / url-test / fallback / load-balance / smart` 策略组，不强拆 AI 与 Google。
  - **宽容的协议与规则集兼容**：支持 `ss / vmess / vless / trojan / hysteria2 / tuic / anytls / mieru / ssr / snell / naive / socks5 / http` 等核心原生协议及 `port-range`、`filter / exclude-filter`、`HTTPS / inline` `rule-providers` 与 `RULE-SET`。
  - **可视化排障**：活动连接列表（一键加分流覆写规则）、独立区分的 Data / DNS 双栈内核命中计数、回环 SOCKS5 诊断自检、运行事件日志与私人 DNS / VPN 冲突提示。
- **事件驱动的切网与自愈**
  - 监督进程通过 `NETLINK_ROUTE` 监听地址与路由规则变更（零周期轮询省电）：Wi-Fi ↔ 5G 切换自动清理失效旧 IP 连接，遇到开机二次 `zygote/netd` 重启清空策略路由时自动重建并验证通过。

## 快速开始

### 1. 下载并校验模块
前往 [Releases](../../releases) 下载最新 `Concord-for-Root-*-arm64.zip` 与 `SHA256SUMS`，核对哈希一致。

> 刷入前请先停止并关闭手机上的 VPN 及其他透明代理模块（如 Surfing / Box4Magisk），避免 TPROXY 端口或策略路由冲突。

### 2. 刷入并重启
在 KernelSU / SukiSU、Magisk 或 APatch 管理器中安装 ZIP 并重启手机。按 [Magisk 官方安装规范](https://topjohnwu.github.io/Magisk/guides.html#magisk-module-installer)，管理器安装无需 `META-INF`，此包不支持 recovery 刷入。
- Magisk 本身不提供模块 WebUI。导入和管理配置需使用兼容的第三方 WebUI 应用。配置就绪后，也可以用管理器的操作按钮执行 `action.sh`，运行时停止，停止时启动。
- 模块遵循**首装关闭原则**：重启后不会篡改网络，等待你完成配置后手动开启。

### 3. 导入配置并启动
1. 在管理器中打开 **Concord for Root** 模块的 WebUI；
2. 在首页或「配置」页导入订阅链接（HTTPS）、配置文件或节点链接；
3. 按需进入「应用访问控制」配置白/黑名单，或在「设置 → 网络与 DNS」开启 **设备 DNS** 与 **同时代理 IPv6**；
4. 返回首页点击启动，进入「设置 → 诊断与自检」确认内核计数增长与回环自检通过即可日用。

## 数据面架构

采用单 fwmark（`0x6000000/0xf000000`）、单路由表（`table 17892`）、`pref 9000` 与精简 4–5 条 mangle 私链（`system` 模式 4 条，`device` 模式 5 条）：

```mermaid
flowchart TD
    OUT[mangle OUTPUT] -->|device 模式 TCP/UDP 53| D[CFR_id_D · 豁免 0:3005 / lo / 127.0.0.0/8]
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

项目采用完全可复现的离线构建链（同时提供 GitHub Actions 自动化构建与校验）。

**构建依赖**（需在 Linux x86_64 或 WSL Ubuntu 24.04 的 Linux 文件系统下执行）：
- 锁定版本见 [sources.lock.json](sources.lock.json)：Rust `1.100.0`（含 `aarch64-linux-android` 目标）、Android NDK `r28c`、`clang / cmake / ninja / python3`、校验过的 Concord 上游源码包 `work/src.tgz`。

```bash
# 全量构建（核心 + 控制器 + 单测 + 双端 Clippy + 模块 ZIP + 源码包 + 校验清单）
bash tools/build.sh

# 验证产出物完整性与纯 Rust 边界
python3 -B tools/release_guard.py
(cd dist && sha256sum -c SHA256SUMS)
```

只改控制器代码时的快速回归：
```bash
bash tools/controller.sh
```

详细构建环境配置与 111 项 Rust 单测 / 80 项网络契约 / 15 项恢复窗口 / Playwright UI 回归说明见 [TESTING.md](TESTING.md)。

## 环境要求与已知边界

### 运行要求
- **架构与系统**：`arm64-v8a`，Android 7.0（API 24）及以上，已安装支持模块 WebUI 的 KernelSU / SukiSU（提供 BusyBox）。
- **内核能力**：`iptables-legacy`（`mangle` 表、`owner`、`mark`、`TPROXY`）、策略路由（`0: lookup local` 优先）；开启双栈需对应 `ip6tables` 与 IPv6 策略路由。**不依赖 `xt_addrtype` 和 `CONFIG_NF_CONNTRACK_ZONES`**。

### 当前真机已验证环境
- Redmi `25102RKBEC` · Android 17 / HyperOS · Linux `6.12.69` · SukiSU Ultra (`ksud 4.1.3`) · SELinux Enforcing
  - 已实测通过：Wi-Fi 双栈 TPROXY 数据 & 设备 DNS、局域网路由器 DNS、纯 5G IPv6 HTTPS & DNS、小米双开多用户（`99910xxx`）、Wi-Fi ↔ 5G 切网恢复、开机自动接管与模拟 `netd` 清规则自动自愈。

### 已知边界（规划中 / 暂未包含）
- 暂仅支持 `iptables-legacy`，尚未适配纯 `nftables` 环境；
- 暂未内置 `Fake-IP`、全量 `GEOIP / GEOSITE` 数据库、`proxy-providers`、`TUN` 模式、热点共享代理及 Android 原生下拉磁贴；
- **关于私人 DNS（DoT / DoH3）**：模块不会修改系统私人 DNS 设置或暴力封堵 `853` 端口，若开启私人 DNS 可能绕过本机 53 透明接管，面板会如实展示当前状态；
- **安全提醒**：运行数据存放在 `/data/adb/concord_root`（目录 `0700`、凭据与配置 `0600`），包含明文订阅与节点密钥。**反馈 Issue 时请务必脱敏，切勿粘贴订阅链接、节点地址或此目录内容。**

## 许可证与致谢

- 本项目遵循 **GNU GPL-3.0-or-later** 开源协议（见根目录 [LICENSE](LICENSE)）；打包产物内同步保留上游 Concord 许可证及完整的第三方依赖声明（`licenses/concord/`），同版 `-source.zip` 附带锁定构建脚本、锁文件与校验过的上游归档。
- 感谢 [Concord](https://github.com/concord-net/concord) 提供高性能纯 Rust 代理核心，感谢 [KernelSU](https://github.com/tiann/KernelSU) 生态，也感谢 FlClash、Surfing 等优秀社区项目在交互设计与 Android 透明代理实践上的启发。
