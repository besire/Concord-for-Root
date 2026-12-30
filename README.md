<div align="center">

<img src="docs/images/banner.png" alt="Concord for Root：装一个模块，手机应用就能走代理" width="100%" />

[![Release](https://img.shields.io/badge/Release-0.2.0--beta.2-orange)](../../releases/latest)
[![Android](https://img.shields.io/badge/Android-7.0%2B%20%C2%B7%20arm64-3DDC84?logo=android&logoColor=white)](#兼容性与限制)
[![Root](https://img.shields.io/badge/Root-KernelSU%20%C2%B7%20Magisk%20%C2%B7%20APatch-0A66C2)](#快速开始)
[![CI](https://github.com/besire/Concord-for-Root/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/besire/Concord-for-Root/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

**[下载最新版](../../releases/latest)** · [快速开始](#快速开始) · [功能](#功能) · [常见问题](#常见问题) · [工作原理](#工作原理) · [更新日志](CHANGELOG.md)

</div>

Concord for Root 是一个 Android 透明代理模块。刷入后不占用系统 VPN，由内核规则把应用流量交给 [Concord](https://github.com/concord-net/concord) 核心，再按你的订阅分流。

安装包自带代理核心、Rust 控制器、离线面板和地理分流数据，不需要再下载其他组件。首次安装默认关闭，由你导入配置后手动启动。

> [!NOTE]
> 0.2.0-beta.2 已在 Android 15 模拟器（KernelSU）上验证，尚未在真机验证。欢迎[提交 Issue](../../issues) 反馈机型、系统版本和 Root 方案。

## 界面

<table>
  <tr>
    <td align="center" width="25%"><img src="docs/images/dashboard.png" alt="仪表盘" /></td>
    <td align="center" width="25%"><img src="docs/images/proxies.png" alt="代理" /></td>
    <td align="center" width="25%"><img src="docs/images/apps.png" alt="应用访问控制" /></td>
    <td align="center" width="25%"><img src="docs/images/network.png" alt="网络与 DNS" /></td>
  </tr>
  <tr>
    <td align="center"><b>仪表盘</b><br /><sub>启停、网速、出站模式</sub></td>
    <td align="center"><b>代理</b><br /><sub>选节点、测延迟、搜索</sub></td>
    <td align="center"><b>应用访问控制</b><br /><sub>黑白名单，直接点选</sub></td>
    <td align="center"><b>网络与 DNS</b><br /><sub>IPv6、热点、Wi-Fi 名单</sub></td>
  </tr>
</table>

面板支持深色和浅色主题。想先在电脑上试试，可以从[发布页](../../releases/latest)下载 `Concord-Preview.html`，用浏览器打开即可，里面是示例数据，不会联网。

## 功能

| 功能 | 说明 |
|---|---|
| **应用分流** | 按黑名单或白名单决定哪些应用走代理。区分工作资料和双开应用，新装应用自动纳入范围。 |
| **配置管理** | 导入订阅、YAML 文件或节点链接，保存多份配置并随时切换。更新失败时保留原配置，也能退回上一份。 |
| **策略组** | 保留订阅里的 `select`、`url-test`、`fallback`、`load-balance` 和 `smart` 策略组，可手动选择或固定节点。 |
| **DNS** | 可沿用系统 DNS，也可由模块接管并使用加密上游。代理全部应用时还可选 fake-ip。 |
| **IPv6** | 可选代理、拒绝或直连。新安装默认拒绝，让支持回退的应用尽快改走 IPv4。 |
| **Wi-Fi 与热点** | 连上指定 Wi-Fi 时自动暂停，或只在指定 Wi-Fi 上接管。可让热点、USB 和蓝牙共享的设备一起走代理。 |
| **切网与恢复** | 切换网络后检查转发规则，丢失时自动重建。停止或核心异常退出时，撤销模块添加的规则。 |
| **异常阻断** | 可选。使用白名单时，代理意外中断后阻止名单内应用直接访问公网。 |
| **排错** | 查看活动连接、命中规则和运行日志，一键自检，并提示私人 DNS 或 VPN 冲突。 |

## 快速开始

> [!IMPORTANT]
> 刷入前请关闭手机上的 VPN，并停用 Surfing、Box for Magisk 等其他透明代理模块，避免规则冲突。

1. **下载**　从[发布页](../../releases/latest)下载 `Concord-for-Root-版本号-arm64.zip`，不要解压。
2. **安装**　在 KernelSU、SukiSU、Magisk 或 APatch 管理器中选择从本地安装，完成后重启手机。不支持在 Recovery 中刷入。
3. **打开面板**　在管理器的模块列表中打开 Concord for Root。Magisk 没有内置模块面板，请安装下面的配套应用。
4. **导入配置**　在首页添加订阅链接、配置文件或节点链接。
5. **启动**　点击首页的启动按钮。首次启动建议选“推荐”，它会启用设备 DNS 并拒绝公网 IPv6。

启动成功后，下次开机会自动运行。升级时直接覆盖安装，原有设置会保留。

### 可选的配套应用

发布页里的 `Concord-版本号.apk` 提供桌面图标和下拉磁贴，可以直接打开面板、一键启停。它需要 Root 授权，不申请联网权限。不安装或卸载它，都不影响模块运行。

## 支持的配置

| 类型 | 支持情况 |
|---|---|
| 订阅 | HTTPS 链接，内容可以是 Clash YAML、明文节点链接或 Base64 |
| 节点链接 | `ss` `vmess` `vless` `trojan` `hysteria2` `tuic` `anytls` `socks5` `http` |
| 代理集合 | HTTPS 远程 `proxy-providers` |
| 规则集 | HTTPS、内联和本地文件。缺少本地文件时会提示补选，暂不支持本地 `mrs` 文件 |
| 地理数据 | 内置 GeoIP 和 GeoSite，首次使用无需下载 |

导入时会重新生成监听端口、DNS 和控制密钥，原配置中的 TUN 和 DNS 设置不会生效。

## 常见问题

<details>
<summary><b>刷入后网络异常怎么办？</b></summary>
<br />

先在面板中停止服务，模块会撤销自己添加的规则。打不开面板时，在管理器中停用模块并重启手机。

</details>

<details>
<summary><b>服务已启动，但应用没有走代理？</b></summary>
<br />

依次检查：应用访问控制的名单是否正确，出站模式是否为“直连”，当前 Wi-Fi 是否在暂停名单里。然后到“设置 → 诊断与自检”检查。

</details>

<details>
<summary><b>需要关闭系统的私人 DNS 吗？</b></summary>
<br />

使用设备 DNS 或 fake-ip 时建议关闭。私人 DNS 走加密连接，可能绕过模块对 53 端口的接管。模块不会改动这项系统设置，只在面板中提示当前状态。

</details>

<details>
<summary><b>热点共享代理不生效？</b></summary>
<br />

开启后请关闭再重新打开热点，部分系统需要重启手机。

</details>

<details>
<summary><b>反馈问题时要注意什么？</b></summary>
<br />

请附上机型、系统版本、Root 方案和模块版本。运行数据保存在 `/data/adb/concord_root`，其中有明文订阅和节点密钥，**请勿上传这个目录，也不要粘贴订阅链接或节点地址**。

</details>

## 兼容性与限制

- **系统**：Android 7.0 及以上，仅支持 `arm64-v8a`。这是安装门槛，不代表每个版本都已验证。
- **内核**：需要 `iptables`、`TPROXY` 和策略路由。代理 IPv6 或接管设备 DNS 时，还需要 `ip6tables` 和 IPv6 策略路由。缺少所需能力时会启动失败并恢复原有网络。
- **不支持 TUN 模式**，也不能在只有 `nft` 命令的环境中使用。
- **共享 UID 的应用**只能一起走代理或一起直连，面板会标出来。

## 工作原理

```mermaid
flowchart LR
    A[应用流量] --> B{在接管范围内？}
    B -->|否| D[直接联网]
    B -->|是| C[内核规则标记并转交]
    C --> E[Concord 核心]
    E -->|按规则| F[代理节点]
    E -->|按规则| D
```

模块只运行 `ctl` 控制器和 `concord` 核心两个程序。`ctl` 添加规则时会逐步记录，停止、升级或中途出错时，再按记录撤销。

<details>
<summary><b>查看完整数据路径</b></summary>
<br />

被接管的流量使用标记 `0x6000000/0xf000000`、路由表 `17892` 和优先级 `9000`。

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

</details>

更多细节见[架构与恢复机制](docs/ARCHITECTURE.md)。

## 从源码构建

需要 Ubuntu 24.04 x86_64，或 WSL 中的 Linux 文件系统。工具链版本见 [sources.lock.json](sources.lock.json)，准备步骤见 [TESTING.md](TESTING.md)。

```bash
bash tools/build.sh                         # 构建核心、控制器、模块和源码包，并运行单元测试
python3 -B tools/release_guard.py           # 检查产物
(cd dist && sha256sum -c SHA256SUMS)        # 核对校验值
```

只修改控制器时，可运行 `bash tools/controller.sh` 快速检查。

[CI](.github/workflows/ci.yml) 会在 nft 和 legacy 两种 iptables 后端上测试接管、DNS、阻断和恢复。[上游同步](.github/workflows/sync-upstream.yml)每天检查 Concord 新版本，测试通过后自动提交 PR，由维护者审核合并。

## 致谢与许可证

- [Concord](https://github.com/concord-net/concord) 提供代理核心，[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 提供地理数据。
- [KernelSU](https://github.com/tiann/KernelSU)、FlClash 和 Surfing 在模块生态、交互设计和透明代理实践上给了很多启发。

本项目以 [GPL-3.0-or-later](LICENSE) 发布。安装包的 `licenses/` 目录附有第三方许可证，每个版本都提供对应的源码包。
