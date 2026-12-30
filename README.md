<div align="center">

<img src="docs/images/hero.svg" alt="Concord for Root，内核级透明代理" width="100%" />

[![Release](https://img.shields.io/badge/Release-0.2.0-orange?style=for-the-badge)](../../releases/latest)
[![Android](https://img.shields.io/badge/Android-7.0%2B-3DDC84?style=for-the-badge&logo=android&logoColor=white)](#四步上车)
[![Rust](https://img.shields.io/badge/Rust-Core%20%2B%20Controller-B7410E?style=for-the-badge&logo=rust&logoColor=white)](#硬核在哪)
[![CI](https://img.shields.io/github/actions/workflow/status/besire/Concord-for-Root/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/besire/Concord-for-Root/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/GPL--3.0-blue?style=for-the-badge)](LICENSE)

### 一个 ZIP，接管整台手机的流量。

**[立即下载](../../releases/latest)** · [凭什么这么强](#凭什么这么强) · [四步上车](#四步上车) · [硬核在哪](#硬核在哪) · [更新日志](CHANGELOG.md)

</div>

<img src="docs/images/stats.svg" alt="23.8 万条规则 1.5 秒启动，热重载 1.4 秒，IPv6 切回 IPv4 只要 1.5 毫秒，零额外下载" width="100%" />

别再让代理应用霸占你的 VPN，也别再对着脚本和配置文件发愁。

**Concord for Root 直接在内核层接管流量**，交给 Rust 打造的 [Concord](https://github.com/concord-net/concord) 核心高速分流。没有 VPN 图标，没有常驻通知，不用敲一行命令。刷入、导入、启动，然后忘了它的存在。

<img src="docs/images/showcase.png" alt="网络与 DNS、应用访问控制、仪表盘、代理、活动连接" width="100%" />

## 凭什么这么强

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>内核级接管</h3>
      TCP、UDP、DNS、IPv4、IPv6 都能走 TPROXY 透明转发。应用毫无感知，系统 VPN 照样空着。
    </td>
    <td width="50%" valign="top">
      <h3>切网自愈</h3>
      Wi-Fi 切 5G，规则被系统冲掉？监听内核事件，自动检查，自动重建，不用你动手。
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>指哪打哪的应用分流</h3>
      黑名单、白名单点一下就生效。双开、分身、工作资料逐个识别，新装的应用自动纳入。
    </td>
    <td valign="top">
      <h3>大到离谱的规则也秒开</h3>
      23.8 万条规则，1.5 秒启动。改设置直接热重载，正在用的 TCP 连接稳稳不断。
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>一台手机，全屋起飞</h3>
      打开热点共享代理，电脑、平板、电视连上就走代理，对面什么都不用装。
    </td>
    <td valign="top">
      <h3>到家自动休息</h3>
      连上指定 Wi-Fi 自动暂停，离开自动恢复。也能反过来，只在指定 Wi-Fi 上接管。
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>断了也不裸奔</h3>
      开启异常阻断后，代理意外中断，白名单应用的公网流量当场拦下，不会偷偷直连。
    </td>
    <td valign="top">
      <h3>来去干净</h3>
      每一条规则都有记录。停止、出错、卸载，都按记录逐条撤回，网络原样还你。
    </td>
  </tr>
</table>

### 和 VPN 类代理应用比一比

| | VPN 类代理应用 | Concord for Root |
|---|:---:|:---:|
| 系统 VPN | 占用 | **完全不占** |
| 接管位置 | 虚拟网卡 | **内核 TPROXY** |
| 开机接管 | 依赖应用自启 | **模块自动启动** |
| 应用被清后台 | 可能断开 | **照常运行** |
| 热点设备一起代理 | 通常不行 | **一个开关** |
| 控制面板 | 应用内 | **离线面板 + 桌面图标 + 下拉磁贴** |

## 四步上车

> [!TIP]
> 刷入前先关掉 VPN 和其他透明代理模块，一台手机只需要一个王者。

**1. 下载**　到[发布页](../../releases/latest)拿 `Concord-for-Root-版本号-arm64.zip`，不用解压。

**2. 刷入**　在 KernelSU、SukiSU、Magisk 或 APatch 管理器里从本地安装，重启。

**3. 导入**　打开面板，贴上订阅链接、节点链接，或者选一个配置文件。

**4. 起飞**　点启动，选“推荐”。以后每次开机自动接管。

> 系统要求：Android 7.0+，`arm64-v8a`，内核支持 `iptables` TPROXY。

### 再来一个下拉磁贴

同一页还有一个 **21 KB** 的 `Concord-版本号.apk`。装上它，下拉磁贴一键启停，桌面图标直达完整面板，Magisk 用户也能直接用。不申请联网权限，不装也不影响模块。

## 你的订阅，直接能用

| 能力 | 支持 |
|:---|:---|
| **订阅格式** | Clash YAML、节点链接、Base64，贴进来就认 |
| **节点协议** | `ss` `vmess` `vless` `trojan` `hysteria2` `tuic` `anytls` `socks5` `http` |
| **策略组** | `select` `url-test` `fallback` `load-balance` `smart`，原样保留 |
| **规则** | 远程、内联、本地规则集都支持，GeoIP 和 GeoSite 已内置 |
| **DNS** | 系统 DNS、加密 DNS、fake-ip，三种玩法随便切 |
| **多配置** | 最多 32 份，一键切换，一键回退，定时自动更新 |

更新拿到坏订阅？自动保留原来的配置，网络不受影响。

## 硬核在哪

```mermaid
flowchart LR
    A([应用流量]) ==> B{{内核 TPROXY}}
    H([热点设备]) ==> B
    B ==> C[[Concord 核心]]
    C ==>|命中规则| P([代理节点])
    C ==>|国内流量| D([直接联网])
    S[ctl 控制器] -.->|监听切网 · 自动修复| B
    S -.->|热重载 · 守护| C
    style C fill:#ff8a3d,stroke:#ffcf9e,color:#1b0f08
    style B fill:#472519,stroke:#ffb56e,color:#fff2df
    style S fill:#2c1a12,stroke:#ffb56e,color:#fff2df
```

- **双 Rust 架构**：核心负责转发，控制器负责接管、守护和回滚，手机上只跑这两个原生程序。
- **事务式规则管理**：要么完整生效，要么完整撤回，不给系统留半截规则。
- **守护进程兜底**：核心崩溃后立即清理现场，还可以开启自动重启。
- **隐私锁在本机**：面板完全离线，控制接口只听本机回环，并有独立密钥。
- **变态级测试**：每次提交都要闯过 145 项单元测试、12 套契约测试，再在两种 iptables 后端上反复演练崩溃、断网和回滚。
- **构建可追溯**：上游源码和工具链锁定版本，每次发布附带完整源码和 SHA-256。

想看内核里到底发生了什么？[架构与恢复机制](docs/ARCHITECTURE.md)写得明明白白。

## 常见问题

<details>
<summary><b>想先看看界面，不想刷机？</b></summary>
<br />

到[发布页](../../releases/latest)下载 `Concord-Preview.html`，用电脑浏览器打开就能玩，里面是示例数据。

</details>

<details>
<summary><b>启动了，但某个应用没走代理？</b></summary>
<br />

看三处：应用名单、出站模式、当前 Wi-Fi 是否在暂停名单里。再到“设置 → 诊断与自检”检查一遍。如果开着系统的私人 DNS，建议关掉。

</details>

<details>
<summary><b>热点设备没走代理？</b></summary>
<br />

打开“热点共享代理”后，把热点关掉再重新打开。部分系统需要重启手机。

</details>

<details>
<summary><b>想恢复原来的网络？</b></summary>
<br />

在面板里点停止即可。打不开面板时，在管理器里停用模块再重启。

</details>

<details>
<summary><b>怎么反馈问题？</b></summary>
<br />

到 [Issues](../../issues) 写明机型、系统版本、Root 方案和模块版本。`/data/adb/concord_root` 里有你的订阅和节点密钥，**千万别上传**。

</details>

## 自己动手编译

```bash
bash tools/build.sh                      # 核心、控制器、模块，一条命令全部构建
python3 -B tools/release_guard.py        # 检查产物
```

环境准备见 [TESTING.md](TESTING.md)，版本锁定见 [sources.lock.json](sources.lock.json)。

## 致谢

[Concord](https://github.com/concord-net/concord) 提供强悍的代理核心，[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 提供地理数据，[KernelSU](https://github.com/tiann/KernelSU)、FlClash 和 Surfing 带来了灵感。

<div align="center">
<br />

**觉得够劲，就点个 Star。**

以 [GPL-3.0-or-later](LICENSE) 开源

</div>
