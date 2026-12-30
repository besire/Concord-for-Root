# Concord for Root 构建与验证

## 构建当前版本

从发布页下载同一版本的 `-source.zip` 和 `SHA256SUMS`，先核对摘要再解压。源码包包含控制器、模块、构建脚本和经校验的 `work/src.tgz`、`work/geoip.metadb`、`work/GeoSite.dat`。GitHub 自动生成的源码快照不含这三项，联网准备时由 `tools/ci_setup.sh` 下载并按 [sources.lock.json](sources.lock.json) 校验 SHA-256。

当前安装 ZIP 有 17 个条目，源码 ZIP 有 179 个条目。地理数据来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat/tree/041e1cb664ed8df4f91f9c329d07face2565a1ec)，其 [GPL-3.0 许可证](https://github.com/MetaCubeX/meta-rules-dat/blob/1c2632157e3aa3e80c66d0ac74a9bc620a61e18d/LICENSE) 与根目录 `LICENSE` 字节相同，安装包内另存为 `licenses/meta-rules-dat/LICENSE`。

在 Ubuntu 24.04 上准备 Rust、Android NDK、Clang 和 Cargo 依赖。GitHub 托管环境的联网准备步骤见 [ci_setup.sh](tools/ci_setup.sh)，需要已安装的 rustup、jq、Android SDK 命令行工具和已接受的 SDK 许可。脚本通过 SDK Manager 安装锁定版本的 NDK，并为两个 Cargo 工程按锁文件获取依赖。准备完成后在源码根目录执行以下离线构建。

```bash
bash tools/build.sh
python3 -B tools/release_guard.py
(cd dist && sha256sum -c SHA256SUMS)
```

项目按 GPL-3.0-or-later 发布，见 [LICENSE](LICENSE)。本项目在 2026-12-29 的 alpha.9 版本中对 Concord v0.1.1+3 禁用可选 tsnet 构建和加载，具体修改见 [prepare_core.py](tools/prepare_core.py)。原始归档保留上游声明和可选组件源码，这些组件中的 Go 文件不参与编译。安装包内的 `licenses/concord/` 包含许可证、上游第三方声明和 Android 构建依赖的许可附录。

提交或拉取请求会触发构建、控制器契约、下列七项双后端模块测试和 Chromium 界面测试。发布时推送与 `module/module.prop` 版本一致的 `v` 标签，或在 Release 工作流手动选择已有标签。发布会同时提供安装 ZIP、对应源码 ZIP、离线预览、构建记录和校验清单。

### 可选配套应用

准备 JDK 17 或 21，`ANDROID_HOME` 下安装 `platforms;android-36` 和 `build-tools;36.0.0`。运行 `bash tools/companion.sh` 检查可执行命令白名单并生成 `work/Concord-版本号-unsigned.apk`。版本来自 `module/module.prop`。模块 ZIP 不含 APK。

Release 工作流用两个 GitHub Secrets 签名。将单密钥 PKCS12 文件的单行 Base64 设为 `CFR_APK_KEYSTORE_BASE64`，将密钥库及私钥的相同密码设为 `CFR_APK_PASSWORD`。签名通过 `apksigner verify` 后单独发布 APK 和 `.apk.sha256`。没有密钥时仅构建未签名 APK，不上传该 APK。后续更新需使用相同密钥。

## alpha.8 首次安装

当前目标是从空目录使用一个模块。无需旧版安装包、旧控制器或历史配置。安装、流量与故障测试在电脑上的私有网络、临时数据目录和本地 HTTPS 站点内进行。

2026-12-29 通过 ADB 对一台 Android 17、arm64、Linux 6.12 的 KernelSU 4.1.3 设备完成只读预检。设备使用 legacy 后端，SELinux 为 Enforcing，两种协议族均优先查本机路由表。内核配置关闭了 `CONFIG_NETFILTER_XT_MATCH_ADDRTYPE` 和 `CONFIG_NF_CONNTRACK_ZONES`。预检时存在活动 VPN，没有停止它、安装模块或重启。真机上的接管、SELinux 执行权限、WebUI 桥接、系统 DNS、漫游、长时稳定性和功耗仍待验证。

唯一安装物为 `dist/Concord-for-Root-0.1.0-alpha.8-arm64.zip`，共 17,778,787 字节。SHA-256 为 `10ee59900bfa224e04cee1d8e70e91bb2c0269175ff4beae7cff963d3a91a980`。面板、Android 安装及网络测试读取同一份 ZIP，并与 `dist/build.json` 中的摘要核对。

| 场景 | 验证结果 |
|---|---|
| 首次启动 | 从空目录检查安装脚本和开机入口。错误的第二行未写入配置，修正后导入，仍处于停止状态。停服选 B 后，缺失 B 的更新被拒绝。隔离环境中同时移走 `addrtype` 和 `CT` 扩展，首次启动的 TCP 和 UDP 都到达 B，默认解析保留原路径。 |
| 选点和回读 | 核心启动前可浏览嵌套策略组、手动选择、固定或恢复自动。手选当前默认成员后，订阅重新排序仍保留该选择。两份配置内容相同时也会拒绝旧页面操作。URLTest 固定项与当前可用项不同时，隐藏超时节点后仍可定位两者。模拟系统时钟回退，停留在原策略组。 |
| 网络接管 | QEMU arm64 配合隔离的 Linux 内核，分别使用 nft、legacy 后端。默认范围覆盖可选应用，白名单只接管选中的测试应用。核对暂停、停止、模拟开机、卸载后的规则与路由。 |
| 本机与广播 | 在隔离环境的临时根目录内移走 `addrtype` 扩展，模拟该匹配器不可用。alpha.7 的默认接管在第一张表失败，恢复扩展后成功。alpha.8 验证选中和未选应用分流、运行中新增本机地址的 TCP/UDP 直连、定向广播在对端收到原始源端口，转发计数不增加。将本机路由优先级从 0 移至 10 后，自检结束接管，恢复前不能重新启用。恢复优先级后可重新启动。缺少扩展时启用自定义 DNS 失败，保留系统解析和原接管范围。此测试使用 WSL 内核与测试用 xtables，并未在手机上写入规则。 |
| DNS 隔离 | 选中应用和对照应用按两个顺序复用同一 UDP 源端口、源地址和目标，验证实际解析答复。覆盖接口切换、名单变化、连接跟踪区冲突、缺失 CT 扩展及撤销。缺少 CT 时自定义上游安装失败并回滚，默认解析仍可用。手动移除隔离规则后，显式自检检测到异常并结束接管，重新应用后再次验证端口复用。 |
| 故障恢复 | 拒绝最后一步转发规则，或让系统完成安装后超时，核对启用意图、保护状态和内核规则。模拟进程丢失、恢复过程中打开面板、连续恢复失败、手动停止和模块禁用。撤销受阻时保留进度，停止成功后回到原有规则和路由。 |
| 短时连续运行 | nft 下启用 IPv6、白名单、异常阻断和自动恢复，三轮启停。最后一轮持续 120 秒，切换 10 次路由，25 轮共 300 次探测成功。每次停止后核对进程、规则和路由。模拟器数据不能用于推断真机续航。 |
| 更新 | 新核心接受 11 个节点链接样例，覆盖中文、重名、IPv6、明文与 Base64。验证本地 HTTPS、认证混合端口、跳转、失败后不改用直连、部分内容损坏、丢失手选节点和恢复。测试验证解析和加载，没有连接公网节点。 |
| 慢请求 | 用事件控制服务器迟迟不返回。停服、暂停、切换、并发更新、异常恢复和卸载可先完成。过时结果不能覆盖当前状态。检查配置、日志与公开反馈未泄露测试密钥。 |
| 浏览器 | Chromium 共 30 项场景检查，涵盖 320、390、800 像素布局、首屏、粘贴、错误修正、旧回调、切页后停止批量更新、超长地址、应用名单和开关。14 项经过 ZIP 的 WebUI、BusyBox 和 Android 二进制，KernelSU 回调与应用元数据由本地夹具模拟。 |
| 构建 | Rust 控制器 109 项常规测试和两轮独立进程乱序测试，均无忽略项。安装包 13 个条目，仅两个原生可执行文件，均为 arm64、LOAD 段对齐至少 16 KiB。构建检查核对输入、产物、动态库、许可和运行时标识。 |

## 本版复测

使用 Linux 文件系统中的空目录、Rust 1.100.0、NDK r28c 及预置的离线缓存。按上文准备锁定的源码归档和两份地理数据，在独立网络命名空间内执行，保持 Python 断言开启。控制器测试使用本轮生成的 `work/concord-linux`。

```bash
set -eu
bash tools/build.sh
python3 -B tools/release_guard.py
(cd dist && sha256sum -c SHA256SUMS)
source tools/rust_env.sh
for t in planned_choice_test smoke settings_test cli_contract_test core_contract_test probe_contract_test profile_contract_test \
         subscription_cli_test subscription_links_test subscription_race_test stream_contract_test
do
  python3 -B -u "tools/$t.py"
done
```

Ubuntu 24.04 上，以普通用户在联网环境执行 `bash tools/ci_net_setup.sh`。它下载 AOSP 运行库、BusyBox、PRoot、QEMU、xtables 和编译依赖，调用 `tools/runtime.sh`、`tools/net_deps.sh`、`tools/qemu_net.sh` 按固定 SHA-256 或本地 APT 索引摘要校验，再提取并编译测试用 QEMU。缓存也供 `bridge_test.py`、`arm_smoke.py`、`android_trust_test.py`、`loader_test.py` 使用。

仅在隔离的网络命名空间中以 root 运行下列测试。将 `CFR_BUILD` 指向普通用户持有的测试缓存。每个入口会再建立单独的用户、网络、挂载和 PID 命名空间。需要独立的 binfmt_misc、veth、TPROXY 和 IPv4/IPv6 策略路由。测试根目录内没有 modprobe，运行前须确保内核已提供两种协议族的 legacy 表，见 [CI](.github/workflows/ci.yml)。无需访问宿主网络或实际设备。

```bash
set -eu
for backend in nft legacy
do
  export CFR_XTABLES="$backend"
  for t in module_test subscription_module_test network_test protection_test recovery_test recovery_fixed_test recovery_reap_test
  do
    python3 -B -u "tools/$t.py"
  done
done
CFR_XTABLES=nft python3 -B -u tools/soak_test.py --protected --seconds 120 --interval 5 --cycles 3 --switches 10
```

Windows 侧的浏览器测试需要本机 Playwright Chromium 和 WSL 测试缓存。

```powershell
python -B -u tools/ui_subscription_test.py
python -B -u tools/ui_test.py
python -B -u tools/ui_module_test.py
python -B -u tools/ui_access_test.py
python -B -u tools/ui_recovery_fixed_test.py
```

<details>
<summary>历史归档 · alpha.5 迁移时的独立验证记录及当时的命令</summary>

**0.1.0-alpha.5 · Android arm64 · 2026-12-28**。仅在电脑验证，未连接手机，未使用 ADB，未修改宿主网络或向外部发送数据。所有 ARM 结果均来自 QEMU 和隔离的 Linux 内核。真机、功耗和同机对照尚无结论。

唯一安装物是 `dist/Concord-for-Root-0.1.0-alpha.5-arm64.zip`，共 **17,690,993 字节**。SHA-256 为 `bc834c2268a8fbaf84b54e3dd05e385ae52fcdb78d046d61dcf1422e0387d1b7`。下文的升级、故障、面板和稳定性测试都使用该摘要的安装包。源码、预览和校验文件只供电脑使用。

[原生架构和恢复流程](docs/ARCHITECTURE.md) · [21 项逐例映射及外部入口](docs/COMPATIBILITY.md) · [输入锁](sources.lock.json) · [验收计划](PLAN.md)

## 对照和结果

- 迁移前在 `f21707df11dd` 保留原工作树、索引、补丁、未跟踪与忽略文件，分别回放原目录和隔离工作树。封存的 516 项清单和固定行为阶段的 25 项清单在交付前重新校验。外部行为基线为 `e03374fa7c6f`。原始 21 项测试用真实 Linux 核心乱序运行两轮，开着旧工具链的竞态检测，没有跳过。这是历史对照。
- 保留 12 个既有外部入口和固定行为阶段的 8 个入口。19 个测试脚本、共用夹具与演示脚本和冻结提交逐字节相同。`smoke.py` 不再下载 Linux 核心，原哈希和 59 处断言不变，所有函数和类的语法树相同。订阅生命周期改由锁定的 Cargo 精确运行，新增必须执行一项且零忽略的检查。两处要求旧缺陷出现的脚本继续用旧 ZIP 复现，另加修复后的严格入口。
- Rust 控制器在原 Linux 核心和重编核心下各执行常规测试及两轮乱序独立进程测试，每轮 98 项，零失败、零忽略。种子 `f21707d`、`e03374f`，最多 16 个并发工作线程。两项真实订阅生命周期用例都有受信任的本地 HTTPS 服务和核心参与。另一次 Linux AddressSanitizer 构建通过 98 项，未用于发布。
- 格式与静态检查包括 rustfmt、全目标 Clippy 且拒绝警告、Ruff 0.15.6 的检查与格式、Prettier 3.6.2、Node 24.14.1 语法、模块脚本的 `sh -n`、工具脚本的 `bash -n`、`git diff --check`。四个模块脚本、面板 JS/CSS未变，面板 HTML 与模块元数据只更新版本及版本码。

### 行为差分

三种组合依次为冻结的控制器与核心、Rust 控制器与冻结核心、Rust 控制器与重编核心。每轮使用独立目录。逐项检查输入、退出码、JSON 键与类型、文件操作前后摘要及权限、选择、服务进程关系。时间、进程和随机标识先验证再映射，关联必须一致。

| 检查 | 实测 |
|---|---|
| 46 个首条命令 | 三方摘要均为 `d997eb3238736e00be4bc43431c3bbff744eb6b9274379768f175862d2413631`。 |
| 733 组独立输入 | 三方均为 `e4cbf810a6ba42b14d167cc9984ba4d70387d58413788d46efe96a05a40ec1ae`。覆盖异常 UTF-8、代理项、重复字段、数值、YAML 与 URI。 |
| 原样的 52 步逐次比较 | 本轮第 40 步 `choose` 再次报告 `runtime/selected.bin` 的摘要差异。上一候选的十次重复中四次完整相等，六次报告同一步同一字段。保留原断言和失败记录。 |
| 固定两个完整原始摘要的 52 步比较 | 旧版自身十轮已复现两种键序。新旧三种组合各 20 轮，按 [两种完整摘要](tools/selection_order_test.py) 的前缀 `1d53`、`7a2a` 计数，本轮分别出现 14/6、9/11、5/15 次。60 轮均通过，逐项核对原始文件字节及整个过程，没有排序、忽略字段或放松原断言。 |

已定位到 Concord 的 `StringMapFile` 在第二个组有选择后直接序列化 Rust `HashMap`。两个键的顺序可变，选择内容、文件权限和其他记录相同。该现象也可在仅用 alpha.4 的对照中重现。没有为消除测试波动改写核心落盘顺序。

### 复审专项回归

| 范围 | 判据与对照 |
|---|---|
| YAML 和日志 | `anchor_contract_test.py` 以原 alpha.4 为对照。数字映射键 `&p 31001` 被 `port: *p` 引用时成功生成活动配置。显式类型、引号、布尔和非法标记等共 10 组，三种组合完整记录的 SHA-256 均为 `b7b58ae23067c134b892f3f84eebb8b7e345e6f500492481733b0495438200c5`。旧版实测接受 `9:05:01` 与超过九位的小数秒，保留此兼容行为，仍拒绝非法分秒。 |
| 站点测速 | `probe_contract_test.py` 用临时 CA 和本地 SOCKS、TLS 服务，内核文件事件确认目录及其唯一证书各打开一次。信任准备阻塞 650 毫秒期间无 SOCKS 请求，之后三站各在 500 毫秒预算内返回 204。无信任根时结果均为零。 |
| 回环与 HTTP | 代理提前结束应答时，未连接和只发送部分头部两种情况均须在一秒内解除等待。检查首个 Content-Encoding 的优先级、尾部空格及制表符、重复 Transfer-Encoding 拒绝。 |
| 设置和应用身份 | 六个非法输入在恢复非默认设置后逐一调用有状态修改入口，内存、磁盘字节、文件身份和活动配置保持一致，无待提交文件。身份校验错误增加上下文时仍可识别，同文案的其他错误不会误判。 |
| 失败进程回收 | 上一候选在第一次安装拒绝后可见守护进程名下的僵尸 `ctl`。`recovery_reap_test.py` 连续拒绝两次，核实每次监督进程的父 PID，在 3 秒与 10 秒退避的开始和中段检查原守护者及租约仍在、失败的子 PID 已消失，随后恢复节点 B 并还原规则。 |

### 行为和故障注入

| 范围 | 实测观察 |
|---|---|
| 配置和管理 | CLI 与桥接的输入上限、清箱、错误和退出码，认证、监听归属、流取消和越界帧，旧模板与备份，设置和索引未决事务，32 份配置边界，嵌套组、隐藏组、按配置显示 AI 与 Google，规则顺序，热更新读回及回滚。 |
| 订阅 | 隔离 HTTPS 检查信任、跳转、降级拒绝、压缩及展开上限、请求标识、配额、去重、活动与非活动同步。Android 另验 12 种信任来源与拒绝情况，完成可信导入及敏感参数脱敏。证书仅放进临时测试目录。 |
| 升级和卸载 | 从实际 alpha.1、.2、.3、.4 ZIP 升级。覆盖回环、应用模式、停用、启用、关闭开机恢复、两份名单、凭据、节点 B、历史和预算。拒绝不兼容安装。清理受阻保留日志和私有数据，修复后可在偏好损坏时重复卸载。退回时恢复停机后的匹配数据快照和旧包。 |
| 接管 | legacy 与 nft 均经过真实 netfilter、策略路由、应用与对照 UID、TCP/UDP、直连例外、DNS、节点 B、名单热换、路由冲突、撤销和日志恢复。读回双端响应、端口和节点标记，确认旧流端点不变。虚拟 wlan0 与 rmnet_data0 交换路由，核对每个 UID。 |
| 能力不足 | 发行版 QEMU 缺透明套接字支持时拒绝且无残留。legacy 环境缺少所需的 IPv6 能力，双栈和保护原子拒绝，原 IPv4 可继续。nft 实际验证双栈和持续阻断。 |
| 进程与预算 | 核心和监督被终止后无人值守清理，单次守护丢失可重建，一分钟内再次丢失安全停止。验证信号、替换租约、并发停止、外部占用、清理被阻止、已生效超时。五分钟三次预算，单调时钟测量 1、3、10 秒下限。 |
| 浏览器 | Windows 离线 Chromium，320/390/800 像素、窄屏 116% 缩放、528 个应用、名单点选保存再打开、草稿和过期响应、前后台取消。真实 ZIP 走 WebUI → BusyBox → arm64 控制器和核心，验证选组、自动选择、规则、认证、恢复、持久化与回环流量。管理器回调及应用元数据用夹具。 |

**仅两项计划内故障语义变化**

- A 在自动恢复的接管安装阶段暂拒一次。alpha.4 错误清掉 `enabled`，使用 1/3 次后停止。alpha.5 保留原授权，第二次恢复 B，已用 2/3。连续拒绝停在 3/3 且不清意图。手动启动失败不创建意图，显式停止与禁用不会复活服务。
- B 在守护清理占用写权且已撤销部分规则时查询状态。alpha.4 写入 `interrupted`，0 次恢复，真实面板前台重入可复现。alpha.5 在同一窗口连续查询三次，文件、修改时间和持锁者按约定不变，不产生中断标记。和无查询对照一样，恢复 B 一次，已用 1/3。另验受保护页面重入。

### 并发和稳定性

- 一次 89 项中间版本的并行运行暴露了代际锁误判。子进程在 exec 前可能暂持最后一份描述符。为本进程内的启动窗口加同步，另在多线程 Linux 宿主被占用时最多延迟 10 毫秒复核一次。2 毫秒试验仍有一次误判，未采用。上一候选修正后锁与守护的 13 项压力组合通过 500 轮，直接创建子进程及经统一入口各 50,000 次均未再观测到误判。该复核延时不进入 Android。
- 最终 Linux 控制器配重编核心，连续 60 秒不发命令。监督阻塞于 poll，守护阻塞于管道读取。两者各一线程，文件描述符分别为 8 和 4，起始时间、CPU 计数、主动与被动上下文切换计数均不变。窗口结束后可读状态并干净停止。
- 模块长跑按原测试执行默认模式和启用保护的双栈模式。每组启停三轮、末轮 120 秒、每 5 秒采样，共 25 轮及 10 次路由切换。检查 200 和 300 次探测、三进程身份与起始时间、停后 3 秒内无托管进程及策略还原。保护组另有 315 秒完全静默，要求核心描述符数回到不高于初值，之后再验 12 次流量。实测分位数、持续时间、CPU、RSS、线程、描述符及恢复结果单列在电脑端验证记录和两份 `SOAK_SUMMARY` 内，不嵌入可复现的源码包。
- 离线标准库缺少带 ThreadSanitizer 的匹配 ABI，试编被编译器拒绝，未绕过检查。此项没有执行。AddressSanitizer 是附加内存检查，不能替代竞态检测。锁、停止、租约、信号和异常退出另有确定顺序故障注入和多进程压力验证。

## 离线构建和包检查

环境为 Windows 11 x64、WSL2 Ubuntu 24.04.5、Linux 6.18.33.2、Python 3.12.3、Rust/Cargo 1.100.0、宿主 Clang 21.1.8、CMake 3.28.3、NDK r28c 28.2.13676358、API 24。Windows 使用 Python 3.14.4 和 Playwright 1.60.0。全部构建使用离线缓存。构建用户的 `CFR_BUILD` 默认指向 `~/.cache/concord-root`，需要预置 `android-ndk-r28c`。还需本地 Rust 工具链、Linux 与 arm64 Android 目标、rustfmt、Clippy、锁定的 Cargo 缓存、Git、C/C++ 工具和 readelf。

| 发布检查 | 条件和证据 |
|---|---|
| 上游输入 | Concord `v0.1.1+3` 原档放在 `work/src.tgz`。来源、原档、Cargo 锁、裁剪脚本、原生补丁、加工后的两个目录及许可附录均有 [固定摘要](sources.lock.json)。脚本严格校验文件路径、内容、权限和额外文件。 |
| 可选依赖 | 提取前排除上游 1394 个 Go 源文件、清单和 Tailscale，移除 tsnet 构建、环境变量及邻近库发现和加载。保留 ABI 头文件和 Rust 测试。BoringSSL 使用锁定的 boring-sys 5.4.0 归档和原有补丁的原生部分，排除 165 个 Go 文件和两份清单。实际输入为 3025 个核心文件和 1447 个 BoringSSL 文件。两端 CMake 均检查 `GO_EXECUTABLE=OFF` 和 `BUILD_TESTING=OFF`，后者只作用于这个上游原生库的构建。 |
| 工具链审计 | 用两个不同的全新目录解开源码 ZIP，只补原始归档并指定本地缓存。不带旧目标目录。私有挂载中隔离 Go 安装与缓存，干净 PATH 编译一次，另一份加入八种只记调用即失败的工具替身。跟踪本次构建所有子孙进程的执行名和返回码，要求零命中。自测能捕获嵌套并吞掉退出码的探测。跟踪器曾遇到子进程退出竞态，现须取得同一线程的最终状态才认可退出。 |
| 运行时 | 检查 Cargo 依赖、目标目录、四个 ELF、两个 ZIP、运行时标记、动态库和进程映射。Linux 与 Android 都先用临时库验证检测器，再显式请求 mesh 并尝试环境覆盖与邻近路径，确认未加载。旧控制器和逐个插入的运行时特征被门禁拒绝。兼容请求标识、历史说明和第三方授权可以含 Go 字样。 |
| 安装包 | 精确 13 项，仅 `bin/ctl` 和 `bin/concord` 两个 ELF、四个模块脚本、模块元数据、四份面板文件、两份许可证文件。检查 CRC、排序、时间、LF、0755/0644、内容及清单。无 APK、额外控制器、动态库、模拟桥或测试文件。Cargo 构建依赖计入许可核查，核心 435 项、控制器 77 项、去重声明 289 份。 |
| 源码和预览 | 源码 ZIP 精确 137 项，包括 136 个跟踪文件与 `dist/build.json`。第三方归档、旧 ZIP、缓存、备份与测试数据留在外部。预览与正式面板同源，模拟桥仅在预览中。相对路径的 rustls 链接由构建时生成并核验，修正了不同解压目录导致的产物差异。 |

两个 Android ELF 的解释器均为 `/system/bin/linker64`，所有 LOAD 段的对齐至少 16 KiB，逐段检查了文件偏移与虚拟地址同余。静态链接所需的 C++ 运行库。Linux 文件用于回归和跨目录复编对照。

| 文件 | 字节 | SHA-256 | Android 动态依赖 |
|---|---:|---|---|
| `bin/ctl` | 3,908,032 | `460b3f1f2bd39fa6b31abec535df0fb8397dcde26e3a3c34a77f3c9eb9213288` | libdl、libc |
| `bin/concord` | 32,500,328 | `7e8ff6d21585b5a1b0ffa9ca3d7a659a7a90592707b82f8478afa8bdf4130b72` | libdl、libm、libc |
| Linux ctl | 4,421,512 | `d1d00454f83ae6678ab37b474cc372e4e4a2e8da555cfdeef8d074c9df94f3f4` | — |
| Linux Concord | 38,546,568 | `07dbcdb936603e84d624f3c087ec2e7efd724c825b3168bcfb15e4f92c450a65` | — |

发布校验开启断言，`python3 -BO` 直接导入 `release_guard` 时应立即失败。清除继承的 `PYTHONDONTWRITEBYTECODE` 环境变量后，`python3 -B tools/package.py` 及子脚本不会创建 `tools/__pycache__`。输入锁覆盖的清单、归档与准备脚本均未变更。

无 Go 验证不覆盖上游所有可选库的完整性。Android 上的 Rust EasyTier 加载器在没有预设摘要时仍可按库名加载。当前九协议白名单阻止从控制器导入 EasyTier，安装包也没有该库。详见[构建边界](docs/ARCHITECTURE.md#构建边界)。

对可选上游包单独执行 `cargo test --frozen -p concord-tsnet` 时，离线缓存缺少开发依赖 `tempfile 3.27.0`。没有联网获取。另用该包正常构建的 rlib 和 `rustc --test` 对保留的测试源码执行 24、2、1 项。缺库时上游有条件用例会提前返回，这不代表可选实现可用。加载拒绝由独立的阳性和阴性对照验证。移除构建脚本后上游清单有两条未使用构建依赖警告，保持 Concord 锁不变。

## 复测入口

在 WSL 的 Linux 文件系统使用独立副本，先校验输入。编译、回环和网络测试均进入私有网络命名空间。以下示例在该空间内执行，先核实命名空间已变化、只有 lo 且无外部路由。保持 Python 断言开启。只在子空间启用 lo。每份副本内串行运行，使用真实端口 17891 与 19091。

```bash
export CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.100.0
bash tools/build.sh
python3 -B tools/release_guard.py
(cd dist && sha256sum -c SHA256SUMS)
```

独立重编时可在空目标、无 Go 缓存的两份源码副本中分别以 `python3 -B tools/trace_build.py empty` 与 `python3 -B tools/trace_build.py traps` 代替直接执行构建脚本。自测入口为 `python3 -B tools/trace_build.py self-test`。执行后查看 `work/build-exec.json`，逐字节比较 `work/ctl`、`work/concord-linux`、两个 `work/*-android` 和五份 dist 文件。复编结果只适用于同机同工具链和锁定缓存。

另行预置原 Linux 核心到 `work/concord`，要求摘要 `99494c8e2e63b7ffae1751477dd5ea1575e3290777be8824089998cd4cac9369`。将 `CFR_ALPHA4_CTL` 设为已冻结的 Linux 旧控制器路径，`CFR_ALPHA4_ZIP` 设为旧模块路径。旧包沿用 [兼容性清单](docs/COMPATIBILITY.md) 中的摘要。单独的测试副本用重编核心重复 `smoke.suite`、设置、桥接与各接口测试。

```bash
source tools/rust_env.sh
for t in smoke settings_test bridge_test cli_contract_test core_contract_test \
         profile_contract_test subscription_cli_test stream_contract_test \
         anchor_contract_test probe_contract_test \
         cold_start_test input_compat_test selection_order_test release_guard_test
do
  python3 -B -u "tools/$t.py"
done
python3 -B -u tools/equivalence_test.py
```

测试缓存的 `qemu/` 中预置运行库 APEX、QEMU、PRoot、libtalloc2、BusyBox 的本地包，`net/` 中预置脚本所列的 xtables、开发依赖和 QEMU 9.0.0 源档。准备时需要本地 APT 索引、debugfs、dpkg-deb、Ninja、pkg-config、编译器和 Python 构建环境。脚本只核验和提取本地输入。发行版 QEMU 8.2.2 检查拒绝路径。专用 QEMU 9.0.0 将所需透明套接字选项转交真实内核。简化的 Android 运行库可出现 linkerconfig 警告，旧包所需 liblog 为 NDK 接口占位。

```bash
bash tools/runtime.sh
bash tools/net_deps.sh
bash tools/qemu_net.sh
for t in arm_smoke module_test android_trust_test loader_test
do
  python3 -B -u "tools/$t.py"
done
```

`upgrade_test.py` 需要独立测试副本，按脚本中的文件名和摘要额外放入 alpha.1 至 .3 的三个原包再运行。正式交付目录禁止混放。旧版缺陷复现另在冻结的 alpha.4 副本中运行 `recovery_window_test.py` 和 `ui_recovery_test.py`。

以下仅在 WSL 内私有网络空间以 root 运行，`CFR_BUILD` 指向普通用户持有的测试缓存。脚本再建立用户、网络、挂载、PID 命名空间并验证用户映射、PID 1 和仅有 lo，之后才创建私有 veth 和规则。需要用户命名空间、独立 binfmt_misc、iproute2、netfilter、TPROXY、策略路由及 nft。禁止将内部网络命令直接用于宿主机或设备。

```bash
set -eu
for backend in legacy nft
do
  export CFR_XTABLES="$backend"
  for t in module_contract_test network_test protection_test recovery_test recovery_fixed_test recovery_reap_test roundtrip_test
  do
    python3 -B -u "tools/$t.py"
  done
done
CFR_XTABLES=nft python3 -B -u tools/soak_test.py
CFR_XTABLES=nft python3 -B -u tools/soak_test.py --protected --idle 315
```

Windows 在具备本地 Chromium 与可用 WSL 测试缓存的副本执行下列命令。

```powershell
python -B -u tools/ui_test.py
python -B -u tools/ui_access_test.py
python -B -u tools/ui_module_test.py
python -B -u tools/ui_recovery_fixed_test.py
```

## 验证边界

真实 KernelSU 安装、回调和开机时序，WebView 与应用元数据，SELinux、netd、系统 DNS、厂商内核、不同页大小与实际 Wi-Fi/蜂窝切换均未验证。公网订阅、真实站点、长期后台保活与设备能耗未测试。虚拟路由切换、回环 HTTPS 与仿真延迟不能用于推断手机表现。没有省电或超过 Surfing 的结论。独立审查另由工作流的 Review 步骤给出。

</details>
