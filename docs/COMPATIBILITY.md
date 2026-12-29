# 从 alpha.4 到 alpha.5 的兼容性核对

这是 Rust 迁移时的历史记录。当前版本以 [空目录首装验收](../TESTING.md) 为准，首次使用无需准备任何旧包。

[验证记录](../TESTING.md) 给出运行条件和限制。[架构](ARCHITECTURE.md) 说明谁拥有写权。本表将源码中每个旧测试入口对应到实际 Rust 测试，以及从模块外部观察行为的测试。行号取自冻结的工作树源码，便于定位原用例。

## 三个基准

| 对照 | 用途 | 不可替代的部分 |
|---|---|---|
| `f21707df11ddc5fa2786dba0ba1d20a440aa3cfc` | 原始 24 个 Go 生产文件与 6 个测试文件 | 当时已分发的源码包缺少完整批处理回退测试，不能代替工作树。 |
| `e03374fa7c6f759536bb43d6651a5cd181c32670` | 增补行为与两处缺陷复现后的基准 | 固定外部输入、原错误、磁盘、面板与失败路径。 |
| 原 ARM64 alpha.4 模块 | 升级、旧版故障复现、退回及运行时特征阳性对照 | SHA-256 为 `c4975457f66fcc957319c0d3a96986442805bf15cd63cbc0433fa89d230ebd91`。 |

## 21 个单元测试的对应关系

原文件相对 `controller/`。右列 Rust 用例名均是 [rust_tests.py](../tools/rust_tests.py) 逐项检查的完整测试名。普通 `cargo test --frozen` 之后再枚举二进制，按两组种子乱序，每个用例独立进程精确执行，要求通过 1 项、失败 0 项、忽略 0 项。两个真实订阅测试和同名的内存测试分别执行。alpha.5 实际枚举 98 项，包含下表 21 项。运行器还保留最早完整迁移时 89 项的最低数量检查。

| 旧入口 | Rust 用例 | 保留的观察点 |
|---|---|---|
| batch_test.go:9 · TestReadbackOrder | `network::tests::batch::readback_order` | 链内规则顺序、首钩子、重复钩子。 |
| batch_test.go:48 · TestReadbackPartialRemoval | `network::tests::batch::readback_partial_removal` | 部分缺链、外部引用与部分清理。 |
| network_test.go:14 · TestAccessPlan | `network::tests::identity::access_plan` | 包名与唯一身份、两份名单、空白名单、DNS 和作用域。 |
| network_test.go:69 · TestConflictDetection | `network::tests::rules::conflict_detection` | 标记、策略路由和冲突检测。 |
| network_test.go:89、98 · TestRollbackEveryStep | `network::tests::journal::rollback_every_step` | 逐条与批处理 × IPv4 与双栈 × DNS 开关共 8 组。逐步失败和完全成功，逐条至少 20 步，批处理 5–12 步。核对参数、逆序、OUTPUT 最后和延后发布就绪。 |
| network_test.go:165 · TestInterruptedCleanup | `network::tests::journal::interrupted_cleanup` | 超时后的逆操作受阻、断点续清、旧开机标识与坏记录。 |
| profile_test.go:10 · TestGeneratedConfig | `config::profile::tests::generated_config` | 输出字节、监听、默认组、无额外强制组。 |
| profile_test.go:33 · TestRejectUnsupportedInput | `config::profile::tests::reject_unsupported_input` | 拒绝不支持的源与字段。 |
| profile_test.go:44 · TestDownloadScheme | `subscription::schemes::download_scheme` | 链接方案与不泄露地址的错误。 |
| profile_test.go:52 · TestAliasedImportOptions | `config::profile::tests::aliased_import_options` | 输入别名与覆盖项，失败前不创建凭据。 |
| protection_test.go:11 · TestGuardAccessRequiresExplicitScope | `network::tests::identity::guard_access_requires_explicit_scope` | 仅非空显式白名单可开启，拒绝冲突例外。 |
| protection_test.go:37 · TestGuardReadbackAndTeardown | `network::protection::tests::guard_readback_and_teardown` | 双栈安装、完整读回及撤销。 |
| protection_test.go:63 · TestGuardAtomicFailureAndReboot | `network::protection::tests::guard_atomic_failure_and_reboot` | 两族安装或读回失败、回滚及开机边界。 |
| protection_test.go:130 · TestRecoveryBudgetAndCancellation | `recovery::tests::recovery_budget_and_cancellation` | 300 秒边界、坏预算、取消、过期和旧租约。 |
| settings_test.go:13 · TestJournalFilters | `network::tests::rules::journal_filters` | 旧端口、例外、过滤及读回兼容。 |
| settings_test.go:54 · TestPreparedSettingsRecovery | `settings::tests::prepared_settings_recovery` | 在提交活动内容之前与之后恢复。补充 `settings::tests::invalid_changes_preserve_recovered_memory_and_disk` 用原六种非法输入调用 `change_preferences`，检查内存、磁盘字节、文件身份和暂存文件。 |
| settings_test.go:82 · TestSubscriptionOverrides | `subscription::tests::lifecycle::subscription_overrides` | 真实核心与 HTTPS，额度、请求标识、规则、隐私、目标组消失和回退。 |
| settings_test.go:167 · TestProbeRequiresDirectLoopback | `core::probe::tests::probe_requires_direct_loopback` | 规则先后与出站选择必须能证明回环直连。 |
| settings_test.go:188 · TestCategoryRedaction | `query::tests::category_redaction` | 只给分类且不泄露日志敏感字段。 |
| subscription_test.go:24 · TestLocalHTTPS | `subscription::tests::local_https` | 本地 TLS、默认请求标识、降级、跳转循环和超限。 |
| subscription_test.go:58 · TestSubscriptionLifecycle | `subscription::tests::lifecycle::subscription_lifecycle` | 真实核心与 HTTPS，活动与非活动同步、坏更新、回退和 0600 权限。 |

## 外部测试及故障约定

以下路径相对 `tools/`。既有测试入口全部保留。与冻结基准比较，`arm_smoke.py`、18 个 `*_test.py` 和共用的 `ctl_fixture.py` 保持相同字节。`smoke.py` 只更改离线输入准备和原订阅单元测试启动方式。固定 Linux 核心摘要不变，原函数和 59 处断言均保留，额外要求精确执行目标 Rust 用例一次。

| 原始入口 | 冻结补充与新增检查 | 查验内容 |
|---|---|---|
| `smoke.py`、`settings_test.py` | `cli_contract_test.py`、`core_contract_test.py`、`stream_contract_test.py`、`probe_contract_test.py` | 系统证书目录只读一次、加载不计入三站延迟、无信任根返回零。CLI 参数和退出码、JSON 类型与错误、事件、鉴权、监听归属、回环、热更新、取消、异常帧和操作部分成功。 |
| 同上 | `profile_contract_test.py`、`subscription_cli_test.py`、`android_trust_test.py`、`anchor_contract_test.py` | 带锚点映射键的类型与别名、日志时间兼容、旧模板、YAML 字节、摘要、索引与设置恢复、动态嵌套组、隐藏组、显式 AI 和 Google、HTTPS 信任、重定向、压缩与膨胀限制、同步和回退。 |
| `arm_smoke.py`、`bridge_test.py`、`module_test.py`、`upgrade_test.py` | `module_contract_test.py`、`roundtrip_test.py` | 安装限制、桥接、alpha.1 至 .4 的真实归档、双名单、停用及开机意图、认证、选择、历史和预算。活跃流不断，清理受阻保留数据，损坏配置下重复卸载，旧版与配套快照一同回退。 |
| `network_test.py`、`protection_test.py`、`recovery_test.py` | `recovery_window_test.py` 在对照复现，`recovery_fixed_test.py` 和 `recovery_reap_test.py` 在新版验证 | 两后端、双 UID、两族、路由、阻断、回滚、退出信号、守护连续丢失、失败子进程在退避前回收、租约替换、同时停止、预算和受阻清理。 |
| `soak_test.py` | 原参数与 `--protected --idle 315` | 三轮启停、末轮 120 秒、十次切换。验证相同 PID 及起始时间、三进程、实流量、静默排空和停后快照。 |
| `ui_test.py`、`ui_module_test.py` | `ui_access_test.py`、旧版 `ui_recovery_test.py` 和新版 `ui_recovery_fixed_test.py` | 离线触控、宽度和字号、点选和保存两份名单、草稿、过时回调、真实 ZIP 和回环、清理时前台重入。 |

**原缺陷复现断言保留。** 两个旧版专用入口明确要求出现缺陷，继续在冻结对照上执行。新版复用相同夹具与未改变的故障场景，另以修复后的强断言验证以下两处变化。

- A 在接管安装阶段拒绝一次。旧控制器清掉标记，预算仅用 1/3。新版保留原标记，再次成功，预算为 2/3。连续拒绝三次停在 3/3。用户停止、模块禁用或授权更换时不得继续。
- B 在守护持锁、已拆部分规则时刷新。旧版写入 `interrupted`，重启 0 次。新版在同一窗口做三次查询，核对持锁人、文件及修改时间。结果与无查询对照相同，恢复 B 一次，预算为 1/3。真实 ZIP 页面前台重入也要验证。

## 字节级差分

`cold_start_test.py` 从全新状态逐一调用 46 种命令组合。`equivalence_test.py` 对三种组合各运行 52 步，先换控制器再换核心。核对 argv、stdin、退出码、回包、调用前后文件类型、权限和摘要以及核心、监督、守护三者的进程关系。时间、内存和随机 ID 按字段验证后映射，保留标识关联。密钥和订阅内容不进入报告。

补充的 `input_compat_test.py` 为三种组合各准备 733 个独立目录，使用确定的测试凭据。覆盖合法及错误的 JSON 类型、重复键、大小写、异常编码、整数边界、设置与名单、导入与 YAML 标量、订阅 URI。每个调用不得留下运行中的一代服务。三套完整记录都必须命中固定的旧版摘要 `e4cbf810a6ba42b14d167cc9984ba4d70387d58413788d46efe96a05a40ec1ae`。

旧 Concord 的 `crates/platform/src/home/string_map.rs` 用 Rust `HashMap` 直接生成 `runtime/selected.bin`。第 40 步选定第二个组后，两个键的排列随核心进程变化。旧版自身十轮实测有两种记录，逐字段差异只落在该文件这两种原始字节的 SHA-256。原始逐次差分有时会抽到不同排列而报错，测试原样保留。

`selection_order_test.py` 独立固定两个完整的 52 步摘要。对照、新控制器配旧核心、新控制器配新核心各跑 20 轮。要求三种组合都出现两种旧版记录，逐项比对相同排列的完整对照，逐步检查选项文件的原始摘要。任何额外排列、不同选择、意外重写、权限或其他字段差异均不能用排序消除。安装包和版本文件的摘要不受这个运行时键序影响。

`loader_test.py` 通过可证明已加载的临时测试库、显式 mesh 配置和进程映射验证可选库未恢复。`release_guard_test.py` 在临时副本拒绝源树漂移、链接、额外文件、旧控制器以及每种运行时或加载标记。两个入口都不更改实际发布物。
