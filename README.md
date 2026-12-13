# eBPFDexDumper Aurorix

以 Rust 编写的 Android ARM64 eBPF DEX 采集、恢复与分析工具。APK 外壳是普通 Kotlin Android 应用；随包 runner 负责 root 下的核心采集。核心沿用 [chinleez/eBPFDexDumper-rs](https://github.com/chinleez/eBPFDexDumper-rs) 的 GPL-3.0-or-later 基线。

## 本地验证与 APK 交付

本地只做源码和格式检查。Rust、JVM 测试及 APK 的编译、签名、验证和 Release 上传均走 GitHub Actions：

1. Pull request 与 `main` 提交：Actions 运行 `cargo fmt --check`、Rust 测试、宿主脚本测试、旧标识扫描、ARM64 核心构建与 Android APK 构建/签名/验证，并上传 APK artifact。
2. 推送 `v*` tag：Release workflow **不再重新编译**，只下载该 tag 提交在 `main` 上已成功的 CI artifact，校验版本名、SHA-256 和签名指纹后上传到 Release。同提交没有成功 CI 或 CI 仍在跑时，它会等待并最终拒绝发布，而不是自己重建一个可能不同的包。
3. GitHub Actions 的 signer 从仓库固定 keystore 读取签名身份；所有 release 的证书 SHA-256 必须相同。

公开仓库为满足固定签名的要求，会包含 `signing/release.keystore` 和公开口令。任何人都可生成该证书签名的包，因此它用于稳定更新身份和可重复构建，**不证明 APK 来自可信发布者**。首次安装前仍应检查 Release 的 Actions 来源、证书指纹和 SHA-256。

## UI

Android 外壳使用普通 Kotlin Activity，底部提供“采集 / 设置”两栏：采集栏显示目标、阶段、日志和明细入口；设置栏集中放采集模式、选项、输出路径、后台运行、电源限制、兼容性边界和帮助信息。应用包名为 `com.aurorix.ebpfdexdumper`。

设置中的 `full`、`lifecycle`、`maps-only` 三种模式会保存选择，并原样传给 runner；每次运行的 `run_finished` 事件与 `run.log` 都会记下所用模式。返回采集结果时还会报告已附加的 ART 探针数量；maps-only 为 0。

### 进度和停止

**采集没有已知总量。** 悬浮球显示累计写入的文件数。展开面板或打开采集页，分别看原始累计写入量、已完成的检查轮次、当前待处理项和等待原因。轮次不是连续通过次数，写入量不是最终保留的文件数，更不是应用覆盖率。还没有数据时不显示虚构的百分比。

- **自动停止**：稳定判定仍要求连续两轮完整检查通过。没有写入、存在待处理项、活动有变化或检查中断时，不会因为文件数暂时没变就判定完成。已出现的目标连续消失 2 秒也会进入收尾。
- **限时停止**：Android 外壳从提交开始请求算起，启动、等待目标和采集共用 **120 秒**。该期限不因新文件或活动而重置，计入设备深睡。后台程序在下一次取消检查时进入收尾；系统冻结、阻塞操作和后续写入、修复可能延迟退出，不会强杀。到时标明“未确认稳定”，不算成功。未提供外壳截止点的命令行调用不变。
- **手动停止**：点悬浮面板的“停止采集”，立即显示等待确认并请求回到采集页，不等后台处理完。若 Android 限制跳转，悬浮窗会继续显示进度，也可以点通知返回（需开启通知）。手动返回后，处理结束不会再抢前台。
- **收尾与修复**：停止确认、剩余数据处理、写入、可选修复、报告、确认退出各有独立检查点。修复清单确定后逐项显示已处理数（写入 + 失败）及其占清单的百分比，重复跳过项不计入分母。“已处理 97/97、写入 95、失败 2”仍是部分完成。无原始写入时跳过自动修复，不为此额外制造一次修复失败。
- **结束**：停止原因和结果分开保留。不完整提示次数、缺少主体的记录条数、丢失事件条数及修复结果按实际收到的事件汇总。退出码 0 不能覆盖部分完成、无数据或限时停止。仅全部检查点、成功结果和正常退出都已确认才显示收尾 100%。

“复制日志”读取应用内本次会话的日志，不限于屏幕预览的最近 200 行。结构化事件标注相对开始时间（毫秒）；运行目录的 `run.log` 使用 Unix 毫秒时间戳并保留阶段、原因、计数和结果。界面日志暂存在内存，约 9.6 万字符，超长时保留开头和最近记录，并标明省略；开始下一次会话会清空。分享前请检查包名、路径等个人信息。

### 只读核对已有文件

进入“查看明细 → 应用 → 采集时间”，点“选择参照”手动选择本地文件，勾选“仅看一致”可临时过滤列表，取消勾选恢复全部。核对比较的是**整份文件的长度和 SHA-256**，不展开 APK 或其他压缩包，不读取已安装应用，不以文件名或大小推断归属，也不删除或覆盖文件。请选择可以直接比较的同类文件，而不是选择一个容器来匹配它的内部文件。

“未匹配”不等于系统文件，修改或修复过的副本也可能不同。核对只用普通读取权限；无法读取、检测到变动或超限时标为“未核对”。一次最多 32 份参照、8192 个列表项，单文件 256 MiB，合计读取预算 2 GiB。结果仅供本次查看，重新扫描后清除。

## 当前兼容范围

当前发布 runner 仅针对 `arm64-v8a` 设备用户空间和 64 位 ARM 目标进程构建。ARM32 设备、x86/x86_64 设备，以及 64 位设备上的 32 位目标进程暂不宣称支持；它们需要独立的 runner、BPF 寄存器 ABI、ART 布局和 ELF 解析验证。最低 Android API 26 只表示 APK 安装前置，不代表 eBPF 能力可用。

full/lifecycle 模式还要求设备内核实际支持 eBPF map/ring buffer、uprobe/perf 事件，并允许 root 进程读取目标内存；maps-only 不挂 uprobe，但仍要求目标 maps 和远程内存可读。Android 版本号或内核 release 字符串不能单独证明这些能力，设置页会把当前已知边界和未知项写明。
- 目标平台：Android ARM64，内核需支持 BPF ring buffer 与 uprobes；目标进程读取和 attach 需要设备已有 root 能力。
- 工具不运行 `setenforce`、`mount`/remount、`chcon`/`restorecon`，不修改 SELinux policy、root hide/denylist、KernelSU/Magisk 模块或系统分区。
- 工具不删除目标应用 OAT、应用数据或系统文件。旧上游的 OAT 删除入口已移除。
- uprobe/eBPF 仅在一次采集任务期间建立；收到停止信号时先 detach，再排空事件队列并结束。策略拒绝 attach 时报告原错误，不调整系统策略重试。
- 设备集成测试需记录运行前后的 SELinux、root 隐藏配置、模块和挂载状态。当前版本未完成真机集成验证时，Release 文案不会宣称真机脱壳已验证。

## 环境约束

设备安全硬性边界写在 [docs/ENVIRONMENT_SAFETY.md](docs/ENVIRONMENT_SAFETY.md)：不修改 SELinux、不挂载、不改 root 隐藏配置、不删除 OAT 或应用数据。CI 用 `scripts/check-env-safety.sh` 静态拦截这些动作。

## 数据完整性

DEX 分块按实际覆盖区间合并。乱序块、重复块、重叠内容冲突、越界范围和地址复用均单独校验。页级 `process_vm_readv` 回退会保留实际成功读取的区间；中间缺页不能通过“成功字节总数”冒充完整文件。完整原始 DEX、修复 DEX 与 partial 诊断文件分开保存，partial 不进入自动 repair。

`repair` 在 DEX 结构验证通过后才输出修复结果。只从执行采样重建的方法无法恢复原始 try/catch 表和 debug info，产物会以诊断信息说明这些字段的局限。

## 使用与源码构建

命令行工具支持 `dump`、`fix`、`repair`、`dump-so`、`fix-so` 和 `offsets`。ARM64 runner 由 Actions 构建为 APK 内部 runner；不需要在宿主机或目标设备上安装另一个 dumper。

完整命令参数、安装流程、JSONL runner 协议和输出结构见 `docs/`。

## 来源与致谢

- 感谢 **Praise / chinleez** 及贡献者维护 `eBPFDexDumper-rs`，其 GPL-3.0-or-later 源码构成项目核心基线；具体条款与版权声明见 `LICENSE`、`THIRD_PARTY_NOTICES.md`。
- 感谢 **LLeavesG** 及贡献者在原始 Go 项目和后续 DEX 分块、页级内存读取、DEX/ELF 校验改进上的工作。本仓库只依据这些公开问题与行为独立实现相应测试，没有复制该仓库未授权的源文件。
- UI 设计参考来自用户此前提供的 Android 原生界面布局示例，不包含该项目的业务、包名、品牌、文件或签名资产。

## 许可证

GPL-3.0-or-later。第三方依赖各自许可证见 `THIRD_PARTY_NOTICES.md`。
