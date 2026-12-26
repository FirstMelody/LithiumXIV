<img src="assets/icon.png" alt="LithiumXIV 图标" width="88" />

# LithiumXIV

LithiumXIV 是 FF14 的 Dalamud 性能优化插件，支持 Windows x64、国服与国际服客户端及 Dalamud API 15。2.6.x 开发版整合了 [PR #1](https://github.com/FirstMelody/LithiumXIV/pull/1) 的国际服匹配与跨版本兼容性检查。

## 客户端兼容性

加载时按模块搜索代码特征，允许函数、全局变量和导入表随版本移动。插件对指定的相对位移做归一化，再对整个匹配区间计算 SHA-256，检查引用目标、关联地址和运行时原始字节。找不到唯一补丁位置、关联校验失败或已有其他插件修改该区间时，跳过对应模块并记录原因。用 `/fopt status` 查看实际启用项。

输入 `/fopt compat` 可查看 13 个模块的检查结果，即使没有模块安装也能使用。在线 `PASS` 表示已安装，离线 `READY` 表示通过文件检查，`SKIP` 表示已跳过，`REVIEW` 表示需要复核。旧版本地址不会作为匹配失败时的备用地址。`/fopt all on` 只能开启已安装的模块。

- 所有客户端都要通过 PE 段边界和异常表检查。两条复制函数还要逐字节匹配，并验证边界及展开记录。插件安装前会核对内存中的映像头、异常表、函数和依赖，写入时再次核对完整代码窗口和原子写入范围。
- 国服参考布局（`2026.11.25.0000.0000`）额外校验布局与原始窗口的 SHA-256。若 PE 时间戳仍为 `6B05C74F` 且参考布局校验失败，仅独立检查两条复制函数。其他构建按模块匹配，时间戳本身不能授权写入。

清单的 `ApplicableVersion: any` 允许插件在更新后执行检查。指令逻辑、对象布局、调用约定或 Dalamud API 改动仍可能需要重新适配。原生补丁存在客户端崩溃风险。

国服参考映像的代码段范围、布局和所有独立窗口都与已验证版本完全一致时，插件直接复查已知唯一的命中位置。其他映像仍执行完整搜索。两条路径都保留运行时字节及写入范围检查。

同一游戏进程重载相同构建时，插件在完整撤回补丁、解除通知回调后复用原生代码页、共享区和缓冲暂存表。重载会复核布局、分配器和代码内容。旧线程可能仍在等待，不同构建或校验失败的页面保留到进程退出。

## 安装

1. 在游戏聊天栏输入 `/xlsettings`，打开「实验性功能」中的「自定义插件仓库」。
2. 添加下面的[共享仓库](https://github.com/FirstMelody/DalamudPlugins)，启用该条目并保存。已订阅 LithiumXIV 旧源的用户可继续使用原地址，迁移时替换旧条目即可。

```text
https://raw.githubusercontent.com/FirstMelody/DalamudPlugins/main/pluginmaster.json
```

3. 输入 `/xlplugins`，在可用插件中搜索 **LithiumXIV** 并安装。进游戏后用 `/fopt status` 核对各模块。

## 同场景对照

保持前台、镜头、帧率上限和其他插件不变。先用 `/fopt bench 5` 记录当前配置，再切换单项并重复测量。每轮先预热 0.75 秒。切换区域、实际更改配置或清空统计会取消测量。无效参数、状态查询和重复设置相同值会保留测量。

FPS、P95 和 P99 来自框架回调间隔，后两项以毫秒计，越低越好。over60 和 over50 分别统计超过 16.67 和 20 毫秒的帧数。mainMs 和 cpuMs 分别为每帧主线程和整个进程的 CPU 用时。wake 和 relay 按每帧的唤醒调用次数计。

默认的 `/fopt gather on` 只复制单页有序批次的有效命令。逆序单页中，2–16 条采用稳定插入排序，17–255 条用紧凑计数表，256–767 条用常规计数表。后两种都使用稳定基数排序。工作区忙或缓冲区重叠时交回客户端处理。

`/fopt bench` 日志中的 `batches`、`fast`、`fallback` 分别记录参与判断的批数、插件完成的批数和回退批数。`fbBusy`、`fbAlias`、`fbPages`、`fbMode` 分别表示工作区忙、地址重叠、页数不符和模式限制。`smallInsert`、`smallCompact`、`smallRadix` 记录三种小批排序的次数。

`sortUs` 仅统计至少 768 条的大批次，`smallUs` 统计小批次，`fastUs` 合计两者。单位为每帧平均微秒，范围从有序性扫描或排序开始，排除前置页面汇集和客户端回退。没有对应计时样本或时钟未校准时显示 `-1`。

## 命令

| 命令 | 用途 |
| --- | --- |
| `/fopt help` | 查看命令列表 |
| `/fopt compat` | 查看各模块的兼容性、安装结果和跳过原因 |
| `/fopt status` / `/fopt probe` | 显示模块状态或把人群与渲染计数写入日志 |
| `/fopt bench <2..30 或 stop>` | 测量指定秒数或停止 |
| `/fopt all on` / `off` | 启用全部优化（不含姿势降频）或全部暂停。加载时默认开启 |
| `/fopt workers <1..16 或 on/off>` | 设置活跃线程上限 |
| `/fopt chain <on/dual/off>` | 单路、双路接力或由调用方直接唤醒 |
| `/fopt spin <微秒或 on/off>` / `/fopt spin iter <次数>` | 配置工作线程短自旋 |
| `/fopt wait`、`cas`、`drain`、`single` 后接 `on/off` | 首次等待短停、唤醒计数合并、重复自旋控制和单任务优化 |
| `/fopt cb <on/off/stats/clear>` / `/fopt cb stash <on/off>` / `/fopt ways <on/off>` | 切换绘制缓冲复用、统计或四路暂存 |
| `/fopt lod`、`cull` 后接 `on/off` | 远处或视野外玩家姿势降频。2.6.2 起默认关闭：开启后远处人物骨骼会抽动，甚至隔帧消失，修好前不建议开启 |
| `/fopt pose <on/off>` / `/fopt copy <on/off/local/bind/stats>` | 骨骼同步和姿势复制实验 |
| `/fopt gather <on/legacy/off>` | 自适应排序、固定排序或关闭 |
| `/fopt notifier <on/paired/legacy/off/scan>` | 切换渲染链表优化或读取节点数 |
| `/fopt font <on/tail/off/clear>` | 切换整桶、仅桶尾或原版查找，也可重置统计 |

## 构建与发布

本地构建使用 Windows x64、.NET 10 SDK 和 Dalamud API 15。项目优先使用国服启动器的 `%APPDATA%\XIVLauncherCN\addon\Hooks\dev`，找不到时使用国际服的 `%APPDATA%\XIVLauncher\addon\Hooks\dev`。同时安装两服时可显式指定引用路径。国际服开发版的构建和只读检查示例如下。

```powershell
$game = "C:\Program Files (x86)\SquareEnix\FINAL FANTASY XIV - A Realm Reborn\game\ffxiv_dx11.exe"
dotnet run --project .\tests\CompatibilityTest -c Release -- --check "$game"
dotnet run --project .\tests\PatchTest -c Release -- --resolve-only "$game"
dotnet build .\src\LithiumXIV -c Release "-p:DalamudLibPath=$env:APPDATA\XIVLauncher\addon\Hooks\dev" -o .\dist\Global
```

在 Dalamud 开发插件位置添加 `dist\Global\LithiumXIV.dll` 并启用。建议关闭自动重载。

`--check` 使用插件的预检逻辑，只读取客户端文件，按本机 CPU 能力检查。退出码 0 表示全部通过，2 表示部分通过，3 表示全部跳过或检查失败。运行中的内存冲突需要在游戏内用 `/fopt compat` 查看。

`--resolve-only` 只读 PE 文件，输出匹配地址和跳过原因，任一组失败时返回非零退出码。它不检查游戏内的插件冲突或 CPU 能力。

```powershell
dotnet run --project .\tests\CompatibilityTest -c Release
dotnet run --project .\tests\PatchTest -c Release
dotnet run --project .\tests\NotifierTest -c Release
dotnet run --project .\tests\PluginTest -c Release
.\scripts\package.ps1 -DalamudLibPath "C:\path\to\Dalamud"
```

`scripts/fetch-dalamud.ps1` 按 <https://dalamud-dis.atmoomen.top/RELEASE> 下载当前国服 Dalamud，并用同版本的 `hashes.json` 校验解压后的文件。GitHub Actions 每次构建都用它取引用，不再固定 Dalamud 版本。

```powershell
.\scripts\fetch-dalamud.ps1 -Destination .\obj\dalamud-cn
```

打包脚本在 `dist/` 生成 `LithiumXIV.zip` 和 `repo.json`。PluginTest 使用 Dalamud 引用和模拟服务，在独立内存中验证命令、测量、热重载与成对安装回滚。其余测试覆盖线程唤醒、补丁恢复、栈展开、缓冲复用、遍历顺序和字体哈希冲突。将环境变量 `FOPT_GAME_EXE` 设为本机对应版本的 `ffxiv_dx11.exe` 绝对路径后再运行 CompatibilityTest、PatchTest 和 PluginTest，可额外验证依赖客户端的路径，并在独立映像中检查安装和完整撤回。未设置时跳过这些测试。

签名维护使用 `scripts/generate-signatures.py`，依赖 Python、`iced-x86` 和 `pefile`。运行 `python scripts/generate-signatures.py <国服参考客户端路径>` 可从指定 SHA-256 的 2.5.13 参考映像重建 `ClientPatterns.cs`。普通构建和运行无需 Python 或国服客户端。更新参考映像前请复核相关指令、位移、结构偏移、跳回位置和栈展开信息，再更新生成器并运行两服回归测试。

汇编源码和生成器在 `stubsrc/`。修改后请在该目录使用 Python 3 和面向 Windows x64 的 GNU binutils 运行 `python gen.py`，提交同步生成的 `src/LithiumXIV/GeneratedStubs.cs`。

推送 `main` 或提交 Pull Request 后，[GitHub Actions](https://github.com/FirstMelody/LithiumXIV/actions/workflows/build-release.yml) 会构建、测试并保存 ZIP。发布时，把版本标签推送到与 `main` 一致的提交。

```powershell
git tag v2.6.1
git push origin v2.6.1
```

Workflow 从标签生成插件版本，测试通过后上传 GitHub 预发布版。ZIP 的 SHA-256 校验通过后，Workflow 更新 `main` 上的第三方插件索引。

[共享仓库](https://github.com/FirstMelody/DalamudPlugins)和 [LithiumXIV 旧源](https://raw.githubusercontent.com/FirstMelody/LithiumXIV/main/repo.json)保持同步。旧源每半小时读取共享仓库的完整清单，自动同步新增、更新和下架的插件。若 LithiumXIV 刚发布而共享仓库尚未更新，旧源会保留新版本。GitHub 调度和缓存可能导致短暂延迟。

许可证为 [MIT](LICENSE)。
