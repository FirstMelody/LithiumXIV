<img src="assets/icon.png" alt="LithiumXIV 图标" width="88" />

# LithiumXIV

LithiumXIV 是 FF14 的 Dalamud 性能优化插件，支持 Windows x64、国服与国际服客户端及 Dalamud API 15。2.6.x 开发版整合了 [PR #1](https://github.com/FirstMelody/LithiumXIV/pull/1) 的国际服匹配与跨版本兼容性检查。

## 客户端兼容性

加载时按模块搜索代码特征，允许函数、全局变量和导入表随版本移动。插件对指定的相对位移做归一化，再对整个匹配区间计算 SHA-256，检查引用目标、关联地址和运行时原始字节。找不到唯一补丁位置、关联校验失败或已有其他插件修改该区间时，跳过对应模块并记录原因。用 `/fopt status` 查看实际启用项。

输入 `/fopt compat` 可查看 13 个模块的检查结果，即使没有模块安装也能使用。在线 `PASS` 表示已安装，离线 `READY` 表示通过文件检查，`SKIP` 表示已跳过，`REVIEW` 表示需要复核。旧版本地址不会作为匹配失败时的备用地址。`/fopt all on` 只能开启已安装的模块。

- 所有客户端都要通过 PE 段边界和异常表检查。两条复制函数还要逐字节匹配，并验证边界及展开记录。插件安装前会核对内存中的映像头、异常表、函数和依赖，写入时再次核对完整代码窗口和原子写入范围。
- 国服参考布局（`2026.11.25.0000.0000`）额外校验布局与原始窗口的 SHA-256。若 PE 时间戳仍为 `6B05C74F` 且参考布局校验失败，仅独立检查两条复制函数。其他构建按模块匹配，时间戳本身不能授权写入。

清单的 `ApplicableVersion: any` 允许插件在更新后执行检查。指令逻辑、对象布局、调用约定或 Dalamud API 改动仍可能需要重新适配。原生补丁存在客户端崩溃风险。

## 安装

1. 在游戏聊天栏输入 `/xlsettings`，打开「实验性功能」中的「自定义插件仓库」。
2. 添加下面的地址，启用该条目并保存。

```text
https://raw.githubusercontent.com/FirstMelody/LithiumXIV/main/repo.json
```

3. 输入 `/xlplugins`，在可用插件中搜索 **LithiumXIV** 并安装。进游戏后用 `/fopt status` 核对各模块。

## 2.6.x 开发版

- 2.6.1 修复 2.6.0 在真实客户端上所有模块都显示 `SKIP image/header mismatch` 的问题。映像被重定位时（ASLR 下总是如此），系统加载器会把内存中 PE 头的 ImageBase 改成实际加载地址。现在核对内存映像头时，这 8 个字节按实际加载地址比较，其余字节仍须与文件完全一致。
- **每次加载都应用 `/fopt all on`**，只启用通过客户端校验且硬件支持的模块。开关只影响本次加载。可用 `/fopt all off` 暂停，重新加载会恢复全开。
- 默认启用工作线程唤醒限流、单路接力和短自旋。初始上限为 6 个活跃工作线程，校准成功时最多自旋 25 微秒。双路接力可选。多个线程同时尝试唤醒同一目标时，只有成功的一方增加计数。
- 默认启用绘制缓冲复用、单任务唤醒、渲染资源链表紧凑遍历和字体查找优化。骨骼同步快路径需要 AVX。各项功能以 `/fopt status` 为准。
- 远处和视野外玩家姿势降频、自适应渲染命令排序、四路缓冲暂存、姿势批量复制及 wait、cas、drain 默认开启。单独执行 /fopt lod off 和 /fopt cull off 可恢复完整姿势刷新。额外统计、双路接力与双槽过滤需单独选择。姿势降频可能降低远处人物的动作流畅度，战斗、副本及拍照等场景会暂停降频。
- 从 2.4.1 升级时请注意，`spin` 的数值单位改为微秒，旧式循环次数用 `spin iter` 设置。请勿同时运行使用同一命令的开发版。更新客户端后若映像或指令校验失败，插件会跳过相应补丁。避免频繁热重载，已发布的原生代码页和未取回的缓冲可能保留至游戏退出。

## 同场景对照

保持前台、镜头、帧率上限和其他插件不变。先用 `/fopt bench 5` 记录当前配置，再切换单项并重复测量。每轮先预热 0.75 秒。切换区域或配置会取消测量。FPS、P95 和 P99 来自框架回调间隔，后两项以毫秒计，越低越好。over60 和 over50 分别统计超过 16.67 和 20 毫秒的帧数。mainMs 和 cpuMs 分别为每帧主线程和整个进程的 CPU 用时。wake 和 relay 按每帧的唤醒调用次数计。

## 命令

| 命令 | 用途 |
| --- | --- |
| `/fopt help` | 查看命令列表 |
| `/fopt compat` | 查看各模块的兼容性、安装结果和跳过原因 |
| `/fopt status` / `/fopt probe` | 显示模块状态或把人群与渲染计数写入日志 |
| `/fopt bench <2..30 或 stop>` | 测量指定秒数或停止 |
| `/fopt all on` / `off` | 启用含姿势降频和批量复制在内的优化或全部暂停。加载时默认开启 |
| `/fopt workers <1..16 或 on/off>` | 设置活跃线程上限 |
| `/fopt chain <on/dual/off>` | 单路、双路接力或由调用方直接唤醒 |
| `/fopt spin <微秒或 on/off>` / `/fopt spin iter <次数>` | 配置工作线程短自旋 |
| `/fopt wait`、`cas`、`drain`、`single` 后接 `on/off` | 首次等待短停、唤醒计数合并、重复自旋控制和单任务优化 |
| `/fopt cb <on/off/stats/clear>` / `/fopt ways <on/off>` | 切换绘制缓冲复用、统计或四路暂存 |
| `/fopt lod`、`cull` 后接 `on/off` | 远处或视野外玩家姿势降频 |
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
.\scripts\package.ps1 -DalamudLibPath "C:\path\to\Dalamud"
```

`scripts/fetch-dalamud.ps1` 按 <https://dalamud-dis.atmoomen.top/RELEASE> 下载当前国服 Dalamud，并用同版本的 `hashes.json` 校验解压后的文件。GitHub Actions 每次构建都用它取引用，不再固定 Dalamud 版本。

```powershell
.\scripts\fetch-dalamud.ps1 -Destination .\obj\dalamud-cn
```

打包脚本在 `dist/` 生成 `LithiumXIV.zip` 和 `repo.json`。独立测试覆盖线程唤醒、补丁恢复、栈展开、缓冲复用、遍历顺序和字体哈希冲突。将环境变量 `FOPT_GAME_EXE` 设为本机对应版本的 `ffxiv_dx11.exe` 绝对路径后再运行 CompatibilityTest 和 PatchTest，可额外验证依赖客户端的路径。未设置时会明确跳过这些测试。

签名维护使用 `scripts/generate-signatures.py`，依赖 Python、`iced-x86` 和 `pefile`。运行 `python scripts/generate-signatures.py <国服参考客户端路径>` 可从指定 SHA-256 的 2.5.13 参考映像重建 `ClientPatterns.cs`。普通构建和运行无需 Python 或国服客户端。更新参考映像前请复核相关指令、位移、结构偏移、跳回位置和栈展开信息，再更新生成器并运行两服回归测试。

汇编源码和生成器在 `stubsrc/`。修改后请在该目录使用 Python 3 和面向 Windows x64 的 GNU binutils 运行 `python gen.py`，提交同步生成的 `src/LithiumXIV/GeneratedStubs.cs`。

推送 `main` 或提交 Pull Request 后，[GitHub Actions](https://github.com/FirstMelody/LithiumXIV/actions/workflows/build-release.yml) 会构建、测试并保存 ZIP。发布时，把版本标签推送到与 `main` 一致的提交。

```powershell
git tag v2.6.1
git push origin v2.6.1
```

Workflow 从标签生成插件版本，测试通过后上传 GitHub 预发布版。ZIP 的 SHA-256 校验通过后，Workflow 更新 `main` 上的第三方插件索引。

许可证为 [MIT](LICENSE)。
