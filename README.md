<img src="assets/icon.png" alt="LithiumXIV 图标" width="88" />

# LithiumXIV

LithiumXIV 是 FF14 国服的 Dalamud 性能优化插件。目前为公开测试版，支持 Windows x64、国服客户端 `2026.11.25.0000.0000` 和 Dalamud API 15。

## 安装

1. 在游戏聊天栏输入 `/xlsettings`，打开「实验性功能」中的「自定义插件仓库」。
2. 添加下面的地址，启用该条目并保存。

```text
https://raw.githubusercontent.com/FirstMelody/LithiumXIV/main/repo.json
```

3. 输入 `/xlplugins`，在可用插件中搜索 **LithiumXIV** 并安装。进游戏后用 `/fopt status` 核对各模块。

## 优化内容

- 线程池唤醒限流和 worker 短自旋。
- 渲染帧尾 Notifier 活跃节点的紧凑遍历。
- 字体哈希表的 32 位键查找快路径，从当前哈希桶读取节点。

插件在应用补丁前验证客户端映像和原始指令。客户端更新后，需要等待对应版本的适配。性能收益取决于场景和机器，比较时可在同一场景切换单项优化并记录帧时间。

## 命令

| 命令 | 用途 |
| --- | --- |
| `/fopt status` | 查看模块状态和计数 |
| `/fopt all on` / `off` | 启用或暂停全部优化 |
| `/fopt workers <线程数\|on\|off>` | 配置线程池唤醒上限 |
| `/fopt spin <次数\|on\|off>` | 配置 worker 短自旋 |
| `/fopt notifier <on\|off\|scan>` | 切换渲染链表优化或读取节点数 |
| `/fopt font <on\|tail\|off\|clear>` | 切换整桶、仅桶尾或原版查找，也可重置统计 |

## 构建与发布

使用 Windows x64、.NET 10 SDK 和 Dalamud API 15 的 `Dalamud.dll`。项目优先使用国服启动器的本地 Dalamud 目录。其他安装位置可传入 `DalamudLibPath`。

```powershell
dotnet build .\src\LithiumXIV\LithiumXIV.csproj -c Release "-p:DalamudLibPath=C:\path\to\Dalamud"
dotnet run --project .\tests\PatchTest -c Release
.\scripts\package.ps1 -DalamudLibPath "C:\path\to\Dalamud"
```

测试在独立进程中运行，覆盖补丁恢复、遍历期间列表变更、字体哈希冲突和重哈希。打包脚本生成 `dist/LithiumXIV.zip` 和 `repo.json`。发布更新时，同步修改项目版本和插件清单的 `AssemblyVersion`，把 ZIP 上传到对应版本标签的 GitHub Release，并提交生成的索引。

许可证为 [MIT](LICENSE)。
