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

本地构建使用 Windows x64、.NET 10 SDK 和 Dalamud API 15。项目默认引用国服启动器的 `%APPDATA%\XIVLauncherCN\addon\Hooks\dev`，启动器每次更新 Dalamud 都会同步这个目录。其他安装位置可传入 `DalamudLibPath`。

```powershell
dotnet run --project .\tests\PatchTest -c Release
.\scripts\package.ps1 -DalamudLibPath "C:\path\to\Dalamud"
```

`scripts/fetch-dalamud.ps1` 按 <https://dalamud-dis.atmoomen.top/RELEASE> 下载当前国服 Dalamud，并用同版本的 `hashes.json` 校验解压后的文件。GitHub Actions 每次构建都用它取引用，不再固定 Dalamud 版本。

```powershell
.\scripts\fetch-dalamud.ps1 -Destination .\obj\dalamud-cn
```

打包脚本在 `dist/` 生成 `LithiumXIV.zip` 和 `repo.json`。测试覆盖补丁恢复、遍历期间列表变更和字体哈希冲突。

推送 `main` 或提交 Pull Request 后，[GitHub Actions](https://github.com/FirstMelody/LithiumXIV/actions/workflows/build-release.yml) 会构建、测试并保存 ZIP。发布时，把版本标签推送到与 `main` 一致的提交。

```powershell
git tag v2.4.2
git push origin v2.4.2
```

Workflow 从标签生成插件版本，测试通过后上传 GitHub 预发布版。ZIP 的 SHA-256 校验通过后，Workflow 更新 `main` 上的第三方插件索引。

许可证为 [MIT](LICENSE)。
