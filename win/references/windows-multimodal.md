# 上游 v1.5.20 全套新功能的 Windows 适配

版本：v1.5.20（上游 commit `8570d18` + `04ab8cb`，merge `2f93f58`）
日期：2026-11-30

## 0. 背景：为什么"merge 零冲突"不等于"什么都不用改"

上游 merge 本身对 `win/` 零冲突（win/ 是纯新增）。但上游这轮加的东西里，
有一部分是**我们 win 侧同源、却没跟着更新**的，以及一部分**新功能默认没装**：

| 上游新增 | win 侧原状 | 处置 |
| :--- | :--- | :--- |
| statusline `max` effort 档（`8570d18`） | `win/statusline_win.sh` 与安装版都只有 `xhigh\|high\|medium\|med\|low` | ✅ 补 4 处，同步安装版 |
| `audio-inspect` / `visual-inspect` skills（`04ab8cb`） | `~/.gemini/config/skills/` 无这两个 | ✅ Windows 适配副本 + 同步 |
| `audio-read-guard` PreToolUse hook | `~/.gemini/config/hooks.json` 只有 `post-compact-rehydrate` | ✅ Windows 适配脚本 + 合并注册 |
| `mcp_config.example.json`（chrome-devtools WebP 截图） | 本机 mcp 用 playwright | ✅ 参考文件（不自动装） |

结论教训：**"merge 零冲突"只说明代码不冲突，不代表功能已就位**；必须逐项对照上游 commit。

## 1. statusline max effort 档

`win/statusline_win.sh` 改 4 处（与上游 `statusline.sh` 同款改动）：
1. 注释行加 `| max`；
2. `RAW_M` 去后缀正则：`^(.*)-(max|xhigh|high|medium|med|low)$`；
3. `EFF_RAW` 两处匹配正则加 `max`；
4. `case "$EFF_RAW"` 加 `max) EFF_ABBR="max" ;;`。

改完 `Copy-Item` 到 `~/.gemini/antigravity-cli/statusline.sh`（SHA256 两处一致）。
验证：`zsh -n` 语法通过；抽 effort 逻辑喂 `effort=max` 渲染出 `Ne-max`。

## 2. audio-read-guard hook（Windows 适配）

上游 `hooks/scripts/audio_read_guard.sh` 的 macOS 假设：
- `PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"` → 本机 python3 在 MSYS2 ucrt64；
- 逻辑用 `python3 -c` 读 stdin JSON，判 `read_file` 的音频路径与大小。

Windows 适配副本 `win/hooks/scripts/audio_read_guard_win.sh`：
- `PATH` 加 `/usr/bin:/ucrt64/bin`（zsh 下 python3 可用）；
- 其余逻辑（扩展名集合、500KB/10MB 阈值、`/tmp/agy-audio/` 转码建议、deny reason）原样保留；
- `/tmp` 在 MSYS2 映射到 `C:/msys64/tmp`，zsh 下可直接用。

注册：`win/hooks/hooks.json` 定义 named hook `audio-read-guard`，command =
`C:\msys64\usr\bin\zsh.exe C:/Users/35317/.gemini/config/scripts/audio_read_guard_win.sh`。
`sync_extra.ensure_hooks_json()` 以 named-key 合并方式写进 `~/.gemini/config/hooks.json`，
保留用户既有的 `post-compact-rehydrate`（不整体覆盖、不 symlink）。

实测：无音频扩展 → `{"decision":"allow"}`；600KB 未压缩 wav → `{"decision":"deny"}`
且 reason 含 `ffmpeg -y -i ... -ac 1 -ar 24000` 转码命令。

## 3. 多模态 skills（Windows 适配）

- `win/skills/audio-inspect/SKILL.md`：把 `/tmp/agy-audio/` 转码命令改为 `%TEMP%\agy-audio\`
  与 `$TEMP/agy-audio`（agy 走 `cmd /c`，ffmpeg 在 `C:\software\ffmpeg\bin`）；
  说明 hook 走 MSYS2 zsh、subagent 传 Windows 绝对路径。3 段结构与 Retry 契约原样保留。
- `win/skills/visual-inspect/SKILL.md`：把 `chrome-devtools` 路由改成本机实际的
  `playwright`（`@playwright/mcp@latest`）MCP；保留 1x 配额、one-shot subagent、返回文本契约。

两者通过 `win/agy_patch_win/sync_extra.py::sync_skills_hooks()` 原子拷贝
（内容/mode 不同才写、禁 symlink）到 `~/.gemini/config/skills/<name>/SKILL.md`。
调用点：`win/agy_patch_win/ops.py::main()` 的 apply 分支，仅当目标是默认安装路径时同步，
避免沙箱副本 apply 时污染全局配置；幂等。

## 4. MCP 截图参考

`win/mcp_config.example.json`：上游 `chrome-devtools-mcp` 的 WebP 参数
（`--screenshotFormat=webp --screenshotQuality=80 --screenshotMaxWidth=1536`）参考，
附 `$comment` 说明本机实际用 playwright、不自动安装。visual-inspect skill 的 §3 同步描述这一事实。

## 5. 验证

`python -u -X utf8 win\verify_multimodal_win.py` —— 离线 11/11 PASS：
- statusline：源文件 max 档标记 / 安装版 SHA 一致 / `zsh -n` / `Ne-max` 渲染；
- hook：allow 快路径 / 600KB wav deny + ffmpeg；
- skills：两个 SKILL.md 已同步且内容一致；
- hooks.json：含 zsh audio-read-guard 且保留用户 hook；
- MCP 参考：chrome-devtools WebP 参数齐全。

**全程不启动、不杀、不修改任何 agy 进程或 agy.exe 二进制**；只写 zsh 脚本与 `~/.gemini/config/` 配置。
