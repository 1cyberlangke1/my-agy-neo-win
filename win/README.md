# agy-neo on Windows (x64) — 安装与运行

Windows 移植的核心原则与上游一致：**低跟随成本**。上游升级 `agy.exe` 或 `.sh` 脚本时，
本仓库的补丁器只需更新 `sites_win.json` 数据；运行时脚本则**上游原版零改动**——
`title.sh` 装齐工具链后原样运行，`statusline.sh` / `hub-wrapper.sh` 复制成 `*_win.sh` 副本
只改极少量本机适配点，而不是重写脚本（重写会带来持续同步负担）。升级时重新复制再套用适配点即可。

## 1. 组件状态

| 组件 | Windows 方案 | 状态 |
| :--- | :--- | :--- |
| 二进制补丁器 | `patch_agy_win.py` + `pe_backend.py` + `sites_win.json`（纯新增，不改上游） | ✅ **上游 149 个二进制站点全部落地**（51 配置展开 167 站点），`--probe/--apply/--revert` |
| 运行时脚本 `title.sh` / `statusline.sh` | `title.sh` 原版原样运行；`statusline_win.sh` = 原版副本 + 3 处本机适配（上游 `statusline.sh` 零改动） | ✅ 实测运行 |
| 包装器 `hub-wrapper.sh` | VS Code 扩展 spawn `~/.gemini/bin/agy` 时才需要；上游原版零改动，Windows 用副本 `hub-wrapper_win.sh`（二进制 fallback + 删除 macOS Keychain 块） | ✅ 可用 |
| MCP `consult_gemini` | TCP loopback 适配（`consult_gemini/_compat.py`） | ✅ 已适配 |
| 系统提示词模板覆盖 | `prompt_templates_win.py`（复用 `templates/`，PE 地址换算） | ✅ 已适配 |

按语义分篇的站点文档见 `references/`：补丁引擎总览、palette 与排版、CoT 渲染、
待办行、keepalive 遥测、运行时脚本与 hub、模板覆盖、审查与遥测逆向、v1.5.19 新语义域，共 9 篇。

## 1b. `win/` 目录结构

与仓库根保持同样的分布：脚本放顶层，按语义分篇的文档放 `references/`。

```
win/
├── README.md                    本文件
├── patch_agy_win.py             PE 补丁器（数据驱动，站点在 sites_win.json）
├── pe_backend.py                PE 段表 / Go pclntab 符号定位
├── sites_win.json               站点数据（锚点 / 原始字节 / 补丁字节）
├── x64codec.py                  x86-64 跳转与重定位编码
├── symdis.py                    符号化反汇编（--func / --addr）
├── probe_agy_win.py             live 探针（本地 mock gateway + pywinpty）
├── capture_prompt_win.py        loopback 请求录制
├── wire_agy_win.py              线上形态比对
├── sites_diff_win.py            stock/patched 字节漂移比对
├── verify_new_domains_win.py    行为验证: work-efficiently(A) + subagent-models(C)
├── verify_reminder_win.py       行为验证: reminder hook(B), smart recorder 造单工具轮
├── prompt_templates_win.py      系统提示词模板覆盖
├── statusline_win.sh            statusline.sh 的本机适配副本
├── hub-wrapper_win.sh           hub-wrapper.sh 的本机适配副本
└── references/
    ├── windows-patch-engine.md             补丁引擎：PE/pclntab/策略/cave/形状指纹/验证
    ├── windows-palette-typography.md       #12–#25 palette 与工具行排版
    ├── windows-cot-rendering.md            #9–#10/#52b/#53/#54 CoT 渲染与思考折叠
    ├── windows-pending-line.md             #49/#50/#51/#56 待办行（呼吸星/动词/旁注）
    ├── windows-keepalive-telemetry.md      keepalive 遥测
    ├── windows-runtime-and-hub.md          运行时脚本与 consult-gemini hub
    ├── windows-prompt-templates.md         系统提示词模板覆盖
    ├── windows-monitoring-teardown.md      审查与遥测体系逆向（isMonitorEnabled 总闸定性）
    └── windows-new-domains.md              v1.5.19 新语义域 x64 适配 + 行为层验证(A/B/C)
```

上游文件（`patch_agy.py`、`probe_agy.py`、`prompt_templates.py`、`templates/`）仍在仓库根，
Windows 脚本以只读方式复用它们；`templates/` 的 vX 目录两边共用。

## 2. 前置依赖安装（关键）

`title.sh` / `statusline.sh` 是 zsh 脚本，依赖 `zsh`、`jq`、`git`、`tail`、`sed`、`grep`。
Windows 上用 MSYS2 装 zsh/jq/tail/sed/grep，**git 用已装的 Git for Windows**（不要装 MSYS2 的 git，
否则它会在 PATH 中抢占 `git.exe`，导致提交身份/行尾误判），然后原样跑上游脚本：

```powershell
# 若系统无 MSYS2，先安装（默认路径 C:\msys64），然后：
& C:\msys64\usr\bin\pacman.exe -Sy
& C:\msys64\usr\bin\pacman.exe -S zsh jq --noconfirm
# git 用 Git for Windows（C:\Program Files\Git\cmd\git.exe，已在 PATH）
```

装完确认：

```powershell
& C:\msys64\usr\bin\zsh.exe --version   # zsh 5.9.2
& C:\msys64\usr\bin\jq.exe --version    # jq-1.8.2
git --version                          # git version 2.55.0.windows.3
```

> 注意：上游 `statusline.sh` 保持原样（macOS 用 `/usr/bin/git`、`/usr/bin/defaults`、`/usr/bin/tail`）。
> Windows 用复制适配版 `statusline_win.sh`，仅改 3 处：`/usr/bin/git` → PATH 的 `git`（Git for Windows）、
> `/usr/bin/tail` → `tail`、macOS `defaults` → 注册表 `AppsUseLightTheme` 探测明暗主题。

> 三个脚本在 zsh 下 `zsh -n` 语法检查全部通过；喂 StatusLineData JSON 实测：
> `title.sh` 输出 `✦ agy-neo ⋅ Fix the bug`，`statusline_win.sh` 输出完整 truecolor powerline
> （含 `main*` 分支脏标记）。**无需 Python 重写**；上游脚本零改动，升级时重新复制再改 3 处即可。

## 3. 让 agy.exe 调用脚本

agy 从 `~/.gemini/antigravity-cli/settings.json` 读 `statusLine.command` / `title.command`，
在 Windows 上用 `cmd /c <command>` 执行（二进制文档串确认）。因此 `command` 必须显式
调用 zsh.exe 并传入脚本路径（command 必须写**绝对路径**，不要写 `~`：agy 走
`cmd /c <command>`，`~` 原样传给 zsh 后会被 MSYS2 展开成 `/home/<user>` 而不是
Windows 主目录，报 `no such file or directory`；PowerShell 里测试时 `~` 会被
PowerShell 自己展开，掩盖这个问题）：

```json
{
  "statusLine": {
    "type": "command",
    "command": "C:\\msys64\\usr\\bin\\zsh.exe -c ~/.gemini/antigravity-cli/statusline_win.sh",
    "enabled": true
  },
  "title": {
    "type": "command",
    "command": "C:\\msys64\\usr\\bin\\zsh.exe -c ~/.gemini/antigravity-cli/title.sh",
    "enabled": true
  }
}
```

把仓库里的 `statusline_win.sh`（复制时请重命名为 `statusline.sh` 放入目标目录）/ `title.sh` / `agy-neo.conf` 复制到 `~/.gemini/antigravity-cli/`。
（上游 `patch_agy.py --apply` 会在 Unix 上自动做这件事；Windows 用上面的补丁器二进制流程后，
按本节手动同步脚本即可。）

VS Code 扩展若 spawn `~/.gemini/bin/agy`，还需把 `hub-wrapper_win.sh` 装到该路径
（复制时重命名为 `hub-wrapper.sh`）。Windows 上扩展固定 spawn 的是 `.exe`，可放一个同目录的
`agy.cmd` shim 转调：

```bat
@echo off
"C:\msys64\usr\bin\zsh.exe" -c "~/.gemini/bin/hub-wrapper.sh %*"
```

`hub-wrapper_win.sh` 基于上游原版副本，仅 2 处本机适配：二进制 fallback（优先 `~/.local/bin/agy`，
回退 `%LOCALAPPDATA%\agy\bin\agy.exe`）+ 删除 macOS Keychain/SSH 修复块（Windows 无 launchctl /
security / Keychain，SSH 变量也不参与凭据选择）。实测 `zsh hub-wrapper_win.sh --version` 转发
agy.exe 输出 `1.5.18`。

## 3b. 本机配置速查（环境变量 / conf / 字体）

### 环境变量（用户级，`setx` 后新开终端生效）

| 变量 | 本机当前值 | 作用 |
| :--- | :--- | :--- |
| `AGY_CLI_DISABLE_AUTO_UPDATE` | `true` | 关闭 agy 自动更新（升级后需重新打补丁） |
| `AGY_CLI_AUTO_COMPACT_OVERRIDE` | `384K` | 自动压缩阈值；**直接覆盖模型原生窗口**，设 512K 会盖住 384K 窗口的模型 |
| `AGY_CACHE_MAX_TOUCHES` | （不设，默认 4） | keepalive 触底次数；设 `0` 禁用 keepalive |

改法：`setx AGY_CLI_AUTO_COMPACT_OVERRIDE 384K`；删除用
`REG delete HKCU\Environment /F /V AGY_CLI_AUTO_COMPACT_OVERRIDE`。

### `~/.gemini/antigravity-cli/agy-neo.conf`（策略文件）

`CACHE_KEEPALIVE=on` / `CACHE_TTL=5m` / `CACHE_MAX_TOUCHES=4` / `AUTO_COMPACT_WINDOW=384K`。
由 `hub-wrapper.sh` 导出，**仅在环境变量未设置时生效**——显式环境变量优先。终端直接跑
`agy`（不经过 wrapper）只认环境变量，所以上面的 `setx` 是主配置入口。

### `settings.json`（statusLine / title 命令）

见 §3。command 必须写**绝对路径**（`~` 会被 MSYS2 zsh 展开成 `/home/<user>`，见 §3 的坑）。

### 状态栏字形字体（Nerd Font，豆腐块的解药）

`statusline.sh` 使用 Nerd Font v3 字形（`\ue0b0` 分隔符、`\uf040` 铅笔、`\uf017` 时钟等）。
没装 Nerd Font 时 Windows Terminal 默认的 Cascadia Mono 画不出这些字形 → 方块问号：

1. 装一个 Nerd Font（本机已装 JetBrainsMono Nerd Font，用户级注册表
   `HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Fonts` +
   `%LOCALAPPDATA%\Microsoft\Windows\Fonts\`，无需管理员）；
2. Windows Terminal 设置 `profiles.defaults.font.face` 指向它
   （本机已配 `"JetBrainsMono Nerd Font"`，WT 配置文件在
   `%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json`）；
3. **整个关掉 WT 重开**（字体和配置在 WT 启动时加载）。

VS Code 内置终端同理：`terminal.integrated.fontFamily`: `"JetBrainsMono Nerd Font"`。

## 4. 二进制补丁

在本仓库根目录执行（补丁脚本都在 `win/` 下）：

```powershell
python win\patch_agy_win.py --status                       # 查看补丁状态
python win\patch_agy_win.py --probe                         # 校验全部站点定位（无需备份）
python win\patch_agy_win.py --apply <path\to\agy.exe>       # 应用补丁（自动备份）
python win\patch_agy_win.py --revert <path\to\agy.exe>      # 从备份还原
```

`pe_backend.py` 自动扫描 Go pclntab 定位符号，升级 agy 版本通常零改；站点数据集中在
`sites_win.json`，升级时优先改数据、不改代码。

系统提示词模板覆盖（5 个 `.tmpl` 槽，Windows/macOS 模板内容一致）：

```powershell
python win\prompt_templates_win.py probe
python win\prompt_templates_win.py apply  --binary <path\to\agy.exe>
python win\prompt_templates_win.py revert --binary <path\to\agy.exe>
```

apply 时会生成 `<exe>.tplbak` 整文件备份，revert 从它恢复（字节完全一致）。

## 4b. 验证工具与证据边界（重要）

原作者仓库自带全套验证工具，Windows 版照搬（均用本地 mock server，**不消耗 API 额度**）：

| 工具 | 验证什么 | 实测结果 |
| :--- | :--- | :--- |
| `patch_agy_win.py --probe` | 站点锚点唯一、字节匹配、幂等 | 70/70 |
| `sites_diff_win.py <stock> <patched>` | 同版本 stock/patched 只改补丁字节、周边零漂移 | 70 站点 0 漂移 |
| `probe_agy_win.py <stock> <patched> <dir>` | TUI 屏幕快照 diff（本地 mock Gemini + pywinpty） | 实测可见差异：`> hello` 的 `───` 横线与空输入框行消失（`render_user_prompt_no_rule_25` + sticky header 单行），`▸ Thought` 行两侧一致 |
| `wire_agy_win.py <stock> <patched>` | `--print` 请求体 diff（本地 recorder） | 规范化后 system prompt 长度相同，差异仅运行噪音（临时目录/UUID） |
| `probe_agy_win.py live --binary <exe>` | 原作者语义验证：SessionId / keepalive telemetry / DEC 2031 / /thinking 折叠 / 浅色代码主题 | 已跑通；补丁后 exe 报告**真实缺失**（见下） |

**`live` 探针实测补丁后 exe 的真实缺失（证据化待办）**：
```
FAIL: StatusLineData.cache_keepalive missing;
      DEC 2031 switch failed (2031h=True, osc=1->1, dark237=False, light254=False);
      high + /thinking off did not fold to 1-line title without token count;
      adaptive light code theme failed
```
`context_window_size>=1M` 未报错 → statusline 确在 Windows 运行并采集到数据，故以上是**真的未实现站点**：
1. keepalive telemetry（`StatusLineData.CacheKeepalive` 字段）——需 cave leaf 计算打包值 + statusline 字段映射
2. DEC 2031 实时明暗用户栏（dark237/light254）——需 Site #34 极性机制
3. `/thinking` 折叠（`stepContent` #54 系列）
4. 自适应浅色代码主题（#58c/#58d，依赖 Site #34）

第 2、4 项共同根：x64 `SetTerminalBackground` 把极性写进堆结构 `[rax+0x3f]`（`mallocgcSmall 0x50`），**无固定可写字节**；需在 x64 上注入固定地址极性机制才能实现。

**stock vs patched 差异证据（原作者 `live` 探针，同一场景两份 exe）**：

| 检查项 | stock | patched | 结论 |
| :--- | :--- | :--- | :--- |
| SessionId（gateway 请求） | missing | 通过 | ✅ `gateway_session_id` 站点已证明生效 |
| DEC 2031 序列（2031h） | False | True | ✅ `color_scheme_dec2031` 序列已证明生效 |
| cache_keepalive | missing | missing | ❌ keepalive telemetry 未实现 |
| dark237/light254 实时明暗 | False | False | ❌ Site #34 实时用户栏未实现 |
| /thinking 折叠 | 失败 | 失败 | ❌ #54 未实现 |
| 自适应浅色代码主题 | 失败 | 失败 | ❌ #58 未实现 |

这张表就是"哪些站点真的生效、哪些真的缺"的可证伪证据：2 项已证明生效，4 项已证明缺失。

### 4c. 已实锤验证的锚点与事实（可复现）

以下每条都有命令输出/解析结果佐证，非推测：

| 事实 | 证据 |
| :--- | :--- |
| Site #34 极性槽：`.data` 文件偏移 `0xd2e3077`，VA `0x14d2e4e77` | `find_polarity_slot()` 输出；byte=0、可写；`.data` 头 `0x14d2e4e60/0x80` 两相邻 14 行死表（ptr 0x14d362160/0x14d362240，差 224），被 `halloween.init` 引用 |
| #46/#47 事件匹配类型地址正确 | Go rtype 名解析：`0xb90e1f0`→`*uv.DarkColorSchemeEvent`、`0xb90e310`→`*uv.LightColorSchemeEvent`、`0xb904d10`→`*tea.backgroundColorMsg` |
| #46 重定向目标正确 | x64 `translateInputEvent@0x3b76e00..0x3b77420` 的 `test rbx,rbx;je` 默认(return e)在 `0x3b773d3`（`mov rax,rbx;mov rbx,rcx;leave;ret`），#46 改的就是这里 |
| SetTerminalBackground 极性写入点 | `0x3dc7ce0..0x3dc7fa0`；`mov [rax+0x3f],sil @ fo 0x3dc7e38(+0x158)`，后续 `+0x15c mov [rax+0x48],rdi`、`+0x160 cmp [rip+..],0`、`+0x167 jne` |
| RerenderAll 地址 | `store.(*Manager).RerenderAll @ 0x3d7a2c0..0x3d7a360` |
| gateway SessionId 站点生效 | live 探针：stock `missing` → patched 通过 |
| DEC2031 序列站点生效 | live 探针：stock `2031h=False` → patched `True` |
| tool_marks 字形 cave 写入正确 | 真实 apply 后 cave `e28b86 e28ba9 e272a6`（⋆⊹✦） |
| 70 站点字节层零漂移 | `sites_diff_win.py`：70 站点 0 漂移 |
| 上游文件零改动 | `git status -- probe_agy.py capture_prompt.py patch_agy.py prompt_templates.py` 为空 |

**证据边界（如实标注）**：
- 机械层（probe/sites_diff）：只证明"改到了指定字节且未误伤周边"，**不等于语义正确**
- TUI 快照 diff：行为层证据，覆盖 TUI 可见站点（用户提示横线、sticky header、CoT 头等）
- wire diff：简单的 `say hi` 场景**看不到后端类站点**（#7b/#7d 的 token 上限）效果——那些代码路径需专门触发场景；不要把"无差异"误读为"补丁无效"或"补丁有效"
- `/context` TUI 快照实测：显示 `Auto-compact at 512.0k tokens (overridden by AGY_CLI_AUTO_COMPACT_OVERRIDE=512K)`，证明 #7a/#7b 的"解除 256K 上限"语义在 Windows 上由 `hub-wrapper_win.sh` 导出环境变量实现（上游 v1.5.15+ 已用该机制取代旧二进制 clamp），此功能已覆盖，**无需二进制补丁**

依赖：Windows 版验证工具用 `pywinpty`（仅 `probe_agy_win.py` 需要）；`capture_prompt_win.py` 是原作者 `capture_prompt.py` 的同盘符适配副本，上游原文件零改动。

## 5. MCP consult_gemini

`consult_gemini/_compat.py` 已处理平台差异：Unix socket → TCP loopback、`fcntl` → `msvcrt`、
`os.kill(pid,0)` → `OpenProcess` 探活（避免误杀）、事件循环用 Proactor（Selector 无
`connect_read_pipe`）、stdin 由后台线程泵入 `StreamReader`（Windows 两种循环都无法直接
包 `sys.stdin.buffer`，见 references/windows-runtime-and-hub.md §2）、
agy 默认路径 `%LOCALAPPDATA%\agy\bin\agy.exe`。MCP 客户端走标准 stdio JSON-RPC，
VS Code 扩展端无需改动。

本机安装（照上游 `--apply` 的安装清单）：

1. `~/.gemini/bin/`：`hub-wrapper.sh`（= `win/hub-wrapper_win.sh` 副本）+ `agy.cmd`
   shim（`zsh.exe hub-wrapper.sh %*`）——上游把 hub-wrapper 装成 `~/.gemini/bin/agy`，
   Windows 需要 `.cmd` 后缀才能被 spawn。冒烟：`agy.cmd --version` → `1.5.18` exit0。
   VS Code 扩展若要求无后缀的 `agy`，Windows 侧 spawn 本身不支持（扩展未官方支持 Windows），
   以 `agy.cmd` 为准。
2. MCP 注册：`~/.gemini/config/mcp_config.json` 的 `mcpServers` 加
   `"consult_gemini": {"command": <python.exe>, "args": ["D:\\Git_Repository\\agy-neo\\consult_gemini_mcp.py"]}`
   （与文件里 agy 自管的 notebooks/playwright 条目同格式）。冒烟：stdio `initialize`
   握手返回 `serverInfo={consult-gemini,1.1.0}`。
