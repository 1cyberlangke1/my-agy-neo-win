# Windows：运行时脚本与 consult-gemini hub

上游 `references/hub-and-vscode-extension.md` 的 Windows 对应篇。两部分：
statusline/title/hub-wrapper 三个 zsh 脚本的本机跑法，以及 `consult_gemini` MCP 的
Windows IPC 适配。

## 1. 运行时脚本（上游原版零改动，装依赖跑原版）

策略是**装齐依赖原样跑**，而不是重写（重写 = 每次升级重新对账）。

依赖（MSYS2）：

```powershell
& C:\msys64\usr\bin\pacman.exe -S zsh jq --noconfirm
```

> **不要装 MSYS2 的 git**：它会在 PATH 中抢占 `git.exe`，导致提交身份/行尾误判。
> git 用 Git for Windows（`C:\Program Files\Git\cmd\git.exe`）。

agy 在 Windows 用 `cmd /c <command>` 执行脚本（二进制文档串：`run via sh -c on Unix,
cmd /c on Windows`），所以 `settings.json` 里必须显式调 zsh：

```json
{ "statusLine": { "command": "zsh.exe -c <脚本路径>" },
  "title":     { "command": "zsh.exe -c <脚本路径>" } }
```

三脚本现状：

| 脚本 | Windows 落法 | 改动 |
| :--- | :--- | :--- |
| `title.sh` | **原版原样**（纯 jq） | 零改动，实测输出 `✦ agy-neo ⋅ Fix the bug` |
| `statusline.sh` | 副本 `win/statusline_win.sh` | `/usr/bin/git` → PATH `git`；`/usr/bin/tail` → `tail`；macOS `defaults` → 注册表 `HKCU\...\Themes\Personalize\AppsUseLightTheme` 探明暗。macOS Keychain 分支整段删除（本机永远走不到） |
| `hub-wrapper.sh` | 副本 `win/hub-wrapper_win.sh` | 二进制 fallback 加 `%LOCALAPPDATA%\agy\bin\agy.exe` 两行；macOS Keychain/SSH 块删除（留 1 行注释） |

验证：`zsh -n` 全过；喂 StatusLineData JSON 实测 statusline 输出完整 truecolor
powerline（含 `main*` 脏标记）。升级时：重新复制上游脚本 → 重套 3 处适配。

## 2. consult-gemini MCP 的 Windows 适配

差异集中在 `consult_gemini/_compat.py`（唯一新增文件），其余文件只做最小改动：

| macOS 机制 | Windows 等价 |
| :--- | :--- |
| Unix domain socket | TCP loopback + 端口文件（`cleanup_addr` 管端口文件生命周期） |
| `fcntl.flock` | `msvcrt.locking`（`InstanceLock`） |
| `os.kill(pid, 0)` 探活 | `OpenProcess` + `GetExitCodeProcess`（误杀风险：pid 复用） |
| `asyncio.add_signal_handler` / `connect_read_pipe` | `WindowsSelectorEventLoopPolicy`（`install_event_loop_policy`） |
| `start_new_session=True` | `creationflags=DETACHED_PROCESS \| CREATE_NEW_PROCESS_GROUP`（`spawn_detached`） |
| 默认二进制 `~/.local/bin/agy` | `%LOCALAPPDATA%\agy\bin\agy.exe`（`default_agy_bin`） |
| `os.symlink` token | `shutil.copy2`（`link_or_copy_token`） |
| sqlite 只读 URI | `Path.as_uri()` + mode=ro（`sqlite_readonly_uri`） |
| SIGTERM/SIGINT 停止信号 | 事件置位轮询（`install_stop_signals`） |

其余（`hub.py` 的会话路由 / `mcp_server.py` 的协议 / `service.py` 的 agy 会话管理 /
`usage_db.py`）语义不变。验证脚本 `test_mcp_win.py` 全绿。

## 3. Statusline glyphs need a Nerd Font

`statusline.sh` renders Nerd Font v3 glyphs (`U+E0B0` powerline separator, `U+F040` pencil,
`U+F017` clock, ...). Without a Nerd Font installed and selected in the terminal profile the
separators render as tofu boxes. On this machine: JetBrainsMono Nerd Font (user-level
registry + `%LOCALAPPDATA%\Microsoft\Windows\Fonts`) and Windows Terminal
`profiles.defaults.font.face = "JetBrainsMono Nerd Font"`; close and reopen WT to load both.

Two more Windows-specific pitfalls in the command string: it must be an absolute path
(`~` expands to `/home/<user>` under MSYS2 zsh when agy runs `cmd /c`), and PowerShell
masks the bug by expanding `~` itself before agy ever sees it.

## 4. Version history

- v1.5.18：三脚本跑通（title 原版 / statusline+hub-wrapper 副本适配）；MCP 全组件
  适配完成，`test_mcp_win.py` 全绿。
