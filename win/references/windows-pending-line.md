# Windows：待办行（呼吸星 / 动词 / 灰色旁注 / 流式思考）

上游 `references/pending-line.md` 的全部语义组：#49a–#49l（呼吸 Gemini 星 + 色带）、
#50a–#50j（`…` / 帧空格 / 灰色旁注 / phase timer）、#51a–#51c（流式思考交付）、
#56a–#56b（夜空动词）。Windows 侧落在 `render.pendingLineView`（`fo 0x3f8c0e0..0x3f8ca40`）、
`render.fitPendingLabel`、`render.renderPendingLight`、`themerender.runningLightAt`、
`agent.activityCandidate`、`dripFlush` 与两个专用可执行区（`halloween.paint` 死函数数据区、
追加段 `.agi49h`）。

## 1. x64 的结构（和 macOS 不一样的地方）

- macOS 把数据放 `__TEXT` fill；Windows 没有 `__TEXT` 尾部填充可白嫖，改为两个落点：
  - **`halloween.paint`**（`fo 0x41ab940..0x41ac800`，`#49d` 之后不可达的整只函数）：
    帧串 blob（头部 356B）+ #56 动词表（`+0x800`，24×16B）。函数头是正常序言 =
    若被调用早就崩，故当只读数据安全。
  - **追加段 `.agi49h`**（`_ensure_leaf_section`：vs=rs=0x400，raw=文件尾 0x200 对齐，
    VA=0xfafb000 对齐段边界，R-X；`SizeOfImage` 只许变大）。布局：
    `+0x000` #49h 代码（143B）/ `+0x180` RGBA 表（64B）/ `+0x1C0` EPOCH_MS /
    `+0x200` #56 leaf / `+0x300` #50 串 / `+0x350` #50 桩 / `+0x390` #17 桩。
- #49h（色带底色）读"本回合走到第几段"：now_ms 在 `[rsp+0x11e8]`（`rbp+0x30`），
  start = `model+0x5cb28`（`time.Time.wall`），model 经 `[[[rbp]]]+0x10` 三层
  `push rbp` 链回溯（pendingLineView ← renderPendingLight ← RunningLight ← runningLightAt 各 `push rbp`）。
  底色 = `color.RGBA` boxed 值：`Style.set(type=CX=RGBA rtype, data=DI)`。
  颜色 GEMINI_BLUE `0x4796E3` → PURPLE `0x9177C7` → ROSE `0xCA6673`，stage = clamp((now-start-60s)/12s, 0..15)。
- #56 动词：`activityCandidate` 的 kind ∈ {2,4}（生成/跑工具）与 3（思考）改从
  `time.Time.wall` 纳秒部分 `÷1000`（微秒）`÷24` 选 24 词表记录；其余走原 `AgentState.Label`。
  leaf 拦截点 = 标签路径 `mov rbx,[rdx+0x5cad8]`（7B → `e9 rel32`）。

## 2. 已落地站点

### #49a–#49l 呼吸星与色带（`_resolve_site49` / `_resolve_site49h`，strategy `site49_breathe` 合并分发）

| 站点 | 落点 | 语义 |
| :--- | :--- | :--- |
| #49a 24 帧真彩串 | `halloween.paint` 头部 blob（魔数 `F49\x01`） | 帧串（去重）放死函数 |
| #49b logo 表 | `.data` 两张 14 行 logo 表（头 `0xd2e4e60`/`0xd2e4e80`，由 halloween.init 的 rip 引用唯一定位） | 前 24 槽改指帧表 |
| #49c spinner slice 头 | `fo 0xd32f900`（stock ptr=帧表 `0xd353f60`，len=cap=8） | 改（va(table),24,24） |
| #49d 不注册万圣节主题 | `halloweenInit0+0x20` call → 5×NOP | 主题不再注册（已有站点） |
| #49e 两张 5 色表 | `.rdata fo 0x46ed733`/`0x46ed756` 各 35B，全局唯一 | 原地等长替换为 GEMINI_BAND_DARK/LIGHT |
| #49f 主题门 | `renderPendingLight+0x36e`（`4d85ff7422` test r15,r15; je） | `e9` 直达函数尾 INT3 桩：`lea r15,[itab]; lea rdx,[zerobase]; jmp +0x373`（待办灯恒走主题路径） |
| #49g 带步长 | `renderPendingLight+0xb7`/`+0xc3` | `mov esi,0x50` → `0x64`（80ms→100ms） |
| #49h 底色 | `themerender.runningLightAt` 尾重定向（`fo 0x3ee1b95` 28B）→ `.agi49h` leaf | stage 色 RGBA boxed；⚠ `cmovs` 前的 `xor` 清零必须放 `test` 之前，否则 SF 被冲掉恒玫瑰 |
| #49i 帧空格 | `pendingLineView+0x456` | `mov esi,1` → `xor esi,esi`（第二串长度 0，concat 原样返回帧） |
| #49k 空行 | `pendingDecoration` 调用点 → join 体（`_resolve_site49k`） | 待办行上方空一行；已补丁从 `_S49K_SEQ` 反推 |
| #49l 短文本摆动 | `runningLightWindow`（`fo 0x3cf3100..0x3cf31e0`）25 列门 | 短路径 81B → `4889cf; jmp +0x71`，复用长路径三角波 |

### #50a–#50j 省略号 / 帧空格 / 灰色旁注

| 站点 | 位置 | 字节 | 语义 |
| :--- | :--- | :--- | :--- |
| `pending_ellipsis_pv` | `pendingLineView+0x3d6` | lea disp `e6ed7200` → `02f07200` | `concatstring2(text,"...")` 改指向已有 `…`（file `0x46bacbc`） |
| `pending_ellipsis_fit1/fit2` | `fitPendingLabel+0x70`/`+0x189` | lea disp 重定向 | 同上两处 |
| `pending_frame_single_space_49i` | `pendingLineView+0x456` | `be01000000` → `31f6909090` | 帧后不再补第二个空格 |
| `site49k_pending_blank_row` | 见上 | | 空行 |
| `pending_trunc_reserve_bare_timer_50f` | `pendingLineView+0x58e` | `4883c1fd` → `4883c1f6` | 截断预算 `add rcx,-3` → `-10`（LABEL_RESERVE） |
| `pending_no_phase_timer_shimmer_50j` | `pendingLineView+0x3c9`（锚 +0xf） | `7409` → `9090` | NOP 掉 phase-timer 门，无条件落空串快路径（⚠ 曾误改 `eb09` = 强制走 timer 路径，语义相反） |
| `activity_stamp_every_busy_state` | `refreshActivityLabel+0x50` | `cmp rdx,7; je` → `cmp rdx,0; jne` | 每个 busy 状态盖时间戳 |
| `site50_elapsed_aside`（strategy `site50_elapsed_aside`） | 见下 | | 灰色旁注主干 |

**#50d–#50i 灰色旁注**（`_resolve_site50`）：把 `compactingLabel`（`fo 0x3f53040`，496B，
唯一 caller 已被 #50c NOP 成死分支）整体改写成 `elapsedSuffix(m, termWidth, textLen, kind)`：

- leaf 序列：序言 + spill 4 参 → 读 `m+0x5cb28` 时间 → `time.Since` → `fmtDuration` →
  按 kind 选词（3=` ⋅ thinking`，4=` ⋅ running`，≥60s=` ⋅ deep in thought`）→
  与 `termWidth-textLen` 比宽（超→丢动词→再超→空）→ `concatstring2`×3 拼 ` (dur ⋅ verb)`。
- 调用点：`pendingLineView+0x3aa`（#50j 关掉的 phase-timer 死段 178B）改
  `e9` 进 `.agi49h+0x350` 桩（4×push 保对齐，栈偏移 = 原 +8×npush ⚠），回跳 `+0x3ba`。
- fit 三处：`fit+0xa6`/`+0xbc` lea → `…`；`fit+0x53` `4883f907 0f84…` → 前 4B+6×NOP（kind7 也吃旁注）。
- 串落 `.agi49h+0x300`：`P1=b" ("` `P2=b")"` run/think/deep。
- ⚠ **Windows 偏差（灰度）**：待办行经 `renderPendingLight` 逐字符重上色并丢弃零宽
  字符（ESC），内嵌 `ESC[38;2;153;153;153m` 会被吃掉露出裸 `[38;2;...m(` 文本；因此
  旁注用纯文本 ` (0s ⋅ thinking)`，内容与上游一致、只少 `#999999` 灰。
- 实测：`✦ Eclipsing… (0s ⋅ thinking)`。

### #51a–#51c 流式思考（strategy `site51_stub`）

`dripFlush` 里 `cutAtRuneBoundary` 调用之后目标相同的两条出口 `{jle,je}`（stock）改
`jmp`；之前的 `jl` = partial 路径。14B 桩（`test rax,rax; 0f84 rel32 partial; e9 rel32 exit`）
放 `_find_fn_padding` 函数尾填充。上游的"跳过 Drip stopped 日志"在 x64 无对应（不在此路径）。

### #56a–#56b 夜空动词（`_resolve_site56`，strategy `site56_verbs`）

| 站点 | 落点 | 语义 |
| :--- | :--- | :--- |
| 动词表 24×16B | `halloween.paint+0x800`（`fo 0x41ac140`） | 长度前缀 + 0 填充 |
| leaf | `.agi49h+0x200`（magic `S56\x01` + ~90B） | `kind∈[2,4]`? 动词 : 重放 `mov rbx,[rdx+0x5cad8]` + `call AgentState.Label` + 自己 `leave;ret` |
| 重定向 | `activityCandidate+0x15a`（`fo 0x3f6eb1a`，`488b9ad8ca0500` 7B） | `e9 rel32` + 2×NOP |

实测：`✦ Luminescing…` / `✦ Stargazing…`。
⚠ leaf 里 `jmp AgentState.Label`（尾跳）必死：被调函数的 `leave;ret` 会把本帧垃圾当
返回地址 → 静默退出；必须 `call` + 自己 `leave;ret`。leaf 入口 = `blob_rva + len(magic)`（+4 不是 +3）。

## 3. 坑（这台机器踩过的）

- **ASLR**：cave 禁 `movabs` 绝对 VA（实测运行时 base `0x7ff6…`）；一律 RIP 相对 `lea`（按 RVA 编码）。
- **cave-call-Go**：普通 cave 内 `call` Go 函数 → runtime fatal exit2；`.agi49h` 不在
  pclntab 里，异步抢占直接跳过，安全。
- **push 偏移**：push 后原帧偏移 `off → off+8×n`；call 前 16B 对齐（push 数偶数）。
- **cmovs 与标志**：`xor` 清零必须在 `test` 之前。
- **段 rs 必须被文件覆盖**：否则 Windows 报"不是有效的 Win32 应用程序"（`_pad_to_sections` 兜底）。
- **byte-register**：`setne sil`/`movzx esi,sil` 需 REX `40` 前缀，否则解成 `dh`。

## 4. 版本历史

- v1.5.18：`#49a–#49l / #50a–#50j / #51a–#51c / #56a–#56b` 全部落地；
  live exit=0，TUI/raw 实测 `✦ <动词>… (0s ⋅ thinking)`、真彩帧与盲文帧 0 次（#49 生效）、
  `∴ ` 头流式思考（#51f 13 次 vs stock 0 次）。
- 已知偏差：#50 旁注无 `#999999` 灰（`renderPendingLight` 丢 ESC，见 §2 #50d–#50i）。
