# Windows 侧版本历史与升级要点

一篇记录"每升一个 agy 版本, Windows 这边要动什么", 代替过去按版本各写一篇的做法
(原先的 `windows-new-domains.md` / `windows-v1.5.20-upgrade.md` 已并入本篇)。

> 各语义域的 x64 锚点细节仍在对应的领域文档里 (`windows-palette-typography.md`、
> `windows-pending-line.md`、`windows-keepalive-telemetry.md` …), 本篇只记**版本层面的变化与升级手法**。

## 快速升级闭环

```powershell
python -u -X utf8 win\patch_agy_win.py --probe      <copy>   # 1) 定位/锚点, 报"形状未复核"即漂移点
python -u -X utf8 win\patch_agy_win.py --accept-shapes <copy>  # 2) 人眼看过字节后登记新形状
python -u -X utf8 %TEMP%\opencode\test_win_patch2.py          # 3) 沙箱: apply -> 幂等 -> revert 字节还原
$env:AGY_PROBE_DUMP=<dir>; python -u -X utf8 win\probe_agy_win.py live [--ka-wait] --binary <copy>  # 4) 语义层
```

四步全绿才算这个版本适配完; 只过 `--probe` 只能说字节对上了。

## 版本表

| agy 版本 | 本仓库状态 | 版本层面的变化 |
| --- | --- | --- |
| v1.5.18 | 已归档 | 起点: 167 站点 + 5 模板 |
| v1.5.19 | 已适配 | 上游新增 3 个语义域(A/B/C, 见下), 站点 167→170 |
| v1.5.20 | 已适配 | 全量重定位: 符号改名 + 段位移 + 动态落点, 170→174 |
| v1.5.20 + 上游 `0f78ecf` | 已适配 | 自定义网关占位模型跳过保活 + stopLocked 未命中清遥测, 174→177 中的 2 个 |
| v1.5.20 + 上游 `999468f` | 已适配 | #7e 默认 512K 自动压缩 + 关后台静默更新, →177 站点 |
| v1.5.21 | 已适配 | 上游只改定位器(没新增语义), Windows 需按新二进制重新定位 → 177 站点; `.text` 尾洞缩到 58B, cave 类全迁 `.agi49h` |
| v1.5.27 | 已适配 | 上游新增 `auto_resume_disable`(关跨进程自动恢复) → 178 站点; pending/site53/site54 定位全部动态化; 折叠块 header 修复 |
| v1.5.30 (含上游 v1.5.28) | 已适配 | 180 站点(含 Site#15 statusline 15s 空闲刷新); 符号搬迁 + switch/anchor 漂移; statusline 脚本整份同步 v1.5.30 字段; 模板 v1.5.30 5/5 |
| v1.5.30 + 上游 `6ecc8f3` | 已适配 | 新增 `task-log-io` 语义域 → **183 站点**: 后台任务进度日志 1s→4s + 256KiB 尾巴 |
| v1.5.31 | 已适配 | 上游 `bc128ff` 退役 `task-log-io`(改 `(*taskLogWriter).flush` 增量写) → 181 站点; 重定位静态锚点 + keepalive hook/写槽 + spinner 帧表; 上游 `0c8aecb` 新增 `halloween.init.1` 提前返回 → **182 站点**; 模板 v1.5.31 5/5; blocked_keep 43/43; live 全绿 |

## v1.5.19 的 3 个新语义域(仍在生效)

| 域 | 语义 | x64 落点要点 |
| --- | --- | --- |
| `workEfficientlyShouldInclude_false` | `<work_efficiently>` 段永不注入 | 函数返回 `mov eax,1` → `xor eax,eax` |
| `workEfficientlyReminderHook_nil` | 提醒钩子返回 nil, 不再往对话里塞提醒 | 三返回值 rax/rbx/rcx 清零 |
| `subagentModelsGate_bypass` | 解锁 `invoke_subagent` 下拉里的全部模型 | `je` → `jmp` 跳过 gate |

行为层验证(不启动真实账号): 强制注入下不含 `<work_efficiently>` / 两轮工具调用后无 reminder /
`invoke_subagent.Model.enum` 从 4 项变 29 项。

## v1.5.20 全量重适配踩到的坑(升级时务必先看)

1. **符号改名**: `pendingLineView` → `pendingLineLayout`(函数体重构: 6 寄存器返回 + 滚动指示条)。
   `pe_backend` 里加了别名, 缓存分支也要加。
2. **段位移不能整体加 delta**: v18→v20 各段(`.text`/`.rdata`/`.data`/`google_i`/`malloc_h`)位移互不相同,
   但**段内布局一致**(`google_i` 的 CC 洞仍 +0x118, `malloc_h` 仍 +0x2c4)。
   落点一律用 `_section_slot_fo(段, 偏移)` 或 `_find_or_create_cave` 动态求, 不写死绝对 fo。
3. **cave 站点改用动态落点**: #14/#16/#24 从写死 fo 改成段内偏移;
   #46/#47(`color_scheme`)从 `write_abs` 改成动态 resolver: 按 `Dark`/`Light` 类型内容签名定位,
   rax/rbx 从 `RequestBackgroundColor` 的两条 `lea` 提取, 落点走 `.text` 尾洞, 并支持"已补丁 = jmp 形态"反推。
4. **形状指纹要重新登记**: 每次升级会有一批站点 stock 字节变化(寄存器/偏移), 逐个 `--accept-shapes` 登记,
   格式保持 `indent=1`。
5. **`--probe` 之外必须跑 live**: v1.5.20 的 live A/B(stock vs patched)才暴露了
   `pendingLineLayout` 与 keepalive 的真实行为差异。

## 自研脚本备忘

| 脚本 | 用途 |
| --- | --- |
| `win/pe_backend.py` | PE 段表 / pclntab 扫描 / 符号定位 / fo↔RVA |
| `win/symdis.py` | 符号化反汇编(`--addr` 必须是函数真实起点) |
| `win/patch_agy_win.py --probe/--apply/--revert/--status/--accept-shapes` | 补丁器主入口 |

分析类临时脚本(全符号枚举、xref、逐站点探针)每次升级重写即可, 不纳入仓库。

## v1.5.21 重适配(2026-12)

`agy update` 跳到 v1.5.21 后, 177 站点全部重新定位; 语义未变, 只改了"找指令的方式"。

- **.text 尾部 CC 洞 346B -> 58B**: 所有 cave 类桩迁到 `.agi49h` 追加段(大小 0x400 -> 0x800)。
  `#47` leaf +0x400 / `#3a2` +0x480 / `#3a3` +0x500 / `#49f` +0x520 / `#49j` +0x540。
- **palette 基址 0x51088 -> 0x51080**: `#13/#19/#20` 不再写死函数内偏移, 改成
  「枚举样式色块 -> 取最小槽位为基址 -> UserPrompt(+0x40) 之后第一个 ToolName(+0xD0) ->
  ToolName 之后第一个 ToolArgs(+0x120)」, 与上游相对顺序等价。
- **`#17` glamourStyle 帧 0x38 -> 0x4f8**: 栈槽按帧增量平移(`+0x120/0x70` -> `+0x5e0/0x530`);
  钩子从 `cmp rbx,8; jg` 移到 prologue 12B(`mov rdx,rax; xor; rep stosq; cmp`),
  桩重放这 12B 后无条件拷 palette+0xD0 -> +0x20, 返回后原 `jne/jg` 依桩内 cmp 的标志执行。
- **`#50` elapsed 汇合点**: v1.5.20 是 `xor eax,eax`(2B)+`cmovg`+`call`+5B nop(长 0x10);
  v1.5.21 换成 `mov eax,0`(5B) 且无尾部 nop -> 按真实指令边界推导起点/长度。
- **`#53` 思考块**: stock 的 `lea rdi,sep` disp 每版都变 -> 按实际二进制构造再比对, 不硬比常量。
- **幂等修复**: `KGM1`/`KSX1` 桩改到 `.agi49h` 后不能再只在 `.text` 里找, 改成搜到 EOF;
  `#12`/`#49h`/`#49f` 补上「已补丁形态」探测。

验证: `--apply` -> 再 `--apply`(全部「跳过(已补丁)」, 字节不变) -> `--probe` **177/177** ->
`--version` 1.5.21 -> `probe_agy_win.py live` 全绿
(SessionId / keepalive(state=1,left=12) / 512K / DEC2031 237->254+light / thinking 正交)。

## v1.5.27 重适配(2026-12)

上游新增 `54aa7c9` 关跨进程自动恢复 -> 新站点 `auto_resume_disable`, **178 站点**。
这一版的主要工作量在"把靠序号猜的定位全部改成动态":

- **`pending_ellipsis`**: 1.5.27 的 `fitPendingLabel` 里有 3 处 `lea rdi, "..."` 且不连续,
  中间夹着 `concatstring4`。改成扫 `48 8d 3d` + 只在 `.rdata` 里找 `...` +
  排除 `4c 8d 05`(那是 site50 的分隔串), nth 取 pv=1 / fit1=0 / fit2=2。
- **`site53`**: 全动态——`je` 目标推出空标题分支(目标 `+0xd`), A/B 两块按
  `"▾ Thinking"` 的 `lea` 反查两个 36B 块; 幂等靠 `_mk_patched` 的真实布局反推。
- **`site54_snippet_len` / `command_elbow_reply`** 两个新策略: 前者锚
  `call collapsedThinkingSnippet` 再扫 `b9 02`/`be 01` 判 kind=e/f;
  后者按 `"⎿"` 串的 `lea` 锚, 把肘部样式的 `lea` 改指回复正文样式。
- **折叠块 `%s %s`**: 两参数(arg1 箭头 `▸`, arg2 header)。只取 arg1 会渲染成
  `∴ ▸`, 标题丢失 -> 在 `b_arg_lea` 基础上 `+0x10` 取 arg2(已补丁形态 nargs=1, 不平移)。
- **keepalive**: `_BSL_HOOK_DELTA` 0xFDF→0xFE6; `_BSL_FIELD_READ_DELTA` 0x8AA→0x8A7
  (字段读取基址寄存器从 rdi 变 rsi)。

## v1.5.30 重适配(含上游 v1.5.28, 2026-12)

上游 `ac23edb..85419d0` 五个提交(v1.5.28 / gateway 6.3-astra / v1.5.30 / doctor / README)
合并零冲突(46 文件)。语义层没变, 换版集中在"符号搬迁 + 锚点漂移":

- **符号**: `isMonitorEnabled`→`isMonitorEnabledCore`;
  `pendingLineView`→`pendingLineLayout`; `subagentModelsFromAvailable`→
  `modelutils.subagentModelsFromAvailableModels`;
  checkpoint override 同时认 `applyCheckpointExperimentOverride` 与旧的
  `applyFeatureProviderCheckpointOverrideConfig`。
- **站点**: `canMerge` 754e→eb4e(`jmp false` 无条件化); `sticky_header` 的
  `lea rdx,[rsi+rdx-2]`→`[-1]`; `step_to_message` 改 `31ff`+8B NOP;
  `subagentModelsGate` 7464→eb6a(`je`→`jmp` 到 `mov rax,[rsp+0x40]`);
  `thought_52b` 锚 `0f85990000004983fa04`(+0xa 处 7522…); `gateway_session_id`
  栈槽 0xa8→0xa0; `site58` 的 `mc_pat/mc_block_len/mc_cont/mc_bail` 全动态;
  `site49h` 的核心前置 `mov rcx` 被 0x400 清零循环隔开(>16B), 只能核心单独成块;
  `site14` 的桩按 spill/props/attrs 三处实际 disp 动态生成。
- **keepalive**: `_BSL_HOOK_DELTA` 0xFE6→0xF36; `_BSL_FIELD_READ_DELTA` 0x8A7→0x8C7
  (基址变 rdx); K2 桩迁 `.agi49h +0x600` —— 短 magic(`K2\x01`)全局搜会大量假阳性,
  幂等一律按 `jmp` 目标反查。
- **新能力**: `registry.verify_anchor` 接受一组 hex 锚点(任一命中即通过), 给多形态验证用。
- **验证**: diag 74 配置 OK=74 → `--apply` 180 站 → 二次 apply 幂等(SHA 不变/0 写入)
  → revert 与 stock 逐字节一致 → `--version` 1.5.30 exit0 → `--probe` 180/180 →
  live 全绿(SessionId / keepalive(state=1,left=12) / 512K / DEC2031 237→254 + 浅色代码主题 /
  `/thinking off|on` 正交) → 模板 5/5 → `blocked_keep` 37/37。
- **Site#15 已移植**(上游 `7aeb42c`/`ac23edb`, 178 → 180 站点): `userInputLoop` 的 500ms
  ticker case 里做 15s 空闲 statusline 刷新。ticker case 的索引不写死, 与上游同构地按
  select 链推: `mov eax,500ms; call time.NewTicker; mov [rsp+T],rax` → `Ticker.C` 槽 →
  该 channel 写进 `cas0 + 16*k` 的落点 → `k` → 分派链 `cmp rax,k; je handler`。
  handler 首指令(8B `mov rcx,[rsp+0xbe8]`)整条换成 jmp 到 `.agi49h +0x620` 的门控桩:
  `runner != nil && !disabled && time.Since(lastRun) >= 15s` → `triggerStatusLineUpdate`
  (桩里 reload manager 后调用, 不在栈上跨调用持有堆指针), 再回放首指令跳回 `handler+8`。
  桩头带 `S15\x01` + 首指令字节, 已补丁形态从桩头取原字节重建并逐字节比对(幂等)。
  实测: 空闲 55s 内 4 次刷新, Δ=15.36/15.51/14.99/15.51s; stock 同场景 0 次。
- **外围脚本补同步**(v1.5.30 收尾): `hub-wrapper_win.sh` 之前停在旧上游(网关默认开、用正则扫整个
  `$*` 判断 `--settings` —— prompt 文本里出现 `--hub`/`modelProvider` 会误触发)。现按上游
  `999468f`/`0f78ecf`/`9f6b6ce`/`c5baf66` 整份复制, 只保留 2 处 Windows 适配(agy-bin 回退路径、
  删 Keychain 块): 网关仅由内联 `--settings`/`--hub`/`AGY_LOCAL_GATEWAY=on` 触发, jq 改写顶层
  `modelProvider`, 内联模型名注入 `--model=`, `config.json` 的 models.list 优先于内置目录。
- **Windows 自带回归测试**(`win/tests/`, 不复用上游): `test_upgrade.py`(x64codec / 包装器 /
  状态栏 / ACP 模型名)、`test_maintenance.py`(演练不删调用方文件 / CLI 人话报错 / 形状指纹 /
  模板槽位)、`test_inspect_styles.py`(symdis 坏文件不吐 traceback)。`python -m unittest
  discover -s win/tests` → 23 tests OK(2 skip 带理由: win 无 doctor、无 `_rehearsal_result`)。
  顺带修了两个 win 侧既有 bug: `rehearse` 曾直接 `rmtree` 调用方 `--dir`(上游语义是只在私有
  子目录里清理); `probe_agy_win` 引用了 `capture_prompt.REPO` 而 win 副本没定义(补 `REPO`)。

## 上游 `6ecc8f3` task-log-io(同版本补丁组, 180 → 183 站点)

上游给 v1.5.30 追加了一个语义组: 后台 shell 任务的进度日志原来每 1s 把累计输出**整份重写**,
长跑任务下是二次方 SSD 写放量。两处改动:

1. `tools.(*runningCommand).waitInBackground` 的日志刷新 ticker 立即数 1s(`0x3b9aca00`)→
   4s(`0xee6b2800`); 通知超时那处独立的 `imul rdx,rdx,0x3b9aca00` 不动, 首刷/完成/取消刷也不动。
2. `waitInBackground.func1` 里对 `goutils.ToValidUTF8StringWithReplacement` 的调用改跳一个
   蹦床, 蹦床置 `256 KiB` 后尾跳 `handlers.truncateTaskLogOutput`(它自己会再走 UTF-8 净化)。

x64 落地(`win/agy_patch_win/cortex.py::_resolve_task_log_io`, 策略 `task_log_io`):

- 定位 ticker: `waitInBackground` 内**唯一** `call time.NewTicker`, 前 5B 必须是
  `mov eax,imm32`; 同时断言函数内存在那条独立的通知超时乘法, 否则说明语义挪家。
- 定位调用点: `waitInBackground.func1` 内唯一 `call` 目标 ∈ {`ToValidUTF8`, 本蹦床};
  并校验调用前 `mov rax/rbx,[rsp+..]`(string 装载) 与调用后
  `mov rdi,rax; mov rsi,rbx; mov r8d,1`(LogProgress 装配) + 其后的接口 `call rXX`。
- 蹦床放 `.agi49h +0x700`(10B 代码 + 4B magic `TLI\x01`): `mov ecx,0x40000; jmp truncateTaskLogOutput`。
  上游把蹦床放在 `[moduledata.maxpc, etext)`; x64 侧用追加段, 同样是**不在 pclntab 内**的可执行区,
  异步抢占会跳过(本项目 15+ 个桩同模式, live 验证过)。
- `truncateTaskLogOutput` ABI 断言: `rax/rbx`=string、`rcx`=maxBytes, 头部有 `test rcx,rcx; jle`
  与 `cmp rbx,rcx; jg`, 内部仍 `call ToValidUTF8`, 且函数内有指向 `<truncated %d bytes>\n` 的 `lea`。
- 幂等: 蹦床槽只接受空(0/CC)或同一份蹦床; 调用点按 **VA** 比 target(`.agi49h` 与 `.text` 的
  fo/rva 差值不同 —— 早期按 fo 比会漏认已补丁形态)。

验证: `--probe` **183/183**; 沙箱 apply → 二次 apply 幂等(SHA 不变, 3 个新站点报"跳过(已补丁)")
→ revert 与打之前逐字节一致; `--version` 1.5.30 exit0; `sites_diff_win.py` 183 站点 0 漂移;
live 全绿(与本组无关的语义未回归)。

**端到端实测**(2026-12-14, `--print` 模式 + mock 网关吐 `run_command` 的 `functionCall`,
`WaitMsBeforeAsync=500` 让它进后台)。观测对象 = 工具结果里给出的任务日志
`~/.gemini/state/brain/<conv>/.system_generated/tasks/task-N.log`; 命令每 ~40ms 吐 10 行 ×520B。

| 二进制 | 刷新次数 | 间隔 | 峰值 |
| :--- | :--- | :--- | :--- |
| **stock 等价**(把这 3 个站点字节还原) | 20 | 0.97~1.10s | 5KB → 111KB → 213KB → … → **2,036,000B**(持续增长) |
| **补丁版** | 6 | 3.91 / 4.02 / 4.03 / 4.02s | 首次刷新即 **261,652B ≈ 256KiB**, 之后恒定 |

结论: 4s 节流与 256KiB 尾巴都在真二进制上生效, 与上游语义一致; `stock` 对照证明这不是
"本来就 4s" 的巧合。

**已固化进 `live`**: `probe_agy_win.py live` 末尾接一相 `task-log 4s cap`(约 60s, 含 agy
冷启动), 断言 = 日志刷新数 >=3、中位间隔 2.5~6s、单次 <=7s、峰值在 [200KiB, 256KiB+1KiB]。
mock 只对第一次主请求回 `run_command` 的 `functionCall`(`WaitMsBeforeAsync=500`), 探针自己
从工具结果里解析日志路径, 结束时删掉该探针会话目录。反例(stock 等价件)实测 FAIL:
`gaps=[0.96,0.97,1.08,...] peak=2036000B`。需要绕过可加 `--skip-task-log`。




## 桩里的"调用方栈槽"必须现算，不能跨版本冻结 (2026-12-14)

**现象**：粘贴剪贴板图片时 TUI 直接 panic(untime error: invalid memory address or nil
pointer dereference)，栈是 PromptModel.promptChevron -> lipgloss.Style.Render ->
maybeConvertTabs -> strings.Replace -> strings.Count。日志
~/.gemini/antigravity-cli/log/cli-*.log 里紧邻 Clipboard image read (Windows PNG format): 31 KB。

**根因**：#16 的桩把"返回渲染串头"的栈位移写死成 v1.5.18 的 `[rsp+0x115e8]`。
用 HTTP Range 从官方 1.5.30 取回 promptChevron 的 stock 代码(672B)后确认，三条分支实际都是
`lea rax,[rsp+0x11880]` —— 桩返回的指针低了 0x298B，平日读到垃圾但不崩，粘图走另一条
分支渲染时就变成野指针。

**同类排查**(审计 9 个"桩内引用 [rsp+disp]"的站点)：

| 站点 | 旧常量 | 现算方式 | 证据 |
| :--- | :--- | :--- | :--- |
| #16 输入框箭头 Faint |  x115e8 | 读三条 lea 的实际 disp(+8) | 已补丁形态从 mov qword [rsp+len],1 反推 |
| #24 用户提示整宽背景 |  x116b8 | 序言 mov [rsp+disp],rcx 现读 | stock lea rdx,[rcx-2]; cmp rdx,0x3c; cmovg 证明 rcx=终端宽度 |
| #49h 呼吸色 now-ms |  x11e8 | 序言 mov [rsp+disp],rcx 现读 | 调用者 RunningLight 用 mul/shr/add 拼出 rcx=now ms |

#58(#b8)、#17(args+0xD0→args+0x20)、#14(spill 现读)、#15、#50、
#2(keepalive gateway models) 经同一脚本核对与当前帧布局自洽，未改。

**顺带修掉的幂等陷阱**：#49h 在"已补丁"形态下原本回放旧字节，导致新常量永远写不进去；
改成每次按当前二进制重算叶子(确定性 => 二次 apply 仍逐字节相同)。

**验证**：--probe 183/183；二次 apply 无写入(SHA 不变)；粘图 live=True panic=False
且渲染出 `📎 1 media attached (clipboard, 1.1 MB, image/png)`；live 全绿；新增
`probe_agy_win.py live --image-paste` 作为常驻回归(会覆盖剪贴板，默认关闭)。

## v1.5.31 重适配(2026-12, 上游 `bc128ff`)

上游同步:
- `task-log-io` 退役(上游 `(*taskLogWriter).flush` 增量追加), Windows 删掉对应站点/resolver/
  live 探针 task-log 相 → **181 站点**(184 - 3)。
- keepalive 写槽改为按 `.data` VirtualSize 页尾动态定位(`find_keepalive_data_slots`);
  `_HOOKS` 四个 ping 偏移 +1; `keepalive_preserve_full_prompt_prefix` 锚点换新;
  `.agi49h` magic 搜限段内(stock 数据含 `KSX1` 字面量, 避免误判已补丁)。
- 静态站点更新 6 处: `cot_no_two_space_indent` / `render_user_prompt_no_rule_25` /
  `pending_frame_single_space_49i` 的 `verify_after` 新 call/lea 编码;
  `halloween_no_theme_register_49d` 的 call 编码; `step_to_message_user_input_unlimited_7d`
  新偏移 `0x96a`; `subagentModelsGate_bypass` 新 gate `7470→eb76` @`0x207`。
- spinner `#49c`(上游 49c): Go 链接器把 8 个 braille 帧字面量逆序打包, 改为按 .data 里 8 个
  `(ptr,len=4)` 帧表元素按内容匹配, 不再找连续 `SPINNER_STOCK` 串。
- 形状指纹: `--accept-shapes` 追加 30 个新形状(共 181 站点)。

验证:
- `--probe` 181/181; stock/沙箱 apply → 二次 apply 幂等(SHA 不变, 181 skip/0 write) →
  revert 与 stock SHA256 逐字节一致 → `--version` 1.5.31 exit0。
- 提示词模板 `probe` stock 5/5 → apply patched 5/5。
- `blocked_keep` probe 3/3 → `verify_blocked_keep_win.py --patched` **43/43 PASS**。
- `probe_agy_win.py live`(已移除 `--skip-task-log`): `ok: SessionId, keepalive(state=1,left=12),
  512K auto-compact, DEC 2031 (237->254 + light code), /thinking off|on orthogonal`;
  TUI 启动冒烟通过。
- `win/tests` 单元测试更新默认 stock 路径为 1.5.31 并全绿。

### 上游 `0c8aecb` 补充(2026-12, v1.5.31 同版加固)

上游 `Harden shared leaf cave unwinding and logo registration guard`:
- macOS 侧把共享 leaf cave 的 pclntab `_func.flag` 由 `abi.FuncFlagAsm` 升级为
  `abi.FuncFlagAsm | abi.FuncFlagTopFrame` (0x05), 防 SIGPROF 栈展开走过 cave 的旧 pcsp 帧;
  Windows 侧 leaf 桩统一在 `.agi49h` 追加段、不登记 pclntab, 这半不适用。
- 新增语义域: `halloween.init.1` 入口提前返回, 让 `"halloween"` 永不写入 `logo.registry`;
  Windows 实测 v1.5.31 的 `halloween.init.1` (`@0x52b8e80`, 96B) 同样执行
  `mapassign_faststr(..., "halloween", 9)` 写 logo 表, 因此新增静态站点
  `halloween_no_logo_register_49d2` (`halloweenInit1`, `replace_bytes` `493b6610 -> c3909090`,
  anchor `7647554889e5` @+4), 其余上游 pclntab 边界校验加固属 macOS 定位器, Windows 无需对应改动。

验证:
- `--accept-shapes` 追加 1 个新形状 → 共 182 站点 (site_shapes_win.json)。
- `--probe` 182/182; 全新 stock apply → 181 写入 + 1 跳过(共享偏移同前) → probe 182/182;
  二次 apply 幂等(182 skip/0 write, SHA 不变) → revert 与 stock SHA256 逐字节一致
  (`398EBCCB...`) → `--version` 1.5.31。
- 模板 `probe` 5/5 (stock 0); `blocked_keep` probe 3/3。
- 安装版只追加新站点(181 skip + 1 write), SHA256 `7F9507CA...`; 安装版 probe 182/182、
  模板 5/5、blocked_keep 3/3。
