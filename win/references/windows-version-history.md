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
| v1.5.21 | 待适配 | 上游只改定位器(没新增语义), Windows 需按新二进制重新定位 |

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
