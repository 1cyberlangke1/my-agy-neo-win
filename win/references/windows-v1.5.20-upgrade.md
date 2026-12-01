# v1.5.20 Windows 移植升级记录（x64）

本篇记录把 Windows 补丁器从 agy v1.5.18 全量适配到 **v1.5.20** 的全过程与决策。
适用版本：v1.5.20（`agy.exe`，246657264 字节，PE32+ x64，ASLR 生效）。
升级前无需回退到 v1.5.19——`agy update` 从 v1.5.18 直接跳到 v1.5.20，上游 patcher 只支持到 v1.5.19，无 v1.5.20 蓝本，故全部靠符号 + 内容 + 反汇编重定位。

## 1. 结论（验证闭环四层全绿）

| 层级 | 手段 | 结果 |
| :--- | :--- | :--- |
| 机械层 | `patch_agy_win.py --probe` | **170/170** 站点定位并验证成功 |
| 沙箱层 | `test_win_patch2.py`（apply→幂等→revert） | 170 站点 apply 后全部 patched；re-apply 全跳过；revert 字节完全一致（246657264 B） |
| 可运行层 | `agy-v20-patched.exe --version` | `1.5.20` exit 0 |
| 语义层 | `probe_agy_win.py live --binary <patched>` | `ok: SessionId, keepalive(state=1,left=12), 512K auto-compact, DEC 2031 (237->254 + light code), /thinking off\|on orthogonal` |

模板层：`prompt_templates_win.py probe` 5/5 模板 stock 可定位。

## 2. v1.5.20 段布局变化（位移不一致，禁止简单加偏移）

| 段 | v1.5.18 raw | v1.5.20 raw | 说明 |
| :--- | :--- | :--- | :--- |
| `.text` | `0x600` | `0x600` | rs `0x46b8800` → `0x4726200`（+0x6b9a00）；尾洞 CC run 346 B @ `0x47266a6` |
| `.rdata` | `0x46b8e00` | `0x4726800` | — |
| `.data` | `0xc5e1200` | `0xc6f8200` | — |
| `google_i` | `0xd5ef800` | `0xd70f600` | 段内布局不变：CC 洞 `+0x118` / 232 B |
| `malloc_h` | `0xd5efa00` | `0xd70f800` | 段内布局不变：CC 洞 `+0x2c4` / 316 B |

关键：各段位移量不同，**不能整体加同一个 delta**。段内布局（偏移/洞位置）两版一致，因此
cave 站点改为「按段名 + 段内偏移」动态定位，即 `base._section_slot_fo(data, name, delta)`。

## 3. 符号变化

- v1.5.20 全符号 227394（v18 为 226235）。
- `pendingLineView` → `pendingLineLayout`（函数体重构：6 寄存器返回 + scroll indicator），
  `fitWithScroll` 替代 `fit`。`pe_backend.locate_target_functions_pe` 加别名映射：
  旧 key `pendingLineView` 缺失时指向 `pendingLineLayout`，缓存分支同样处理 —— 同一套站点
  在 v1.5.18 与 v1.5.19+ 上都能定位。
- `agentStateLabel` 短名 → `model.AgentState.Label`；`keepAlivesPing`/`stopLocked` 带
  `(*keepAlives).` 前缀（registry 的 funcs 解析仍对得上，无需改）。

## 4. 逐站点重定位清单（12 个失效站点 → 全修）

### 4.1 动态化 cave 落点（升级自动跟随）

| 站点 | 旧硬编码 | 新做法 |
| :--- | :--- | :--- |
| site16 chevron faint stub | `0xd5efd8f`（malloc_h） | `_section_slot_fo(data,"malloc_h",0x38f)` |
| site14 selection reverse stub | `0xd5ef9a9`（google_i） | `_section_slot_fo(data,"google_i",0x1a9)` + RVA 动态算 |
| site24 fullwidth cave | `0xd5ef980`（google_i） | `_section_slot_fo(data,"google_i",0x180)` |

### 4.2 数据站点字节/偏移漂移（配置层）

| 站点 | 改动 |
| :--- | :--- |
| `pending_ellipsis_pv` | func_off `0x3d6`→`0x41b`；original `e6ed7200`→`2d877400`；patched→`e8867400` |
| `pending_ellipsis_fit1` | original `ece77200`→`58807400`；patched→`13807400` |
| `pending_ellipsis_fit2` | original `d3e67200`→`3f7f7400`；patched→`fa7e7400` |
| `pending_no_phase_timer_shimmer_50j` | anchor 更新为 `980100004889bc24e80000004084f6`；original `7409`→`740b` |
| `keepalive_preserve_full_prompt_prefix` | anchor 更新为 `488b5020e862da7afc4989334989530848897020` |
| keepalive_pings_env stock | 两处 lea disp 漂移（`8d570101`/`c8380301` → `b7a40301`/`a5890501`） |
| `_S53_BLOCK_STOCK` sep_disp | `488d3d83525a01` → `488d3dbbed5c01` |
| site56 verbs anchor | `488b9ad8ca0500e8` → `488b9a90c80500e8`（字段 `0x5cad8`→`0x5c890`，fallback 重放同步改） |
| `_SITE34_ANCHOR` | cmp disp `896f6b09` → `49607809` |
| `verify_after` 若干 | renderUserPrompt / truncated / halloween 的 call 目标随版本位移 |

### 4.3 结构性重构（resolver 层）

**site49k_pending_blank_row**（`pending.py::_resolve_site49k`）三处连带改动：
- `region_fo = deco_call + 5` → `+ 9`（v20 的 `call pendingDecoration` 后跟 4 B `0f1f4000` nop）；
- 汇合分支搜索窗口 `+0x20` → `+0x40`（`je` 汇合点移到 `+0x26`）；
- 待覆盖区段形状数组由 10 条更新为 13 条（多了 `movzx` 等）；
- `#49j` 部分不用改：resolver 遍历全函数找 `add rcx,rdx`，v20 在 `0x3fb3cd2` 仍能定位。

**color_scheme #46/#47**（从 `write_abs` 硬编码 → 动态 resolver `color_scheme.py`）：
这是本次最重要的架构改进，对齐上游 `_text_tail_cave` + `go_type_descriptor` 的智慧：
- Dark/Light interface type descriptor：用 v18 内容签名跨版本唯一搜索（.rdata 运行时类型记录）；
- `rax=type` / `rbx=&zerobase`：从 `tea.RequestBackgroundColor` 开头两条 rip-relative `lea`
  动态提取（对齐上游 `decode_adrp_add`）；
- leaf 落点：复用 `_find_or_create_cave` 的幂等 .text 尾洞，跳过 tool_marks 已占的前 9 B，
  从 `+0x10` 起 16 B 对齐（v20 尾洞 346 B 足够）；
- 回跳点：`translateInputEvent` 内唯一 `mov rax,rbx;mov rbx,rcx;leave;ret` 锚 +6，
  并支持已补丁的 `jmp rel32 → leaf` 形态反推（幂等关键）；
- 全部 RIP 相对（ASLR 安全），apply 前后 produce 同一批站点。

## 5. 形状指纹库更新

v1.5.20 作为新版本，40 个站点的 stock 指令骨架指纹未在 `site_shapes_win.json` 中。经逐个反汇编
确认是合法结构漂移（tool_mark 函数内偏移变化、disp 变化、 ell/49k/color 站点重构）后，
对**干净 stock v20** 登记 37 个新形状（追加，保留 v18 指纹）。`--probe` 全绿。
文件保持仓库原 `indent=1` 格式以避免无谓 diff 噪音。

## 6. 复用的稳健做法（升级手册）

1. 符号优先：先 `allsyms.py` / `syms_dump.py` 查 v20 符号，别名掩盖改名。
2. 内容签名唯一搜索：运行时类型/字符串记录跨版本用唯一字节序列定位。
3. 段内偏移：cave 站点用「段名 + 段内 delta」而非绝对 FO。
4. 动态落点：leaf/cave 用 `_find_or_create_cave` / `_ensure_leaf_section`，幂等且跟随升级。
5. 幂等双形态：locator 必须同时接受 stock 与 patched 字节（如 color_scheme 的 stock 锚 / 已补丁 jmp）。
6. 形状指纹升级闭环：`--probe` 报未复核 → 人眼反汇编 → 登记 → 再 `--probe`。

## 7. v1.5.20 增量审计：二进制本身新增了什么（重要边界）

**必须明确区分两件事**：
1. **移植适配**（本次完成）：把 v1.5.18 的 170 个站点在 v1.5.20 重新定位并验证生效。
2. **增量审计**（本节）：v1.5.20 二进制相对 v1.5.18 **新增的能力/监控面**——这部分**无法**从上游 patcher 得知
   （上游停在 v1.5.19，无 v1.5.20 蓝本），只能对二进制本身做符号/字符串差分。

**方法**：`%TEMP%\opencode\diff_symbols_18_20.py`（全符号集合差分）、
`diff_logic_symbols.py`（过滤 protobuf getter 后只看逻辑函数）、
`diff_strings_18_20.py`（.rdata 可打印串差分按网络/审查关键词过滤）。

**结果量化**：v18 符号 226109 / v20 227265 → **新增 1248、删除 92**；
新增逻辑符号（过滤 protobuf 后）552 条；.rdata 可打印串新增 3993 条，其中网络/审查/遥测相关 463 条。

**新增能力面（按主题，均为"存在符号/字符串"，≠实际启用）**：
- 沙箱：`AutoAgentModeBlockedBySandbox` / `SandboxUnavailableReason` /
  `language_server.(*Server).isDeniedSandboxPort` / `local.fetchSandboxPort` /
  `local.validateSandboxPath` / `local.isDeniedDevToolsPath` / `exebox.fileHardLinks`；
  字符串 `Allow sandbox bypass for command execution?`、`--sandbox`。
- 遥测扩展：`RemoteAgentEvent{AgentId,AgentKind}`（agent 身份进遥测事件）、
  `RecordTrajectoryAnalytics` RPC、`.googleapis.com` 系列 host（`chat.google.com` /
  `corp.google.com` / `docs.google.com` / `keep.google.com` / `mail.google.com` /
  `meet.google.com` / `borg.google.com` / `prod.google.com`）、
  `sentry_secret`、`SELF_OBSERVABILITY`、轨迹元数据新增
  `traj_file_diffs_count/bytes`、`compaction_info_bytes`、`steps_count/bytes`、`spending_agent_messages_bytes`。
- 权限模型：`admincontrols.PermissionModel` / `EnforcesPresetCeiling` /
  `enforcePermissionPresetCeiling` / `removeWildcardGrants` / `isWildcardGrant` /
  `isRootPathTarget`；字符串 `PERMISSION_PRESET_REQUEST_REVIEW`、`Permission Preset`、
  `AdminControls_AgentControls.PermissionPreset`。
- 远程 agent / skill：`ListRemoteAgentIdentities` / `ListAgentBlueprints` / `ListAgentFiles` /
  `UploadRemoteSkill`（gRPC client + local/cloudproxy/enterprise/remotecontrol 多 backend 实现）。
- 内容审查（**已有体系的扩展，非全新**）：`ACSV Monitor` 字符串、`[PolicyGuardianMonitor] Evaluate called: tool=%s phase=%s convID=%s execID=%s trajID=%s stepIdx=%d`、
  `moderation_result` / `shell_call_output` / `connector_dropbox` 字段（属已有 telemetry/moderation 体系，
  已被 `isMonitorEnabled_false` 总闸覆盖）。
- 上下文摘要 hook：`hooks.NewContextSummaryHook` / `generateContextSummary` /
  `manualCompactionRequested` / `checkpointNeeded`（功能特性，非监控）。

**覆盖判定**：
- 审查/强插类新增（ACSV Monitor / PolicyGuardian）继续被现有 `isMonitorEnabled_false`
  总闸覆盖（监控器列表创建失败 → 全部监控器不实例化，见 `windows-monitoring-teardown.md`）。
- **遥测出口**（`RecordTrajectoryAnalytics` / RemoteAgentEvent / 新 host）**不在**站点覆盖内：
  若主人要求"彻底静默"，可走官方开关 `--disable_telemetry` / `UserSettings.telemetry_enabled`
  （见 `windows-monitoring-teardown.md` §4），或后续新增遥测站点——但这属于**需求决策**，非移植缺陷。
- 沙箱/权限/远程 skill 属于**功能特性**，默认行为与"移植上游补丁"无关，未做改动（不画蛇添足）。

**诚实边界**：本节只到"符号/字符串层面枚举 + 主题定性"，未逐个验证运行时是否真正发出请求
（那需要专门触发场景 + 抓包）。结论措辞用"存在符号/字符串，≠实际启用"。

## 版本历史

| 版本 | 记录 |
| :--- | :--- |
| v1.5.18 | 初始 Windows 移植，167 站点 + 5 模板 |
| v1.5.19 | 新增 work-efficiently / subagent-models 语义域（A/B/C 三站点） |
| v1.5.20 | 全量重适配；170 站点；color_scheme 从写死偏移改动态 resolver；四层验证全绿 |
| v1.5.20 + 上游 0f78ecf | 追加 4 站点（#3a2/#3a3 自定义网关占位模型跳过保活、stopLocked 未命中出口清遥测）→ **174 站点全绿**；statusline 补 GPT/Devin 模型缩写 |
| v1.5.20 + 上游 999468f | 追加 3 站点（#7e 默认 512K 自动压缩、auto-update 关后台静默更新）→ **177 站点全绿**；详见 `windows-update-and-compact.md` |
