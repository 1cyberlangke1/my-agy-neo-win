# v1.5.19 新增语义域的 Windows x64 适配：work-efficiently / subagent-models

上游 `3bc0b71` 新增两组、共 3 站点，明确标注 `v1.5.18+` 通用。本文记录 Windows x86-64 上的
锚点逆向、字节方案与**行为层验证**（不只机械层）。基线：`agy v1.5.18` Windows
（`245462528` B，ASLR 生效）。上游 ARM64 蓝本见 `agy_patch/cortex.py` 与
`references/system-prompt.md` §4.10 / `subagents-and-models.md` §2.3。

## 1. 站点清单（数据驱动，无新 resolver 代码）

三站点全部落 `sites_win.json` 的 `replace_bytes` 策略（等长替换 + 锚点二选一幂等），
无需在 `agy_patch_win/` 加 resolver。四个符号短名未进上游 `TARGET_SYMBOLS`，
按 registry 既有模式用 `locate_symbols_pe` 按全名补齐。

| id | 符号 (file off) | 语义 |
|:--|:--|:--|
| `workEfficientlyShouldInclude_false` | `mixins.(*WorkEfficientlySection).ShouldInclude` @ `0x279eb20` | 恒 false，丢弃 949 字符 `<work_efficiently>` 段 |
| `workEfficientlyReminderHook_nil` | `prehooks.newWorkEfficientlyReminderHook.func1` @ `0x2af2700` | 恒返回 `(nil,nil)`，去掉单工具轮后的 `<SYSTEM_MESSAGE> Reminder: work efficiently` |
| `subagentModelsGate_bypass` | `cortex.(*CascadeManager).populatePlatformModels` @ `0x2ce04a0`+`0x1e7` | 绕过 `enable-subagent-dropdown-models` gate，解锁 25 个显式下拉模型 |

## 2. x64 锚点与字节

### 2.1 ShouldInclude（A）
入口 `b8 01 00 00 00 c3`（`mov eax,1; ret`，6B），后接 INT3 填充。
改为 `31 c0 90 90 90 c3`（`xor eax,eax; nop×3; ret`，6B 等长）。
`verify_after = cccccccc`（跳过 6B 后的 INT3 填充，apply 前后不变）。

### 2.2 ReminderHook.func1（B）
Go x64 register ABI 返回 `(rax=result, rbx=err.itab, rcx=err.data)`——
兄弟 `newMessageDeliveryHook.func1` 的 morestack 桩保存/恢复此三寄存器为证。
入口前 10B（`cmp rsp,[r14+0x10]; jbe morestack`）改为
`31 c0 31 db 31 c9 c3 90 90 90`（清零三寄存器 + ret + nop×3，10B 等长），
直接从入口 ret，不执行从 `push rbp` 起的余下序言。
`verify_after = 554889e54883`（跳过 10B 后的 `push rbp; mov rbp,rsp; sub rsp,...`）。

### 2.3 subagent gate（C）
`populatePlatformModels` 内 `runtime.mapaccess2_faststr` 查
`"enable-subagent-dropdown-models"`（flag 字符串 RVA `0x48bea5f`）后：

```
0x2ce0687: 74 34    je  0x2ce06bd        ; false 分支: 构造 stripped response
0x2ce06b1: 48 8b 44 24 40  mov rax,[rsp+0x40]   ; true 分支: 载完整 FetchAvailableModelsResponse
0x2ce06b6: e8 ...    call SubagentModelsFromAvailableModels
0x2ce06bb: eb 4c    jmp 0x2ce0709
```

把 `74 34` 改 `eb 28`（`jmp rel8` 到 `0x2ce06b1`，即 +0x28），
**必须跳到 mov rax 那条**，不能只跳 call——否则 rax 未载完整 response。
两处 call PC 原样不动（对齐上游 §5.5）。
`verify_after = 488b08904885c9`（跳过 2B 后的 `mov rcx,[rax]; nop; test rcx,rcx`）。

## 3. 验证

### 3.1 机械层
- `--probe`：**170/170**（原 167 + 3 新），diff=0
- `--accept-shapes`：登记 3 个新 stock 形状
- 沙箱 apply→幂等→revert：字节完全一致（`245461240` B，stock 源）

### 3.2 行为层（关键——不只看字节）
上游**没有**针对这三组的行为测试；`probe_agy_win.py live` 验的是 SessionId/keepalive/
512K/DEC2031，与新站点无关。故 Windows 侧新增两个 loopback 抓包对比脚本
（recorder 返回 500/200，不消耗真实额度）：

- `win/verify_new_domains_win.py <stock.exe> <patched.exe>` —— A + C
- `win/verify_reminder_win.py <stock.exe> <patched.exe>` —— B

| 站点 | 可观察差异 | 结果 |
|:--|:--|:--|
| A | `AGY_CLI_WORK_EFFICIENTLY=true` 时 stock 系统提示词含 `<work_efficiently>`（949 字符），补丁版无 | **PASS** |
| B | smart recorder 返回 2 轮单工具调用（`reminderGap ∈ [2,6)` 且 `isSingleToolCallTurn`）后，stock 第 3 轮请求含 `<SYSTEM_MESSAGE> Reminder: work efficiently`，补丁版无 | **PASS** |
| C | `invoke_subagent` 的 `parametersJsonSchema.properties.Model.enum`：stock 4 项（`inherit/flash_lite/flash/pro`），补丁版 29 项（多 25 个 `Gemini 4 Neon/Carbon/Hydrogen/Argon (Low..XHigh)` 等） | **PASS** |

B 的触发条件来自反汇编：`func1` 内 `reminderGap` 返回值需 `cmp rax,6 / cmp rax,2` 落在
`[2,6)`，再经 `isSingleToolCallTurn` 才构造 message；补丁让入口直接返回 nil，
`core.runInvocationHooks` 在 `call rcx` 后 `test rax,rax; jne` 跳过 nil 结果处理。

## 4. 版本历史
- 2026-11-29：Windows v1.5.18 基线落地 3 站点（A/B/C）+ 行为验证脚本；机械层 170/170、行为层 A/B/C 全 PASS。
