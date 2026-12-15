# 内容审查"防撤回"（Windows）

对应脚本：`win/blocked_keep.py`、`win/verify_blocked_keep_win.py`
适用版本：agy v1.5.20 / v1.5.21 / v1.5.30 / v1.5.31（v1.5.21、v1.5.30、v1.5.31 均实测）

## 1. 语义

模型输出被 Gemini 内容审查拦截（`finishReason` 为 `PROHIBITED_CONTENT` / `SAFETY` /
`BLOCKLIST` / `SPII` / `RECITATION`）时，官方行为是：

1. 把这次已经流式输出的文本标记成 ERROR 步骤（界面不显示、不进上下文）
2. 重新生成整段（重试最多 4 次，每次都还被拦）

本补丁让被拦的那次输出**按正常（DONE）步骤保留**、**不重试**，并在正文保留的同时
仍显示一条 **⚠ 提示**（`The response was blocked by content safety filters.`）。
这条提示只是本地 `ERROR_MESSAGE` 步骤，**不进上下文**，下一轮模型看不到它。

刻意不做的事：

- 不改 Google 的提示文案，不往正文追加任何标记
- 不动非审查类重试（超输出 token、函数调用格式错、网络错误等）

## 2. 补丁点（三处，均为等长替换 / 数据替换，不写 cave、不追加段）

### A/B. `core.plannerTerminalState` 的错误返回

```
stock:   48 89 c3 b8 07 00 00 00      mov rbx,rax ; mov eax,7(ERROR)
patched: 31 db b8 03 00 00 00 90      xor ebx,ebx ; mov eax,3(DONE) ; nop
```

函数内有两处（v1.5.21 在 `+0x1a5` / `+0x206`），按字节模式全量替换，两处都改。

### G. `core.resolveModelOutput` 的 finishReason switch 跳转表

该函数的 `switch` 用跳转表分派：

```
cmp rdx,8 ; ja default
lea rsi,[rip+表]
jmp qword ptr [rsi+rdx*8]
```

表在 `.rdata`，9 个 8 字节绝对指针（case 0..8）。内容审查的 case 4 被改成指向
本函数自带的"成功返回块"：

```
31 c0 31 db 31 c9 31 ff 89 de c9 c3   xor eax,eax; xor ebx,ebx; xor ecx,ecx;
                                      xor edi,edi; mov esi,ebx; leave; ret
```

于是该次输出不产生错误、不触发重试，已流式输出的正文保留。

为什么改表而不是改代码块：块首指令各版本不同，改表只需一个 8 字节指针，且能精确
只命中"内容审查"这一个 case；非审查 case 保持原样。

幂等：原始指针记在 `pe_backend` 的缓存里（按 文件长度 + 前 4KB 哈希 定位），
`revert` 时写回；`probe` 同时认 stock（指针 ≠ 成功块）与 patched（= 成功块）两种形态。

### C. `core.posthooks.NewContentFilterCheckHook.func1` 的"有正文就跳过提示"门控

该钩子在内容审查后会补一条 ⚠ 步骤，但先做两道判定：

```
call hasVisiblePlannerOutput
test al,al
jne  0x2bafda5          ; 有可见输出 => 直接返回 nil（不补提示）
...
call hasContentFilterErrorStep
test al,al
jne  0x2bafd9d          ; 已经有一条 => 不重复补
call contentFilterErrorStep   ; 造 51 字符 ⚠ 步骤
```

只把中间那一跳改成 6 个 NOP：

```
stock:   0f 85 a8 00 00 00     jne 0x2bafda5
patched: 90 90 90 90 90 90
```

- 第一道判定（`cmp dword [rax+0xe0],0xb`，planner 终止原因 == 内容审查）**保留**
  => 正常回复不会被加 ⚠（`normal_stop` 实测 errs=0）
- 第三道（已有提示就不重复）**保留**
- 定位方式：按符号 `posthooks.NewContentFilterCheckHook.func1` 取函数区间，再找
  `call posthooks.hasVisiblePlannerOutput` + `test al,al` 之后的那条 `jne`；
  stock / patched 两种字节都认，换版无需改常量

为什么不让错误对象留着：实测如果保留 `ModelOutputError`（G 还原成 stock），这条 ⚠ 会变成
216 字符版 "A response attempt was blocked..."，并且每次尝试都记一条、共重试 4 次
（5 次请求）。所以"正文保留 + 只有一条短 ⚠ + 不重试"必须走"G + C"组合。

## 3. case 对照表（v1.5.21 实测）

| case | 含义 | 处理 |
| :--- | :--- | :--- |
| 0/1 | 正常结束 | 不动 |
| 2 | 无错误返回（已指向成功块） | 不动 |
| 3 | 超过输出 token 上限 | 不动（保留重试） |
| **4** | **blocked by content safety filters** | **重定向到成功块** |
| 5 | 函数调用格式错误 | 不动 |
| 6 | generation error | 不动 |
| 7 | 无 stream error 的 stop reason | 不动 |
| 8 | 未指定的 provider stop reason | 不动 |

矩阵实测：`PROHIBITED_CONTENT` / `SAFETY` / `BLOCKLIST` / `SPII` / `RECITATION`
**全部落到 case 4**。

## 4. 验证（不碰真实账号/额度）

```
python -u -X utf8 win\blocked_keep.py probe|patch|revert <agy.exe>
python -u -X utf8 win\verify_blocked_keep_win.py [--binary <agy.exe>] [--only <关键字>]
python -u -X utf8 win\probe_agy_win.py live --blocked-tui --binary <agy.exe>
```

`verify_blocked_keep_win.py` 的做法：

- 复制传入 exe 到临时目录 → 打补丁 → 启动本地 mock 网关（`GEMINI_API_KEY=mock` +
  `GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:<随机端口>`，独立 `--app_data_dir`）
- 按真实形态逐个返回（含 `promptFeedback.blockReason` 与 HTTP 400 错误体）
- 断言：**请求次数 == 1**（不重试）、只有 1 条 `PLANNER_RESPONSE` 且 `status=DONE`、
  正文含已流式输出的原文、**恰好 1 条 ⚠ 提示**（`ERROR_MESSAGE`，文本含
  `blocked by content safety filters`）
- `normal_stop` 回归：1 次请求、正文正常、**无 ⚠**
- 并行跑（每个 case 独立端口/目录），最后 revert 并比对 SHA256

v1.5.21 实测：**37/37 PASS**（stock 同一套 mock 是 5 次请求，能红能绿）。
v1.5.31 复测：**43/43 PASS**，`revert` 后 SHA256 与 stock 完全一致（符号与跳转表由
`core.plannerTerminalState` / `core.resolveModelOutput` /
`posthooks.NewContentFilterCheckHook.func1` 动态定位，换版无需改常量）。

### TUI 级（`probe_agy_win.py live --blocked-tui`）

`verify_blocked_keep_win.py` 走的是 `--print`，看不到 TUI 渲染。这一相用 pywinpty 起真 TUI
（本地 gateway mock），onboarding 后连发两轮，断言“正文 / ⚠ / 请求次数 / 会话存活”：

| 形态 | 正文 | ⚠ | 主请求 | 会话 |
| :--- | :--- | :--- | :--- | :--- |
| `finishReason=PROHIBITED_CONTENT` | ✅ `（开始输出）（应显示的正文）` 上屏 | ✅ `⚠ The response was blocked by content safety filters.` | 1 → 2（无重试） | ✅ 第二轮照常发新请求 |
| 服务端 HTTP 400 | — 无正文可留 | ✅ `⚠ Your previous response was blocked…` + Error ID | 1 → 2（无重试） | ✅ 同上 |

v1.5.30 实测输出：

```
blocked-tui: finish: body=True warn=True req=1->2 closed=False | http400: body=False warn=True req=1->2 closed=False
```

引导页判据用“输入框出现（`? for shortcuts`）”而不是按固定次数连按：冷启动时信任页可能 6 秒后
才上屏，固定次数会把回车打进空档。

## 5. 边界

| 形态 | 行为 |
| :--- | :--- |
| `finishReason` = 审查类 | 1 次请求、正文保留、DONE、显示 1 条短 ⚠（不进上下文） |
| `promptFeedback.blockReason`（流式输出前就被拦） | 不重试，但会留一条错误提示（没有正文可保留） |
| 服务端错误体 `Your previous response was blocked...` | 不重试，进程以错误码退出 |
| 非审查类停止原因 | 行为不变 |

边界补充：同一会话里连续第二次被拦时，钩子的"已有提示就不重复补"判定会命中，
因此第二轮不再新增 ⚠（上一条 ⚠ 仍在界面上方），正文照旧保留、仍不重试。

## 6. 版本历史

- v1.5.20：最初实现（三处等长替换：两个 ERROR 返回 + case 4 的块内 jmp）
- v1.5.21：改为"按符号定位 + 改跳转表"，去掉文件大小白名单；live 扩到全形态 37/37
- v1.5.30：函数整体搬迁（`plannerTerminalState`/`resolveModelOutput` 均重新定位），
  脚本零改动即通过；live 复测 37/37
- v1.5.30 追加：新增 C 站点（正文保留时也显示 ⚠），live 扩到 43/43，
  `normal_stop` 增加"无 ⚠"回归断言
- v1.5.30 追加 2：`probe_agy_win.py live --blocked-tui`（TUI 级：正文上屏 + ⚠ 上屏 +
  1 次请求 + 第二轮存活），默认关闭以免拖慢常规 live
- v1.5.31：函数整体搬迁后按符号动态定位零改动通过；`verify_blocked_keep_win.py` 复测 43/43 PASS
