# Windows：CoT 渲染与思考折叠（#9–#10、#52b、#53、#54）

上游 `_resolve_cot_sites` / `_resolve_thought_grouping_sites` / `_resolve_step_content_sites`
（`references/context-window-patch.md` §"Sites #8–#11 & #23"）。语义：`∴ Thought...` 头、
flush-left 段落、思考永不并入工具组、`high` 下思考整块流式展开收尾落行、`medium` 下
思考折叠成一行。Windows 侧全部落在 `render.stepContent`（`fo 0x3ce83c0..0x3ceb6c0`）、
`render.thoughtBodyRows`、`render.collapsedThinkingSnippet`、`findLastToolGroupAbsIdx`
与共享字符串字面量。

## 1. x64 的结构（和 macOS 不一样的地方）

- `stepContent` 是 13KB 大函数，帧 `sub rsp,0x11xxx`；展开/折叠两套分支由
  `[rsp+0x22ab0]`（expanded）与 verbosity 比较驱动。
- macOS 的块重排靠寄存器重排；x64 里头/正文顺序由**栈槽写入顺序**决定，
  三个块重排点都是 36B 的寄存器-栈槽序列改写。
- `▾`/`∴` 都是 3 字节 UTF-8（`e296be` / `e288b4`），等长替换。

## 2. 已落地站点

### #9 头箭头 `▾` → `∴`

| 站点 | 锚点 | 字节 | 说明 |
| :--- | :--- | :--- | :--- |
| `cot_header_arrow_to_star_9` | 全局唯一 `" Thought Process"` 后缀，`delta_off=-0x3` | `e296be` → `e288b4` | 锚点用不含被改字节的后缀（apply 前后稳定 = 幂等）；负偏移回到首字节改 3 字节 UTF-8 |

### #10 段落去 2 空格缩进

| 站点 | 锚点 | 字节 | 说明 |
| :--- | :--- | :--- | :--- |
| `cot_no_two_space_indent` | `thoughtBodyRows+0x1ae` | `b902000000` → `b900000000` | 唯一 `concatstring2` 前的 `mov ecx,2` = 段落前缀长度；等长 5B |

### #52b 思考永不并入工具组

| 站点 | 锚点 | 字节 | 说明 |
| :--- | :--- | :--- | :--- |
| `thought_never_joins_toolgroup_any_verbosity_52b` | `0f859e000000 4983fa04`（全局唯一，`delta_off=+0xa`） | 两处 `jne`（`7522`/`7519`）→ `9090` | NOP 掉"verbosity==high 才检查 thought"的两个守卫；中间 `cmp "high"` 保留（结果无用）；前置 `jne` 保证 rbx 是有效指针 |

### #53 展开态思考块（`high`/ctrl+o：正文先流式长，收尾才落头行）

`_resolve_site53`（strategy `site53_cot_block`），A 块两站点 + B 块一站点：

| 站点 | 位置 | 字节 | 语义 |
| :--- | :--- | :--- | :--- |
| A 空 header | `sc+0x963` `0f84d9000000` | je 改跳 `+0xA4F`（空标题路径） | 运行中思考跳过 header |
| A 块重排 | `sc+0xBEE` 36B | `r9=[0x11480] / rcx=rbx / rbx=rax / r8=[0x22948]` | 栈槽写入顺序改为正文在前 |
| B 块重排 | `sc+0x1196` 36B | `r9=[0x11478] / r8=[0x22940]` | 整段重渲染路径同样正文在前 |

收尾行措辞保持 stock（`▾ Thought for %s, %s tokens` / `▾ Thought for %s`），与上游一致。
实测 `dumps53d`：正文在前、`▾ Thought for 1s, 25 tokens` 收尾。

### #54 折叠态思考行（`medium`：`∴ Thought for 7s (<title>)` 一行）

`_resolve_site54`（strategy `site54_folded_thought`，cave 落 `malloc_h` 洞尾
`0xd5efdc0`，64B：leaf 30B + `"∴ %s"` + `" ()"`）+ 4 个 replace_bytes 站点：

| 站点 | 位置 | 字节 | 语义 |
| :--- | :--- | :--- | :--- |
| `site54_folded_thought`（4 子站点） | `collapsedThinkingSnippet` 主体 | 重写为返回 ` (<first line>)` | 空 snippet 桩放**死点**（`+0xb1` 原 `runtime.panicBounds`），绝不能放顺行路径（曾致函数恒空串）；包装 `" ("` 的 lea RIP 基点是 `cts_va+7`（指令长 7，不是 8） |
| `site54g_keep_snippet_with_answer` | `stepContent+0x1323` | `7457` → `eb57` | 折叠思考即使带着答案也保留标题 |
| `site54e_snippet_no_indent` | `stepContent+0x13a2` | `b902000000` → `31c9909090` | snippet 的 `  ` 前缀长度 2→0 |
| `site54f_snippet_oneline` | `stepContent+0x143a` | `be01000000` → `31f6909090` | snippet 与 header 之间的 `\n` 长度 1→0（两行变一行） |
| `collapsed_thought_width_54i` | `collapsedThinkingSnippet+0x1c` | `4883c1fe` → `4883c1e8` | 单行宽度 `add rcx,-2` → `-24` |

实测折叠行：`∴ Thought for 1s (Checking probe)`。

## 3. 坑（这台机器踩过的）

- **空行桩位置**：桩放顺行路径 = 函数永远返回空串；必须放死点并 `jmp` 函数自己的
  `leave;ret`。在 `push rbp; sub rsp` 后直接 `ret` 会崩（pty closed）。
- **lea RIP 基点**：基点是"指令地址 + 指令长"，手数偏 1 字节就丢空格（`cts_va+7` 不是 `+8`）。
- **短补丁残留**：7B 补丁写 8B 槽留 `00 00`（`add [rax],al`）→ TUI 崩；补丁长度必须恰好。
- **锚点不能含被改字节**：否则 apply 后锚点失配（#9 用后缀字面量就是这个原因）。

## 4. 版本历史

- v1.5.18：`#9/#10/#52b/#53a-d/#54a-i` 全部落地（67 配置展开 167 站点的组成部分）；
  `--probe 167/167`，沙箱 apply→幂等→revert 字节一致 PASS，live exit=0 全绿，
  TUI 实测 `∴ Thought for 1s (Checking probe)` 与正文在前、收尾行 `▾ Thought for 1s, 25 tokens`。
