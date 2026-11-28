# Windows：palette 与 `● Tool(xxx)` 排版（#12–#25）

上游 `_resolve_palette_and_typography_sites`：`"terminal"` 调色板、工具行排版、用户提示条。
Windows 侧全部落在 `render.resolveStyles`（`fo 0x3cf6fe0..0x3d05c60`，约 60KB）与
`render.renderUserPrompt` / `render.StickyPrompt`。

## 1. x64 的结构（和 macOS 不一样的地方）

`resolveStyles` 每套样式都是 **648B（0x288）的 Style 栈副本**，逐项 `lipgloss.(*Style).set(receiver, key, any)`：

```
mov rcx,[rsp+pal_slot]     ; 调色板项的 itab
test rcx,rcx
je  +4                     ; nil 时只跳过 `[rcx+8]` 取值
mov rcx,[rcx+8]            ; 具体类型
mov rdi,[rsp+pal_slot+8]   ; 颜色数据（ansi 索引）
lea rax,[rsp+recv_slot]    ; Style 接收者
mov ebx,key                ; 0x400=前景 0x800=背景 1=bold 0x20=faint(0x40=underline, 曾写错致下划线)
call lipgloss.(*Style).set
```

调色板栈基址 `0x51088`，每项 16B：`+0x10`（无色 Bold）、`+0x20`（Accent）、`+0x40`（UserPrompt）、
`+0xD0`（ToolName）、`+0x120`（ToolArgs）、`+0x130`…

`nil` 的等价做法有两种，按消费者数量选：

- 单一消费者 → 把守卫改成无条件跳过（#13）；
- 多消费者 → 在把 SchemeColors 拷进栈帧的 5 项拷贝里把该槽写零（#12）。

## 2. 已落地站点

| 站点 | 锚点 | 字节 | 语义 |
| :--- | :--- | :--- | :--- |
| #12 accent → nil | `rs+0x4EB` | `440f107220 440f117120` → `660fefc9 0f114920 9090` | palette[+0x20] 拷贝时写零（Spinner shimmer / TUI Selector 回落主前景） |
| #13 UserPrompt fg → nil | `rs+0x81B` | `7404` → `eb1e` | 守卫变无条件跳过整个前景 set；**不动**识别用 `mov`，否则 #21 的定位链断 |
| #19 ToolName → pal+0x10 | `rs+0x92E` / `rs+0x93F` | `…58110500` → `…98100500`；`…60110500` → `…a0100500` | `● Bash`/`Edit`/`Read` 用无色 Bold |
| #20 ToolArgs → Faint | `rs+0xA4E/0xA5B/0xA5F/0xA6F` | lea bool 类型 + NOP 掉 `[rcx+8]` + lea true + `bb20000000` | `(xxx)` 与 CoT 头用原生 Faint（`\x1b[2m`），bool 类型/true 指针借 Bold 那套；key 曾写 0x40=underline 致满屏下划线，对照 stock live(ESC[4m=0) 抓出 |
| #21 UserPrompt 背景 | `rs+0x876` 区 19B | `bb00080000 488d0d<type> 488d3d<活字节>` | Bold → 背景色，索引来自 `.data` 页尾活字节（#34 写入 237/254） |
| #22 提示 chevron | `renderUserPrompt+0x321` 11B | 前缀 U+206B → `ESC[2m> ESC[22m`（串在 `google_i` 洞尾） | 暗淡 `> ` |
| #24 全宽背景条 | `renderUserPrompt+0xc7` 附近（cave） | `props=0x2800` + `width=termWidth` | 用户提示整行背景 |
| #25 去掉 `───` 规则 | `renderUserPrompt+0x713` 8B | `e9 24000000 909090` | 跳过规则前缀拼接 |

## 3. 后落地的三站（#14/#16/#17，x64 与上游改点不同处）

| 站点 | 锚点 | 字节 | 语义 |
| :--- | :--- | :--- | :--- |
| #14 选中行 Reverse | `model.(*selectionState).highlight+0x1d`（`0x408db7d`）→ call 桩（`google_i` 洞 `0xd5ef9a9`，51B） | 参数 Style（0x288B @rbp+0x10）props/attrs 清 fg\|bg、置 reverse | 上游改构造侧（`Styles[+0x62e8]`）；x64 构造侧是帧槽大拷贝无静态锚，改消费者侧（唯一调用者 `composeView+0x2252`）等价 |
| #16 输入框 `>` Faint | `model.PromptModel.promptChevron` 三分支（`+0xc7/+0x15d/+0x20f`）`lea rax,[rsp+0x115e0]` → call 桩（`malloc_h` 洞 `0xd5efd8f`，21B） | 桩：props（`[rsp+8]`）与 attrs（`[rsp+0x40]`）`\|= 0x20`，串头在 `[rsp+0x115e8]` | 三分支渲染的 Style 接收者在 `[rsp]`（call 后 `[rsp+8]`），与上游"resolveStyles 构造时折入 props 0x20"等价 |
| #17 行内 code 换 Warm Amber | `render.glamourStyle+0x40`（`0x3cbbd20`，`cmp rbx,8; jg` rax 死点）→ call 桩（`.agi49h+0x390`，37B） | 桩：重放 cmp/jg + 参数副本 `palette+0x20` 接口 ← `palette+0xD0` | x64 的 palette 经 `finishStyles` 以参数块传入（args=rbp+0x10）；运行时 dump 证实 args+0x20={Accent {12,13,14}}、args+0xD0={Warm Amber {3,4,5}}；改本函数参数副本 = 上游"改 glamourStyle 内 load"同等局部性。TUI 实测行内 `` `ls` `` `[fg=12]` → `[fg=3]` |

⚠ **CALL 目标禁放 `.text` 尾洞**：最后一个 pclntab 函数之后的洞做 CALL 目标必死（TUI
启动静默退出；GC/栈扫描的 PC 归属错乱）。桩放 `.text` 外的 R-X 洞（`google_i` /
`malloc_h` / `.agi49h`）；JMP 进 `.text` padding（#51）与 CALL 进别的段（#16/#14/#17）均安全。

⚠ **幂等反推**：#17 已补丁形态下 hook 处是 nop，`jg` 目标须从桩自身 `cur_stub[4:10]`
反推；stock 无 `.agi49h` 段，`cur_stub` 读出空串须放行。

## 4. 版本历史

- v1.5.18：`#12/#13/#19/#20/#21/#22/#24/#25` 落地（probe 159/159 时点）；随后
  `#16`（beb2b29）、`#14`（bde3b28）、`#17`（f45faeb）落地，本组**全部站点完成**
  （共 167 站点）。live 全绿；提示行实测只剩背景 `48;5;237`（无 `fg=4`），
  行内 code `[fg=3]`（Warm Amber），输入框 `>` 与选中行走原生 faint/reverse。
