# Windows：补丁引擎与 PE 后端（站点机制、验证层级）

对应上游 macOS 的 `patch_agy.py` + `site_shapes.json`。Windows 侧**纯新增**文件：
`win/patch_agy_win.py`、`win/pe_backend.py`、`win/x64codec.py`、`win/sites_win.json`、
`win/site_shapes_win.json`。上游文件零改动，`git merge upstream/main` 永远无冲突。

## 1. 为什么不是"重写一遍补丁器"

上游补丁器 = 策略层（改什么）+ 二进制层（在哪改）。Windows 与 macOS 的差别全在二进制层：

| 层 | macOS | Windows x64 |
| :--- | :--- | :--- |
| 容器 | Mach-O | PE32+（`machine=0x8664`） |
| 符号表 | `__gopclntab` | Go `pclntab`（magic `0xfffffff1`） |
| 指令集 | ARM64（`adrp/add`、`tbz/tbnz`） | x86-64（RIP 相对 `lea`、`jcc rel32`） |
| 基址 | 固定 `0x100000000` | 首选 `0x140000000`，**运行时 ASLR 随机** |

所以策略层照抄上游符号名（`TARGET_SYMBOLS` 直接复用），只把二进制层换成 PE/x64。

## 2. 符号定位（`pe_backend.py`）

```
pclntab = 扫描 .rdata 里的 magic 0xfffffff1（不硬编码偏移 => agy 升级自动跟随）
  nfunc     = 226235   （v1.5.18）
  textStart = 0        （Go external linker）
```

坑：`textStart == 0` 时函数入口偏移相对 `.text` 段 VA（`0x1000`），
`file_off = .text.raw_ptr(0x600) + entry_off`。

按短名取 `{短名: (start_fo, end_fo)}`，入口是 `locate_target_functions_pe(data)`。
`AGY_PROBE_DUMP` 里所有站点的 `offset` 都是**文件偏移**，`va` 只用于显示。

## 3. 站点策略（`sites_win.json`）

| strategy | 用途 |
| :--- | :--- |
| `return_const` | 函数前 4 字节写成 `xor eax,eax; nop; ret`（`31 c0 90 c3`） |
| `replace_bytes` | 符号 + `func_off` 等长替换 |
| `replace_at` | 锚点 + `delta_off`，`original`/`patched` 二选一保证幂等 |
| `write_abs` | 直接写文件偏移（cave 负载），`original` 与 `patched` 必须等长 |
| `mark_redirect[_dynamic]` | 工具标记串指针改到 cave，附 32 枚标记 |
| `siteXX_*` | 每个语义域一个解析器（#21/#24/#26/#34/#46/#47/#49/#50/#51/#53/#54/#56/#58/#7b…） |

每个站点都必须**在已补丁二进制上仍能定位**（接受 patched 形态 / 从 magic 反推），
否则 `--apply` 第二次会重复叠加（这是硬性规矩）。

## 4. 可执行 cave

`.text` 段尾只剩几十字节，因此有两类落点：

1. `google_i` / `malloc_h` 段的 `CC` 空洞（`R-X`，`jmp rel32` 从 `.text` 可达）；
2. **追加段 `.agi49h`**（`_ensure_leaf_section`）：`vs=rs=0x400`、`ch=0x60000020`、
   `raw=align(EOF,0x200)`、`VA=align(max(SizeOfImage, va+vs), 0x1000)`、`SizeOfImage` 只增不减。
   已用布局：`+0x000` #49h 代码 / `+0x180` 呼吸星 RGBA / `+0x1C0` EPOCH / `+0x200` #56 动词表 /
   `+0x300` #50 旁注串 / `+0x350` #50 桩 / `+0x390` #53 收尾行格式串。

规矩：
- **PE 有 ASLR**：cave 里禁止 `movabs` 绝对 VA，只用 `lea reg,[rip+disp32]`（disp 按 RVA 算）。
- cave 里**不要用尾跳代替 call**：被调 Go 函数自己的 `leave;ret` 会把本帧垃圾当返回地址，
  进程静默退出（无 panic 文本）。必须 `call` + 自己 `leave;ret`。
- 追加段必须被文件覆盖：`cmd_apply` 末尾 `_pad_to_sections` 把文件补到每段 `raw_ptr+raw_size`，
  否则 Windows 报"不是有效的 Win32 应用程序"。

## 5. 形状指纹（跟版本）

`stock_shape_x64(code)` = blake2b8 骨架指纹：抹掉分支目标 / RIP 目标 / 栈槽位移 / `add|sub` 立即数。
`sites_win.json` 的每条站点在 `site_shapes_win.json` 里有 stock 指纹；`resolve_sites` 末尾
拒绝"未复核形状"的站点。升级流程：

```
python -u -X utf8 win\patch_agy_win.py --probe            # 定位；报"形状未复核"就是漂移点
python -u -X utf8 win\patch_agy_win.py --accept-shapes    # 人眼看过字节后登记
python -u -X utf8 %TEMP%\opencode\test_win_patch2.py      # 沙箱：apply -> 再 apply(幂等) -> revert
$env:AGY_PROBE_DUMP=<dir>; python -u -X utf8 win\probe_agy_win.py live --binary <copy>
```

## 6. 验证层级（机械层绿 ≠ 语义层绿）

| 层级 | 手段 | 说明 |
| :--- | :--- | :--- |
| 机械层 | `--probe` / `sites_diff_win.py` / 沙箱 | 字节正确、幂等、revert 完全还原 |
| 可运行层 | 补丁后 `agy.exe --version` | 退出码 0、不崩 |
| 语义层 | `probe_agy_win.py live` + TUI/raw 比对 | 功能真实生效（本地 mock gateway，无外呼）；`live` 覆盖 SessionId/keepalive/512K/DEC2031/thinking 正交，`--image-paste` 与 `--blocked-tui` 可选 |
| 界面回归 | `probe_agy_win.py live --image-paste` | 真粘一张剪贴板图片进 TUI；专抓「桩里冻结的调用方栈槽」这类只在特定渲染分支才炸的漂移（#16 曾因此 nil deref） |

## 7. 版本历史

- v1.5.18：上游 149 个二进制站点全部落地（`sites_win.json` 51 配置展开 167 站点）；
  `.agi49h` 追加段；`_pad_to_sections`；形状指纹；`--probe 167/167`、沙箱
  apply→幂等→revert 字节一致、live 全绿。
  按语义分篇的站点文档见 `windows-palette-typography.md`（#12–#25）、
  `windows-cot-rendering.md`（#9–#10/#52/#53/#54）、`windows-pending-line.md`
  （#49/#50/#51/#56）、`windows-keepalive-telemetry.md`（cache-keepalive）。
