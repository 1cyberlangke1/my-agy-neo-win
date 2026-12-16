# Windows 侧: 焊死默认 512K 自动压缩 + 关掉后台静默更新(上游 `999468f`)

上游 `999468f`(Bake 512K default & auto-update disable into agy-bin)在 macOS 蓝本上新增两个语义域,
Windows v1.5.20 已按**同语义**移植, 站点数 174 -> **177**(+3)。
当前版本(v1.5.31 + 上游 `0c8aecb`)为 **182 站点**——本文的站点数与地址按 v1.5.20 记录, 新版定位见
`windows-version-history.md`。

| 语义 | 上游 macOS | Windows x64 实现 |
| --- | --- | --- |
| `store.AutoCompactOverrideSpec` 未设环境变量时默认 `"512K"` | `__TEXT` 填充里放 ARM64 叶子, 函数尾 `ret` 改 `b` 到叶子; 叶子 `cbnz x1` 判长度 | 函数自己的 INT3 填充里放纯叶子, `leave;ret` 改 `jmp short`; 叶子 `test rbx,rbx` 判长度 |
| `updater.triggerUpdateShared` 一律走 disabled 出口 | 把 `tbz w0,#0,env_check`(force 判断)换成 `b disabled_exit` | 把 `test al,al; je env_check` 起的 8 字节换成 `jmp disabled_exit` + 3×NOP |

## 1. `store.AutoCompactOverrideSpec`(站点 `auto_compact_default_512k` / `_leaf`)

### 为什么

`AGY_CLI_AUTO_COMPACT_OVERRIDE` 不设时, 函数返回空串, 客户端就用别的默认(比 512K 小)。
上游把"默认 512K"直接焊进二进制, 不再依赖环境变量。环境变量**设了**仍以它为准。

### v1.5.20 Windows 实测布局

```
fo 0x3d9a780  store.AutoCompactOverrideSpec  (64B, pclntab 区间 [0x3d9a780,0x3d9a7c0))

0x3d9a78e  48 8d 05 d2 bb b7 00   lea rax,[rip+env 名]      ; "AGY_CLI_AUTO_COMPACT_OVERRIDE"
0x3d9a795  bb 1d 00 00 00         mov ebx,0x1d              ; 长度 29
0x3d9a79a  e8 …                   call os.Getenv
0x3d9a79f  90                     nop
0x3d9a7a0  e8 …                   call strings.TrimSpace
0x3d9a7a5  c9 c3                  leave ; ret               ; ← 站点 A(2B)
0x3d9a7a7  e8 … / eb d2            morestack 桩(call + jmp 回函数头)
0x3d9a7ae  cc × 18                INT3 填充, 到函数 pclntab 末尾(0x3d9a7c0) ; ← 站点 B 落点
```

### 补丁

- **站点 A**(`0x3d9a7a5`, 2B): `c9 c3` -> `eb 07`(短跳到 `0x3d9a7ae`)
- **站点 B**(`0x3d9a7ae`, 17B, 末尾留 1B CC):
  ```
  48 85 db                 test rbx,rbx              ; TrimSpace 结果长度 == 0 ?
  75 0a                    jnz  +0x0a -> 叶子+0x0F   ; 非空 -> 原样返回
  48 8d 05 <disp32>        lea  rax,[rip+"512K"]     ; .rdata 里的 512K(从 AutoCompactWindow 反推, 不写死偏移)
  6a 04                    push 4
  5b                       pop  rbx                  ; 长度 4
  c9 c3                    leave ; ret               ; 叶子自己收尾
  ```

> **坑(踩过)**: 叶子末尾**不能** `jmp` 回原 `leave;ret` —— 那个位置已被站点 A 换成跳进叶子的 `jmp`,
> 会自环死循环。叶子必须自带 `leave;ret`。

### 为什么不放 `.agi49h` 叶子段

叶子若 `call` 任何 Go 函数, 被 GC 栈扫描时返回地址落在非 pclntab 区 -> `unknown pc` 致命错误。
这里叶子**不调用任何东西**, 且 `rsp` 始终停在 `AutoCompactOverrideSpec` 自己的帧内,
PC 归属仍是该函数 -> 栈图一致。放在函数自己的 INT3 填充里最干净(连跳转距离都是 rel8)。

## 2. `updater.triggerUpdateShared`(站点 `auto_update_disable`)

### 为什么

后台静默更新会覆盖掉打好补丁的 `agy.exe`。上游把 `triggerUpdateShared` 变成"永远 disabled",
手动 `agy update` 走的是另一个函数 `updater.runUpdateShared`, 不受影响。

### v1.5.20 Windows 实测布局

```
fo 0x41af3c0  updater.triggerUpdateShared  (0x41af3c0..0x41b0900)

0x41af409  84 c0                  test al,al                    ; al = force 标志
0x41af40b  74 04                  je   0x41af411(=env_check)    ; ← 站点: 这 8 字节整块
0x41af40d  31 d2 / eb 2f          xor edx,edx ; jmp 0x41af440  ; force 路径
0x41af411  48 8d 05 a4 ec 74 00   lea rax,[rip+"AGY_CLI_DISABLE_AUTO_UPDATE"]
0x41af418  bb 1b 00 00 00         mov ebx,0x1b                  ; 长度 27
0x41af420  e8 …                   call os.Getenv
0x41af425  48 83 fb 04            cmp rbx,4
0x41af42b  81 38 74 72 75 65      cmp dword [rax],"true"
0x41af440  84 d2                  test dl,dl
0x41af442  0f 85 df 13 00 00      jne 0x41b0827                 ; ← disabled 出口
```

### 补丁

站点 `0x41af409`, 8B: `84 c0 74 04 31 d2 eb 2f` -> `e9 <rel32 到 0x41b0827>` + `90 90 90`。

与上游一致: **force 与 !force 两条路都进 disabled 出口**(上游把那条 `tbz` 换成无条件 `b`)。

## 3. 验证(全部实测)

| 层 | 命令 | 结果 |
| --- | --- | --- |
| 机械 | `patch_agy_win.py --probe <copy>` | **177/177**（v1.5.20 当时；v1.5.31 现为 **182/182**），stock 与 patched 两种形态都能定位 |
| 幂等 | 再 `--apply` | 3 个站点全部"跳过(已补丁)" |
| 可运行 | `<copy> --version` | `1.5.20` |
| 语义-默认 | 副本 pty + `/context`, **不设** `AGY_CLI_AUTO_COMPACT_OVERRIDE` | `Auto-compact at 512.0k tokens (overridden by AGY_CLI_AUTO_COMPACT_OVERRIDE=512K)` |
| 语义-对照 | 同上, 用**未打 #7e** 的二进制 | `Auto-compact at 512.0k tokens`(无 `overridden by ...` 后缀) -> 默认值确实来自本函数 |
| 语义-覆盖 | 同上, `AGY_CLI_AUTO_COMPACT_OVERRIDE=384K` | `Auto-compact at 384.0k tokens` |
| 语义-TrimSpace | 同上, 变量设为纯空白 `" "` | `Auto-compact at 512.0k tokens`(TrimSpace 后为空 -> 走默认, 与上游一致) |
| 反汇编 | capstone 复核 | `jmp 0x3d9a7ae` / 叶子 17B / `jmp 0x41b0827` + 3 NOP 全部落在目标 |

pty 跑法(`%TEMP%\opencode\v20_rescue\pty_ctx.py`, 走 loopback mock, 不碰账号):

```
python -u -X utf8 pty_ctx.py <exe> <覆盖值或-> <输出前缀>
```

## 4. 版本历史

| 版本 | 说明 |
| --- | --- |
| v1.5.20 | 移植上游 `999468f`: `#7e` 默认 512K + `auto-update` 关后台静默更新; 174 -> 177 站点; 叶子自环 bug 修复后四层验证通过 |
| v1.5.27 | 同名语义域重新定位(符号搬迁); +`auto_resume_disable` -> 178 站点 |
| v1.5.30 | 重新定位 + Site#15 statusline 15s 空闲刷新 -> 180 站点; 细节见 `windows-version-history.md` |
| v1.5.30 + `6ecc8f3` | 新增 `task-log-io`(后台任务日志 4s + 256KiB 尾巴) -> 183 站点 |
| v1.5.31 | 上游用 `(*taskLogWriter).flush` 增量写修复日志, 退役 3 个 task-log-io 站点 -> 181 站点; 其余语义重定位保持全绿; 随后上游 `0c8aecb` 补 `halloween.init.1` 提前返回 -> 182 站点 |
