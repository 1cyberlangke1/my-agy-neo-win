# Prompt-cache keepalive telemetry on Windows (PE / x86-64)

The macOS build exposes `modelapiccpa.(*keepAlives)` telemetry through eleven patch sites
(`cache-keepalive`). The Windows `v1.5.18` binary compiles the same feature with different
shapes: `keepAlivePings` reads two remote feature flags instead of a TTL, the writer hooks sit
on `leave; ret` epilogues instead of fixed ARM64 `ret` words, and there is no
`__noptrbss` pair to borrow. This note records the x64 layout the Windows port relies on, so a
version bump only needs new offsets, not a new design.

Everything below is verified against
`%LOCALAPPDATA%\agy\bin\agy.exe` (`v1.5.18`, `245461240` bytes, preferred image base
`0x140000000`, ASLR on).

## 1. Go reflection metadata

`moduledata.types` is recovered the same way the macOS resolver does it: the type descriptor
loaded by `tea.RequestBackgroundColor` has its `Str` name-offset at `+40`, so
`types_base = name_record - Str`.

| Item | File offset / value |
| --- | --- |
| `types_base` | `0xad94780` |
| `*tea.backgroundColorMsg` descriptor | `0xb903b10` (`Str = 0x827da7`) |
| `*types.StatusLineData` descriptor | `0xc36df40` |
| `StatusLineData` size / ptr-bytes | `0x150` / `0x148` |
| `StatusLineData` fields slice | `desc + 56` (ptr, len, cap) |
| `StatusLineData.SessionID` | byte offset `0x10` (string: ptr/len) |
| `StatusLineData.TerminalWidth` type | `0x14b7c0b70` (`int`) |
| trailing slot | field 28, offset `0x148`, name record `0xb5a3065` |
| `*modelapiccpa.keepAlive` descriptor | `0xc1eee98` (size `0x68`) |
| `keepAlive.refreshedAt` | `0x28` (`time.Time`: wall, ext, loc) |
| `keepAlive.pingsSent` | `0x48` |
| `keepAlive.pingsLeft` | `0x50` |

The page of `abi.StructType` that the port uses is 56 bytes (48-byte `abi.Type` + `PkgPath
Name`), unlike the macOS resolver's 48; the field slice starts at `desc + 56`.

`abi.Name` decoding matches the macOS reader: header byte, LEB128 name length, name bytes,
and — when `header & 0x02` — an LEB128 tag length plus the tag. The trailing
`statusLineDataInternal` record has header `0x08`; the replacement record this port injects
uses `0x03` (exported + has tag), `14`, `CacheKeepalive`, `30`,
`json:"cache_keepalive,omitempty"`.

## 2. Runtime functions

| Symbol | File offset | Notes |
| --- | --- | --- |
| `modelapiccpa.keepAlivePings` | `0x389f420`–`0x389f4c0` | returns the touch budget; arg 1 is a feature-provider interface |
| `modelapiccpa.(*keepAlives).beforeRequest` | `0x389f4c0`–`0x389ffe0` | stores the budget into `entry+0x50` at `0x389fd3d` |
| `modelapiccpa.(*keepAlives).scheduleNextPingLocked` | `0x38a02c0`–`0x38a0440` | single `leave; ret` at `0x38a03f0` |
| `modelapiccpa.(*keepAlives).ping` | `0x38a0440`–`0x38a0b80` | four `mapdelete_faststr` exits |
| `modelapiccpa.(*keepAlives).stopLocked` | `0x38a0b80`–`0x38a0c40` | one `mapdelete_faststr` exit |
| `store.BuildStatusLineData` | `0x3dae420`–`0x3dafca0` | single `leave; ret` at `0x3daf402` |
| `modelapiccpa.trimLastBlock` | `0x38a0ec0`–`0x38a1220` | dead after the call site is NOPed; 864 B code cave |
| `os.Getenv` | resolved by symbol | called from the rewritten `keepAlivePings` |

### 2.1 Touch budget

Stock Windows `keepAlivePings` answers two feature flags through the provider it is handed:
`enable-prompt-cache-keep-alive` (len `0x1e`) and `prompt_cache_keep_alive_max_pings`
(len `0x21`). Its return value is passed as the fifth argument of `beforeRequest` and lands
in `keepAlive.pingsLeft`. The port replaces the body with `os.Getenv("AGY_CACHE_MAX_TOUCHES")`
and the same parser the macOS cave uses: default `4`, a single digit, or two digits
(`10`..`99`); anything that is not a leading digit (`off`, `false`) means `0`, which disables
touches. The call to `os.Getenv` keeps the stock call PC (`+0x3a`) so the pclntab stack map
still lines up.

### 2.2 Frame slots at the hook points

| Hook | frame base `rsp` slots |
| --- | --- |
| `scheduleNextPingLocked` | traj ptr `+0x68`, len `+0x70`, entry `+0x78` |
| `ping` | traj ptr `+0xf0`, len `+0xf8`, entry `+0x100` |
| `stopLocked` | traj ptr `+0x40`, len `+0x48` |
| `BuildStatusLineData` | return value `rax` = `*types.StatusLineData` |

`ping`'s four mapdelete exits (first `leave` within `0x60` bytes of the call):

| exit | file offset | state |
| --- | --- | --- |
| after `call 0xb4a0` @ `0x38a05b7` | `leave` `0x38a05de` | failed |
| after `call 0xb4a0` @ `0x38a0a4b` | `leave` `0x38a0a62` | exhausted (`pingsLeft` store at `0x38a0a1f` precedes it) |
| after `call 0xb4a0` @ `0x38a0ac0` | `leave` `0x38a0ad7` | failed |
| after `call 0xb4a0` @ `0x38a0b00` | `leave` `0x38a0b17` | failed |
| `stopLocked` `call 0xb4a0` @ `0x38a0c04` | `leave` `0x38a0c09` | clear |

## 3. Hook encoding on x64

Every `leave; ret` is followed by live code, so the port never overwrites more than the two
epilogue bytes. Instead it hijacks the nearest instruction of five bytes or more that the stubs
can replay, then continues at the next instruction:

| Site | hijacked bytes | replays | continue at |
| --- | --- | --- | --- |
| `scheduleNextPingLocked` | `0x38a03ec` `48 89 41 58 c9` (`mov [rcx+0x58],rax; leave`) | store, then `leave; ret` | — |
| `ping` failed #1 | `0x38a05d4` `mov rax,[rsp+0x68]` | `mov rax,[rsp+0x68]` | `0x38a05d9` |
| `ping` exhausted | `0x38a0a55` `mov rdx,[rsp+0xd0]` | `mov rdx,[rsp+0xd0]` | `0x38a0a5d` |
| `ping` failed #2 | `0x38a0ac5` `mov byte [rsp+0x37],0` | same | `0x38a0aca` |
| `ping` failed #3 | `0x38a0b05` `mov byte [rsp+0x37],0` | same | `0x38a0b0a` |
| `stopLocked` | `0x38a0bfa` `mov rcx,[rsp+0x40]` | same | `0x38a0bff` |
| `BuildStatusLineData` | `0x3daf3ff` `48 89 c8 c9 c3` (`mov rax,rcx; leave; ret`) | `mov rax,rcx`, then `leave; ret` | — |

All injected code lives in `trimLastBlock` (864 B, R-X, still a real pclntab function so
`call`/`ret` unwinding stays valid). Constants and read-only data sit in the same cave.
v1.5.31 shifted the four x64 hook offsets by +1: failed #1 `0x195` (resume `0x19A`),
exhausted `0x616` (`0x61E`), failed #2 `0x692` (`0x697`), failed #3 `0x6D8` (`0x6DD`);
`scheduleNextPingLocked` and `stopLocked` stayed put. `keepalive_preserve_full_prompt_prefix`
uses the new anchor `e84264e8fb4989334989530848897020` (delta `0x10`).

Two writable `uint64` globals are placed by `find_keepalive_data_slots(data)` in the current
binary's `.data` VirtualSize tail zero-fill page, right after the 1-byte background slot used
by sites #21/#34 (`slot_va = end + 8`, `g_hash = slot_va + 8`, `g_val = slot_va + 16`):

| global | placement |
| --- | --- |
| `g_hash` (`lo32` trajectory hash, `hi32` session hash) | `.data` VirtualSize page-tail dead slot +8 RVA |
| `g_val` (packed telemetry) | `.data` VirtualSize page-tail dead slot +16 RVA |

(Old hardcoded `0xf6d3680` / `0xf6d3688` belonged to the v1.5.30 layout; in v1.5.31 those
RVAs landed in read-only `.rdata`, so writing them crashed the TUI after the first message.)
`0xf6d3678` was already the live background byte used by sites #21/#34 in v1.5.18–v1.5.30, so
the three never collide; the dynamic helper preserves the same +8/+16 spacing.

## 4. Packing and session affinity

`g_val` keeps the same 52-bit layout `statusline.sh` decodes:

```
bits  0..33  refreshedAt Unix seconds (clamped, >0 else 0)
bits 34..41  touches sent        (clamped 0..255)
bits 42..49  touches left        (clamped 0..255)
bits 50..51  state: 0 clear, 1 live, 2 exhausted, 3 failed
```

`g_hash` holds two 32-bit FNV-1a hashes:

- `lo32` — hash of the trajectory ID. A fresh turn (`pingsSent == 0`) claims it; a
  background touch or a stop verifies it and ignores stale conversations.
- `hi32` — hash of `StatusLineData.SessionID`. The first non-empty session claims it without
  clearing turn-one telemetry; a different session (`/new`, `/resume`) clears both the
  trajectory hash and `g_val` before publishing.

`time.Time` produces the timestamp through the same arithmetic as the macOS writer:
monotonic wall (`bit 63` set) → `((wall >> 30) & (1<<33 - 1)) + wallToInternal`, else
`ext` (seconds since year 1), then `- unixToInternal` (`wallToInternal = 0xdd7b17f80`,
`unixToInternal = 0xe7791f700`), clamp negatives to zero and mask to 34 bits.

⚠ On a monotonic `time.Time`, `ext` is the **monotonic reading** (nanoseconds since process
start), not a wall-clock second count — Go's `sec()` is `wallToInternal + sec1885` only.
Adding `ext` in that branch turned `refreshedAt` into a ~year-2221 timestamp (the session's
uptime ≈ 6.14 s showed up as +6.14e9 s), and the statusline's cache TTL countdown displayed
`102353381.6m`.

## 5. Exposing the field

`types.StatusLineData`'s trailing slot (field 28, byte offset `0x148`) is rewritten from
`statusLineDataInternal` to `CacheKeepalive` by replacing the 16-byte `StructField`
`(Name, Typ)` pair with `(cave abi.Name, TerminalWidth's int type)`. `BuildStatusLineData`'s
single return then tail-jumps through the session-affinity reader, which stores `g_val` into
`[rax+0x148]` and returns `rax` unchanged. `json:"cache_keepalive,omitempty"` comes from the
injected `abi.Name` tag, so the status line sees the field without any change to the Go source.

On stock Windows the trailing slot is a zero-sized struct (always zero), but
`BuildStatusLineData` has one pointer-style read of it (`bsl+0x8AA`,
`488bbf48010000` = `mov rdi,[rdi+0x148]`). `keepalive_field_consumer_nil` fixes that single
read to nil (`31ff9090909090`), which is byte-for-byte the stock empty-value semantics and is
what makes the slot free to carry the packed word — without it, any non-zero value in
`[rax+0x148]` crashes the TUI.

## 6. Routing (#2 / #3a, strategy `keepalive_routing`)

Two macOS routing sites have x64 equivalents located by "unique in-function sequence +
self-describing magic", so both stock and patched forms relocate (idempotent):

- **#2 — nil FeatureProvider still registers keepalive** (`keepAlives nil guard`):
  the guard after the resolver returns is redirected into a 17-byte stub (magic `K2\x01`)
  that clears the slot and falls through to `keepAlivePings` unconditionally.
- **#3a — subagents never keepalive**: requests carrying `parent_cascade_id` take an
  unconditional early return (magic `K3\x01` marks the patched form).

## 7. Pitfalls recorded on this machine

- **State register**: hook stubs must pass `state` in `r9d` (`41 b9 ..`), never `ecx` —
  the hooked functions still hold live pointers in `rcx` at the hijack point, and
  `mov ecx,state` before the replayed store turned `scheduleNextPingLocked`'s
  `mov [rcx+0x58],rax` into a write to `0x59` (silent exit, no panic text).
- **`leave; ret` is never overwritten** beyond the two epilogue bytes; the stubs replay a
  ≥5-byte instruction and resume after it (§3).
- **Save only what survives**: a hook must preserve only registers the replayed instruction
  still needs after the hook (`sched`: `rax,rcx`; `stop`: `rax,rbx`; ping exits: none).
- **No `ext` in the monotonic branch** (§4): the writer once computed
  `refreshedAt = sec1885 + ext + wallToInternal - unixToInternal`; on a monotonic time
  `ext` is the monotonic nanosecond reading, so a ~6 s uptime shifted the timestamp ~194
  years into the future and `statusline.sh`'s TTL countdown showed `102353381.6m`. The
  probe's original `ts > 1.7e9` floor passed that bogus value — the check is now
  `now-3600 < ts <= now+3600`.

## 8. End-to-end ping verification (`probe_agy_win.py live --ka-wait`)

The default `live` probe finishes in ~2 min and never crosses the 270 s ping timer, so it
proves scheduling (`state=1,left=12`) but not emission. `--ka-wait` closes that gap:

- after turn 1 the probe idles **290 s** (event-driven pump keeps the TUI alive), past the
  270 s timer;
- turn 2 waits for `Second answer` to reach the screen (up to 90 s) instead of a fixed
  5 s — after a long idle the TUI/gateway cold-start is slow enough that a fixed wait
  screenshots mid-stream (`⡿ Generating…`), which stock also reproduces, i.e. a harness
  artifact, not a patch regression;
- the probe asserts a ping reached the gateway: `generationConfig.maxOutputTokens == 1`,
  `labels.prompt_cache_keep_alive == "true"`, `labels.request_id` contains `-keepalive-`,
  and the same `sessionId` as the main turn (the SessionId-affinity patch covers pings);
- `AGY_PROBE_DUMP=<dir>` now also writes `requests.jsonl` (every gateway request as
  `{path, body}`) for forensics.

Verified on the installed v1.5.18 binary: `request_id=c03-…-keepalive-1`,
`maxOutputTokens=1`, 50 KB full-prefix replay, turn 2 / DEC 2031 / light code theme all
still green after the ping.

**Why `touches == 0` is correct**: `beforeRequest` rebuilds the `keepAlive` map entry on
every main turn (`mallocgcSmallScanNoHeader…` + `mapassign_faststr` before
`0x389fd3d`'s `pingsLeft` store — same Go source as macOS), so `pingsSent` resets to 0
with each turn. A non-zero touch count is only observable while the status line renders
between a ping and the next main turn; the probe never redraws during the idle window,
and the upstream macOS writer uses the same claim/verify rule (patch_agy.py: `pingsSent
== 0` claims `lo32`, background ping verifies it).

## 9. Version history

- v1.5.18: all eleven macOS `cache-keepalive` semantics landed on x64 (writer cave in
  `trimLastBlock`, two `.data` page-tail globals, `keepAlivePings` → `AGY_CACHE_MAX_TOUCHES`,
  field injection + nil consumer, six state hooks + BSL read, two routing sites).
  Live probe reports `keepalive(state=1,left=12)`; `--ka-wait` additionally observes a real
  ping (`-keepalive-1`, `maxOutputTokens=1`, same sessionId) crossing the 270 s timer.

## 上游 0f78ecf 移植: 自定义网关占位模型跳过保活

上游 commit `0f78ecf` 新增两条站点, Windows 侧**已移植**(站点总数 170 -> 174, 全绿)。

| 上游站点 | Windows 实现 | 语义 |
| --- | --- | --- |
| `beforeRequest` 占位模型不保活 | `#3a2` stub + guard: `maxPings<=0` **或** 模型枚举落在占位区 -> 跳到同一条 stop 路径(即 `stopLocked` 取消定时器) | 与上游同目标同效果 |
| `stopLocked` 未命中出口清遥测 | `#3a3`: 未命中 -> 清遥测 -> `leave;ret`; 命中路径原样 | 两个出口都清, 与上游一致 |

v1.5.20 Windows 实测锚点:

| 项 | 值 |
| --- | --- |
| 占位枚举区来源 | `gateway.buildResponseFromAdminModelList` (fo `0x2dc2540`): `and ecx,0x1f` @`0x2dc2c71` + `add ecx,imm32` @`0x2dc2c74`, 基址 `0x536`, 宽度 32 |
| beforeRequest 守卫 | fo `0x38e9bf6`: `mov r8,[rsp+0x118]`(maxPings); `test r8,r8`; `jle 0x38e9c26`(stop), 继续点 `0x38e9c05` |
| 请求对象 / 模型枚举 | `[rsp+0x110]` 是请求对象, 模型枚举在该对象 `[0]` |
| stopLocked 未命中出口 | fo `0x38eaf9a`: `test bl,bl; je <leave;ret>`; 借 5B 窗口改成跳转(命中补回 `mov rsi,[rax]` 回原流程) |
| 落点 | .text 尾洞预算分层: `_KGM_STUB_DELTA=0x50`(#3a2), `_KSX_STUB_DELTA=0xA0`(#3a3), 与 #46/#47 的 `+0x10` 分开 |

验证: stock/patched `--probe` 174/174; 安装版 `--version` = 1.5.20; 重复 apply 4 个新站点幂等跳过;
`live --ka-wait` 证明 Gemini 模型(`gemini-4-hydrogen-high`)的保活 ping 仍正常发出(守卫不误伤)。

顺带上游同 commit 的 `statusline.sh` 改动也一并移植: `win/statusline_win.sh` 增加
`*devin*6?2*astra*` / `*sol*` / `*6?2*astra*` / `*sol*` 四个模型缩写 case(与上游同序同文案)。

## 版本漂移表 (v1.5.27 / v1.5.30)

第 2/3 节的绝对 fo 是 v1.5.18 的。之后每版函数整体搬迁, 但**相对结构不变**,
所以脚本里只维护「符号 + 段内 delta」:

| 符号 | v1.5.27 | v1.5.30 |
| --- | --- | --- |
| `modelapiccpa.keepAlivePings` | `0x3dd6560` | `0x4095e80` |
| `modelapiccpa.(*keepAlives).beforeRequest` | — | `0x4095f20` |
| `modelapiccpa.(*keepAlives).scheduleNextPingLocked` | — | `0x4096d40` |
| `modelapiccpa.(*keepAlives).ping` | — | `0x4096ec0` |
| `modelapiccpa.(*keepAlives).stopLocked` | — | `0x4097620` |
| `modelapiccpa.trimLastBlock` | `0x3dd8000` | `0x40979a0` |
| `store.BuildStatusLineData` | `0x489a920` | `0x4c17de0` |

| 站点常量 | v1.5.18 | v1.5.27 | v1.5.30 |
| --- | --- | --- | --- |
| `_BSL_HOOK_DELTA` (`BuildStatusLineData` 尾 `48 89 c8 c9 c3` 的桩偏移) | `0xFDF` | `0xFE6` | `0xF36` |
| `_BSL_FIELD_READ_DELTA` (字段读取 `mov r??,[..]`) | `0x8AA` (rdi 基址) | `0x8A7` (rsi 基址) | `0x8C7` (rdx 基址) |
| `keepalive_preserve` 锚 | — | `488b5020e802122cfc...` (delta `0x14`) | `488b5020e8223600fc4989334989530848897020` |
| `#2` K2 路由桩落点 | `.text` 尾洞 | `.text` 尾洞 | `.agi49h +0x600` |

v1.5.30 的 `trimLastBlock` 仍在 pclntab 里(唯一 caller 被 NOP 后才"死"), 所以 864B
code cave 依旧可以直接 `call` Go 运行时函数, 不需要额外栈映射。

v1.5.31: `.data` 起点后移使旧硬编码写槽 `0xF6D3680/0xF6D3688` 落进只读 `.rdata`
(首条消息触发保活写入即访问违例崩溃)。现已改为 `find_keepalive_data_slots(data)` 按当前
`.data` VirtualSize 页尾死区动态计算; `.agi49h` 的 `KGM1/KSX1` magic 只在追加段内查找
(stock 数据里恰有 `KSX1` 字面量, 全局找不到会误判为已补丁)。`_HOOKS` 四个 ping 偏移各
+1, `keepalive_preserve_full_prompt_prefix` 锚点换新(delta `0x10`), 其余站点形状按新版登记。

幂等坑: K2 桩搬到 `.agi49h` 后, 3 字节 magic(`K2\x01`)全文件搜索会出现大量假阳性,
`keepalive_routing` 的 resolver 改为「读现存 `jmp` 的目标地址 -> 在该地址反查 magic」。
