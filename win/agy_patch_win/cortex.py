from __future__ import annotations
import hashlib
import json
import pathlib
import struct
import sys
import patch_agy
import pe_backend
import x64codec

_PKG = pathlib.Path(__file__).resolve().parent
_WIN = _PKG.parent
_REPO = _WIN.parent
for _p in (str(_WIN), str(_REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from .base import (
    PatchError,
    _X64Block,
    _ensure_leaf_section,
    _find_exec_cave,
)
def _resolve_site7b(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#7b: config.applyFeatureProviderCheckpointOverrideConfig 里把 expCp.MaxTokenLimit 清零。

    input=PE 字节 + 符号表; output=[(cave 站点, fo, 字节), (重定向站点, fo, 字节)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游 24B: cbz x0,+0x18; str wzr,[x0,#0xc]; 4xNOP):
      x64 里 expCp 在 MergeConfigsDedup 调用点由 rcx 持有 —— 调用点前两条指令是
      `mov rcx,rax; lea rax,[rip+字典]`。把这两条(10B)换成 jmp 到 cave, cave 内
      复现 `mov rcx,rax`, 对 rcx 做 nil 判断后写 dword [rcx+0xc]=0, 再复现
      `lea rax,[rip+字典]` 并跳回 call 处(0x10F)。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    # v1.5.30: MergeConfigsDedup 调用被搬进共享 helper applyCheckpointExperimentOverride;
    # 老版本仍在 applyFeatureProviderCheckpointOverrideConfig 里。两个都搜, 取实际命中的那个。
    syms = [s for s in ("applyCheckpointExperimentOverride", "applyFeatureProviderCheckpointOverrideConfig") if s in funcs]
    if not syms:
        raise PatchError("#7b 缺少符号 applyCheckpointExperimentOverride / applyFeatureProviderCheckpointOverrideConfig")
    ranges = [funcs[s] for s in syms]

    anchor = b"\x48\x89\xc1\x48\x8d\x05"          # mov rcx,rax; lea rax,[rip+disp32]
    magic = b"S7B\x01"
    stub_len_code = 31
    hits = []
    for f0, f1 in ranges:
        pos = f0
        while True:
            k = data.find(anchor, pos, f1)
            if k < 0:
                break
            hits.append(k)
            pos = k + 1
    if len(hits) > 1:
        raise PatchError(f"#7b 锚点命中 {len(hits)} 处(期望1): {[hex(h) for h in hits]}")

    cave_fo = None
    if len(hits) == 1:
        anchor_fo = hits[0]
        lea_fo = anchor_fo + 3
        disp = struct.unpack_from("<i", data, lea_fo + 3)[0]
        dict_va = IB + pe_backend.file_off_to_rva(secs, lea_fo) + 7 + disp
        stock = bytes(data[anchor_fo : anchor_fo + 10])
        if len(stock) != 10 or stock[:6] != anchor:   # mov rcx,rax(3B)+lea 前缀(3B), 后 4B 是 disp32
            raise PatchError("#7b 锚点字节异常")
        resume_fo = anchor_fo + 10                    # call MergeConfigsDedup 处
        at = data.find(magic)
        if at >= 0:
            cave_fo = at - stub_len_code
    else:
        # 已补丁: 锚点被 jmp 覆盖, 从 cave 尾部反推重定向点、字典地址与续跑点(幂等)。
        at = data.find(magic)
        if at < 0:
            raise PatchError("#7b 锚点与 cave 标记都缺失, 无法定位")
        cave_fo = at - stub_len_code
        cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
        jmp_rel = struct.unpack_from("<i", data, cave_fo + 27)[0]
        resume_fo = pe_backend.rva_to_file_off(secs, cave_rva + 31 + jmp_rel)
        if resume_fo is None:
            raise PatchError("#7b cave 回跳目标不可解析")
        anchor_fo = resume_fo - 10
        lea_rel = struct.unpack_from("<i", data, cave_fo + 22)[0]
        dict_va = IB + cave_rva + 26 + lea_rel
        stock = b"\x00" * 10                          # 已打过补丁, 原始字节不再存在
    if cave_fo is None:
        # 先给 #34 预留它要用的 64B(同一个助手的首次分配), 避免两处 cave 重叠到同一段 CC 洞。
        avoid: list[tuple[int, int]] = []
        try:
            avoid_fo = _find_exec_cave(data, 64)
            avoid.append((avoid_fo, avoid_fo + 64))
        except PatchError:
            pass
        cave_fo = _find_exec_cave(data, stub_len_code + len(magic), avoid=avoid)
        if bytes(data[cave_fo : cave_fo + stub_len_code + len(magic)]) != b"\xcc" * (stub_len_code + len(magic)):
            raise PatchError(f"#7b cave 预期待写入空洞@{hex(cave_fo)}")

    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    blk = _X64Block(cave_rva)
    blk.raw(b"\x48\x89\xc1")                        # mov rcx,rax
    blk.raw(b"\x48\x85\xc9")                        # test rcx,rcx
    blk.jcc("e", "s7b_skip")
    blk.raw(b"\xc7\x41\x0c\x00\x00\x00\x00")        # mov dword [rcx+0xc],0
    blk.label("s7b_skip")
    blk.lea(0, dict_va - IB)                        # lea rax,[rip+字典](原样复现; 目标按 RVA 编码)
    blk.jmp(pe_backend.file_off_to_rva(secs, resume_fo))
    cave = blk.build() + magic
    if len(cave) != stub_len_code + len(magic):
        raise PatchError(f"#7b cave 长度 {len(cave)} != {stub_len_code + len(magic)}")

    redirect = x64codec.jmp_rel32(
        IB + pe_backend.file_off_to_rva(secs, anchor_fo), IB + cave_rva
    ) + b"\x90" * (len(stock) - 5)

    return [
        ({"id": "site7b_zero_max_tokens_cave", "domain": "context-window",
          "note": "#7b cave: expCp.MaxTokenLimit([rcx+0xc])=0 后复现 lea 字典并跳回 MergeConfigsDedup 调用点"},
         cave_fo, cave),
        ({"id": "site7b_zero_max_tokens", "domain": "context-window",
          "note": "#7b config.applyFeatureProviderCheckpointOverrideConfig -> 合并前清零 CheckpointConfig.MaxTokenLimit, 实验默认值不能把 512K/900K 改回 256K"},
         anchor_fo, redirect),
    ]


# ───────────────────────── 上游 999468f 新增两个语义域 ─────────────────────────

_DEFAULT_COMPACT_SPEC = b"512K"
_KA512_LEAF_LEN = 17          # 叶子总长(填满 trim 调用后的 INT3 填充区, 末尾留 1B)
_KA512_LEAF_EXIT = b"\xc9\xc3"      # 叶子自己收尾: leave; ret(不能跳回被改掉的 leave;ret, 会自环)
_KA512_LEAF_RET_JMP = b"\xeb\x07"   # 站点: 原 leave;ret(c9 c3) -> jmp short 到 ret_fo+9(叶子)


def _calls_to_fo(data: bytes, lo: int, hi: int, target_fo: int) -> list[int]:
    """在一段文件偏移区间里找 `call rel32` 且目标文件偏移 == target_fo。

    input=字节 + 区间 + 目标; output=[call 指令的 fo]; 预期=只认 E8 rel32。
    说明: .text 内 fo 与 rva 差一个常量, 所以 rel32 在 fo 空间可直接相加。
    """
    out: list[int] = []
    for k in range(lo, max(lo, hi - 5)):
        if data[k] != 0xE8:
            continue
        rel = struct.unpack_from("<i", data, k + 1)[0]
        if k + 5 + rel == target_fo:
            out.append(k)
    return out


def _lea_target_va(data: bytes, secs, insn_fo: int) -> int:
    """解 `lea reg,[rip+disp32]`(7 字节) 的目标 VA。input=指令 fo; output=绝对 VA。"""
    IB = 0x140000000
    disp = struct.unpack_from("<i", data, insn_fo + 3)[0]
    return IB + pe_backend.file_off_to_rva(secs, insn_fo) + 7 + disp


def _lea_to_string(data: bytes, secs, lo: int, hi: int, needle: bytes) -> int:
    """在 [lo,hi) 里找 `lea reg,[rip+disp32]` 且目标字符串以 needle 开头。

    input=字节+段表+区间+前缀; output=唯一命中的 lea 指令 fo; 预期=0 或 1 处(由调用方判定)。
    """
    IB = 0x140000000
    out: list[int] = []
    for k in range(lo, max(lo, hi - 7)):
        if bytes(data[k : k + 3]) != b"\x48\x8d\x05":
            continue
        fo = pe_backend.rva_to_file_off(secs, _lea_target_va(data, secs, k) - IB)
        if fo is not None and bytes(data[fo : fo + len(needle)]) == needle:
            out.append(k)
    return out


def _default_compact_spec_va(data: bytes, secs, funcs: dict[str, tuple[int, int]]) -> int:
    """从 store.(*Store).AutoCompactWindow 的 `lea rax,[rip+s]; mov ebx,4` 反推 "512K" 的 VA。

    input=字节+段表+符号; output="512K" 的绝对 VA; 预期=恰好 1 个候选(不写死 .rdata 偏移)。
    """
    IB = 0x140000000
    extra = pe_backend.locate_symbols_pe(data, {"store.(*Store).AutoCompactWindow"})
    if "store.(*Store).AutoCompactWindow" not in extra:
        raise PatchError("[#7e] 缺少符号 store.(*Store).AutoCompactWindow, 无法反推 \"512K\" 地址")
    lo, hi = extra["store.(*Store).AutoCompactWindow"]
    found: set[int] = set()
    for k in range(lo, hi - 12):
        if bytes(data[k : k + 3]) != b"\x48\x8d\x05":
            continue
        if bytes(data[k + 7 : k + 12]) != b"\xbb\x04\x00\x00\x00":   # mov ebx,4
            continue
        va = _lea_target_va(data, secs, k)
        fo = pe_backend.rva_to_file_off(secs, va - IB)
        if fo is not None and bytes(data[fo : fo + 4]) == _DEFAULT_COMPACT_SPEC:
            found.add(va)
    if len(found) != 1:
        raise PatchError(f"[#7e] AutoCompactWindow 里 \"512K\" 候选 {len(found)} 个(期望1)")
    return found.pop()


def _resolve_auto_compact_default(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#7e(上游 999468f): store.AutoCompactOverrideSpec 在 AGY_CLI_AUTO_COMPACT_OVERRIDE 未设时默认 "512K"。

    input=PE 字节 + 符号表; output=[(叶子站点, fo, 字节), (跳转站点, fo, 字节)]; 预期=幂等, 结构不符报错。

    上游 macOS 做法: 把函数尾部 `ret` 改成跳到 __TEXT 里的叶子, 叶子 cbnz 判长度, 长度为 0 则
    返回 "512K"。x64 侧对应实现:
      stock:  call os.Getenv ; call strings.TrimSpace ; leave ; ret ; (INT3 填充 18B)
      patched: call os.Getenv ; call strings.TrimSpace ; jmp short +7 -> 叶子 ; leave ; ret
      叶子(17B, 落在本函数自己的 INT3 填充里): test rbx,rbx / jnz 跳过 / lea rax,"512K" / push 4;pop rbx / jmp 回
    为什么放函数自己的填充而不是 .agi49h: 叶子不调用任何 Go 函数(纯叶子), 且 rsp 仍在原帧内,
    即便被 GC 抢占, PC 归属仍是 AutoCompactOverrideSpec -> 栈图一致, 不会触发 "unknown pc"。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    sym = next((k for k in ("autoCompactOverrideSpec", "store.AutoCompactOverrideSpec") if k in funcs), None)
    if sym is None:
        raise PatchError("[#7e] 缺少符号 autoCompactOverrideSpec(TARGET_SYMBOLS)")
    extra = pe_backend.locate_symbols_pe(data, {"os.Getenv", "strings.TrimSpace"})
    for need in ("os.Getenv", "strings.TrimSpace"):
        if need not in extra:
            raise PatchError(f"[#7e] 缺少符号 {need}")
    k512_va = _default_compact_spec_va(data, secs, funcs)

    f0, f1 = funcs[sym]
    ge = _calls_to_fo(data, f0, f1, extra["os.Getenv"][0])
    if len(ge) != 1:
        raise PatchError(f"[#7e] AutoCompactOverrideSpec 里 os.Getenv 调用 {len(ge)} 处(期望1)")
    ge = ge[0]
    if _lea_to_string(data, secs, ge - 32, ge, b"AGY_CLI_AUTO_COMPACT_OVERRIDE") == []:
        raise PatchError("[#7e] os.Getenv 前找不到 AGY_CLI_AUTO_COMPACT_OVERRIDE 的 lea")

    tc = _calls_to_fo(data, ge + 5, min(f1, ge + 0x20), extra["strings.TrimSpace"][0])
    if len(tc) != 1:
        raise PatchError(f"[#7e] Getenv 后 strings.TrimSpace 调用 {len(tc)} 处(期望1)")
    ret_fo = tc[0] + 5
    cur = bytes(data[ret_fo : ret_fo + 2])
    if cur not in (b"\xc9\xc3", _KA512_LEAF_RET_JMP):
        raise PatchError(f"[#7e] TrimSpace 后不是 leave;ret: {cur.hex()}")

    leaf_fo = ret_fo + 9                      # 跳过 morestack 桩(call 5B + jmp 2B)
    if leaf_fo + _KA512_LEAF_LEN > f1:
        raise PatchError(f"[#7e] 函数尾填充不足: 需要 {_KA512_LEAF_LEN}B, 到函数尾只剩 {f1-leaf_fo}B")
    leaf_rva = pe_backend.file_off_to_rva(secs, leaf_fo)
    disp = k512_va - (IB + leaf_rva + 0x0C)   # lea 结束于叶子 +0x0C
    leaf = (
        b"\x48\x85\xdb"                       # test rbx,rbx   (len == 0 ?)
        + b"\x75\x0a"                          # jnz +0x0a -> 叶子 +0x0F(jmp 回)
        + b"\x48\x8d\x05" + struct.pack("<i", disp)   # lea rax,["512K"]
        + b"\x6a\x04"                          # push 4
        + b"\x5b"                               # pop rbx
        + _KA512_LEAF_EXIT                       # leave; ret(叶子自收尾, 原 leave;ret 已被本跳转占用)
    )
    if len(leaf) != _KA512_LEAF_LEN:
        raise PatchError(f"[#7e] 叶子长度 {len(leaf)} != {_KA512_LEAF_LEN}")
    cur_leaf = bytes(data[leaf_fo : leaf_fo + _KA512_LEAF_LEN])
    if cur_leaf != b"\xcc" * _KA512_LEAF_LEN and cur_leaf != leaf:
        raise PatchError(f"[#7e] 函数尾填充已被占用@{hex(leaf_fo)}: {cur_leaf[:8].hex()}")

    return [
        ({"id": "auto_compact_default_512k_leaf", "domain": "context-window",
          "note": "#7e leaf: TrimSpace 后长度 0 -> 返回 \"512K\"(不调用任何 Go 函数, PC 归属仍在 AutoCompactOverrideSpec)"},
         leaf_fo, leaf),
        ({"id": "auto_compact_default_512k", "domain": "context-window",
          "note": "#7e store.AutoCompactOverrideSpec -> AGY_CLI_AUTO_COMPACT_OVERRIDE 未设时默认 512K(上游 999468f)"},
         ret_fo, _KA512_LEAF_RET_JMP),
    ]


def _resolve_auto_update_disable(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """auto-update(上游 999468f): updater.triggerUpdateShared 一律走 disabled 出口, 后台静默更新永久关闭。

    input=PE 字节 + 符号表; output=[(站点, fo, 跳转字节)]; 预期=幂等, 结构不符报错。

    stock:  test al,al ; je <env_check> ; xor edx,edx ; jmp <update> ; <env_check>: lea rax,"AGY_CLI_DISABLE_AUTO_UPDATE"
    patched: jmp <disabled_exit> ; nop*3
    语义与上游一致: 上游把 ARM64 的 `tbz w0,#0,env_check`(=force 判断) 直接换成 `b disabled_exit`,
    即 force 与 !force 两条路都进 disabled 出口; 手动 `agy update` 走 runUpdateShared 不受影响。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    sym = next((k for k in ("triggerUpdateShared", "updater.triggerUpdateShared") if k in funcs), None)
    if sym is None:
        raise PatchError("[#upd] 缺少符号 triggerUpdateShared(TARGET_SYMBOLS)")
    extra = pe_backend.locate_symbols_pe(data, {"os.Getenv"})
    if "os.Getenv" not in extra:
        raise PatchError("[#upd] 缺少符号 os.Getenv")
    env_name = b"AGY_CLI_DISABLE_AUTO_UPDATE"

    f0, f1 = funcs[sym]
    ge = _calls_to_fo(data, f0, f1, extra["os.Getenv"][0])
    if len(ge) != 1:
        raise PatchError(f"[#upd] triggerUpdateShared 里 os.Getenv 调用 {len(ge)} 处(期望1)")
    ge = ge[0]
    leas = _lea_to_string(data, secs, ge - 32, ge, env_name)
    if len(leas) != 1:
        raise PatchError(f"[#upd] os.Getenv 前 AGY_CLI_DISABLE_AUTO_UPDATE 的 lea {len(leas)} 处(期望1)")
    lea_fo = leas[0]

    # env=="true" 时跳去的 disabled 出口: Getenv 之后窗口内的 jne rel32
    exits = []
    for k in range(ge + 4, min(f1, ge + 0x40) - 6):
        if bytes(data[k : k + 2]) != b"\x0f\x85":
            continue
        tgt = k + 6 + struct.unpack_from("<i", data, k + 2)[0]
        if ge + 0x40 < tgt < f1:
            exits.append(tgt)
    if len(exits) != 1:
        raise PatchError(f"[#upd] disabled 出口 {len(exits)} 处(期望1)")
    disabled_fo = exits[0]

    # force 判断紧贴在 env_check 的 lea 之前 8 字节: `test al,al ; je lea ; xor edx,edx ; jmp` -> jmp rel32 + 3 nop
    patch_off = lea_fo - 8
    cur = bytes(data[patch_off : patch_off + 8])
    patched = x64codec.jmp_rel32(IB + pe_backend.file_off_to_rva(secs, patch_off), IB + pe_backend.file_off_to_rva(secs, disabled_fo))
    if bytes(cur[:5]) == patched:
        return [
            ({"id": "auto_update_disable", "domain": "auto-update",
              "note": "auto-update: triggerUpdateShared -> 一律走 disabled 出口(上游 999468f)"},
             patch_off, cur),
        ]
    if cur[:2] != b"\x84\xc0" or cur[2] != 0x74 or patch_off + 4 + struct.unpack_from("<b", data, patch_off + 3)[0] != lea_fo:
        raise PatchError(f"[#upd] force 判断形态不符@{hex(patch_off)}: {cur.hex()}")
    return [
        ({"id": "auto_update_disable", "domain": "auto-update",
          "note": "auto-update: triggerUpdateShared -> 一律走 disabled 出口(后台静默更新关闭, 手动 agy update 不受影响; 上游 999468f)"},
         patch_off, patched + b"\x90\x90\x90"),
    ]


def _resolve_auto_resume(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """auto-resume(上游 54aa7c9): InterruptedConversationIDs 直接返回 nil slice。

    input=PE 字节 + 符号表; output=[(站点, 函数入口 fo, 字节)]; 预期=幂等, 结构不符报错。

    stock:   lea r12,[rsp-x] ; cmp r12,[r14+0x10] ; jbe morestack ; push rbp ; ...
    patched: xor eax,eax ; xor ebx,ebx ; xor ecx,ecx ; ret ; nop*
    语义与上游一致(nil slice = ptr/len/cap 全 0)。只返回常量、不碰栈,
    跳过 morestack 检查也安全; PC 仍落在本函数内, GC 栈扫描不会遇到未知 PC。
    """
    sym = "interruptedConversationIDs"
    if sym not in funcs:
        raise PatchError(f"[#auto-resume] 缺少符号 {sym}")
    f0, f1 = funcs[sym]
    head = bytes(data[f0 : f0 + 24])
    patched_head = b"\x31\xc0\x31\xdb\x31\xc9\xc3"      # xor eax,eax; xor ebx,ebx; xor ecx,ecx; ret
    if head.startswith(patched_head):
        # 已补丁形态: 长度 = 7B 代码 + 尾部 nop 填充
        n = len(patched_head)
        while data[f0 + n] == 0x90:
            n += 1
        return [({"id": "auto_resume_disable", "domain": "auto-resume",
                  "note": "auto-resume: InterruptedConversationIDs 返回 nil slice(已补丁形态)"},
                 f0, bytes(data[f0 : f0 + n]))]
    j = head.find(b"\x0f\x86")                          # jbe rel32 = morestack 检查
    if not (0 <= j <= 16):
        raise PatchError(f"[#auto-resume] 函数头找不到 morestack 检查: {head[:16].hex()}")
    hdr = j + 6
    if hdr < len(patched_head) or hdr > f1 - f0:
        raise PatchError(f"[#auto-resume] 函数头长度异常: hdr={hdr}")
    patched = patched_head + b"\x90" * (hdr - len(patched_head))
    return [({"id": "auto_resume_disable", "domain": "auto-resume",
              "note": "auto-resume(上游 54aa7c9) InterruptedConversationIDs -> 返回 nil slice, 禁用跨进程重启自动恢复"},
             f0, patched)]


# ───────────── 上游 6ecc8f3 新增语义域: task-log-io ─────────────
#
# 语义: 后台 shell 任务的进度日志原本每 1s 把累计输出整份重写成
# `steps/<n>/...` (长时间跑 => 二次方写放量), 改成 4s 一次并只保留 256KiB 尾巴。
# macOS 做法: ticker 立即数 1s->4s; waitInBackground.func1 里对
# ToValidUTF8StringWithReplacement 的 call 改成跳 8B 蹦床(or cbnz 到 256KiB + b
# truncateTaskLogOutput), 蹦床落在 [moduledata.maxpc, etext) 的非 pclntab 可执行填充。
# x64 等价: 同样的两处语义, 蹦床放 .agi49h 追加段(同样不在 pclntab 内, 异步抢占会跳过;
# 本项目 15+ 个桩已验证该模式), 内容 `mov ecx,0x40000` + `jmp truncateTaskLogOutput`。

_TL_POLL_STOCK_NS = 0x3B9ACA00      # 1s (stock ticker 立即数)
_TL_POLL_PATCHED_NS = 0xEE6B2800    # 4s (上游 patched 立即数, 32 位内)
_TL_MAX_BYTES = 0x40000             # 256 KiB, 与 handlers.runTaskListeners.func7 同值
_TL_STUB_DELTA = 0x700              # .agi49h 段内偏移(#15 桩止于 ~0x6BE, 0x700 起空闲)
_TL_MAGIC = b"TLI\x01"


def _resolve_task_log_io(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """task-log-io(上游 6ecc8f3): 后台任务进度日志 4s 轮询 + 256KiB 尾巴。

    input=PE 字节 + 符号表;
    output=[(ticker 站点, fo, 5B), (调用点站点, fo, 5B), (蹦床站点, fo, 14B)];
    预期=stock/已补丁两种形态都定位且幂等, 结构不符(符号/立即数/ABI/填充)直接报错。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    for sym in ("waitInBackground", "waitInBackgroundFlush", "timeNewTicker",
                "toValidUTF8", "truncateTaskLogOutput"):
        if sym not in funcs:
            raise PatchError(f"[#task-log-io] 缺少符号 {sym}")

    w0, w1 = funcs["waitInBackground"]
    c0, c1 = funcs["waitInBackgroundFlush"]
    tick_fo = funcs["timeNewTicker"][0]
    utf8_fo = funcs["toValidUTF8"][0]
    t0, t1 = funcs["truncateTaskLogOutput"]

    # 1) ticker: waitInBackground 里唯一 `call time.NewTicker`, 前一条 5B 是 `mov eax,imm32`。
    calls = _calls_to_fo(data, w0, w1, tick_fo)
    if len(calls) != 1:
        raise PatchError(f"[#task-log-io] waitInBackground 里 time.NewTicker 调用 {len(calls)} 处(期望1)")
    tick_call = calls[0]
    imm_fo = tick_call - 5
    stock_imm = b"\xb8" + struct.pack("<I", _TL_POLL_STOCK_NS)
    patch_imm = b"\xb8" + struct.pack("<I", _TL_POLL_PATCHED_NS)
    cur_imm = bytes(data[imm_fo : imm_fo + 5])
    if cur_imm not in (stock_imm, patch_imm):
        raise PatchError(f"[#task-log-io] NewTicker 前立即数形态不符@{hex(imm_fo)}: {cur_imm.hex()}")
    # 通知超时是另一条 `imul rdx,rdx,0x3b9aca00`(不受影响), 两者必须同时存在才算语义没挪家。
    notify_imul = b"\x48\x69\xd2" + struct.pack("<I", _TL_POLL_STOCK_NS)
    if bytes(data).find(notify_imul, w0, w1) < 0:
        raise PatchError("[#task-log-io] waitInBackground 里找不到独立的通知超时 1e9 乘法")

    # 2) truncateTaskLogOutput ABI: rax/rbx=string, rcx=maxBytes; 返回 rax/rbx=string。
    head = bytes(data[t0 : t0 + 0x40])
    if b"\x48\x85\xc9" not in head or b"\x0f\x8e" not in head:
        raise PatchError("[#task-log-io] truncateTaskLogOutput 头部找不到 `test rcx,rcx; jle` 签名")
    if b"\x48\x39\xcb" not in head or b"\x7f" not in head:
        raise PatchError("[#task-log-io] truncateTaskLogOutput 头部找不到 `cmp rbx,rcx; jg` 长度比较")
    if not _calls_to_fo(data, t0, t1, utf8_fo):
        raise PatchError("[#task-log-io] truncateTaskLogOutput 不再调用 ToValidUTF8StringWithReplacement")
    marker = b"<truncated %d bytes>\n"
    mfo = data.find(marker)
    if mfo < 0:
        raise PatchError("[#task-log-io] 找不到截断标记字符串")
    marker_va = IB + pe_backend.file_off_to_rva(secs, mfo)
    if not any(
        data[k] in (0x48, 0x4C) and bytes(data[k + 1 : k + 3]) == b"\x8d\x05"
        and IB + pe_backend.file_off_to_rva(secs, k) + 7 + struct.unpack_from("<i", data, k + 3)[0] == marker_va
        for k in range(t0, t1 - 7)
    ):
        raise PatchError("[#task-log-io] truncateTaskLogOutput 里没有指向截断标记的 lea")

    # 3) 蹦床(.agi49h +0x700): mov ecx,256KiB; jmp truncateTaskLogOutput。
    leaf_raw, leaf_rva, _leaf_hdr = _ensure_leaf_section(data)   # 段头站点归 #49h
    stub_fo = leaf_raw + _TL_STUB_DELTA
    tramp_rva = leaf_rva + _TL_STUB_DELTA
    trunc_rva = pe_backend.file_off_to_rva(secs, t0)
    blk = _X64Block(tramp_rva)
    blk.raw(b"\xb9" + struct.pack("<I", _TL_MAX_BYTES))   # mov ecx, 256 KiB
    blk.jmp(trunc_rva)                                     # jmp truncateTaskLogOutput
    stub = blk.build() + _TL_MAGIC
    if len(stub) != 14:
        raise PatchError(f"[#task-log-io] 蹦床长度 {len(stub)} != 14")

    # 4) 调用点: waitInBackground.func1 里唯一的 UTF-8 调用(目标 = stock 或本蹦床)。
    flush_calls = []
    for k in range(c0, c1 - 5):
        if data[k] != 0xE8:
            continue
        rel = struct.unpack_from("<i", data, k + 1)[0]
        # stock 用 fo 空间比(.text 内 fo/rva 差常量); 蹦床在 .agi49h, fo/rva 差值不同 => 用 VA 比。
        if k + 5 + rel == utf8_fo or IB + pe_backend.file_off_to_rva(secs, k) + 5 + rel == IB + tramp_rva:
            flush_calls.append(k)
    if len(flush_calls) != 1:
        raise PatchError(f"[#task-log-io] func1 里 ToValidUTF8/蹦床 调用 {len(flush_calls)} 处(期望1)")
    call_fo = flush_calls[0]
    if call_fo < c0 + 8 or call_fo + 0x40 > c1:
        raise PatchError("[#task-log-io] func1 调用点超出预期函数体范围")
    # 调用前两条: `mov rax,[rsp+..]` `mov rbx,[rsp+..]` (= 要净化的 string)
    if not (bytes(data[call_fo - 10 : call_fo - 5])[:4] == b"\x48\x8b\x44\x24"
            and bytes(data[call_fo - 5 : call_fo])[:4] == b"\x48\x8b\x5c\x24"):
        raise PatchError(f"[#task-log-io] func1 调用前 string 装载形态变了: {bytes(data[call_fo - 10 : call_fo]).hex()}")
    # 调用后 LogProgress 参数装配: mov rdi,rax; mov rsi,rbx; mov r8d,1 (overwrite=true)
    marshal = b"\x48\x89\xc7\x48\x89\xde\x41\xb8\x01\x00\x00\x00"
    if marshal not in bytes(data[call_fo + 4 : call_fo + 0x20]):
        raise PatchError("[#task-log-io] func1 调用后 LogProgress 参数装配变了")
    # 再往后应有接口方法调用 (`call rXX`, FF /2), 即 LogProgress 的 blr 等价物
    tail = bytes(data[call_fo + 0x20 : call_fo + 0x40])
    if not any(tail[k] == 0xFF and 0xD0 <= tail[k + 1] <= 0xD7 for k in range(len(tail) - 1)):
        raise PatchError("[#task-log-io] func1 里找不到 LogProgress 接口调用")

    call_orig = x64codec.call_rel32(IB + pe_backend.file_off_to_rva(secs, call_fo),
                                    IB + pe_backend.file_off_to_rva(secs, utf8_fo))
    call_patched = x64codec.call_rel32(IB + pe_backend.file_off_to_rva(secs, call_fo), IB + tramp_rva)
    cur_call = bytes(data[call_fo : call_fo + 5])
    if cur_call not in (call_orig, call_patched):
        raise PatchError(f"[#task-log-io] func1 调用点字节漂移@{hex(call_fo)}: {cur_call.hex()}")

    # 5) 幂等: 蹦床槽只接受空(0/CC)或同一份蹦床。
    cur_stub = bytes(data[stub_fo : stub_fo + len(stub)])
    if cur_stub and cur_stub != stub and any(b not in (0x00, 0xCC) for b in cur_stub):
        raise PatchError(f"[#task-log-io] .agi49h +0x{_TL_STUB_DELTA:x} 被占用: {cur_stub[:8].hex()}")
    if cur_call == call_patched and cur_stub != stub:
        raise PatchError("[#task-log-io] 已补丁形态下蹦床字节与重建结果不一致")

    return [
        ({"id": "task_log_ticker_4s", "domain": "task-log-io",
          "note": "task-log-io(上游 6ecc8f3) tools.(*runningCommand).waitInBackground: 日志刷新 ticker 1s -> 4s; "
                  "通知超时 1e9 乘法与首刷/完成/取消刷不动"},
         imm_fo, patch_imm),
        ({"id": "task_log_cap_256k", "domain": "task-log-io",
          "note": f"task-log-io(上游 6ecc8f3) waitInBackground.func1: UTF-8 净化调用改跳 .agi49h +0x{_TL_STUB_DELTA:x} 蹦床, "
                  "蹦床置 ecx=256KiB 后尾跳 handlers.truncateTaskLogOutput(保留 stock 调用点 PC/栈图)"},
         call_fo, call_patched),
        ({"id": "task_log_cap_256k_stub", "domain": "task-log-io",
          "note": f"task-log-io 蹦床(.agi49h +0x{_TL_STUB_DELTA:x}): mov ecx,0x40000; jmp truncateTaskLogOutput"},
         stub_fo, stub),
    ]
