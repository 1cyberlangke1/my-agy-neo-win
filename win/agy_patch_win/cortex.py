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


# task-log-io 已于 v1.5.31 随上游 (*taskLogWriter).flush 增量写入修复而退役。
