#!/usr/bin/env python3
"""Windows(x86-64) 版 agy 二进制补丁器 —— 数据驱动 + 低跟随成本架构。

输入: Windows 版 agy.exe + sites_win.json(站点数据描述)
输出: --status 显示补丁状态; --apply 写入补丁; --revert 还原; --probe 只验证站点可定位
预期: 上游 agy/agy-neo 升级时, 主要更新 sites_win.json 数据, 不改本文件代码。

架构(跟随上游零/低大改):
  1. 符号表: 直接复用 patch_agy.TARGET_SYMBOLS / OPTIONAL_SYMBOLS -> 上游新增符号自动生效。
  2. 符号定位: pe_backend 自动扫描 Go pclntab -> agy 换版本零改动。
  3. 站点数据: sites_win.json 描述每个补丁点 -> 升级主要改数据。
  4. 平台无关工具: PatchSite/_recoverable/site_state 复用上游 patch_agy。
  5. 本文件 + pe_backend.py + sites_win.json 均为新增文件 -> 上游 git merge 零冲突。

注意(不做的事):
  - 不修改上游 patch_agy.py / probe_agy.py / .sh 脚本。
  - codesign/adhoc 签名是 macOS 专属, Windows 不需要。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys

import patch_agy
import pe_backend

REPO = pathlib.Path(__file__).resolve().parent
SITES_PATH = REPO / "sites_win.json"
DEFAULT_BINARY = pathlib.Path(r"C:\Users\35317\AppData\Local\agy\bin\agy.exe")
BACKUP_SUFFIX = ".win.orig"
# PE 首选 ImageBase; ASLR 会改变运行时基址, 但镜像内 RIP 相对偏移不变, 故编码时用首选基址即可。
_IMAGE_BASE = 0x140000000


class PatchError(RuntimeError):
    """补丁过程中的可预期错误(人话报错, 不崩)。"""


def load_sites() -> list[dict]:
    """读站点数据。input=sites_win.json; output=站点列表; 预期=JSON 损坏时给出人话错误。"""
    try:
        cfg = json.loads(SITES_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        raise PatchError(f"读取站点数据失败 {SITES_PATH}: {exc}") from exc
    sites = cfg.get("sites")
    if not isinstance(sites, list):
        raise PatchError(f"站点数据缺少 'sites' 数组: {SITES_PATH}")
    return sites


def encode_return_const(value: int) -> bytes:
    """生成 x86-64 'return 常量' 指令序列。input=整数返回值; output=机器码; 预期=不触碰栈, ret 安全。
    0 -> xor eax,eax; nop; ret  (31 c0 90 c3) —— 4 字节, 覆盖一条 4 字节入口指令, 边界对齐
    1 -> mov eax,1; ret         (b8 01 00 00 00 c3)
    """
    if value == 0:
        return bytes.fromhex("31c090c3")
    if 0 < value <= 0xFFFFFFFF:
        return b"\xb8" + struct.pack("<I", value) + b"\xc3"
    raise PatchError(f"不支持的返回值: {value}")


def verify_anchor(data: bytes, func_start: int, verify_head: str, site_id: str, skip: int = 0) -> None:
    """验证补丁区域之后的不变字节形状。input=数据/起点/期望字节/跳过长度; output=无;
    预期=校验补丁未触及的区域(apply 前后都稳定), 漂移时报错而非盲打。
    skip=补丁字节数: return_const 覆盖函数开头, 故从 skip 之后取锚点。
    """
    expected = bytes.fromhex(verify_head) if verify_head else b""
    if not expected:
        return
    pos = func_start + skip
    actual = bytes(data[pos : pos + len(expected)])
    if actual != expected:
        raise PatchError(
            f"[{site_id}] 锚点字节漂移(@+{skip}): 期望 {expected.hex()}, 实际 {actual.hex()}; "
            f"请重新审 sites_win.json 的 verify_head"
        )


# marker 函数 key(与上游 _resolve_tool_mark_sites 的 TOOL_MARK_FUNCS + swarm 对齐)。
# 复用上游符号表, 上游新增/改名 marker 时只需在此加 key(低跟随成本)。
MARK_KEYS = (
    "markTool", "markStatus", "markRunningDot", "markTask", "markSubagent",
    "markBackground", "markMilestone", "markWorkflowAgent", "markWorkflowCall",
    "markWorkflow", "markStepRow", "markSwarmRow",
)
# 圆点字面量(circle) -> 目标字形(glyph), 均为 3B UTF-8 等长。
# ● -> ⋆ (star), ○ -> ⊹ (sparkle), swarm 行的 ● -> ✦ (fourstar)。
CIRCLE_HEX = {"●": "e2978f", "○": "e2978b"}
GLYPH_HEX = {"⋆": "e28b86", "⊹": "e28ba9", "✦": "e272a6"}
_REX_W = tuple(range(0x48, 0x50))  # REX.W=1 前缀(lea r64,[rip+disp32])


def _scan_rip_leas(data: bytes, lo: int, hi: int, target_rvas: set[int]) -> list[tuple[int, int, int, int]]:
    """扫描 [lo,hi) 内 lea reg,[rip+disp32] 且目标 RVA 落在 target_rvas 的指令。
    input=数据/函数边界/目标RVA集合; output=[(lea文件偏移, leaRVA, disp32文件偏移, 目标RVA)];
    预期=纯字节识别(不依赖 capstone): REX.W(48..4F) + 8D + modrm(mod=00,rm=101) + disp32。
    """
    secs = pe_backend.parse_pe_sections(data)
    out: list[tuple[int, int, int, int]] = []
    for i in range(lo, hi - 7):
        if data[i] not in _REX_W or data[i + 1] != 0x8D or (data[i + 2] & 0xC7) != 0x05:
            continue
        lea_rva = pe_backend.file_off_to_rva(secs, i)
        if lea_rva is None:
            continue
        disp = struct.unpack_from("<i", data, i + 3)[0]
        target = lea_rva + 7 + disp  # lea 长度 7B: REX+8D+modrm+disp32
        if target in target_rvas:
            out.append((i, lea_rva, i + 3, target))
    return out


def _find_text_tail_cave(data: bytes, min_size: int = 32) -> int:
    """找 .text 段尾部最长连续 0xCC 填充区作为 cave(只读数据/leaf 落点)。
    input=数据/最小字节数; output=cave 文件偏移; 预期=Go 链接器尾部常见 CC padding, 不足则报错。
    """
    secs = pe_backend.parse_pe_sections(data)
    ts = next((s for s in secs if s.name == ".text"), None)
    if ts is None:
        raise PatchError("未找到 .text 段")
    lo, hi = ts.raw_ptr, ts.raw_ptr + ts.raw_size
    best_off, best_len = None, 0
    i = hi - 1
    while i > lo:
        if data[i] == 0xCC:
            j = i
            while j > lo and data[j - 1] == 0xCC:
                j -= 1
            n = i - j + 1
            if n > best_len:
                best_len, best_off = n, j
            i = j - 1
        else:
            i -= 1
    if best_off is None or best_len < min_size:
        raise PatchError(f".text 尾部无足够 cave ({best_len}B < {min_size}B)")
    return best_off


_GLYPH_BLOB = bytes.fromhex("e28b86") + bytes.fromhex("e28ba9") + bytes.fromhex("e272a6")


def _find_or_create_cave(data: bytes) -> int:
    """幂等 cav: apply 后找已写入的字形 blob, 否则找 CC 填充区。
    input=数据; output=cave 文件偏移; 预期=apply 前后返回同一位置, 保证 status/revert 稳定。
    """
    secs = pe_backend.parse_pe_sections(data)
    ts = next((s for s in secs if s.name == ".text"), None)
    lo, hi = (ts.raw_ptr, ts.raw_ptr + ts.raw_size) if ts else (0, len(data))
    idx = data.find(_GLYPH_BLOB, lo, hi)  # apply 后: 字形已写入
    return idx if idx >= 0 else _find_text_tail_cave(data)  # apply 前: CC 空位


def _infer_circle_rvas(data: bytes) -> dict[str, int]:
    """从全 .text 的 lea->circle 内容推断 circle 字面量 RVA(apply 前后稳定)。
    input=数据; output={●:RVA,○:RVA}; 预期=非 marker 函数(如 flowchart/git)的 lea 不受补丁影响,
          故 apply 后仍能推断出原始字面量地址(而非已从 RunningDot 改掉的指针)。
    """
    secs = pe_backend.parse_pe_sections(data)
    ts = next((s for s in secs if s.name == ".text"), None)
    if ts is None:
        raise PatchError("未找到 .text 段")
    lo, hi = ts.raw_ptr, ts.raw_ptr + ts.raw_size
    circles = {bytes.fromhex(hx): ch for ch, hx in CIRCLE_HEX.items()}
    # 统计每个 circle RVA 被 lea 引用的次数: 真实字面量被 marker 函数大量引用(几十处),
    # 偶发的字节巧合窗口只有 1 处 -> 取频次最高者, 抗误匹配。
    votes: dict[str, dict[int, int]] = {ch: {} for ch in CIRCLE_HEX}
    for i in range(lo, hi - 7):
        if data[i] not in _REX_W or data[i + 1] != 0x8D or (data[i + 2] & 0xC7) != 0x05:
            continue
        lea_rva = pe_backend.file_off_to_rva(secs, i)
        if lea_rva is None:
            continue
        disp = struct.unpack_from("<i", data, i + 3)[0]
        tgt_rva = lea_rva + 7 + disp
        tgt_fo = pe_backend.rva_to_file_off(secs, tgt_rva)
        if tgt_fo is None or tgt_fo + 3 > len(data):
            continue
        ch = circles.get(bytes(data[tgt_fo:tgt_fo + 3]))
        if ch is not None:
            votes[ch][tgt_rva] = votes[ch].get(tgt_rva, 0) + 1
    found: dict[str, int] = {}
    for ch, counter in votes.items():
        if counter:
            found[ch] = max(counter, key=counter.get)  # 频次最高的 RVA = 真字面量
    if set(found) != set(CIRCLE_HEX):
        raise PatchError(f"全 .text 未推断出全部 circle 字面量: {found}")
    return found


def _resolve_mark_redirect(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """动态解析全部 marker 字形引用点: 写 cave 字形表 + 改每个 lea 的 disp32 指向新字形。
    input=PE 字节/符号边界; output=[(站点配置, 文件偏移, 补丁字节)];
    预期=完全幂等(apply 前后 produce 同一批站点)+全动态(circle 从内容推断/marker 从符号表/cave 自动找),
          agy 升级零改代码; 限定函数范围避免误伤 git 图等相同字符的其它语义。
    """
    secs = pe_backend.parse_pe_sections(data)
    allmap = {**patch_agy.TARGET_SYMBOLS, **patch_agy.OPTIONAL_SYMBOLS}

    # 1. circle 字面量 RVA: 全 .text 非 marker lea 内容推断(apply 前后稳定)。
    circle = _infer_circle_rvas(data)
    # 2. cave(幂等: apply 后找 blob, 前找 CC)+ 三个字形 RVA。
    cave_off = _find_or_create_cave(data)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_off)
    if cave_rva is None:
        raise PatchError("cave 文件偏移无法换算 RVA")
    glyph_rva = {"⋆": cave_rva, "⊹": cave_rva + 3, "✦": cave_rva + 6}
    sites: list[tuple[dict, int, bytes]] = [
        ({"id": "tool_marks_cave", "domain": "tool-marks",
          "note": "在 .text 尾部 cave 写入 ⋆/⊹/✦ 三个 3B 字形, 供各 lea 引用"},
         cave_off, _GLYPH_BLOB),
    ]

    # 3. 逐 marker 函数扫描 lea: 识别"未补丁(指向 ●/○)"或"已补丁(指向 ⋆/⊹/✦)"两种状态。
    circle_rvas, glyph_rvas = set(circle.values()), set(glyph_rva.values())
    total = 0
    for key in MARK_KEYS:
        fullname = allmap.get(key, key)  # 注释用; funcs 的 key 是短名
        if key not in funcs:  # ⚠️ funcs key 是短名(pe_backend 用 TARGET_SYMBOLS 的 key)
            continue
        flo, fhi = funcs[key]
        f_rva = pe_backend.file_off_to_rva(secs, flo) or flo
        for i in range(flo, fhi - 7):
            if data[i] not in _REX_W or data[i + 1] != 0x8D or (data[i + 2] & 0xC7) != 0x05:
                continue
            lea_rva = pe_backend.file_off_to_rva(secs, i)
            if lea_rva is None:
                continue
            disp_off = i + 3
            disp = struct.unpack_from("<i", data, disp_off)[0]
            tgt = lea_rva + 7 + disp
            if tgt in circle_rvas:
                is_patched = False
            elif tgt in glyph_rvas:
                is_patched = True
            else:
                continue
            # 决定目标字形: swarm 行的 ● -> ✦; 其余 ●->⋆, ○->⊹。
            # 已补丁状态无法从字形反推原 circle, 但可据当前字形判断目标(⋆/⊹->自身, ✦->自身)。
            if key == "markSwarmRow":
                glyph = "✦"
            elif tgt == circle.get("○") or (is_patched and tgt == glyph_rva["⊹"]):
                glyph = "⊹"
            else:
                glyph = "⋆"
            new_disp = glyph_rva[glyph] - (lea_rva + 7)
            # 即使 disp 已相等也生成站点: check_site 会识别为 patched, apply 会跳过(幂等)。
            sites.append((
                {"id": f"tool_mark_{key}_@+{lea_rva - f_rva:#x}", "domain": "tool-marks",
                 "note": f"{key} @+{lea_rva - f_rva:#x}: ●/○ -> {glyph}"},
                disp_off, struct.pack("<i", new_disp),
            ))
            total += 1
    if total == 0:
        raise PatchError("未找到任何 marker lea 引用点")
    return sites


def find_polarity_slot(data: bytes) -> tuple[int, int]:
    """⚠️仅作为机制核对: 定位 macOS 等价"死表 cap MSB"字节。Windows 上不可用于运行时写入。
    input=PE 字节; output=(文件偏移, VA)。
    预期/警告=实测写入 237/254 后 TUI 崩溃: 该表在 x64 仍被使用, cap 高位被改=>cap 变天文数字。
            #34 的运行时写入改走 find_dead_data_slot(); 本函数保留用于证明两平台机制同构。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    data_sec = next((s for s in secs if s.name == ".data"), None)
    if data_sec is None:
        raise PatchError("找不到 .data 段")
    # 1. .data 内 {ptr,14,14} 切片头(ptr 指向有效段内地址)
    def valid_ptr(p: int) -> bool:
        if not (IB <= p < IB + 0x10000000):
            return False
        rva = p - IB
        return any(s.va <= rva < s.va + s.vsize for s in secs)
    cand: dict[int, int] = {}  # 头VA -> 表ptr
    lo, hi = data_sec.raw_ptr, data_sec.raw_ptr + data_sec.raw_size
    for i in range(lo, hi - 24, 8):
        ptr, n, cap = struct.unpack_from("<QQQ", data, i)
        if n == 14 and cap == 14 and valid_ptr(ptr):
            cand[IB + data_sec.va + (i - data_sec.raw_ptr)] = ptr
    # 2. halloween.init 内 lea rip-relative 引用的候选头(手动解 disp32, 不引入 capstone 依赖)
    funcs = pe_backend.locate_target_functions_pe(data)
    f0, f1 = funcs["halloweenInit"]
    text = next(s for s in secs if s.name == ".text")
    referenced: dict[int, int] = {}
    for i in range(f0, f1 - 7):
        # REX.W(48/4C) + lea(8D)/mov(8B/89) + rip(modrm&0xC7==0x05); 均 7 字节
        if data[i] in (0x48, 0x4C) and data[i + 1] in (0x8D, 0x8B, 0x89) and (data[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", data, i + 3)[0]
            insn_va = IB + text.va + (i - text.raw_ptr)
            tgt = insn_va + 7 + disp
            if tgt in cand:
                referenced[tgt] = cand[tgt]
    # 3. 两相邻 14 行表(ptr2 == ptr1 + 16*14); 取首表头 +23
    rows = sorted(referenced.items(), key=lambda kv: kv[1])
    for a, b in zip(rows, rows[1:]):
        if b[1] == a[1] + 16 * 14:
            hdr_va = a[0]
            bg_va = hdr_va + 23
            bg_fo = data_sec.raw_ptr + (bg_va - IB - data_sec.va)
            # 未打补丁=0; 已打补丁=237(dark)/254(light)。其它值视为被破坏, 报错。
            if data[bg_fo] not in (0, 237, 254):
                raise PatchError(f"极性槽 {hex(bg_va)} 值异常 {data[bg_fo]}")
            return bg_fo, bg_va
    raise PatchError("未找到 halloween 两相邻 14 行死表(极性槽)")


def find_dead_data_slot(data: bytes) -> tuple[int | None, int]:
    """定位真正的死区字节: .data VirtualSize 之后、页对齐之前的零填充。
    input=PE 字节; output=(文件偏移或 None, VA)。
    预期=该字节不属于任何全局对象(无类型/无 GC 指针掩码)、无任何 rip-relative 引用、
         位于 .data 最后一个已提交页内且加载时为零 => 运行时可安全写入, 不改任何可观测语义。
    设计依据=macOS 用"死表 cap MSB"只因该表死后无引用; Windows 等价物需同样"无引用"。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    data_sec = next((s for s in secs if s.name == ".data"), None)
    if data_sec is None:
        raise PatchError("找不到 .data 段")
    page = 0x1000
    end = data_sec.va + data_sec.vsize
    page_end = ((end + page - 1) // page) * page
    if page_end - end < 16:
        raise PatchError(f".data 页尾余量不足 16B({page_end - end:#x}), 需另选死区")
    slot_va = IB + end + 8
    # 校验: 下一个段不能侵入该页尾(否则字节属于别的段)
    for s in secs:
        if s.va > data_sec.va and s.va < page_end:
            raise PatchError(f"段 {s.name} 侵入 .data 页尾, 死区不可用")
    # 校验: 无 rip-relative 指令引用该地址(7字节 lea/mov 最常见形态)
    text = next((s for s in secs if s.name == ".text"), None)
    if text is not None:
        lo, hi = text.raw_ptr, text.raw_ptr + text.raw_size
        for i in range(lo, hi - 7):
            if data[i] in (0x48, 0x4C) and data[i + 1] in (0x8D, 0x8B, 0x89, 0x8A) and (data[i + 2] & 0xC7) == 0x05:
                insn_va = IB + text.va + (i - text.raw_ptr)
                tgt = insn_va + 7 + struct.unpack_from("<i", data, i + 3)[0]
                if tgt == slot_va:
                    raise PatchError(f"死区 {hex(slot_va)} 被指令 @{hex(insn_va)} 引用, 不可用")
    return pe_backend.rva_to_file_off(secs, slot_va - IB), slot_va

# 在 SetTerminalBackground 的 `mov [rax+0x3f],sil; mov [rax+0x48],rdi` 处重定向到 cave:
# 复现这两条 mov, 再由 sil(1=dark/2=light) 算 237/254 写入 bg_byte(死表 cap MSB), 跳回 +0x160。
# 只用 rdx/rcx: 该点 rcx 到 +0x170 才重写、rdx 到 +0x174 call 前未读(已反汇编确认) => 不踩活寄存器、不碰 rsp/栈映射。
_SITE34_ORIG8 = bytes.fromhex("4088703f48897848")               # mov [rax+0x3f],sil; mov [rax+0x48],rdi
_SITE34_ANCHOR = bytes.fromhex("833d896f6b09007507")             # +0x160 cmp [rip+..],0; jne (稳定锚)
_SITE34_BACK = 8                                                 # back anchor 在重定向点后 8 字节


def _find_exec_cave(data: bytes, need: int) -> int:
    """在可执行 cave 段(google_i/malloc_h)找 >=need 的 CC 空洞。input=数据/长度; output=文件偏移。"""
    secs = pe_backend.parse_pe_sections(data)
    for name in ("google_i", "malloc_h"):
        s = next((x for x in secs if x.name == name), None)
        if s is None:
            continue
        lo, hi = s.raw_ptr, s.raw_ptr + s.raw_size
        i = lo
        while i < hi:
            if data[i] == 0xCC:
                j = i
                while j < hi and data[j] == 0xCC:
                    j += 1
                if j - i >= need:
                    return i
                i = j
            else:
                i += 1
    raise PatchError(f"未找到 >= {need}B 的可执行 cave")


def _resolve_site34(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """动态生成 #34 cave + 重定向两个站点(完全幂等, apply 前后同一批)。
    input=PE 字节/符号; output=[(cave站点, cave_fo, cave字节), (重定向站点, redirect_fo, jmp字节)]。
    依据(objdump 独立复核): 入口 test bl,bl -> edx=1(dark)/2(light) -> [rsp+0x27];
          +0x158 前 movzbl 0x27(rsp),esi; cmp sil,[rax+0x3f]; 不等才写入;
          +0x158 mov sil,[rax+0x3f]; mov rdi,[rax+0x48] => 复现后按 sil 算 237/254 写死区字节。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    bg_fo, bg_va = find_dead_data_slot(data)
    f0, f1 = funcs["SetTerminalBackground"]
    # +0x160 稳定锚(函数内唯一)
    anchors = []
    pos = f0
    while True:
        k = data.find(_SITE34_ANCHOR, pos, f1)
        if k < 0:
            break
        anchors.append(k)
        pos = k + 1
    if len(anchors) != 1:
        raise PatchError(f"[site34] SetTerminalBackground 内期望 1 个 +0x160 锚, 实得 {len(anchors)}")
    anchor_fo = anchors[0]
    redirect_fo = anchor_fo - _SITE34_BACK
    back_va = IB + pe_backend.file_off_to_rva(secs, anchor_fo)
    redirect_va = IB + pe_backend.file_off_to_rva(secs, redirect_fo)
    cur8 = bytes(data[redirect_fo:redirect_fo + 8])
    # 幂等找 cave: 已打补丁 -> 找 cave 前缀; 否则找 CC 空洞
    marker = _SITE34_ORIG8 + bytes.fromhex("4080fe01")  # cave 前 12 字节
    cave_fo = None
    for name in ("google_i", "malloc_h"):
        s = next((x for x in secs if x.name == name), None)
        if s is None:
            continue
        k = data.find(marker, s.raw_ptr, s.raw_ptr + s.raw_size)
        if k >= 0:
            cave_fo = k
            break
    if cave_fo is None:
        cave_fo = _find_exec_cave(data, 64)
    cave_va = IB + pe_backend.file_off_to_rva(secs, cave_fo)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    slot_rva = bg_va - IB
    # cave 代码
    cave = bytearray(_SITE34_ORIG8)                       # 复现 mov [rax+0x3f],sil; mov [rax+0x48],rdi
    cave += bytes.fromhex("4080fe01")                     # cmp sil,1
    cave += bytes.fromhex("b9fe000000")                   # mov ecx,0xFE (254 light)
    cave += bytes.fromhex("baed000000")                   # mov edx,0xED (237 dark)
    cave += bytes.fromhex("0f44ca")                       # cmove ecx,edx (sil==1 -> 237)
    # RIP 相对寻址(ASLR 安全): lea rdx,[rip+disp]; 图像内相对偏移在重定位后不变。
    lea_off = len(cave)
    disp = slot_rva - (cave_rva + lea_off + 7)
    cave += bytes.fromhex("488d15") + struct.pack("<i", disp)  # lea rdx,[rip+disp]
    cave += bytes.fromhex("880a")                         # mov [rdx],cl
    jmp_va = cave_va + len(cave) + 5
    cave += b"\xe9" + struct.pack("<i", back_va - jmp_va) # jmp +0x160
    # 重定向 jmp
    redirect = b"\xe9" + struct.pack("<i", cave_va - (redirect_va + 5)) + b"\x90\x90\x90"
    if cur8 != _SITE34_ORIG8 and cur8 != redirect:
        raise PatchError(f"[site34] 重定向点字节漂移@{hex(redirect_fo)}: 期望 {_SITE34_ORIG8.hex()} 或 {redirect.hex()}, 实际 {cur8.hex()}")

    # 上游 #34 语义还包含"改色后整体重绘"; x64 原函数收尾只有 notify(观察者), 不强制重绘。
    # 不能从 cave 里 call Go 函数(返回地址不在 pclntab => runtime fatal), 因此直接把原
    # `call notify` 的 rel32 改指向 RerenderAll: 返回地址仍在 .text, 栈映射合法。
    for need_sym in ("store.(*Manager).notify", "store.(*Manager).RerenderAll"):
        if need_sym not in funcs:
            raise PatchError(f"[site34] 未定位到 {need_sym}")
    notify_va = IB + pe_backend.file_off_to_rva(secs, funcs["store.(*Manager).notify"][0])
    rerender_va = IB + pe_backend.file_off_to_rva(secs, funcs["store.(*Manager).RerenderAll"][0])
    hooks: list[int] = []
    pos = f0
    while True:
        k = data.find(bytes.fromhex("4889c8e8"), pos, f1)
        if k < 0:
            break
        pos = k + 1
        call_va = IB + pe_backend.file_off_to_rva(secs, k + 3)
        if call_va + 5 + struct.unpack_from("<i", data, k + 4)[0] == notify_va:
            hooks.append(k)
    if len(hooks) != 1:
        raise PatchError(f"[site34] 期望 1 个 notify 调用点, 实得 {len(hooks)}")
    hook_fo = hooks[0]
    call_fo = hook_fo + 3
    call_va = IB + pe_backend.file_off_to_rva(secs, call_fo)
    cur_call = bytes(data[call_fo:call_fo + 5])
    new_call = b"\xe8" + struct.pack("<i", rerender_va - (call_va + 5))
    cur_tgt = call_va + 5 + struct.unpack_from("<i", cur_call, 1)[0] if cur_call[0] == 0xE8 else None
    if cur_tgt not in (notify_va, rerender_va):
        raise PatchError(f"[site34] notify 调用点字节漂移@{hex(call_fo)}: {cur_call.hex()}")
    return [
        ({"id": "site34_polarity_cave", "domain": "palette-typography",
          "note": "#34 cave: sil->237/254 写 .data 页尾死区(无引用/不参与GC), RIP相对地址=ASLR安全; 只用 rdx/rcx 不碰栈映射"},
         cave_fo, bytes(cave)),
        ({"id": "site34_setterminalbackground_redirect", "domain": "palette-typography",
          "note": "#34 重定向 SetTerminalBackground 极性写入(+0x158)到 cave, 复现原两条 mov"},
         redirect_fo, redirect),
        ({"id": "site34_rerender_after_color", "domain": "palette-typography",
          "note": "#34 上游语义: 写色后 RerenderAll。原函数末尾 `call notify` 改为 `call RerenderAll`(同一 Go 调用点, 栈映射合法); 本路径不再 notify"},
         call_fo, new_call),
    ]


def _find_indexed_color_type(
    data: bytes, color_fn_range: tuple[int, int], rgbs: set[int]
) -> int:
    """从 lipgloss.Color 的数字色分支取出 ansi 256 色的接口实例类型。
    input=PE 字节 + lipgloss.Color 函数区间 + ansi 索引色 RGBA 方法 VA 集合;
    output=该 itab 的实例类型 VA。
    预期=数字色 16..255 分支形如:
        movzx ecx,cl; lea rdx,[颜色表]; lea rbx,[rdx+rcx*8]; lea rax,[itab]; leave; ret
    且 itab.Fun[0] 必须指向 ansi 索引色的 RGBA(用方法地址判别, 不靠地址猜)。itab+8=实例类型。
    """
    lo, hi = color_fn_range
    pat = bytes.fromhex("0fb6c9488d15")  # movzx ecx,cl; lea rdx,[rip+disp32]
    secs = pe_backend.parse_pe_sections(data)
    va_of = lambda fo: _IMAGE_BASE + pe_backend.file_off_to_rva(secs, fo)
    hits: list[int] = []
    pos = lo
    while True:
        k = data.find(pat, pos, hi)
        if k < 0:
            break
        pos = k + 1
        # 校验完整形状: lea rbx,[rdx+rcx*8]; lea rax,[itab]; leave; ret
        if data[k + 10 : k + 13] != bytes.fromhex("488d1c") or data[k + 14 : k + 17] != bytes.fromhex("488d05"):
            continue
        if data[k + 21 : k + 23] != bytes.fromhex("c9c3"):
            continue
        itab_va = va_of(k + 21) + struct.unpack_from("<i", data, k + 17)[0]
        itab_fo = pe_backend.rva_to_file_off(secs, itab_va - _IMAGE_BASE)
        if itab_fo is None:
            continue
        fun0 = struct.unpack_from("<Q", data, itab_fo + 24)[0]
        if fun0 not in rgbs:  # 只接受 RGBA 方法属于 ansi 索引色的 itab
            continue
        hits.append(struct.unpack_from("<Q", data, itab_fo + 8)[0])
    if len(hits) != 1:
        raise PatchError(f"[site21] 期望 1 个 ansi 数字色实例类型, 实得 {len(hits)}")
    return hits[0]


def _resolve_site21(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Site #21: 把 resolveStyles 里 UserPrompt 的 `Bold(true)` 改成"背景色=活字节"。
    input=PE 字节/符号; output=[(站点配置, 文件偏移, 19 字节补丁)]。
    预期(等价上游 macOS #21, 无需 cave):
        bb        01 00 00 00   mov ebx,1        -> mov ebx,0x800  (backgroundKey)
        48 8d 0d  <bool类型>     lea rcx,[bool]   -> lea rcx,[ansi 数字色类型]
        48 8d 3d  <true指针>     lea rdi,[true]   -> lea rdi,[死区字节VA]
    定位链(与原作者同构): pal+0x40 前景 set -> 648B Style 拷贝 -> Bold set, 且其后出现 pal+0xD0。
    """
    if "lipgloss.(*Style).set" not in funcs:
        raise PatchError("[site21] 未定位到 lipgloss.(*Style).set")
    if "lipgloss.Color" not in funcs:
        raise PatchError("[site21] 未定位到 lipgloss.Color")
    set_fo, set_end = funcs["lipgloss.(*Style).set"]
    # 背景色接口类型必须与 lipgloss 自己的数字色实例类型一致, 否则 set 的 any->color.Color 断言失败。
    # 用 ansi 索引色 RGBA 方法地址判别 itab, 不靠地址猜。
    secs0 = pe_backend.parse_pe_sections(data)
    rgbs = {
        _IMAGE_BASE + pe_backend.file_off_to_rva(secs0, funcs[n][0])
        for n in ("ansi.IndexedColor.RGBA", "ansi.(*IndexedColor).RGBA")
        if n in funcs
    }
    if not rgbs:
        raise PatchError("[site21] 未定位到 ansi 索引色的 RGBA 方法")
    color_type_va = _find_indexed_color_type(data, funcs["lipgloss.Color"], rgbs)
    set_va = _IMAGE_BASE + pe_backend.file_off_to_rva(pe_backend.parse_pe_sections(data), set_fo)
    slot_fo, bar_va = find_dead_data_slot(data)

    rs_fo, rs_end = funcs["resolveStyles"]
    anchor_pat = bytes.fromhex("440f1170f8")  # movups [rax-8],xmm14 (648B 拷贝尾)
    cands: list[tuple[int, int]] = []
    pos = rs_fo
    while True:
        k = data.find(anchor_pat, pos, rs_end)
        if k < 0:
            break
        pos = k + 1
        j = k + 5
        imm = struct.unpack_from("<I", data, j + 9)[0]
        if (
            data[j : j + 4] == bytes.fromhex("488d8424")
            and data[j + 8] == 0xBB
            and imm in (1, 0x800)  # 原版 Bold / 已补丁 backgroundKey
            and data[j + 13 : j + 16] == bytes.fromhex("488d0d")
            and data[j + 20 : j + 23] == bytes.fromhex("488d3d")
            and data[j + 27] == 0xE8
            and _IMAGE_BASE + pe_backend.file_off_to_rva(pe_backend.parse_pe_sections(data), j + 32)
            + struct.unpack_from("<i", data, j + 28)[0]
            == set_va
        ):
            cands.append((k, j + 8))
    picked: list[tuple[int, int, int]] = []
    for anchor, bold in cands:
        # 648B 拷贝源槽
        src = None
        p = anchor
        while True:
            q = data.rfind(bytes.fromhex("be0a000000"), max(rs_fo, anchor - 0x100), p)
            if q < 0:
                break
            if data[q - 8 : q - 4] == bytes.fromhex("488d9424"):
                src = struct.unpack_from("<i", data, q - 4)[0]
                break
            p = q
        if src is None:
            continue
        # 该拷贝源上的前景 set(key=0x400) 及其接口槽
        fg = None
        p = max(rs_fo, anchor - 0x200)
        while True:
            q = data.find(bytes.fromhex("bb00040000"), p, anchor)
            if q < 0:
                break
            p = q + 1
            if data[q - 8 : q - 4] == bytes.fromhex("488d8424") and struct.unpack_from("<i", data, q - 4)[0] == src:
                if data[q + 5] == 0xE8 and _IMAGE_BASE + pe_backend.file_off_to_rva(
                    pe_backend.parse_pe_sections(data), q + 10
                ) + struct.unpack_from("<i", data, q + 6)[0] == set_va:
                    fg = q
        if fg is None:
            continue
        slots: list[int] = []
        p = max(rs_fo, fg - 0x80)
        while True:
            q = data.find(bytes.fromhex("488b8c24"), p, fg)
            if q < 0:
                break
            p = q + 1
            s = struct.unpack_from("<i", data, q + 4)[0]
            if data[q + 8 : q + 11] != bytes.fromhex("4885c9"):
                continue
            k2 = data.find(bytes.fromhex("488bbc24"), q, fg)
            if k2 > 0 and struct.unpack_from("<i", data, k2 + 4)[0] == s + 8:
                slots.append(s)
        if len(slots) != 1:
            continue
        s = slots[0]
        # 结构链尾: 之后应出现 pal+0xD0 (ToolName) 的前景加载
        if data.find(bytes.fromhex("488b8c24") + struct.pack("<i", s + 0x90), bold, bold + 0x500) >= 0:
            picked.append((bold, s, src))
    if len(picked) != 1:
        raise PatchError(f"[site21] UserPrompt Bold 调用点期望 1 个, 实得 {len(picked)}")
    off, pal40_slot, copy_src = picked[0]

    secs = pe_backend.parse_pe_sections(data)
    va_of = lambda fo: _IMAGE_BASE + pe_backend.file_off_to_rva(secs, fo)
    # 三条指令等长替换
    orig = bytes(data[off : off + 19])
    if orig[0] != 0xBB or struct.unpack_from("<I", orig, 1)[0] not in (1, 0x800):
        raise PatchError(f"[site21] Bold 调用点首指令漂移@{hex(off)}: {orig.hex()}")
    lea_rcx_va = va_of(off + 5)
    lea_rdi_va = va_of(off + 12)
    patched = (
        bytes.fromhex("bb00080000")  # mov ebx,0x800 -> backgroundKey
        + b"\x48\x8d\x0d" + struct.pack("<i", color_type_va - (lea_rcx_va + 7))
        + b"\x48\x8d\x3d" + struct.pack("<i", bar_va - (lea_rdi_va + 7))
    )
    if orig not in (bytes.fromhex("bb01000000") + orig[5:], patched):
        raise PatchError(f"[site21] 调用点字节既非原版也非已补丁@{hex(off)}: {orig.hex()}")
    return [
        ({"id": "site21_user_prompt_adaptive_bg", "domain": "palette-typography",
          "note": f"#21 UserPrompt Bold(true) -> Background(1字节颜色类型@0x{color_type_va:x}, 活字节@0x{bar_va:x}); pal+0x40槽=0x{pal40_slot:x}"},
         off, patched)
    ]


def resolve_sites(data: bytes) -> list[tuple[dict, int, bytes]]:
    """定位并验证所有站点。input=PE 字节; output=[(站点配置, 文件偏移, 补丁字节)]; 预期=失败快速报错。"""
    funcs = pe_backend.locate_target_functions_pe(data)
    # #21 需要 lipgloss 内部方法(非上游 TARGET_SYMBOLS), 单独按短名补齐。
    funcs.update(
        pe_backend.locate_symbols_pe(
            data,
            {
                "lipgloss.(*Style).set",
                "lipgloss.Color",
                "ansi.IndexedColor.RGBA",
                "ansi.(*IndexedColor).RGBA",
                "store.(*Manager).notify",
                "store.(*Manager).RerenderAll",
            },
        )
    )
    resolved: list[tuple[dict, int, bytes]] = []
    for cfg in load_sites():
        sid = cfg["id"]
        strategy = cfg.get("strategy")
        if strategy == "return_const":
            symbol = cfg["symbol"]
            if symbol not in funcs:
                raise PatchError(f"[{sid}] 符号 {symbol} 未在 Windows 版定位到")
            off = funcs[symbol][0]
            patch = encode_return_const(int(cfg.get("value", 0)))
            # 锚点放在补丁字节之后, apply 前后都不变; skip 可由数据显式指定(默认补丁长度)
            skip = int(cfg.get("verify_after_off", len(patch)))
            verify_anchor(data, off, cfg.get("verify_after", ""), sid, skip=skip)
            resolved.append((cfg, off, patch))
        elif strategy == "replace_bytes":
            # 定点等长字节替换: func_off=相对函数起点偏移, patched=目标字节,
            # original=原始字节(apply 前后二选一校验, 防漂移), verify_after_off=锚点相对 func_off 偏移。
            symbol = cfg["symbol"]
            if symbol not in funcs:
                raise PatchError(f"[{sid}] 符号 {symbol} 未在 Windows 版定位到")
            func_off = cfg["func_off"]
            func_off = int(func_off, 0) if isinstance(func_off, str) else int(func_off)
            off = funcs[symbol][0] + func_off
            patch = bytes.fromhex(cfg["patched"])
            orig_hex = cfg.get("original")
            if orig_hex:
                cur = bytes(data[off : off + len(patch)])
                orig = bytes.fromhex(orig_hex)
                if cur != orig and cur != patch:
                    raise PatchError(
                        f"[{sid}] 原始字节漂移@{hex(off)}: 期望 {orig.hex()} 或 {patch.hex()}, 实际 {cur.hex()}"
                    )
            skip = int(cfg.get("verify_after_off", len(patch)))
            verify_anchor(data, off, cfg.get("verify_after", ""), sid, skip=skip)
            resolved.append((cfg, off, patch))
        elif strategy == "replace_at":
            # 绝对文件偏移等长替换(用于 .rdata 字符串数据, 无函数符号):
            # anchor=定位用的唯一上下文字节(hex), anchor_off=目标在上下文内偏移,
            # delta_off=补丁相对 anchor 起点的偏移, original/patched=等长字节。
            anchor = bytes.fromhex(cfg["anchor"])
            hits = []
            pos = 0
            while True:
                i = data.find(anchor, pos)
                if i < 0:
                    break
                hits.append(i)
                pos = i + 1
            _to_int = lambda v: int(v, 0) if isinstance(v, str) else int(v)
            aoff = _to_int(cfg.get("anchor_off", 0))
            doff = _to_int(cfg.get("delta_off", aoff))
            patch = bytes.fromhex(cfg["patched"])
            orig = bytes.fromhex(cfg["original"])
            # 锚点可能命中多处(如模板前缀): 用 original/patched 二选一在候选中筛出唯一位置,
            # 使 apply 前后(=original 或 =patched)都能定位 -> 幂等。
            candidates = []
            for h in hits:
                o = h + doff
                if bytes(data[o : o + len(patch)]) in (orig, patch):
                    candidates.append(o)
            if len(candidates) != 1:
                raise PatchError(
                    f"[{sid}] 锚点命中 {len(hits)} 处, 字节筛选后 {len(candidates)} 处(期望1): "
                    f"{[hex(h) for h in candidates]}"
                )
            off = candidates[0]
            resolved.append((cfg, off, patch))
        elif strategy == "mark_redirect":
            resolved.extend(_resolve_mark_redirect(data, funcs))
        elif strategy == "site34_cave":
            resolved.extend(_resolve_site34(data, funcs))
        elif strategy == "site21_bg":
            resolved.extend(_resolve_site21(data, funcs))
        elif strategy == "write_abs":
            # 绝对文件偏移写入(用于 .text cave leaf/跳转注入, 无稳定锚点):
            # offset=绝对fo, original=应用前字节(默认全零填充=full CC), patched=目标字节。
            # 幂等: current in (original, patched) 都接受 -> apply 前后/re-apply 稳定。
            off = cfg["offset"]
            off = int(off, 0) if isinstance(off, str) else int(off)
            patch = bytes.fromhex(cfg["patched"])
            orig = bytes.fromhex(cfg["original"]) if cfg.get("original") else bytes(len(patch))
            cur = bytes(data[off : off + len(patch)])
            if cur != orig and cur != patch:
                raise PatchError(
                    f"[{sid}] 绝对偏移字节漂移@{hex(off)}: 期望 {orig.hex()} 或 {patch.hex()}, 实际 {cur.hex()}"
                )
            resolved.append((cfg, off, patch))
        else:
            raise PatchError(f"[{sid}] 未知策略: {strategy}")
    return resolved


def check_site(data: bytes, cfg: dict, off: int, patch: bytes) -> str:
    """判断站点状态。input=数据/配置/偏移/补丁; output=状态字符串; 预期=patched/unpatched。"""
    current = bytes(data[off : off + len(patch)])
    return "patched" if current == patch else "unpatched"


def read_binary(path: pathlib.Path) -> bytes:
    """读二进制。input=路径; output=字节; 预期=文件不存在给人话错误。"""
    if not path.exists():
        raise PatchError(f"找不到 agy 二进制: {path}")
    return path.read_bytes()


def cmd_status(path: pathlib.Path) -> int:
    data = read_binary(path)
    resolved = resolve_sites(data)
    print(f"二进制: {path}")
    print(f"站点数: {len(resolved)}")
    patched = 0
    for cfg, off, patch in resolved:
        state = check_site(data, cfg, off, patch)
        patched += state == "patched"
        print(f"  [{state:>9}] {cfg['id']} @ {hex(off)}")
    print(f"已补丁: {patched}/{len(resolved)}")
    return 0


def cmd_probe(path: pathlib.Path) -> int:
    data = read_binary(path)
    resolved = resolve_sites(data)
    print(f"探针: 全部 {len(resolved)} 个站点定位并验证成功")
    for cfg, off, patch in resolved:
        print(f"  OK {cfg['id']} @ {hex(off)} patch={patch.hex()} head={bytes(data[off:off+8]).hex()}")
    return 0


def cmd_apply(path: pathlib.Path) -> int:
    data = bytearray(read_binary(path))
    bak = path.with_name(path.name + BACKUP_SUFFIX)
    if not bak.exists():
        bak.write_bytes(bytes(data))
        print(f"已备份: {bak}")
    resolved = resolve_sites(bytes(data))
    for cfg, off, patch in resolved:
        if check_site(bytes(data), cfg, off, patch) == "patched":
            print(f"  跳过(已补丁): {cfg['id']}")
            continue
        data[off : off + len(patch)] = patch
        print(f"  已补丁: {cfg['id']} @ {hex(off)} <- {patch.hex()}")
    path.write_bytes(bytes(data))
    print(f"写入完成: {path}")
    return 0


def cmd_revert(path: pathlib.Path) -> int:
    bak = path.with_name(path.name + BACKUP_SUFFIX)
    if not bak.exists():
        raise PatchError(f"找不到备份, 拒绝还原: {bak}")
    path.write_bytes(bak.read_bytes())
    print(f"已从备份还原: {bak} -> {path}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Windows(x86-64) agy 数据驱动补丁器")
    ap.add_argument("binary", nargs="?", default=str(DEFAULT_BINARY), help="agy.exe 路径")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--status", action="store_true", help="显示补丁状态")
    g.add_argument("--probe", action="store_true", help="只验证站点定位/锚点")
    g.add_argument("--apply", action="store_true", help="应用补丁(先备份)")
    g.add_argument("--revert", action="store_true", help="从 .win.orig 备份还原")
    args = ap.parse_args()
    path = pathlib.Path(args.binary)
    try:
        if args.status:
            return cmd_status(path)
        if args.probe:
            return cmd_probe(path)
        if args.apply:
            return cmd_apply(path)
        if args.revert:
            return cmd_revert(path)
    except PatchError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
