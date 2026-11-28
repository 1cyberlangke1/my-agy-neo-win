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

_HERE = pathlib.Path(__file__).resolve().parent
# 目录约定: 本文件在 win/, 上游 patch_agy.py 在仓库根。
# 两个目录都进 sys.path => 从仓库根运行 `python win/...` 与从 win/ 内运行都能解析依赖。
for _p in (_HERE, _HERE.parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import patch_agy
import pe_backend
import x64codec

REPO = _HERE
SITES_PATH = REPO / "sites_win.json"
SHAPES_PATH = REPO / "site_shapes_win.json"
DEFAULT_BINARY = pathlib.Path(r"C:\Users\35317\AppData\Local\agy\bin\agy.exe")
BACKUP_SUFFIX = ".win.orig"
# PE 首选 ImageBase; ASLR 会改变运行时基址, 但镜像内 RIP 相对偏移不变, 故编码时用首选基址即可。
_IMAGE_BASE = 0x140000000
# 各 resolver 在 stock 上分配给自己的可执行空洞区间(文件偏移)。动态分配(cave)必须避开,
# 因为 resolve_sites 只读不写: 前面站点的字节此时还没落盘, 空洞看着仍然是空的。
_CAVE_RESERVED = (
    (0xD5EF918, 0xD5EF958),   # #34 预留 64B(极性 cave + 重定向)
    (0xD5EF958, 0xD5EF97B),   # #7b MaxTokenLimit 清零 cave(35B)
    (0xD5EF980, 0xD5EF9A9),   # #24 整宽背景条 cave(37B + 4B 标记)
    (0xD5EF9F0, 0xD5EFA00),   # #22 暗淡 chevron 字符串(google_i 尾 16B)
    (0xD5EFD8F, 0xD5EFDA4),   # #16 PromptChevron Faint 桩(malloc_h 空洞 21B)
    (0xD5EF9A9, 0xD5EF9F0),   # #14 选中行 Reverse 桩(google_i 洞空段 51B; .text 尾洞禁放 CALL 目标)
)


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


def stock_shape_x64(code: bytes) -> str:
    """x86-64 代码的"骨架"指纹: 抹掉换版本会动的操作数后取 blake2b-8。

    input=一段 stock 代码字节(长度=对应站点补丁长度); output=16 位 hex 指纹;
    预期=与上游 stock_shape() 同义: 保留指令与寄存器, 抹掉分支目标、RIP 目标、栈槽位移、
    add/sub 的立即数(帧尺寸会变)。这样 agy 升级后"指令还在、位移变了"仍能识别, 而
    "指令本身换了"会被 --probe/--apply 抓出来, 不会盲打。
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    lines = []
    for ins in md.disasm(code, 0):
        ops = []
        for op in ins.operands:
            if op.type == X86_OP_REG:
                ops.append(ins.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                if op.mem.base == X86_REG_RIP:
                    ops.append("rip")                       # RIP 相对目标: 位置会变
                else:
                    base = ins.reg_name(op.mem.base) if op.mem.base else ""
                    index = ins.reg_name(op.mem.index) if op.mem.index else ""
                    ops.append(f"[{base}+{index}*{op.mem.scale}]")   # 栈槽位移: 位置会变
            elif op.type == X86_OP_IMM:
                if ins.mnemonic in ("jmp", "call") or ins.mnemonic.startswith("j"):
                    ops.append("*")                          # 分支目标
                elif ins.mnemonic in ("add", "sub", "adc", "sbb") and ops:
                    ops.append("*")                          # 帧尺寸相关立即数
                else:
                    ops.append(hex(op.imm))
        lines.append(f"{ins.mnemonic} {' , '.join(ops)}")
    return hashlib.blake2b("\n".join(lines).encode(), digest_size=8).hexdigest()


def site_shapes(data: bytes, resolved: list[tuple[dict, int, bytes]]) -> dict[str, str]:
    """当前二进制里每个"还没打补丁"的站点的 stock 形状指纹。

    input=PE 字节 + resolve_sites 结果; output={站点 id: 指纹};
    预期=已补丁站点(字节==补丁)跳过, 只对 stock 字节取指纹。
    """
    out: dict[str, str] = {}
    for cfg, off, patch in resolved:
        cur = bytes(data[off : off + len(patch)])
        if cur == patch:
            continue
        out[cfg["id"]] = stock_shape_x64(cur)
    return out


def unreviewed_shapes(data: bytes, resolved: list[tuple[dict, int, bytes]]) -> list[str]:
    """stock 形状未被 win/site_shapes_win.json 复核过的站点 id。

    input=PE 字节 + resolve_sites 结果; output=站点 id 列表(空=全部已复核);
    预期=对应上游 unreviewed_shapes(); 首次支持新版本时人工看过字节再 --accept-shapes 记录。
    """
    known = json.loads(SHAPES_PATH.read_text(encoding="utf-8")) if SHAPES_PATH.exists() else {}
    return [sid for sid, shape in site_shapes(data, resolved).items() if shape not in known.get(sid, ())]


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
    # 校验: 无 rip-relative 指令引用该地址(7字节 lea/mov 最常见形态)。
    # 例外: `lea rdi,[rip+slot]` 是本补丁器 #21 自己写入的"活字节数据指针", 允许。
    text = next((s for s in secs if s.name == ".text"), None)
    if text is not None:
        lo, hi = text.raw_ptr, text.raw_ptr + text.raw_size
        for i in range(lo, hi - 7):
            if data[i] in (0x48, 0x4C) and data[i + 1] in (0x8D, 0x8B, 0x89, 0x8A) and (data[i + 2] & 0xC7) == 0x05:
                if data[i + 2] == 0x3D:  # lea rdi = #21 的活字节指针
                    continue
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


def _find_exec_cave(data: bytes, need: int, names: tuple[str, ...] = ("google_i", "malloc_h"),
                    avoid: list[tuple[int, int]] | None = None) -> int:
    """在可执行 cave 段找 >=need 的 CC 空洞。input=数据/长度/段名/需回避的区间; output=文件偏移。"""
    secs = pe_backend.parse_pe_sections(data)
    avoid = avoid or []
    for name in names:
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
                    blocked = [b for a, b in avoid if i < b and a < j]
                    if not blocked:
                        return i
                    i = min(j, max(blocked))      # 跳到被占用区间末尾, 继续在同一空洞里找
                    continue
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
        if call_va + 5 + struct.unpack_from("<i", data, k + 4)[0] in (notify_va, rerender_va):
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


def _resolve_site58(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Sites #58c-#58f: 浅色终端自适应代码主题(4 个 leaf, 与上游同构)。
    input=PE 字节/符号; output=[(站点, 偏移, 字节)]。
    预期: 终端亮色(bg 活字节==254)时
        #58c CodeBlockElement.Render: Chroma 主题 "native" -> "github"
        #58d HighlightCode: SharedStyles("terminal") -> ("light")
        #58e/#58f markdown 缓存 key 的 themeGen 第 63 位混入极性, 明暗缓存互不污染
    leaf 纪律: 参数已就位, leaf 只改参数后 `jmp` 目标 Go 函数(尾跳) 或 `jmp` 回原位置;
        绝不 call Go 函数(返回地址不在 pclntab => runtime fatal)。
    """
    IB = _IMAGE_BASE
    secs = pe_backend.parse_pe_sections(data)
    va = lambda fo: IB + pe_backend.file_off_to_rva(secs, fo)
    _, bar_va = find_dead_data_slot(data)

    rdata = next((s for s in secs if s.name == ".rdata"), None)
    if rdata is None:
        raise PatchError("[site58] 缺少 .rdata 段")
    gh_fo = data.find(b"github", rdata.raw_ptr, rdata.raw_ptr + rdata.raw_size)
    lt_fo = data.find(b"light", rdata.raw_ptr, rdata.raw_ptr + rdata.raw_size)
    if gh_fo < 0 or lt_fo < 0:
        raise PatchError("[site58] .rdata 缺少 github/light 字符串")
    gh_va, lt_va = va(gh_fo), va(lt_fo)

    def need(name: str) -> tuple[int, int]:
        if name not in funcs:
            raise PatchError(f"[site58] 未定位到 {name}")
        return funcs[name]

    qh_fo, _ = need("quick.Highlight")
    qh_va = va(qh_fo)
    ss_fo, _ = need("render.SharedStyles")
    ss_va = va(ss_fo)
    cb_lo, cb_hi = need("ansi.(*CodeBlockElement).Render")
    hc_lo, hc_hi = need("render.HighlightCode")
    mk_lo, mk_hi = need("render.newMarkdownInputs")
    mc_lo, mc_hi = need("render.(*markdownCache).render")

    mall = next((s for s in secs if s.name == "malloc_h"), None)
    if mall is None:
        raise PatchError("[site58] 缺少 malloc_h 段")
    cave_lo, cave_hi = va(mall.raw_ptr), va(mall.raw_ptr + mall.raw_size)

    def in_cave(tgt_va: int) -> bool:
        """目标落在可执行 cave 段 = 已打过本站点(幂等识别)。"""
        return cave_lo <= tgt_va < cave_hi

    def calls_to(lo: int, hi: int, tgt_va: int) -> list[int]:
        out = []
        for fo in range(lo, hi - 5):
            if data[fo] == 0xE8:
                got = va(fo + 5) + struct.unpack_from("<i", data, fo + 1)[0]
                if got == tgt_va or in_cave(got):
                    out.append(fo)
        return out

    cb_calls = calls_to(cb_lo, cb_hi, qh_va)
    if len(cb_calls) != 1:
        raise PatchError(f"[site58] CodeBlockElement.Render 期望 1 个 quick.Highlight 调用, 实得 {len(cb_calls)}")
    cb_fo = cb_calls[0]
    hc_calls = calls_to(hc_lo, hc_hi, ss_va)
    if len(hc_calls) != 1:
        raise PatchError(f"[site58] HighlightCode 期望 1 个 SharedStyles 调用, 实得 {len(hc_calls)}")
    hc_fo = hc_calls[0]

    mk_pat = bytes.fromhex("488b124889542420")  # mov rdx,[rdx]; mov [rsp+0x20],rdx
    mk_hits = []
    pos = mk_lo
    while True:
        k = data.find(mk_pat, pos, mk_hi)
        if k < 0:
            break
        mk_hits.append(k)
        pos = k + 1
    if not mk_hits:
        pos = mk_lo
        while True:
            k = data.find(b"\xe9", pos, mk_hi)
            if k < 0:
                break
            if in_cave(va(k + 5) + struct.unpack_from("<i", data, k + 1)[0]):
                mk_hits.append(k)
            pos = k + 1
    if len(mk_hits) != 1:
        raise PatchError(f"[site58] newMarkdownInputs 期望 1 个 themeGen 载入, 实得 {len(mk_hits)}")
    mk_fo = mk_hits[0]

    mc_pat = bytes.fromhex("488bb424c8000000483932")  # mov rsi,[rsp+0xc8]; cmp [rdx],rsi
    mc_hits = []
    pos = mc_lo
    while True:
        k = data.find(mc_pat, pos, mc_hi)
        if k < 0:
            break
        if data[k + len(mc_pat)] == 0x75:  # jne rel8
            mc_hits.append(k)
        pos = k + 1
    if not mc_hits:
        pos = mc_lo
        while True:
            k = data.find(b"\xe9", pos, mc_hi)
            if k < 0:
                break
            if in_cave(va(k + 5) + struct.unpack_from("<i", data, k + 1)[0]):
                mc_hits.append(k)
            pos = k + 1
    if len(mc_hits) != 1:
        raise PatchError(f"[site58] markdownCache.render 期望 1 个 themeGen 比较, 实得 {len(mc_hits)}")
    mc_fo = mc_hits[0]
    mc_cont_va = va(mc_fo + 13)
    # bail = 渲染后 gen 校验失败的分支目标; 以函数内固定偏移表达(本版本 0x19c), stock 时校验一致。
    mc_bail_va = va(mc_lo + 0x19C)
    if bytes(data[mc_fo:mc_fo + 11]) == mc_pat:
        stock_bail = va(mc_fo + 13) + struct.unpack_from("<b", data, mc_fo + 12)[0]
        if stock_bail != mc_bail_va:
            raise PatchError(f"[site58] markdownCache.render bail 目标漂移: {hex(stock_bail)} != {hex(mc_bail_va)}")

    # cave: 固定在 malloc_h, 用 leaf 前缀做幂等标记
    marker = bytes.fromhex("48837c241006")
    cave_fo = None
    mall = next((s for s in secs if s.name == "malloc_h"), None)
    if mall is not None:
        k = data.find(marker, mall.raw_ptr, mall.raw_ptr + mall.raw_size)
        if k >= 0:
            cave_fo = k
    if cave_fo is None:
        cave_fo = _find_exec_cave(data, 200, names=("malloc_h",))
    cave_va = va(cave_fo)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    bar_rva = bar_va - IB

    def rip_to(tgt_va: int, leaf_off: int) -> bytes:
        """lea 的 RIP 相对 disp32(insn 长 7); leaf_off=当前 leaf 在 cave 内的起始偏移。"""
        return struct.pack("<i", tgt_va - (IB + cave_rva + leaf_off + len(cur) + 7))

    def lea(op: bytes, leaf_off: int) -> bytes:
        """lea reg,[rip+bar] —— 以当前 leaf 的真实 RVA 计算。"""
        return op + struct.pack("<i", bar_rva - (cave_rva + leaf_off + len(cur) + 7))

    def jmp32(tgt_va: int, leaf_off: int) -> bytes:
        return b"\xe9" + struct.pack("<i", tgt_va - (IB + cave_rva + leaf_off + len(cur) + 5))

    # Leaf #58c: 亮色时把 quick.Highlight 的 style 参数("native")换成 "github"。
    # quick.Highlight(w, src, lexer, formatter, style): style 是第 10/11 个字, 走调用者栈上的
    # 0(SP)/8(SP); 本 leaf 是被 call 进来的, 故对应 [rsp+8]/[rsp+0x10]。formatter(R9/R10) 不动。
    cur = bytearray()
    cur += bytes.fromhex("48837c241006")        # cmp qword [rsp+0x10], 6 (style len == len("native"))
    j1 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("4c8b5c2408")          # mov r11,[rsp+8] (style ptr)
    cur += bytes.fromhex("41813b6e617469")      # cmp dword [r11], "nati"
    j2 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("6641817b047665")      # cmp word [r11+4], "ve"
    j3 = len(cur) + 1
    cur += b"\x75\x00"
    cur += lea(bytes.fromhex("4c8d1d"), 0)      # lea r11,[rip+bar]
    cur += bytes.fromhex("41803bfe")            # cmp byte [r11], 254
    j4 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("4c8d1d") + rip_to(gh_va, 0)   # lea r11,[rip+"github"]
    cur += bytes.fromhex("4c895c2408")          # mov [rsp+8], r11  (调用者的 style.ptr)
    done = len(cur)
    cur += jmp32(qh_va, 0)
    for at in (j1, j2, j3, j4):
        rel = done - (at + 1)
        if not -128 <= rel <= 127:
            raise PatchError(f"[site58] #58c 跳转超出 rel8: {rel}")
        cur[at] = rel
    leaf_cb = bytes(cur)
    leaf_cb_va = cave_va

    # Leaf #58d: len==8 && "terminal" && light -> rax=&"light", rbx=5, 尾跳 SharedStyles
    off = len(leaf_cb)
    cur = bytearray()
    cur += bytes.fromhex("4883fb08")            # cmp rbx, 8
    jne1 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("49bb7465726d696e616c")  # mov r11, "terminal"
    cur += bytes.fromhex("4c3918")              # cmp [rax], r11
    jne2 = len(cur) + 1
    cur += b"\x75\x00"
    cur += lea(bytes.fromhex("4c8d1d"), off)
    cur += bytes.fromhex("41803bfe")
    jne3 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("488d05") + rip_to(lt_va, off)
    cur += bytes.fromhex("bb05000000")          # mov ebx, 5
    done = len(cur)
    cur += jmp32(ss_va, off)
    for at in (jne1, jne2, jne3):
        cur[at] = done - (at + 1)
    leaf_hc = bytes(cur)
    leaf_hc_va = cave_va + off

    # Leaf #58e: themeGen 第63位混入极性后写回 [rsp+0x20], 跳回
    off += len(leaf_hc)
    cur = bytearray()
    cur += bytes.fromhex("488b12")              # mov rdx,[rdx]
    cur += lea(bytes.fromhex("4c8d1d"), off)
    cur += bytes.fromhex("41803bfe")
    jne1 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("49bb0000000000000080")  # mov r11, 1<<63
    cur += bytes.fromhex("4c31da")              # xor rdx, r11
    done = len(cur)
    cur += bytes.fromhex("4889542420")          # mov [rsp+0x20], rdx
    cur += jmp32(va(mk_fo + 8), off)
    cur[jne1] = done - (jne1 + 1)
    leaf_mk = bytes(cur)
    leaf_mk_va = cave_va + off

    # Leaf #58f: 渲染后 themeGen 比较前混入极性
    off += len(leaf_mk)
    cur = bytearray()
    cur += bytes.fromhex("488bb424c8000000")    # mov rsi,[rsp+0xc8]
    cur += bytes.fromhex("4c8b1a")              # mov r11,[rdx]
    cur += lea(bytes.fromhex("4c8d15"), off)    # lea r10,[rip+bar]
    cur += bytes.fromhex("41803afe")            # cmp byte [r10], 254
    jne1 = len(cur) + 1
    cur += b"\x75\x00"
    cur += bytes.fromhex("49ba0000000000000080")  # mov r10, 1<<63
    cur += bytes.fromhex("4d31d3")              # xor r11, r10
    cmplbl = len(cur)
    cur += bytes.fromhex("4939f3")              # cmp r11, rsi
    jne2 = len(cur) + 1
    cur += b"\x75\x00"
    cur += jmp32(mc_cont_va, off)
    bail = len(cur)
    cur += jmp32(mc_bail_va, off)
    cur[jne1] = cmplbl - (jne1 + 1)
    cur[jne2] = bail - (jne2 + 1)
    leaf_mc = bytes(cur)
    leaf_mc_va = cave_va + off

    cave = leaf_cb + leaf_hc + leaf_mk + leaf_mc
    if len(cave) > 316:
        raise PatchError(f"[site58] cave {len(cave)}B 超出 malloc_h 空洞")

    def call_patch(fo: int, tgt_va: int, expected: int) -> bytes:
        cur5 = bytes(data[fo:fo + 5])
        got = va(fo + 5) + struct.unpack_from("<i", cur5, 1)[0] if cur5[0] == 0xE8 else None
        if got not in (expected, tgt_va):
            raise PatchError(f"[site58] 调用点漂移@{hex(fo)}: {cur5.hex()}")
        return b"\xe8" + struct.pack("<i", tgt_va - (va(fo) + 5))

    def jmp_patch(fo: int, n: int, tgt_va: int, stock: bytes) -> bytes:
        cur_n = bytes(data[fo:fo + n])
        if cur_n != stock and (cur_n[0] != 0xE9 or va(fo + 5) + struct.unpack_from("<i", cur_n, 1)[0] != tgt_va):
            raise PatchError(f"[site58] 跳转点漂移@{hex(fo)}: {cur_n.hex()}")
        return b"\xe9" + struct.pack("<i", tgt_va - (va(fo) + 5)) + b"\x90" * (n - 5)

    return [
        ({"id": "site58_leaves", "domain": "code-theme",
          "note": "#58c-f leaves: 亮色(活字节254)时 native->github / terminal->light / themeGen^=1<<63; 全部尾跳或回跳, 不 call Go"},
         cave_fo, cave),
        ({"id": "site58c_codeblock_theme", "domain": "code-theme",
          "note": "#58c CodeBlockElement.Render -> call leaf(quick.Highlight 前置换主题)"},
         cb_fo, call_patch(cb_fo, leaf_cb_va, qh_va)),
        ({"id": "site58d_preview_theme", "domain": "code-theme",
          "note": "#58d HighlightCode -> call leaf(SharedStyles 前置换主题)"},
         hc_fo, call_patch(hc_fo, leaf_hc_va, ss_va)),
        ({"id": "site58e_md_key", "domain": "code-theme",
          "note": "#58e newMarkdownInputs themeGen 混入极性 -> 明暗 markdown 缓存不串"},
         mk_fo, jmp_patch(mk_fo, 8, leaf_mk_va, bytes.fromhex("488b124889542420"))),
        ({"id": "site58f_md_check", "domain": "code-theme",
          "note": "#58f markdownCache.render 渲染后 gen 校验前混入极性"},
         mc_fo, jmp_patch(mc_fo, 13, leaf_mc_va, mc_pat + bytes([0x75, data[mc_fo + 12]]))),
    ]


_S53_BLOCK_STOCK = bytes.fromhex(
    "488b8c2480140100"      # mov rcx,[rsp+0x11480]   前缀长度
    "488d3d83525a01"        # lea rdi,[rip+sep]       分隔串
    "be01000000"            # mov esi,1
    "4989c0"                # mov r8,rax              正文指针
    "4989d9"                # mov r9,rbx              正文长度
    "31c0"                  # xor eax,eax             buf=nil
    "488b9c2448290200"      # mov rbx,[rsp+0x22948]   前缀指针
)


def _resolve_site53(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Sites #53a-d: 展开态思考块 —— 运行中只长正文, 收尾才落 `∴ Thought for ...` 行。

    input=PE 字节 + 符号表; output=5 个站点(空标题 / 块顺序 / 去装饰 / 两条格式串);
    预期=stock 与已补丁二进制都能定位, 结构不符时报错。

    等价依据(上游 `stepContent` 的 #53a-d):
      上游 full 分支有两处「运行中就 bail」, bail 把 header 的 (ptr,len) 存成 xzr 再
      `b body`, 于是块 = header("") + "\\n" + body; #53d 再把块顺序换成 body + "\\n" + header,
      运行中因此只剩正文, 收尾时 `∴ Thought for ...` 落在正文之后。
      x64 同一块在 stepContent+0x700 起:
        +0x963 `test rsi,rsi; je <无 token 分支>`  —— rsi=0(还没收尾) 仍会造时长标题
        +0xB09 起 prefix = "▾ Thinking" + header, 再 "+" 正文(header 在前)
      等价做法:
        1. je 改跳 +0xA4F(把 header 存成空串的现成路径) => 运行中无标题;
        2. A 块 +0xBEE / B 块 +0x1196 的 36B 里把 concatstring3 的两组实参对调
           => body + "\\n" + 收尾行(收尾行措辞保持 stock, 与上游只换位置一致)。
    """
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    if "stepContent" not in funcs:
        raise PatchError("[#53] 缺少符号 stepContent")
    sc0 = funcs["stepContent"][0]

    out: list[tuple[dict, int, bytes]] = []

    # 1. 运行中(未收尾) -> 空标题
    je_at = sc0 + 0x963
    empty_at = sc0 + 0xA4F
    cur = bytes(data[je_at : je_at + 6])
    if bytes(data[empty_at : empty_at + 2]) != b"\x31\xdb":
        raise PatchError(f"[#53] 空标题路径不在原位: {bytes(data[empty_at:empty_at+2]).hex()}")
    je_patched = b"\x0f\x84" + struct.pack("<i", empty_at - (je_at + 6))
    je_stock = b"\x0f\x84" + struct.pack("<i", sc0 + 0xA42 - (je_at + 6))
    if cur not in (je_stock, je_patched):
        raise PatchError(f"[#53] 运行中判定形态不符@{hex(je_at)}: {cur.hex()}")
    out.append(
        ({"id": "site53_running_empty_header", "domain": "cot-rendering",
          "note": "#53c: 未收尾的思考不造标题(test rsi,rsi 的 je 直接跳到把 header 存空的路径)"},
         je_at, je_patched)
    )

    # 2. 块顺序: body + "\n" + header
    blk_at = sc0 + 0xBEE
    cur_blk = bytes(data[blk_at : blk_at + 36])
    sep_disp = struct.unpack_from("<i", data, blk_at + 8 + 3)[0]          # lea rdi,[rip+sep]
    blk_patched = (
        bytes.fromhex("4c8b8c2480140100")      # mov r9,[rsp+0x11480]  前缀长度
        + b"\x48\x8d\x3d" + struct.pack("<i", sep_disp)
        + bytes.fromhex("be01000000")          # mov esi,1
        + bytes.fromhex("4889d9")              # mov rcx,rbx           正文长度
        + bytes.fromhex("4889c3")              # mov rbx,rax           正文指针
        + bytes.fromhex("31c0")                # xor eax,eax
        + bytes.fromhex("4c8b842448290200")    # mov r8,[rsp+0x22948]  前缀指针
    )
    if len(blk_patched) != 36:
        raise PatchError(f"[#53] 块重排长度 {len(blk_patched)}B != 36B")
    if cur_blk not in (_S53_BLOCK_STOCK, blk_patched):
        raise PatchError(f"[#53] 块形态不符@{hex(blk_at)}: {cur_blk.hex()}")
    out.append(
        ({"id": "site53_block_body_then_header", "domain": "cot-rendering",
          "note": "#53d: 展开块的顺序改成 body + \"\\n\" + header(上游同款对调)"},
         blk_at, blk_patched)
    )

    # B 块(整段重渲染)顺序: body + "\n" + 收尾行(与 A 块同一套对调)
    b2_at = sc0 + 0x1196
    cur_b2 = bytes(data[b2_at : b2_at + 36])
    sep2 = struct.unpack_from("<i", data, b2_at + 8 + 3)[0]
    b2_patched = (
        bytes.fromhex("4c8b8c2478140100")      # mov r9,[rsp+0x11478]
        + b"\x48\x8d\x3d" + struct.pack("<i", sep2)
        + bytes.fromhex("be01000000")
        + bytes.fromhex("4889d9")              # mov rcx,rbx
        + bytes.fromhex("4889c3")              # mov rbx,rax
        + bytes.fromhex("31c0")
        + bytes.fromhex("4c8b842440290200")    # mov r8,[rsp+0x22940]
    )
    b2_stock = (
        bytes.fromhex("488b8c2478140100")
        + b"\x48\x8d\x3d" + struct.pack("<i", sep2)
        + bytes.fromhex("be01000000")
        + bytes.fromhex("4989c0")
        + bytes.fromhex("4989d9")
        + bytes.fromhex("31c0")
        + bytes.fromhex("488b9c2440290200")
    )
    if cur_b2 not in (b2_stock, b2_patched):
        raise PatchError(f"[#53] B 块形态不符@{hex(b2_at)}: {cur_b2.hex()}")
    out.append(
        ({"id": "site53_b_block_body_then_header", "domain": "cot-rendering",
          "note": "#53d: 整段重渲染的顺序也改成 body + \"\\n\" + 收尾行"},
         b2_at, b2_patched)
    )
    return out


def _resolve_site_palette(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Sites #12/#13/#19/#20: `"terminal"` 调色板与 `● Tool(xxx)` 排版。

    input=PE 字节 + 符号表; output=8 个站点; 预期=stock 与已补丁二进制都能定位。

    等价依据(上游 `_resolve_palette_and_typography_sites` 的 #12/#13/#19/#20):
      #12 palette[+0x020](Spinner shimmer & TUI Selector) -> nil(Primary Fg)
      #13 palette[+0x040](User prompt) -> nil(Primary Fg)
      #19 Styles[+0x0288](ToolName `Bash`/`Edit`/`Read`) 读 palette[+0x010](无色 Bold)
      #20 Styles[+0x0510](ToolArgs `(xxx)` 与 CoT 头) 用原生 Faint(\\x1b[2m)
    x64 同一份分配在 resolveStyles 的栈帧里: palette 基址 0x51088, 每项 16B iface;
    每个样式都是 `if pal[k] != nil { style.set(key, pal[k]) }`, 所以
      - nil = 让槽位保持零 => 守卫直接跳过该 set;
      - #19/#20 = 换槽/换 key+实参, 与上游改读取点的效果一致。
    """
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    if "resolveStyles" not in funcs:
        raise PatchError("[palette] 缺少符号 resolveStyles")
    rs, rs_end = funcs["resolveStyles"]
    out: list[tuple[dict, int, bytes]] = []

    def pair(sid: str, off: int, n: int, stock: str, patched: bytes, note: str) -> None:
        at = rs + off
        cur = bytes(data[at : at + n])
        if cur not in (bytes.fromhex(stock), patched):
            raise PatchError(f"[palette] {sid} 形态不符@{hex(at)}: {cur.hex()}")
        out.append(({"id": sid, "domain": "palette-typography", "note": note}, at, patched))

    # #12: 五项拷贝里 palette[+0x20] 的落点改成写零(自备 pxor, 不依赖 xmm15 当时的取值)
    pair("palette_accent_nil_12", 0x4EB, 10, "440f107220440f117120",
         bytes.fromhex("660fefc9") + bytes.fromhex("0f114920") + b"\x90\x90",
         "#12: palette[+0x20](Spinner shimmer / TUI Selector) 拷贝时写零 => nil(Primary Fg)")

    # #13: UserPrompt 的前景 set 直接跳过(守卫 `je +4` 变 `jmp` 越过整个 set; 不动 #21 的识别用 mov)
    pair("user_prompt_fg_nil_13", 0x81B, 2, "7404",
         b"\xeb\x1e",
         "#13: UserPrompt 前景不设色(nil => Primary Fg), 背景仍由 #21 负责")

    # #19: ToolName 读 palette[+0xD0] -> palette[+0x10]
    pair("tool_name_color_19_typ", 0x92E, 8, "488b8c2458110500",
         bytes.fromhex("488b8c2498100500"),
         "#19: ToolName 颜色类型槽 +0xD0 -> +0x10(无色 Bold)")
    pair("tool_name_color_19_dat", 0x93F, 8, "488bbc2460110500",
         bytes.fromhex("488bbc24a0100500"),
         "#19: ToolName 颜色数据槽 +0xD0 -> +0x10")

    # #20: ToolArgs 用原生 Faint(借用 Bold 那套 bool 类型与 true 指针)
    bold = data.find(bytes.fromhex("bb01000000488d0d"), rs, rs_end)
    if bold < 0:
        raise PatchError("[palette] 找不到 Bold 的 bool 类型装载块")
    bool_at = bold + 5
    bool_rva = rva(bool_at) + 7 + struct.unpack_from("<i", data, bool_at + 3)[0]
    if data[bool_at : bool_at + 3] != b"\x48\x8d\x0d":
        raise PatchError("[palette] bool 类型 lea 形态不符")
    true_at = bold + 12
    if data[true_at : true_at + 3] != b"\x48\x8d\x3d":
        raise PatchError("[palette] true 指针 lea 形态不符")
    true_rva = rva(true_at) + 7 + struct.unpack_from("<i", data, true_at + 3)[0]
    true_fo = pe_backend.rva_to_file_off(secs, true_rva)
    if true_fo is None or data[true_fo : true_fo + 1] != b"\x01":
        raise PatchError("[palette] true 指针不是 1")

    lea_bool = b"\x48\x8d\x0d" + struct.pack("<i", bool_rva - (rva(rs + 0xA4E) + 7))
    lea_true = b"\x48\x8d\x3d" + struct.pack("<i", true_rva - (rva(rs + 0xA5F) + 7))
    pair("tool_args_faint_20_typ", 0xA4E, 8, "488b8c24a8110500", lea_bool + b"\x90",
         "#20: ToolArgs 的颜色类型 -> bool 类型(Faint)")
    pair("tool_args_faint_20_deref", 0xA5B, 4, "488b4908", b"\x90" * 4,
         "#20: 去掉 iface->itab 的 `[rcx+8]` 取具体类型(bool 类型直接用)")
    pair("tool_args_faint_20_dat", 0xA5F, 8, "488bbc24b0110500", lea_true + b"\x90",
         "#20: ToolArgs 的颜色数据 -> true")
    pair("tool_args_faint_20_key", 0xA6F, 5, "bb00040000", b"\xbb\x20\x00\x00\x00",
         "#20: ToolArgs 的 key 0x400(fg) -> 0x20(faint; 与上游 fold_lipgloss_copy_x5_x4(0x20) 一致)")

    return out


def _resolve_site54(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Sites #54a/#54c-d: 折叠态思考行 `∴ Thought for <dur>`(无 token 数)。
    input=PE 字节/符号; output=[(站点, 偏移, 字节)]。
    预期(与上游同构, 只作用于折叠态):
        - 头部 token 分支改为「仅 expanded 且有 token 时带 token」, 否则 "Thought for %s"
        - 前缀箭头从共享常量 "▸" 换成独立 cave 里的 "∴"(不动全局常量)
    实测(AGY_PROBE_DUMP): 未改前折叠行 = "▸ Thought for 1s, 25 tokens"。
    """
    IB = _IMAGE_BASE
    secs = pe_backend.parse_pe_sections(data)
    va = lambda fo: IB + pe_backend.file_off_to_rva(secs, fo)
    if "stepContent" not in funcs:
        raise PatchError("[site54] 未定位到 stepContent")
    sc_lo, sc_hi = funcs["stepContent"]

    # A. token 分支: 唯一前置锚 `mov rcx,[rsp+0x113e8]`, 其后 stock = test+je(0xbd), 已补丁 = jmp
    a_anchor = bytes.fromhex("488b8c24e8130100")
    hits_a = []
    pos = sc_lo
    while True:
        k = data.find(a_anchor, pos, sc_hi)
        if k < 0:
            break
        hits_a.append(k)
        pos = k + 1
    if len(hits_a) != 1:
        raise PatchError(f"[site54] 期望 1 个 token 判定锚, 实得 {len(hits_a)}")
    a_fo = hits_a[0] + 8
    tok_va = va(a_fo + 9)
    no_token_va = tok_va + 0xBD  # stock `je +0xbd` 目标(Thought for %s 分支, 布局固定)
    if bytes(data[a_fo : a_fo + 3]) == bytes.fromhex("4885c9") and data[a_fo + 3 : a_fo + 5] == bytes.fromhex("0f84"):
        rel = struct.unpack_from("<i", data, a_fo + 5)[0]
        if va(a_fo + 9) + rel != no_token_va:
            raise PatchError(f"[site54] je 目标漂移: {hex(va(a_fo + 9) + rel)} != {hex(no_token_va)}")

    # cave: malloc_h 空洞尾部(与 #58 头部布局互不干扰); leaf 在前, "∴ %s" 格式串在后
    mall = next((s for s in secs if s.name == "malloc_h"), None)
    if mall is None:
        raise PatchError("[site54] 缺少 malloc_h 段")
    leaf_probe = bytes.fromhex("80bc24b02a020000")
    data_fo = None
    k = data.find(leaf_probe, mall.raw_ptr, mall.raw_ptr + mall.raw_size)
    if k >= 0:
        data_fo = k
    if data_fo is None:
        lo, hi = mall.raw_ptr, mall.raw_ptr + mall.raw_size
        best = None
        i = lo
        while i < hi:
            if data[i] == 0xCC:
                j = i
                while j < hi and data[j] == 0xCC:
                    j += 1
                if best is None or j - i > best[1]:
                    best = (i, j - i)
                i = j
            else:
                i += 1
        if best is None or best[1] < 96:
            raise PatchError("[site54] malloc_h 空洞不足 96B")
        data_fo = best[0] + best[1] - 64  # 从尾部取 64B, 避开 #58 头部 cave
    data_va = va(data_fo)

    leaf = bytearray()
    leaf += leaf_probe                                 # cmp byte [rsp+0x22ab0], 0 (expanded)
    jne_expanded = len(leaf) + 1
    leaf += b"\x75\x00"                                # jne expanded
    jmp_no_token_at = len(leaf)
    leaf += b"\xe9\x00\x00\x00\x00"                    # jmp no_token
    expanded = len(leaf)
    leaf += bytes.fromhex("4885c9")                    # test rcx,rcx (有 token?)
    jne_has_tokens = len(leaf) + 1
    leaf += b"\x75\x00"                                # jne has_tokens
    no_token = len(leaf)
    leaf += b"\xe9" + struct.pack("<i", no_token_va - (data_va + len(leaf) + 5))
    has_tokens = len(leaf)
    leaf += b"\xe9" + struct.pack("<i", tok_va - (data_va + len(leaf) + 5))
    leaf[jne_expanded] = expanded - (jne_expanded + 1)
    leaf[jne_has_tokens] = has_tokens - (jne_has_tokens + 1)
    struct.pack_into("<i", leaf, jmp_no_token_at + 1, no_token - (jmp_no_token_at + 5))

    fmt_bytes = "\u2234 %s ".encode("utf-8")           # "∴ %s "(尾随空格, 折叠片段的括号紧跟其后)
    fmt_va = data_va + len(leaf)
    paren_bytes = b"()"                               # a="(" (len 1) + c=")" (a+1, len 1)
    paren_va = fmt_va + len(fmt_bytes)

    # #54i: collapsedThinkingSnippet 重建 —— 取首行(不是最后一段), 再包一层 " (...)"。
    # 结构(本版本): +0x39 TrimSpace; +0x48 LastIndex(s,"\n\n"); +0x89 第二个 TrimSpace;
    # +0x9a stripMarkdownFormatting; +0xa0 collapseWhitespace; +0xaa fitDetailText; +0xaf leave/ret。
    # 每个 call 都留在 stock 自己的 call PC 上(IndexByte 顶替 LastIndex, concat3 顶替第二个
    # TrimSpace), 栈映射/GC 安全点仍对得上。空文本(len=0)由 +0x4d 的小桩直接跳去 strip -> ""。
    cts_fo = funcs.get("collapsedThinkingSnippet", (None, None))[0]
    if cts_fo is None:
        raise PatchError("[site54] 未定位到 collapsedThinkingSnippet")
    rt = pe_backend.locate_symbols_pe(
        data, {"strings.LastIndex", "strings.IndexByte", "runtime.concatstring3",
               "render.stripMarkdownFormatting", "render.collapseWhitespace",
               "render.fitDetailText", "strings.TrimSpace", "runtime.panicBounds"},
    )
    need_rt = lambda n: rt[n][0] if n in rt else None
    idx_fo = need_rt("strings.IndexByte")
    last_fo = need_rt("strings.LastIndex")
    cat3_fo = need_rt("runtime.concatstring3")
    strip_fo = need_rt("render.stripMarkdownFormatting")
    collapse_fo = need_rt("render.collapseWhitespace")
    fit_fo = need_rt("render.fitDetailText")
    panic_fo = need_rt("runtime.panicBounds")
    trim_fo = need_rt("strings.TrimSpace")
    for nm, x in (("strings.IndexByte", idx_fo), ("strings.LastIndex", last_fo),
                  ("runtime.concatstring3", cat3_fo), ("stripMarkdownFormatting", strip_fo),
                  ("collapseWhitespace", collapse_fo), ("fitDetailText", fit_fo),
                  ("strings.TrimSpace", trim_fo)):
        if x is None:
            raise PatchError(f"[site54] 未定位到 {nm}")
    cts_va = lambda rel: va(cts_fo + rel)

    # 校验 stock 调用链(已打过则接受等价形态), 防止站点/版本漂移。
    def _is_call(rel: int, target_fo: int) -> bool:
        o = cts_fo + rel
        return data[o] == 0xE8 and va(o + 5) + struct.unpack_from("<i", data, o + 1)[0] == va(target_fo)

    if not _is_call(0x39, trim_fo):
        raise PatchError("[site54] collapsedThinkingSnippet +0x39 不是 TrimSpace 调用")
    if not (_is_call(0x54, last_fo) or _is_call(0x54, idx_fo)):
        raise PatchError("[site54] collapsedThinkingSnippet +0x54 不是 LastIndex/IndexByte 调用")
    if data[cts_fo + 0x5E : cts_fo + 0x61] not in (
        bytes.fromhex("488d48"), bytes.fromhex("4889c1")
    ):
        raise PatchError("[site54] collapsedThinkingSnippet +0x5e 形态漂移")
    if data[cts_fo + 0x90 : cts_fo + 0x95] not in (
        bytes.fromhex("488b5c2420"), bytes.fromhex("488b442420")
    ):
        raise PatchError("[site54] collapsedThinkingSnippet +0x90 形态漂移")
    if bytes(data[cts_fo + 0xAF : cts_fo + 0xB1]) != bytes.fromhex("c9c3"):
        raise PatchError("[site54] collapsedThinkingSnippet 结尾不是 leave;ret")
    if not (_is_call(0x9A, strip_fo) and _is_call(0xA0, collapse_fo) and _is_call(0xAA, fit_fo)):
        raise PatchError("[site54] collapsedThinkingSnippet 尾部 strip/collapse/fit 调用链漂移")
    if not (_is_call(0xB1, panic_fo) or bytes(data[cts_fo + 0xB1 : cts_fo + 0xB5]) == bytes.fromhex("31dbebe5")):
        raise PatchError("[site54] collapsedThinkingSnippet +0xb1 不是 panicBounds 桩")

    # +0x48: mov ecx,'\n' + NOP; 空行桩移到 +0xb1(原 bounds-panic 死点): xor ebx,ebx; jmp strip
    p_cts_head = b"\xb9" + struct.pack("<i", 0x0A) + b"\x90" * 7
    if len(p_cts_head) != 12:
        raise PatchError("[site54] head 补丁长度错误")
    p_cts_empty = bytes.fromhex("31db") + b"\xeb" + bytes([(cts_fo + 0x9A) - (cts_fo + 0xB5) & 0xFF]) + b"\x90\x90"
    if len(p_cts_empty) != 6:
        raise PatchError("[site54] empty 桩长度错误")

    p_cts_body = bytearray()
    p_cts_body += bytes.fromhex("4889c1")              # mov rcx,rax (首行长度=idx 或 len)
    p_cts_body += bytes.fromhex("488b442430")          # mov rax,[rsp+0x30] (串首)
    p_cts_body += bytes.fromhex("4885c9")              # test rcx,rcx
    p_cts_body += b"\x74\x00"                          # jz 空行桩
    jz_at = len(p_cts_body) - 1                        # rel8 操作数字节
    p_cts_body += bytes.fromhex("4889c7")              # mov rdi,rax
    p_cts_body += bytes.fromhex("4889ce")              # mov rsi,rcx
    lea_at = len(p_cts_body)
    p_cts_body += bytes.fromhex("488d1d") + b"\x00" * 4  # lea rbx,[rip+" ()"]
    p_cts_body += bytes.fromhex("6a0159")              # push 1; pop rcx
    p_cts_body += bytes.fromhex("4c8d4301")            # lea r8,[rbx+1]
    p_cts_body += bytes.fromhex("6a014159")            # push 1; pop r9
    p_cts_body += bytes.fromhex("31c0")                # xor eax,eax (tmpBuf=nil)
    p_cts_body += b"\x90" * (43 - len(p_cts_body))
    if len(p_cts_body) != 43:
        raise PatchError(f"[site54] body 补丁长度 {len(p_cts_body)} != 43")
    p_cts_body[jz_at] = ((cts_fo + 0xB1) - (cts_fo + 0x69 + 2)) & 0xFF
    # lea 位于 +0x71(7 字节): RIP 基准 = 下一条指令 +0x78; 先前的 +0x70/+0x77 会指向 "(" 而丢掉空格
    struct.pack_into("<i", p_cts_body, lea_at + 3, paren_va - (cts_va(0x71) + 7))

    # +0x54: LastIndex(s,"\n\n") 的调用点改调 strings.IndexByte(s,'\n') (同轴参数: AX/BX=串, CX=字节)
    p_cts_index = b"\xe8" + struct.pack("<i", va(idx_fo) - (cts_va(0x54) + 5))
    # +0x89: 顶替第二个 TrimSpace -> concatstring3(" (", 首行, ")")
    p_cts_call = b"\xe8" + struct.pack("<i", va(cat3_fo) - (cts_va(0x89) + 5))
    # +0x90: 无换行(idx<0)时取整串首行, 回 +0x5e 走同一包装
    p_cts_nowrap = (bytes.fromhex("488b442420")        # mov rax,[rsp+0x20] (len)
                    + b"\xeb" + bytes([(cts_fo + 0x5E) - (cts_fo + 0x97) & 0xFF])
                    + b"\x90" * 3)

    # B. 折叠路径入口: `movzx ecx,[rsp+0x22ab0]` 后跟 `test cl,cl; je folded`
    x_pat = bytes.fromhex("0fb68c24b02a0200")
    x_hits = []
    pos = sc_lo
    while True:
        k = data.find(x_pat, pos, sc_hi)
        if k < 0:
            break
        t = data.find(bytes.fromhex("84c90f84"), k + 8, k + 32)
        if t >= 0:
            x_hits.append(t)
        pos = k + 1
    x_hits = [t for t in x_hits if t > a_fo]  # 折叠判断在 token 判定之后(排除另一处同形分支)
    if len(x_hits) != 1:
        raise PatchError(f"[site54] 期望 1 个 expanded 分支判断, 实得 {len(x_hits)}")
    test_at = x_hits[0]
    folded_entry = va(test_at + 8) + struct.unpack_from("<i", data, test_at + 4)[0]
    folded_fo = pe_backend.rva_to_file_off(secs, folded_entry - IB)

    # 折叠行 Sprintf 装载块: 只在折叠路径区间内找 `mov ebx,5|6; lea rcx,[rsp+0x22a18|0x22a28]; mov edi,2|1; mov esi,edi`
    tails = (
        bytes.fromhex("bb05000000488d8c24182a0200bf0200000089fe"),
        bytes.fromhex("bb06000000488d8c24282a0200bf0100000089fe"),
        bytes.fromhex("bb07000000488d8c24282a0200bf0100000089fe"),   # 已补丁(尾随空格)
    )
    b_hits = []
    pos = folded_fo
    while True:
        found = min((k for t in tails for k in [data.find(t, pos, min(sc_hi, folded_fo + 0x400))] if k >= 0), default=-1)
        if found < 0:
            break
        lead = found - 7
        if data[lead : lead + 3] == bytes.fromhex("488d05"):
            b_hits.append(lead)
        pos = found + 1
    if len(b_hits) != 1:
        raise PatchError(f"[site54] 期望 1 个折叠行 Sprintf 装载块, 实得 {len(b_hits)}")
    b_fo = b_hits[0]

    blob = bytes(leaf) + fmt_bytes + paren_bytes
    blob = blob + b"\xcc" * (64 - len(blob))
    if len(blob) > 64:
        raise PatchError(f"[site54] cave blob {len(blob)}B > 64B")

    # A 站点: 9B -> jmp leaf + 4 NOP
    a_patch = b"\xe9" + struct.pack("<i", data_va - (va(a_fo) + 5)) + b"\x90" * 4
    # B 站点: 27B 等长重写: 格式 "∴ %s "(1 参) + 实参只取 header
    b_patch = (
        bytes.fromhex("488d05") + struct.pack("<i", fmt_va - (va(b_fo) + 7))
        + bytes.fromhex("bb07000000")                  # mov ebx,7 (含尾随空格)
        + bytes.fromhex("488d8c24282a0200")            # lea rcx,[rsp+0x22a28]
        + bytes.fromhex("bf01000000")                  # mov edi,1
        + bytes.fromhex("89fe")                        # mov esi,edi
    )
    return [
        ({"id": "site54_cave_data", "domain": "thinking-fold",
          "note": "#54 折叠态 leaf + '∴ %s' 格式串(字符串在代码 cave 内, 无绝对地址=>ASLR 安全)"},
         data_fo, blob),
        ({"id": "site54a_folded_prefix", "domain": "thinking-fold",
          "note": "#54a 折叠行格式改为 '∴ %s'(单参), 前缀 ∴ 来自 cave 格式串, 不改共享 '▸' 常量"},
         b_fo, b_patch),
        ({"id": "site54c_no_token_when_folded", "domain": "thinking-fold",
          "note": "#54c/d 折叠态/无 token 时走 'Thought for %s'; 仅 expanded 且有 token 才带 token 数"},
         a_fo, a_patch),
        ({"id": "site54i_snippet_head", "domain": "thinking-fold",
          "note": "#54i(1/4) collapsedThinkingSnippet: +0x48 mov ecx,'\\n'(+NOP), +0x54 改调 strings.IndexByte"},
         cts_fo + 0x48, bytes(p_cts_head)),
        ({"id": "site54i_snippet_empty", "domain": "thinking-fold",
          "note": "#54i 空行桩: 占用原 bounds-panic 死点 +0xb1 (xor ebx,ebx; jmp strip => \"\"), 不再挡顺行路径"},
         cts_fo + 0xB1, bytes(p_cts_empty)),
        ({"id": "site54i_snippet_body", "domain": "thinking-fold",
          "note": "#54i(2/4) 取首行 [0:idx] 并调 concatstring3(\" (\", 首行, \")\") —— 调用落在 stock 第二个 TrimSpace 的 call PC 上"},
         cts_fo + 0x5E, bytes(p_cts_body)),
        ({"id": "site54i_snippet_index", "domain": "thinking-fold",
          "note": "#54i(0/4) +0x54 调用点 LastIndex(s,\"\\n\\n\") -> strings.IndexByte(s,'\\n')"},
         cts_fo + 0x54, p_cts_index),
        ({"id": "site54i_snippet_wrap_call", "domain": "thinking-fold",
          "note": "#54i(3/4) +0x89 调用点改为 concatstring3(栈映射与 stock 同 PC)"},
         cts_fo + 0x89, p_cts_call),
        ({"id": "site54i_snippet_nowrap", "domain": "thinking-fold",
          "note": "#54i(4/4) idx<0(无换行)时取整串作首行, 回 +0x5e 统一包装"},
         cts_fo + 0x90, p_cts_nowrap),
    ]


# ---------------------------------------------------------------------------
# cache-keepalive 遥测组(strategy=keepalive_telemetry)
#
# 上游 macOS 版把 modelapiccpa 原生 keepalive 的内部状态打包成 52bit 整数, 经
# StatusLineData 尾部槽位(CacheKeepalive)暴露给 statusline.sh。Windows 版形态不同
# (细节见 references/windows-keepalive-telemetry.md):
#   - keepAlivePings 查两个远程 feature flag, 不调用 os.Getenv
#   - 写者 hook 只能落在 leave;ret 之前的 >=5B 可重放指令上
#   - 没有 __noptrbss 备用全局 -> 借用 .data 末页的活字节
# 本组是等价实现: 打包格式、会话亲和规则、四态语义与上游一致, 地址/编码按 x64 重排。
# ---------------------------------------------------------------------------

KEEPALIVE_G_HASH_RVA = 0xF6D3680  # lo32=轨迹 FNV, hi32=会话 FNV
KEEPALIVE_G_VAL_RVA = 0xF6D3688   # 打包后的遥测值
_GO_WALL_TO_INTERNAL = 0xDD7B17F80
_GO_UNIX_TO_INTERNAL = 0xE7791F700

# v1.5.18 实测的函数内偏移(hook 点/重放窗口)。升级版本时按 stock 字节校验失败重推导。
_KP_BODY_OFF = 0x18          # keepAlivePings: 保留 stock 序言, 从这里重写函数体
_KP_BODY_LEN = 78            # +0x18..+0x65(含 call os.Getenv 于 stock call PC +0x3a)
_KP_DONE_OFF = 0x44          # mov eax,edx; leave; ret 的落点
_KP_CALL_OFF = 0x3A - _KP_BODY_OFF  # stock `call` 在函数体内的偏移(栈映射按这个 PC 对齐)
_HOOKS = (
    # (站点 id, 函数符号, 函数内偏移, stock 窗口, state, 重放字节, 续跑偏移, 需跨 hook 保留的寄存器)
    # 注意: 该窗口 5B 含 `leave`(c9) 本身, 所以重放必须带上 leave, 续跑点落在
    # 窗口之后的 ret(+0x131)。曾把续跑点写成 +0x130(= 被 jmp 覆盖的 c9 字节),
    # 结果跳到指令中间, TUI 静默退出。
    ("keepalive_sched_hook", "scheduleNextPingLocked", 0x12C,
     "48894158c9", 1, "48894158c9", 0x131, ""),
    ("keepalive_ping_failed1", "keepAlivesPing", 0x194,
     "488b442468", 3, "488b442468", 0x199, ""),
    ("keepalive_ping_exhausted", "keepAlivesPing", 0x615,
     "488b9424d0000000", 2, "488b9424d0000000", 0x61D, ""),
    ("keepalive_ping_failed2", "keepAlivesPing", 0x685,
     "c644243700", 3, "c644243700", 0x68A, ""),
    ("keepalive_ping_failed3", "keepAlivesPing", 0x6C5,
     "c644243700", 3, "c644243700", 0x6CA, ""),
    ("keepalive_stop_hook", "keepAlivesStopLocked", 0x7A,
     "488b4c2440", 0, "488b4c2440", 0x7F, "rax,rbx"),
)
_PUSH_REG = {"rax": b"\x50", "rbx": b"\x53", "rcx": b"\x51", "rdx": b"\x52", "rsi": b"\x56", "rdi": b"\x57"}
_POP_REG = {"rax": b"\x58", "rbx": b"\x5b", "rcx": b"\x59", "rdx": b"\x5a", "rsi": b"\x5e", "rdi": b"\x5f"}
_BSL_HOOK_DELTA = 0x0FDF     # BuildStatusLineData: 48 89 c8 c9 c3
_BSL_HOOK_STOCK = "4889c8c9c3"
# 尾部槽位(StatusLineData+0x148)在 stock 里唯一的指针式读取点, 见 keepalive_field_consumer_nil
_BSL_FIELD_READ_DELTA = 0x08AA
_BSL_FIELD_READ_STOCK = "488bbf48010000"
_ENV_NAME = b"AGY_CACHE_MAX_TOUCHES"
_FIELD_NAME = b"CacheKeepalive"
_FIELD_TAG = b'json:"cache_keepalive,omitempty"'


class _X64Block:
    """x64 指令块装配器: raw 字节 + 标签 + 相对转移 fixup。

    input=本块起始 RVA; output=.build() 的机器码; 预期=fixup 在 build 时解析, 越界抛错。
    为什么不手算 disp: cave 里几十条相对跳转, 手算极易差一位(踩过), 标签化后交给
    x64codec 统一编码, 再用 capstone 反汇编复核。
    """

    _PUSH10 = bytes.fromhex("5053515256574150415141524153")
    _POP10 = bytes.fromhex("415b415a415941585f5e5a595b58")
    _PUSH9 = bytes.fromhex("53515256574150415141524153")
    _POP9 = bytes.fromhex("415b415a415941585f5e5a595b")

    def __init__(self, base_rva: int) -> None:
        self.base = base_rva
        self.buf = bytearray()
        self._labels: dict[str, int] = {}
        self._fix: list[tuple[str, int, object]] = []

    def raw(self, chunk: bytes) -> "_X64Block":
        self.buf += chunk
        return self

    def label(self, name: str) -> "_X64Block":
        if name in self._labels:
            raise PatchError(f"重复标签: {name}")
        self._labels[name] = len(self.buf)
        return self

    def jmp(self, target) -> "_X64Block":
        self._fix.append(("jmp", len(self.buf), target))
        self.buf += b"\xe9\0\0\0\0"
        return self

    def jcc(self, cond: str, target) -> "_X64Block":
        self._fix.append(("jcc", len(self.buf), (cond, target)))
        self.buf += b"\x0f\x80\0\0\0\0"
        return self

    def call(self, target) -> "_X64Block":
        self._fix.append(("call", len(self.buf), target))
        self.buf += b"\xe8\0\0\0\0"
        return self

    def lea(self, rd: int, target) -> "_X64Block":
        """lea r64,[rip+disp32]; target=绝对 RVA 或本块标签。"""
        self._fix.append(("lea", len(self.buf), (rd, target)))
        self.buf += b"\x48\x8d\x05\0\0\0\0"
        return self

    def jmp_r11(self) -> "_X64Block":
        """jmp r11: 共享 cave 返回各 hook 续点(不压栈 => 不破坏帧/栈映射)。"""
        return self.raw(b"\x41\xff\xe3")

    def rva(self, target) -> int:
        if isinstance(target, int):
            return target
        return self.base + self._labels[target]

    def build(self) -> bytes:
        out = bytearray(self.buf)
        for kind, at, target in self._fix:
            src = self.base + at
            if kind == "jcc":
                cond, dst = target
                out[at : at + 6] = x64codec.jcc_rel32(cond, src, self.rva(dst))
            elif kind == "lea":
                rd, dst = target
                dest = self.rva(dst)
                disp = dest - (src + 7)
                if not -(1 << 31) <= disp < (1 << 31):
                    raise PatchError(f"lea rip 目标越界: {dest:#x}")
                rex = 0x48 | (0x04 if rd >= 8 else 0)
                out[at : at + 7] = bytes([rex, 0x8D, ((rd & 7) << 3) | 0x05]) + struct.pack("<i", disp)
            else:
                enc = x64codec.jmp_rel32 if kind == "jmp" else x64codec.call_rel32
                out[at : at + 5] = enc(src, self.rva(target))
        return bytes(out)


def _scan_rip_leas_any(data: bytes, secs, lo: int, hi: int) -> list[tuple[int, int, int]]:
    """扫 lea r64,[rip+disp32]。input=范围; output=[(指令fo, 目标VA, 寄存器号)]。"""
    out = []
    for i in range(lo, hi - 6):
        if data[i] in (0x48, 0x49, 0x4C, 0x4D) and data[i + 1] == 0x8D and (data[i + 2] & 0xC7) == 0x05:
            rd = ((data[i] >> 2) & 1) * 8 + ((data[i + 2] >> 3) & 7)
            disp = struct.unpack_from("<i", data, i + 3)[0]
            out.append((i, _IMAGE_BASE + pe_backend.file_off_to_rva(secs, i) + 7 + disp, rd))
    return out


def _go_name_record(data: bytes, name: bytes) -> int:
    """定位 abi.Name 记录 fo: [hdr][len][name]...; 预期=唯一, 否则报错。"""
    hits, pos = [], 0
    while True:
        i = data.find(name, pos)
        if i < 0:
            break
        if i >= 2 and data[i - 1] == len(name):
            hits.append(i - 2)
        pos = i + 1
    if len(hits) != 1:
        raise PatchError(f"abi.Name {name!r} 记录命中 {len(hits)} 处(期望1)")
    return hits[0]


def _go_struct_type(data: bytes, secs, name: bytes, types_base_fo: int) -> tuple[int, int, int, list[tuple[int, bytes, int, int, int]]]:
    """按名字读 Go StructType 元数据。

    input=数据/段表/类型名(不带 */types_base 的 file offset;
    output=(desc_fo, size, ptrbytes, [(slot_fo, name, type_va, byte_off, name_va)...]);
    预期=唯一命中(desc%8==0 且 kind==struct), 否则给人话报错。
    """
    rec = _go_name_record(data, name)
    noff = struct.pack("<i", rec - types_base_fo)
    rdata = next(s for s in secs if s.name == ".rdata")
    lo, hi = rdata.raw_ptr, rdata.raw_ptr + rdata.raw_size
    descs, pos = [], lo
    while True:
        p = data.find(noff, pos, hi)
        if p < 0:
            break
        desc = p - 40
        if desc >= lo and desc % 8 == 0 and (data[desc + 23] & 0x1F) == 0x19 and (data[desc + 20] & 0x02):
            descs.append(desc)
        pos = p + 1
    if len(descs) != 1:
        raise PatchError(f"类型 {name!r} 描述符命中 {len(descs)} 处(期望1)")
    desc = descs[0]
    size, ptrb = struct.unpack_from("<QQ", data, desc)
    fptr, flen, fcap = struct.unpack_from("<QQQ", data, desc + 56)
    if not (0 < flen <= 512 and fcap >= flen):
        raise PatchError(f"类型 {name!r} 字段切片异常: len={flen} cap={fcap}")
    foff = pe_backend.rva_to_file_off(secs, fptr - _IMAGE_BASE)
    fields = []
    for i in range(flen):
        slot = foff + i * 24
        nm_va, ty_va, byte_off = struct.unpack_from("<QQQ", data, slot)
        nm_fo = pe_backend.rva_to_file_off(secs, nm_va - _IMAGE_BASE)
        nlen = data[nm_fo + 1]
        fields.append((slot, bytes(data[nm_fo + 2 : nm_fo + 2 + nlen]), ty_va, byte_off, nm_va))
    return desc, size, ptrb, fields


def _go_types_base(data: bytes, secs, funcs: dict[str, tuple[int, int]]) -> int:
    """由 tea.RequestBackgroundColor 返回的类型描述符反推 moduledata.types 的首地址(fo)。"""
    lo, hi = funcs["RequestBackgroundColor"]
    leas = _scan_rip_leas_any(data, secs, lo, min(hi, lo + 0x80))
    if not leas:
        raise PatchError("tea.RequestBackgroundColor 里找不到类型描述符的 lea")
    desc_fo = pe_backend.rva_to_file_off(secs, leas[0][1] - _IMAGE_BASE)
    str_off = struct.unpack_from("<i", data, desc_fo + 40)[0]
    rec = _go_name_record(data, b"*tea.backgroundColorMsg")
    types_base = rec - str_off
    if types_base < 0:
        raise PatchError("types_base 反推为负数(Str 偏移异常)")
    return types_base


def _resolve_keepalive(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """cache-keepalive 组: 把原生 keepalive 遥测暴露到 types.StatusLineData.CacheKeepalive。

    input=PE 字节 + 符号表; output=[(站点配置, 文件偏移, 补丁字节)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错而不是猜。
    """
    secs = pe_backend.parse_pe_sections(data)
    need = ("keepAlivePings", "scheduleNextPingLocked", "keepAlivesPing",
            "keepAlivesStopLocked", "BuildStatusLineData", "trimLastBlock", "osGetenv")
    missing = [n for n in need if n not in funcs]
    if missing:
        raise PatchError(f"cache-keepalive 缺少符号: {missing}")

    types_base = _go_types_base(data, secs, funcs)
    _, sl_size, sl_ptrb, sl_fields = _go_struct_type(data, secs, b"*types.StatusLineData", types_base)
    _ka_desc, _ka_size, _, ka_fields = _go_struct_type(data, secs, b"*modelapiccpa.keepAlive", types_base)
    ka_map = {nm: off for _, nm, _, off, _ in ka_fields}
    for nm in (b"refreshedAt", b"pingsSent", b"pingsLeft"):
        if nm not in ka_map:
            raise PatchError(f"modelapiccpa.keepAlive 缺字段 {nm!r}: {[n.decode() for n in ka_map]}")
    ref_off, sent_off, left_off = ka_map[b"refreshedAt"], ka_map[b"pingsSent"], ka_map[b"pingsLeft"]
    sl_by_name = {nm: (ty, off) for _, nm, ty, off, _ in sl_fields}
    if b"SessionID" not in sl_by_name or b"TerminalWidth" not in sl_by_name:
        raise PatchError("types.StatusLineData 缺 SessionID 或 TerminalWidth")
    session_id_off = sl_by_name[b"SessionID"][1]
    int_type_va = sl_by_name[b"TerminalWidth"][0]
    last_slot, last_nm, last_ty_va, keepalive_field_off, last_name_va = sl_fields[-1]
    if last_nm not in (b"statusLineDataInternal", b"CacheKeepalive"):
        raise PatchError(f"StatusLineData 尾部槽位名字异常: {last_nm!r}")
    if keepalive_field_off < sl_ptrb or keepalive_field_off + 8 > sl_size:
        raise PatchError(
            f"StatusLineData 尾部槽位不可用: off={hex(keepalive_field_off)} ptrb={hex(sl_ptrb)} size={hex(sl_size)}"
        )
    if sent_off % 8 or left_off % 8:
        raise PatchError(f"keepAlive 字段未对齐: sent={hex(sent_off)} left={hex(left_off)}")

    tlb_lo, tlb_hi = funcs["trimLastBlock"]
    cave_base_rva = pe_backend.file_off_to_rva(secs, tlb_lo)
    kp_lo, kp_hi = funcs["keepAlivePings"]
    kp_body_fo = kp_lo + _KP_BODY_OFF
    kp_done_rva = pe_backend.file_off_to_rva(secs, kp_lo + _KP_DONE_OFF)
    osgetenv_rva = pe_backend.file_off_to_rva(secs, funcs["osGetenv"][0])

    blk = _X64Block(cave_base_rva)

    # 1) 共享写者入口: 输入 ecx=state r11=续点; 参数自取(rsi/rdx=轨迹 rdi=*keepAlive)。
    #    保存/恢复寄存器的 push10/pop10 也放在这里(6 个桩共用), 省下 cave 空间。
    blk.label("writer")
    blk.raw(_X64Block._PUSH10)
    blk.raw(b"\x44\x89\xc9")                       # mov ecx,r9d(状态由桩经 r9d 传来)
    blk.raw(b"\x48\x8b\x75\x18")                   # mov rsi,[rbp+0x18](轨迹 ptr)
    blk.raw(b"\x48\x8b\x55\x20")                   # mov rdx,[rbp+0x20](轨迹 len)
    blk.raw(b"\x85\xc9")                           # test ecx,ecx
    blk.jcc("e", "w_zentry")
    blk.raw(b"\x48\x8b\x7d\x28")                   # mov rdi,[rbp+0x28](entry *keepAlive)
    blk.jmp("w_body")
    blk.label("w_zentry")
    blk.raw(b"\x31\xff")                           # xor edi,edi(清态没有 entry 参数)
    blk.label("w_body")
    blk.raw(b"\x48\x85\xd2")                       # test rdx,rdx
    blk.jcc("e", "w_ret")
    blk.raw(b"\xb8\xc5\x9d\x1c\x81")               # mov eax,0x811c9dc5
    blk.raw(b"\x41\xb8\x93\x01\x00\x01")           # mov r8d,0x01000193
    blk.label("w_loop")
    blk.raw(b"\x44\x0f\xb6\x0e")                   # movzx r9d,[rsi]
    blk.raw(b"\x48\xff\xc6")                       # inc rsi
    blk.raw(b"\x44\x31\xc8")                       # xor eax,r9d
    blk.raw(b"\x41\x0f\xaf\xc0")                   # imul eax,r8d
    blk.raw(b"\x48\xff\xca")                       # dec rdx
    blk.jcc("ne", "w_loop")
    blk.raw(b"\x85\xc0")                           # test eax,eax
    blk.jcc("ne", "w_h")
    blk.raw(b"\xb8\x01\x00\x00\x00")               # mov eax,1(0 哈希换成 1, 与上游一致)
    blk.label("w_h")
    blk.lea(10, KEEPALIVE_G_HASH_RVA)              # lea r10,[rip+g_hash]
    blk.raw(b"\x85\xc9")                           # test ecx,ecx
    blk.jcc("e", "w_clear")
    blk.raw(b"\x48\x85\xff")                       # test rdi,rdi
    blk.jcc("e", "w_ret")
    blk.raw(b"\x48\x8b\x5f" + bytes([sent_off]))   # mov rbx,[rdi+sent_off]
    blk.raw(b"\x48\x85\xdb")                       # test rbx,rbx
    blk.jcc("ne", "w_verify")
    blk.raw(b"\x41\x89\x02")                       # mov [r10],eax(新一轮认领 lo32)
    blk.jmp("w_pack")
    blk.label("w_verify")
    blk.raw(b"\x41\x3b\x02")                       # cmp eax,[r10]
    blk.jcc("ne", "w_ret")                         # 旧会话的迟到 ping -> 忽略
    blk.label("w_pack")
    blk.raw(b"\x48\x8b\x47" + bytes([ref_off]))    # mov rax,[rdi+ref_off](wall)
    blk.raw(b"\x4c\x8b\x47" + bytes([ref_off + 8]))# mov r8,[rdi+ref_off+8](ext)
    blk.raw(b"\x48\x0f\xba\xe0\x3f")               # bt rax,63(单调时钟标记)
    blk.jcc("nc", "w_nomono")
    blk.raw(b"\x48\xc1\xe8\x1e")                   # shr rax,30
    blk.raw(b"\x48\xc1\xe0\x1f")                   # shl rax,31
    blk.raw(b"\x48\xc1\xe8\x1f")                   # shr rax,31 (取低 33 位)
    blk.raw(b"\x49\xb9" + struct.pack("<Q", _GO_WALL_TO_INTERNAL))  # mov r9,wallToInternal
    blk.raw(b"\x4c\x01\xc8")                       # add rax,r9
    # 注意: 单调分支不能加 ext! ext 是单调时钟读数(进程启动 ns), Go sec()=wallToInternal+sec1885;
    # 曾多加 ext 致 ts=未来 194 年 -> statusline TTL 倒计时 102353381.6m(实测精确对上 uptime≈6.14s)
    blk.jmp("w_ts")
    blk.label("w_nomono")
    blk.raw(b"\x4c\x89\xc0")                       # mov rax,r8(无单调标记 -> 直接用 ext)
    blk.label("w_ts")
    blk.raw(b"\x49\xb9" + struct.pack("<Q", _GO_UNIX_TO_INTERNAL))  # mov r9,unixToInternal
    blk.raw(b"\x4c\x29\xc8")                       # sub rax,r9
    blk.raw(b"\x45\x31\xc0")                       # xor r8d,r8d
    blk.raw(b"\x48\x85\xc0")                       # test rax,rax
    blk.raw(b"\x49\x0f\x48\xc0")                   # cmovs rax,r8(负值夹到 0)
    blk.raw(b"\x48\xc1\xe0\x1e")                   # shl rax,30
    blk.raw(b"\x48\xc1\xe8\x1e")                   # shr rax,30 (34 位)
    for delta in (sent_off, left_off):
        shl = 34 if delta == sent_off else 42
        blk.raw(b"\x48\x8b\x5f" + bytes([delta]))  # mov rbx,[rdi+field]
        blk.raw(b"\x45\x31\xc0")                   # xor r8d,r8d
        blk.raw(b"\x48\x85\xdb")                   # test rbx,rbx
        blk.raw(b"\x49\x0f\x48\xd8")               # cmovs rbx,r8
        blk.raw(b"\x41\xb9\xff\x00\x00\x00")       # mov r9d,255
        blk.raw(b"\x48\x81\xfb\xff\x00\x00\x00")   # cmp rbx,255
        blk.raw(b"\x49\x0f\x47\xd9")               # cmova rbx,r9
        blk.raw(b"\x48\xc1\xe3" + bytes([shl]))    # shl rbx,34/42
        blk.raw(b"\x48\x09\xd8")                   # or rax,rbx
    blk.raw(b"\x89\xcb")                           # mov ebx,ecx
    blk.raw(b"\x83\xe3\x03")                       # and ebx,3
    blk.raw(b"\x48\xc1\xe3\x32")                   # shl rbx,50
    blk.raw(b"\x48\x09\xd8")                       # or rax,rbx
    blk.raw(b"\x49\x89\x42\x08")                   # mov [r10+8],rax
    blk.jmp("w_ret")
    blk.label("w_clear")
    blk.raw(b"\x41\x3b\x02")                       # cmp eax,[r10](只清自己那条轨迹)
    blk.jcc("ne", "w_ret")
    blk.raw(b"\x49\xc7\x42\x08\x00\x00\x00\x00")   # mov qword [r10+8],0
    blk.label("w_ret")
    blk.raw(_X64Block._POP10)
    blk.jmp_r11()

    # 2) StatusLineData 读侧: 输入 rax=*StatusLineData(须保持不变) r11=续点。
    #    首次见到非空 SessionID 就认领 hi32 且不清 Turn 1 遥测;/new、/resume 切会话才清。
    blk.label("sl_read")
    blk.raw(b"\x48\x85\xc0")                       # test rax,rax
    blk.jcc("e", "sl_ret")
    blk.raw(b"\x48\x8b\x70" + bytes([session_id_off]))      # mov rsi,[rax+SessionID]
    blk.raw(b"\x48\x8b\x50" + bytes([session_id_off + 8]))  # mov rdx,[rax+SessionID+8]
    blk.raw(b"\x48\x85\xd2")                       # test rdx,rdx
    blk.jcc("e", "sl_ret")
    blk.raw(b"\xbb\xc5\x9d\x1c\x81")               # mov ebx,0x811c9dc5
    blk.raw(b"\x41\xb8\x93\x01\x00\x01")           # mov r8d,0x01000193
    blk.label("sl_loop")
    blk.raw(b"\x44\x0f\xb6\x0e")                   # movzx r9d,[rsi]
    blk.raw(b"\x48\xff\xc6")                       # inc rsi
    blk.raw(b"\x44\x31\xcb")                       # xor ebx,r9d
    blk.raw(b"\x41\x0f\xaf\xd8")                   # imul ebx,r8d
    blk.raw(b"\x48\xff\xca")                       # dec rdx
    blk.jcc("ne", "sl_loop")
    blk.raw(b"\x85\xdb")                           # test ebx,ebx
    blk.jcc("ne", "sl_h")
    blk.raw(b"\xbb\x01\x00\x00\x00")               # mov ebx,1
    blk.label("sl_h")
    blk.lea(10, KEEPALIVE_G_HASH_RVA)
    blk.raw(b"\x41\x8b\x4a\x04")                   # mov ecx,[r10+4]
    blk.raw(b"\x85\xc9")                           # test ecx,ecx
    blk.jcc("e", "sl_claim")
    blk.raw(b"\x39\xd9")                           # cmp ecx,ebx
    blk.jcc("e", "sl_match")
    blk.raw(b"\x41\x89\x5a\x04")                   # mov [r10+4],ebx(换会话)
    blk.raw(b"\x41\xc7\x02\x00\x00\x00\x00")       # mov dword [r10],0
    blk.raw(b"\x49\xc7\x42\x08\x00\x00\x00\x00")   # mov qword [r10+8],0
    blk.jmp("sl_ret")
    blk.label("sl_claim")
    blk.raw(b"\x41\x89\x5a\x04")                   # mov [r10+4],ebx(认领但不抢遥测)
    blk.label("sl_match")
    blk.raw(b"\x4d\x8b\x42\x08")                   # mov r8,[r10+8]
    blk.raw(b"\x4c\x89\x80" + struct.pack("<I", keepalive_field_off))  # mov [rax+0x148],r8
    blk.label("sl_ret")
    blk.jmp_r11()

    # 3) AGY_CACHE_MAX_TOUCHES 解析: 默认 4 / 一位数字 / 两位数字, 非数字=0(禁用)。
    blk.label("parse")
    blk.raw(b"\xba\x04\x00\x00\x00")               # mov edx,4
    blk.raw(b"\x48\x85\xdb")                       # test rbx,rbx
    blk.jcc("e", "p_done")
    blk.raw(b"\x0f\xb6\x08")                       # movzx ecx,[rax]
    blk.raw(b"\x31\xd2")                           # xor edx,edx
    blk.raw(b"\x83\xe9\x30")                       # sub ecx,0x30
    blk.raw(b"\x83\xf9\x09")                       # cmp ecx,9
    blk.jcc("a", "p_done")
    blk.raw(b"\x89\xca")                           # mov edx,ecx
    blk.raw(b"\x48\x83\xfb\x01")                   # cmp rbx,1
    blk.jcc("e", "p_done")
    blk.raw(b"\x0f\xb6\x48\x01")                   # movzx ecx,[rax+1]
    blk.raw(b"\x83\xe9\x30")                       # sub ecx,0x30
    blk.raw(b"\x83\xf9\x09")                       # cmp ecx,9
    blk.jcc("a", "p_done")
    blk.raw(b"\x6b\xd2\x0a")                       # imul edx,edx,10
    blk.raw(b"\x01\xca")                           # add edx,ecx
    blk.label("p_done")
    blk.jmp(kp_done_rva)

    # 4) 六个写者 hook 桩: 只装 state(经 r9d, 不能用 ecx —— 桩在 push10 之前执行,
    #    ecx 在被 hook 函数里可能正持有重放指令要用的指针, 例如 scheduleNextPingLocked
    #    的 `mov [rcx+0x58],rax`) + 续点; 保存寄存器与取参数都在共享写者里。
    for sid, sym, delta, stock_hex, state, replay_hex, resume, _saves in _HOOKS:
        blk.label(sid)
        blk.lea(11, sid + "_cont")                 # lea r11,[rip+续点]
        blk.raw(b"\x41\xb9" + struct.pack("<I", state))  # mov r9d,state
        blk.jmp("writer")
        blk.label(sid + "_cont")
        blk.raw(bytes.fromhex(replay_hex))
        blk.jmp(pe_backend.file_off_to_rva(secs, funcs[sym][0] + resume))

    # 5) BuildStatusLineData 收尾 hook: 重放 mov rax,rcx 后走读侧, 再 leave;ret。
    #    只需保持 rax(返回值) —— 读侧全程不碰 rax, 其余寄存器都是调用者保存的, 函数即将返回。
    bsl_lo = funcs["BuildStatusLineData"][0]
    bsl_fo = bsl_lo + _BSL_HOOK_DELTA
    blk.label("bsl_hook")
    blk.raw(b"\x48\x89\xc8")                       # mov rax,rcx(重放)
    blk.lea(11, "bsl_cont")
    blk.jmp("sl_read")
    blk.label("bsl_cont")
    blk.raw(b"\xc9\xc3")                           # leave; ret

    # 6) 只读常量: 环境变量名 + 注入的 abi.Name 记录。
    blk.label("env_name")
    blk.raw(_ENV_NAME)
    blk.raw(b"\x00" * ((4 - len(_ENV_NAME) % 4) % 4))
    blk.label("abi_name")
    blk.raw(bytes([0x03, len(_FIELD_NAME)]) + _FIELD_NAME + bytes([len(_FIELD_TAG)]) + _FIELD_TAG)
    blk.raw(b"\x00" * ((4 - (len(_FIELD_NAME) + len(_FIELD_TAG) + 2) % 4) % 4))

    env_rva = blk.rva("env_name")
    parse_rva = blk.rva("parse")
    abi_name_va = _IMAGE_BASE + blk.rva("abi_name")
    cave = blk.build()
    if len(cave) > tlb_hi - tlb_lo:
        raise PatchError(f"keepalive cave 需要 {len(cave)}B, trimLastBlock 只有 {tlb_hi - tlb_lo}B")

    # 7) keepAlivePings 函数体: 保留 stock 序言, 在 stock call PC(+0x3a) 处调用 os.Getenv,
    #    然后跳到 cave 里的解析器。call PC 落回原位是刻意的: 返回 PC(+0x3f) 的栈映射就是
    #    stock 那个 call 的映射, GC 扫帧不会错位。解析完回 +0x44 走 mov eax,edx; leave; ret。
    kpb = _X64Block(pe_backend.file_off_to_rva(secs, kp_body_fo))
    kpb.lea(0, env_rva)                            # lea rax,[rip+AGY_CACHE_MAX_TOUCHES]
    kpb.raw(b"\xbb" + struct.pack("<I", len(_ENV_NAME)))  # mov ebx,len
    pad = _KP_CALL_OFF - len(kpb.buf)
    if pad < 0:
        raise PatchError(f"keepAlivePings 前置指令过长, 无法对齐 stock call PC: {pad}")
    kpb.raw(b"\x90" * pad)
    kpb.call(osgetenv_rva)                         # call os.Getenv(与 stock 同 PC)
    kpb.jmp(parse_rva)                             # jmp cave 解析器
    kpb.raw(b"\x89\xd0")                           # mov eax,edx(解析结果)
    kpb.raw(b"\xc9\xc3")                           # leave; ret
    body = kpb.build()
    if len(body) > _KP_BODY_LEN:
        raise PatchError(f"keepAlivePings 新函数体 {len(body)}B 超过窗口 {_KP_BODY_LEN}B")
    body += b"\x90" * (_KP_BODY_LEN - len(body))

    sites: list[tuple[dict, int, bytes]] = []

    def _mk(sid: str, note: str, off: int, stock: bytes, patched: bytes) -> None:
        cur = bytes(data[off : off + len(patched)])
        if len(stock) != len(patched):
            raise PatchError(f"[{sid}] stock/patched 长度不一致")
        if cur != stock and cur != patched:
            raise PatchError(
                f"[{sid}] 字节漂移@{hex(off)}: 期望 {stock.hex()} 或已补丁 {patched.hex()}, 实际 {cur.hex()}"
            )
        sites.append(({"id": sid, "domain": "cache-keepalive", "note": note}, off, patched))

    # 8) cave 本体: trimLastBlock 的唯一 caller 已被 NOP, 整个函数体可当 helper 与常量区。
    #    幂等: 已补丁时 cur == cave, 仍要把这个站点报出来(否则重解析会少一个站点, 计数漂移)。
    cur = bytes(data[tlb_lo : tlb_lo + len(cave)])
    if cur != cave and bytes(data[tlb_lo : tlb_lo + 4]) != bytes.fromhex("493b6610"):
        raise PatchError(f"trimLastBlock 序言漂移@{hex(tlb_lo)}: {data[tlb_lo:tlb_lo+4].hex()}")
    sites.append((
        {"id": "keepalive_cave", "domain": "cache-keepalive",
         "note": "modelapiccpa.trimLastBlock -> keepalive 遥测写者/读侧/解析器与 CacheKeepalive abi.Name"},
        tlb_lo, cave,
    ))

    _mk("keepalive_pings_env",
        "modelapiccpa.keepAlivePings -> 读 AGY_CACHE_MAX_TOUCHES(默认 4, 0 禁用)",
        kp_body_fo, bytes.fromhex(
            "4885c0742748895c24304889442428488b50504889d8488d1d8d570101b91e000000ffd2"
            "0f1f400084c0750431c0c9c3488b542428488b5230488b442430488d1dc8380301b92100"
            "0000ffd2c9c3"),
        body)

    # 9) StatusLineData 尾部槽位 -> CacheKeepalive(替换 StructField 的 Name/Typ 指针)。
    orig_sf = struct.pack("<QQ", last_name_va, last_ty_va)
    patched_sf = struct.pack("<QQ", abi_name_va, int_type_va)
    _mk("keepalive_field_inject",
        'types.StatusLineData -> 尾部槽位映射为 CacheKeepalive `json:"cache_keepalive,omitempty"`',
        last_slot, orig_sf, patched_sf)

    # 10) 六个写者 hook + BuildStatusLineData 收尾 hook(全部 5B/8B 等长, 重放后回跳)。
    for sid, sym, delta, stock_hex, state, replay_hex, resume, _saves in _HOOKS:
        stock = bytes.fromhex(stock_hex)
        patched = x64codec.jmp_rel32(pe_backend.file_off_to_rva(secs, funcs[sym][0] + delta), blk.rva(sid))
        patched += b"\x90" * (len(stock) - len(patched))
        _mk(sid, f"{sym} -> 发布 keepalive 遥测(state={state})", funcs[sym][0] + delta, stock, patched)

    bsl_stock = bytes.fromhex(_BSL_HOOK_STOCK)
    bsl_patch = x64codec.jmp_rel32(pe_backend.file_off_to_rva(secs, bsl_fo), blk.rva("bsl_hook"))
    _mk("keepalive_bsl_hook",
        "store.BuildStatusLineData -> 从进程内遥测填充 StatusLineData.CacheKeepalive",
        bsl_fo, bsl_stock, bsl_patch)

    # 11) 尾部槽位在 stock 里是零大小空结构(恒为零), 但 BuildStatusLineData 有一处把它当指针解引用。
    #     把该唯一读取点固定为 nil => 与 stock 行为完全一致, 槽位才真正空闲可承载打包值。
    _mk("keepalive_field_consumer_nil",
        "store.BuildStatusLineData -> 尾部槽位的指针式读取固定为 nil(等价 stock 的空值语义)",
        bsl_lo + _BSL_FIELD_READ_DELTA, bytes.fromhex(_BSL_FIELD_READ_STOCK),
        bytes.fromhex("31ff9090909090"))

    return sites


# #2/#3a: keepalive 的两处路由。形状留在代码里, 定位走"函数内唯一序列 + 自描述 magic",
# 使 apply 前后(original / patched 两种形态)都能重新定位 -> 幂等。
_K2_HEAD = bytes.fromhex("4885c0")              # test rax,rax            (resolver 返回的 provider)
_K2_STOCK = bytes.fromhex("31c031c9eb5e")       # xor eax,eax; xor ecx,ecx; jmp past keepAlivePings
_K2_MAGIC = b"K2\x01"
_K2_STUB_LEN = 17                                # 见下方装配
_K3_HEAD = bytes.fromhex("4084f60f85")          # test sil,sil; jne early_ret
_K3_NOP_MAGIC = b"K3\x01"


def _resolve_keepalive_routing(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#2/#3a: nil FeatureProvider 也走 keepAlivePings; 带 parent_cascade_id 的 subagent 一律跳过 keepalive。

    input=PE 字节 + 符号表; output=[(stub, fo, 字节), (重定向, fo, 字节), (subagent 跳过, fo, 字节)];
    预期=stock 与已补丁二进制都能定位, 结构不符时报错。

    等价依据(上游):
      #2  Generate 在 keepAlivePings 前用 cbnz 守卫 resolver/FeatureProvider 为 nil 的情况, 上游把
          "nil 就跳过去"改成 "把 provider 槽清 nil、credits 置 0, 再直接跳到 keepAlivePings 调用"。
          x64 里 provider 槽是 [rsp+0x40]/[rsp+0x70], credits 字节是 [rsp+0x37]; 这里同样清零两个槽,
          再跳到 `mov [rsp+0x37],al`(al 由 xor 得 0), 让 stock 的 call 序列原样执行。
      #3a  beforeRequest 里 parent_cascade_id 非空才走到 `test sil,sil; jne early_ret`; 上游把那条
          条件分支改成无条件 early return, 等于"所有 subagent 都不注册 keepalive"。
    """
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    for sym in ("ccpaGenerate", "keepAlivePings", "keepAlivesBeforeRequest"):
        if sym not in funcs:
            raise PatchError(f"[keepalive_routing] 缺少符号 {sym}")
    gen_lo, gen_hi = funcs["ccpaGenerate"]
    brq_lo, brq_hi = funcs["keepAlivesBeforeRequest"]

    sites: list[tuple[dict, int, bytes]] = []

    # --- #2: nil provider 也走 keepAlivePings ---
    kp_calls = _calls_to(data, gen_lo, gen_hi, funcs["keepAlivePings"][0])
    if len(kp_calls) != 1:
        raise PatchError(f"[#2] Generate 里 keepAlivePings 调用点 {len(kp_calls)} 处(期望1)")
    kp_call = kp_calls[0]
    stage_fo = kp_call - 0x0E                        # `mov [rsp+0x37],al` (call 前 0xE: movzx/mov 序列之前)
    if bytes(data[stage_fo : stage_fo + 4]) != bytes.fromhex("88442437"):
        raise PatchError(f"[#2] keepAlivePings 前不是 credits 落槽: {data[stage_fo:stage_fo + 4].hex()}")

    guards = [
        k for k in range(gen_lo, gen_hi - len(_K2_HEAD))
        if bytes(data[k : k + len(_K2_HEAD)]) == _K2_HEAD
        and (bytes(data[k + 3 : k + 5]) == b"\x75\x06" or data[k + 3] == 0xE9)
    ]
    if len(guards) != 1:
        raise PatchError(f"[#2] test rax,rax 守卫 {len(guards)} 处(期望1): {[hex(g) for g in guards]}")
    guard_fo = guards[0] + 3                          # 分支指令起点
    reg_fo = guard_fo + 2                             # 6 字节回退段起点(=原 xor 序列)
    magic_at = data.find(_K2_MAGIC, gen_lo, gen_hi)
    if data[reg_fo] == 0xE9:
        # 已补丁: 回退段被 jmp 覆盖(守卫的 jne 仍在, 只改它落下来的路径)
        if magic_at < 0:
            raise PatchError("[#2] 已重定向但找不到 stub magic")
        stub_fo = magic_at - _K2_STUB_LEN
        jmp_rel = struct.unpack_from("<i", data, reg_fo + 1)[0]
        if stub_fo != pe_backend.rva_to_file_off(secs, rva(reg_fo) + 5 + jmp_rel):
            raise PatchError("[#2] 重定向目标与 stub 位置不一致")
    else:
        if bytes(data[reg_fo : reg_fo + len(_K2_STOCK)]) != _K2_STOCK:
            raise PatchError(f"[#2] 回退段字节异常: {data[reg_fo:reg_fo + 6].hex()}")
        if magic_at >= 0:
            raise PatchError("[#2] 未重定向却存在 stub magic")
        stub_fo = _find_fn_padding(data, gen_hi, _K2_STUB_LEN + len(_K2_MAGIC))
        if bytes(data[stub_fo : stub_fo + _K2_STUB_LEN + len(_K2_MAGIC)]) != b"\xcc" * (_K2_STUB_LEN + len(_K2_MAGIC)):
            raise PatchError(f"[#2] stub 落点不是 INT3 填充@{hex(stub_fo)}")

    stub_rva = rva(stub_fo)
    blk = _X64Block(stub_rva)
    blk.raw(b"\x31\xc0")                              # xor eax,eax
    blk.raw(b"\x48\x89\x44\x24\x40")                  # mov [rsp+0x40],rax  (provider 的 itab 槽)
    blk.raw(b"\x48\x89\x44\x24\x70")                  # mov [rsp+0x70],rax  (provider 的 data 槽)
    blk.jmp(rva(stage_fo))                            # 回到 stock: mov [rsp+0x37],al; 重载槽; call keepAlivePings
    stub = blk.build()
    if len(stub) != _K2_STUB_LEN:
        raise PatchError(f"[#2] stub 长度 {len(stub)} != {_K2_STUB_LEN}")
    sites.append(({"id": "keepalive_nil_provider_stub", "domain": "cache-keepalive",
                   "note": "#2 stub: 把 provider 槽清 nil 并回到 stock 的 credits 落槽 + keepAlivePings 调用"},
                  stub_fo, stub + _K2_MAGIC))
    redirect2 = x64codec.jmp_rel32(_IMAGE_BASE + rva(reg_fo), _IMAGE_BASE + stub_rva) + b"\x90"
    sites.append(({"id": "keepalive_nil_provider_routing", "domain": "cache-keepalive",
                   "note": "#2 modelapiccpa.(*Client).Generate -> nil FeatureProvider 也注册 keepalive(上游把 nil 守卫改成直通)"},
                  reg_fo, redirect2))

    # --- #3a: subagent 一律跳过 keepalive ---
    magic3 = data.find(_K3_NOP_MAGIC, brq_lo, brq_hi)
    if magic3 >= 0:
        skip_fo = magic3 - 5
        if data[skip_fo] != 0xE9:
            raise PatchError(f"[#3a] magic 前不是 jmp: {data[skip_fo:skip_fo + 5].hex()}")
        early = skip_fo + 5 + struct.unpack_from("<i", data, skip_fo + 1)[0]
    else:
        hits = [k for k in range(brq_lo, brq_hi)
                if bytes(data[k : k + len(_K3_HEAD)]) == _K3_HEAD]
        if len(hits) != 1:
            raise PatchError(f"[#3a] test sil,sil 守卫 {len(hits)} 处(期望1): {[hex(h) for h in hits]}")
        skip_fo = hits[0]
        early = skip_fo + 9 + struct.unpack_from("<i", data, skip_fo + 5)[0]
    if not (brq_lo <= early < brq_hi):
        raise PatchError(f"[#3a] early return 越出函数: {hex(early)}")
    if bytes(data[early : early + 7]) != bytes.fromhex("31c031dbc990c3"):
        raise PatchError(f"[#3a] early return 形状异常: {data[early:early + 7].hex()}")
    redirect3 = x64codec.jmp_rel32(_IMAGE_BASE + rva(skip_fo), _IMAGE_BASE + rva(early)) + _K3_NOP_MAGIC
    sites.append(({"id": "keepalive_skip_subagents", "domain": "cache-keepalive",
                   "note": "#3a modelapiccpa.(*keepAlives).beforeRequest -> parent_cascade_id 非空(=subagent) 时无条件 early return"},
                  skip_fo, redirect3))
    return sites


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
    sym = "applyFeatureProviderCheckpointOverrideConfig"
    if sym not in funcs:
        raise PatchError(f"#7b 缺少符号 {sym}")
    f0, f1 = funcs[sym]

    anchor = b"\x48\x89\xc1\x48\x8d\x05"          # mov rcx,rax; lea rax,[rip+disp32]
    magic = b"S7B\x01"
    stub_len_code = 31
    hits, pos = [], f0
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


# #49j/#49k: 指令序列的形状(语义)留在代码里; 定位全部走"符号 + 调用点"搜索,
# 版本相关的只有 .rdata 里现成的空行分隔符(sep_search), 与上游 1892 行 `_calls_to` 同一手法。
_S49K_SEQ = bytes.fromhex(
    "4885db"              # test rbx,rbx             (decoration 长度)
    "400f95c6"            # setne sil
    "400fb6f6"            # movzx esi,sil
    "ffc6"                # inc esi                  -> sep 长度 = 1 / 2
)
_S49K_MOV_LINE = bytes.fromhex("4889d9")                   # mov rcx,rbx (a0 长度)
_S49K_LEA_OFF = len(_S49K_SEQ)                             # lea rdi,[rip+sep] 在序列中的位置


def _calls_to(data: bytes, lo: int, hi: int, target_fo: int) -> list[int]:
    """[lo,hi) 内 `call rel32` 目标命中 target_fo 的文件偏移(从函数入口线性解码)。

    input=PE 字节/范围/被调函数文件偏移; output=指令偏移列表;
    预期=对应上游 _calls_to(); 从入口解码避免把指令中间字节当成 call。
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM

    secs = pe_backend.parse_pe_sections(data)
    base = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, lo)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out = []
    for ins in md.disasm(data[lo:hi], base):
        if ins.mnemonic != "call" or not ins.operands or ins.operands[0].type != X86_OP_IMM:
            continue
        tfo = pe_backend.rva_to_file_off(secs, ins.operands[0].imm - _IMAGE_BASE)
        if tfo == target_fo:
            out.append(lo + (ins.address - base))
    return out


def _disasm_at(data: bytes, lo: int, hi: int):
    """从 lo 线性解码到 hi: output=[(文件偏移, capstone 指令)]。"""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    secs = pe_backend.parse_pe_sections(data)
    base = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, lo)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return [(lo + (ins.address - base), ins) for ins in md.disasm(data[lo:hi], base)]


def _resolve_site49k(data: bytes, funcs: dict[str, tuple[int, int]],
                     cfg: dict) -> list[tuple[dict, int, bytes]]:
    """#49j/#49k: 对话与待办行之间留一行空白, 布局把它算进预留行数。

    input=PE 字节 + 符号表 + 站点 params; output=[(pendingLineView 尾部, fo, N), (populateLayout, fo, 14B)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错(不盲打)。

    等价依据(上游 ARM64):
      #49k pendingLineView 的尾部 `bl pendingDecoration; cbnz x1, join; ldr x1,[sp,len]; ...`
        改成 `ldr x2,[sp,len]; cbnz x2, join` —— 只有"待办行非空"才去拼
        `decoration + sep + line`, sep 在两侧都有内容时是 "\\n\\n"(装饰占一行, 空白行在它下面),
        否则是 "\\n"。x64 里 join 体从 `mov r8,[rsp+..]` 起(call concatstring3 前三条),
        所以本补丁覆盖 `pendingDecoration` 调用之后到 join 体之间: 用 rbx(decoration 长度)
        算出 sep 长度 1/2, lea 指向 .rdata 里现成的连续两个 LF —— 长度取 1 就是单个 "\\n";
        行长度为 0 时跳回 join 之后那个 `je` 的原出口。call concatstring3 位置不动,
        返回 PC 与 stock 一致, GC 栈映射不变。
      #49j populateLayout 的预留行数 `add rcx,rdx`(隐藏计数 + 装饰行 + 步骤行) 改成
        `lea rcx,[rdx+rcx*2]`, 把"(m.hidden == 0)"那一行算两次: 空白行 + 待办行。

    定位(不写函数内绝对偏移):
      deco_call = pendingDecoration 的唯一调用点; 其后 `test rbx,rbx; jne rel8` 的落点 = join;
      join_body = join 里 `lea rdi,"\\n"; mov esi,1` 之后的第一条(读行指针);
      out       = concatstring3 调用之后 `test dl,dl` 的那个 `je`。
    """
    p = cfg["params"]
    for nm in ("pendingLineView", "pendingDecoration", "concatstring3", "populateLayout"):
        if nm not in funcs:
            raise PatchError(f"[{cfg['id']}] 缺少符号 {nm}")

    secs = pe_backend.parse_pe_sections(data)
    pv0, pv1 = funcs["pendingLineView"]

    decos = _calls_to(data, pv0, pv1, funcs["pendingDecoration"][0])
    if len(decos) != 1:
        raise PatchError(f"[{cfg['id']}] pendingLineView 里 pendingDecoration 调用 {len(decos)} 处(期望1)")
    deco_call = decos[0]
    region_fo = deco_call + 5
    pos_cmp = _S49K_LEA_OFF + 7 + len(_S49K_MOV_LINE)
    pos_je = pos_cmp + 9
    pos_jmp = pos_je + 2
    if bytes(data[region_fo : region_fo + len(_S49K_SEQ)]) == _S49K_SEQ:
        # 已补丁: 从自己写入的序列反推 join 体/出口/行长度槽(幂等, 不依赖 stock 字节)。
        line_slot = struct.unpack_from("<I", data, region_fo + pos_cmp + 4)[0]
        out_fo = region_fo + pos_je + 2 + struct.unpack_from("<b", data, region_fo + pos_je + 1)[0]
        body_fo = region_fo + pos_jmp + 5 + struct.unpack_from("<i", data, region_fo + pos_jmp + 1)[0]
        region_len = body_fo - region_fo
        cat_call = _calls_to(data, body_fo, pv1, funcs["concatstring3"][0])
        if not cat_call:
            raise PatchError(f"[{cfg['id']}] 已补丁形态下 join 之后找不到 concatstring3 调用")
        cat_call = cat_call[0]
    else:
        tail = _disasm_at(data, region_fo, min(pv1, region_fo + 0x20))
        if len(tail) < 2 or tail[0][1].mnemonic != "test" or tail[1][1].mnemonic != "jne":
            raise PatchError(f"[{cfg['id']}] pendingDecoration 之后不再是 `test; jne join`")
        join_fo = pe_backend.rva_to_file_off(secs, tail[1][1].operands[0].imm - _IMAGE_BASE)

        cats = _calls_to(data, join_fo, pv1, funcs["concatstring3"][0])
        if not cats:
            raise PatchError(f"[{cfg['id']}] join 之后找不到 concatstring3 调用")
        cat_call = cats[0]

        sep_fo = None
        body_fo = None
        line_slot = None
        for idx, (fo, ins) in enumerate(_disasm_at(data, join_fo, cat_call)):
            if sep_fo is None and ins.mnemonic == "lea" and ins.op_str.startswith("rdi"):
                rip_rva = pe_backend.file_off_to_rva(secs, fo) + ins.size + ins.operands[1].mem.disp
                sep_fo = pe_backend.rva_to_file_off(secs, rip_rva)
            if sep_fo is not None and body_fo is None and ins.mnemonic == "mov" and ins.op_str.startswith("r8"):
                body_fo = fo
                nxt = _disasm_at(data, fo + ins.size, fo + ins.size + 0x10)[0][1]
                if nxt.mnemonic == "mov" and nxt.op_str.startswith("r9"):
                    line_slot = nxt.operands[1].mem.disp
        if sep_fo is None or body_fo is None or line_slot is None:
            raise PatchError(f"[{cfg['id']}] join 体形状不符(找不到 sep / 行指针 / 行长度)")
        if data[sep_fo : sep_fo + 1] != b"\n":
            raise PatchError(f"[{cfg['id']}] join 的分隔符不再是单个 LF@{hex(sep_fo)}")

        out_fo = None
        for fo, ins in _disasm_at(data, cat_call + 5, min(pv1, cat_call + 5 + 0x20)):
            if ins.mnemonic.startswith("j"):
                out_fo = fo
                break
        if out_fo is None:
            raise PatchError(f"[{cfg['id']}] concatstring3 之后找不到 join 的汇合分支")

        # 覆盖 deco_call+5 .. join 体 之间的整段: 7 条"没有装饰时怎么走"的旧逻辑,
        # 外加 join 自己的三条参数装载(mov rcx,rbx / lea rdi,sep / mov esi,1) —— 它们被本补丁重写。
        region_len = body_fo - region_fo
        old = [i.mnemonic for _, i in _disasm_at(data, region_fo, body_fo)]
        if old != ["test", "jne", "movzx", "test", "mov", "mov", "jmp", "mov", "lea", "mov"]:
            raise PatchError(f"[{cfg['id']}] 待覆盖区段形状不符: {old}")

    sep = bytes.fromhex(p["sep_search"])
    rd = next((s for s in secs if s.name == ".rdata"), None)
    if rd is None:
        raise PatchError(f"[{cfg['id']}] 找不到 .rdata 段")
    nn_fo = data.find(sep, rd.raw_ptr, rd.raw_ptr + rd.raw_size)
    if nn_fo < 0:
        raise PatchError(f"[{cfg['id']}] .rdata 里找不到分隔符 {p['sep_search']}")
    sep_rva = pe_backend.file_off_to_rva(secs, nn_fo)
    site_rva = pe_backend.file_off_to_rva(secs, region_fo)
    # lea rdi,[rip+sep]: 指令在 region_fo+_S49K_LEA_OFF, 长 7。
    disp = sep_rva - (site_rva + _S49K_LEA_OFF + 7)

    pos_cmp = _S49K_LEA_OFF + 7 + len(_S49K_MOV_LINE)
    pos_je = pos_cmp + 9
    pos_jmp = pos_je + 2
    je_rel = (out_fo - region_fo) - (pos_je + 2)
    jmp_rel = (body_fo - region_fo) - (pos_jmp + 5)
    if not -128 <= je_rel < 128:
        raise PatchError(f"[{cfg['id']}] je 相对位移越界: {je_rel}")
    pad = region_len - (pos_jmp + 5)
    if pad < 0:
        raise PatchError(f"[{cfg['id']}] 区段空间不够: 少 {-pad} 字节")

    tail_patch = (
        _S49K_SEQ
        + b"\x48\x8d\x3d" + struct.pack("<i", disp)
        + _S49K_MOV_LINE
        + b"\x48\x83\xbc\x24" + struct.pack("<I", line_slot) + b"\x00"
        + b"\x74" + struct.pack("<b", je_rel)
        + b"\xe9" + struct.pack("<i", jmp_rel)
        + b"\x90" * pad
    )
    cur = bytes(data[region_fo : region_fo + region_len])
    if len(tail_patch) != len(cur):
        raise PatchError(f"[{cfg['id']}] 尾部补丁长度 {len(tail_patch)} != {len(cur)}")

    # #49j: populateLayout 里"隐藏计数 + 装饰行 + 步骤行"的三项相加。
    pl0, pl1 = funcs["populateLayout"]
    pl_deco = _calls_to(data, pl0, pl1, funcs["pendingDecoration"][0])
    if len(pl_deco) != 1:
        raise PatchError(f"[{cfg['id']}] populateLayout 里 pendingDecoration 调用 {len(pl_deco)} 处(期望1)")
    body = _disasm_at(data, pl_deco[0], pl1)
    flag_at = None
    for idx in range(len(body) - 2):
        a, b, c = body[idx][1], body[idx + 1][1], body[idx + 2][1]
        if (a.mnemonic == "test" and a.op_str == "rcx, rcx"
                and b.mnemonic == "sete" and b.op_str == "cl"
                and c.mnemonic == "movzx" and c.op_str == "ecx, cl"):
            flag_at = idx
            break
    if flag_at is None:
        raise PatchError(f"[{cfg['id']}] populateLayout 里找不到 (m.hidden == 0) 的置位")

    add_fo = None
    for idx in range(flag_at, len(body) - 1):
        ins = body[idx][1]
        want = (ins.mnemonic == "add" and ins.op_str == "rcx, rdx") or (
            ins.mnemonic == "lea" and ins.op_str.startswith("rcx") and "rcx*2" in ins.op_str
        )
        nxt = body[idx + 1][1]
        if want and nxt.mnemonic == "mov" and nxt.op_str.startswith("qword ptr [rsp") \
                and nxt.op_str.endswith("rcx"):
            add_fo = body[idx][0]
            break
    if add_fo is None:
        raise PatchError(f"[{cfg['id']}] populateLayout 里找不到待办行预留的相加")

    seq = _disasm_at(data, add_fo, min(pl1, add_fo + 0x20))
    mov_len = seq[1][1].size
    if seq[0][1].mnemonic == "lea":
        # 已补丁: lea(4) + mov + 2×NOP, 与原区段等长(幂等)。
        reserve_len = seq[0][1].size + mov_len + 2
        if bytes(data[add_fo + seq[0][1].size + mov_len : add_fo + reserve_len]) != b"\x90\x90":
            raise PatchError(f"[{cfg['id']}] 已补丁区段末尾不是 NOP@{hex(add_fo)}")
        reserve_patch = bytes(data[add_fo : add_fo + reserve_len])
    else:
        grow = 4 - seq[0][1].size                     # lea 比 add 长 1 字节
        pad_insn = seq[2][1] if len(seq) > 2 else None
        if pad_insn is None or pad_insn.mnemonic != "nop" or pad_insn.size < grow:
            raise PatchError(f"[{cfg['id']}] 预留行补丁变长 {grow}B, 但后面不是足够长的 nop")
        reserve_len = seq[0][1].size + mov_len + pad_insn.size
        reserve_patch = (
            b"\x48\x8d\x0c\x4a"                       # lea rcx,[rdx+rcx*2]
            + bytes(data[add_fo + seq[0][1].size : add_fo + seq[0][1].size + mov_len])
            + b"\x90" * (pad_insn.size - grow)
        )
    if len(reserve_patch) != reserve_len:
        raise PatchError(f"[{cfg['id']}] 预留行补丁长度 {len(reserve_patch)} != {reserve_len}")

    return [
        ({"id": cfg["id"], "domain": cfg.get("domain", ""), "note": cfg.get("note", "")},
         region_fo, tail_patch),
        ({"id": p["reserve_id"], "domain": cfg.get("domain", ""),
          "note": p.get("reserve_note", "")},
         add_fo, reserve_patch),
    ]


def _find_fn_padding(data: bytes, end_fo: int, need: int, back: int = 0x100) -> int:
    """函数末尾那串 INT3 对齐填充里, 取最后一段 >= need 的起始偏移。

    input=PE 字节/函数末尾(下一个函数入口)/需要的字节数; output=文件偏移;
    预期=Go 在函数之间用 0xCC 对齐填充, 这段永远不会被执行到 => 可放桩;
    移植里所有 google_i/malloc_h 空洞已被 #34/#7b/#24/#22/#58/#54 占满, 这里是最省事的落点。
    """
    lo, hi = max(0, end_fo - back), end_fo
    runs: list[tuple[int, int]] = []
    i = lo
    while i < hi:
        if data[i] == 0xCC:
            j = i
            while j < hi and data[j] == 0xCC:
                j += 1
            if j - i >= need:
                runs.append((i, j - i))
            i = j
        else:
            i += 1
    if not runs:
        raise PatchError(f"函数末尾没有 >= {need}B 的 INT3 填充 @ {hex(end_fo)}")
    return runs[-1][0]


# 呼吸星的 24 帧(上游 SPINNER_BREATH 原样): (字形, 亮度: 0.5=蓝本身, 越接近 1 越白/0 越暗; 色相: 0 蓝 1 紫)
SPINNER_BREATH = (
    ("∙", .20, 0), ("∙", .30, 0), ("⋅", .40, .1), ("⋅", .50, .2), ("✦", .60, .4), ("✦", .80, .7),
    ("✦", 1.0, 1.0), ("✦", .85, .8), ("✦", .70, .5), ("✦", .60, .2), *(("✦", .50, 0),) * 10,
    ("✦", .40, 0), ("⋅", .35, 0), ("∙", .25, 0), ("∙", .20, 0),
)
SPINNER_STOCK = "⣾ ⣷ ⣯ ⣟ ⡿ ⢿ ⣻ ⣽ ".encode()
GEMINI_BLUE, GEMINI_PURPLE = 0x4796E3, 0x9177C7
# 色带, 从拖尾到前缘: 浅蓝、峰上的淡紫、领头的紫(暗底 / 亮底两套, 与上游同一组十六进制)
GEMINI_BAND_DARK = ("#8CBDF0", "#B4C4F4", "#D9CDF5", "#C2AEEA", "#A48FD6")
GEMINI_BAND_LIGHT = ("#2F6FBF", "#4A62C2", "#6553BD", "#7A4DB5", "#8A5CB8")
_BAND_DARK_STOCK = "#FF7518#E66F4B#CD697F#B463B2#9B5DE5".encode()   # 暗底原表(= 万圣节橙紫)
_BAND_LIGHT_STOCK = "#C2410C#AD3B3F#983573#822EA6#6D28D9".encode()  # 亮底原表


def _breath_frame(glyph: str, light: float, hue: float) -> bytes:
    """一帧的真彩转义串(上游 _breath_frame 的逐字翻译)。

    input=字形/亮度/色相; output=ESC[38;2;r;g;bm<glyph>ESC[m + 空格;
    预期=亮度 0.5 就是 Gemini 蓝本身, 往上混白、往下混黑, 色相在蓝→紫之间插值。
    """
    def mix(a, b, t):
        return tuple(round(x + (y - x) * t) for x, y in zip(a, b))

    def rgb(h):
        return ((h >> 16) & 255, (h >> 8) & 255, h & 255)

    tone = mix(rgb(GEMINI_BLUE), rgb(GEMINI_PURPLE), hue)
    r, g, b = (mix((0, 0, 0), tone, light / 0.5) if light < 0.5
               else mix(tone, (255, 255, 255), (light - 0.5) * 0.9))
    return f"\x1b[38;2;{r};{g};{b}m{glyph}\x1b[m ".encode()


def _resolve_site49(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#49a/#49b/#49c/#49e/#49f: 会呼吸的 Gemini 星 + 色带 + 待办行按万圣节主题上色。

    input=PE 字节 + 符号表; output=[(站点, fo, 字节)] ×6;
    预期=(与上游同构, 平台字节不同):
      #49a 24 帧真彩串落进已停用的 halloween.paint(#49d 之后不可达, 只当只读数据);
      #49b 万圣节的两张 14 行 logo 表(28 槽, 相邻) 前 24 槽改成帧表;
      #49c spinner 的 []string 头改指该表, len=cap=24(PE 的指针槽有 base reloc, 加载时会被搬);
      #49e 两张 5 色十六进制表原地等长替换(每串 7 字节, 全局唯一);
      #49f renderPendingLight 的主题门(test r15,r15; je stock) 改成直接塞万圣节的
           (itab, &值) 再跳回实参搬移, 等于"永远走主题的渐变路径"。
    """
    import re

    IB = _IMAGE_BASE
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    va = lambda fo: IB + rva(fo)
    dat = next((s for s in secs if s.name == ".data"), None)
    if dat is None:
        raise PatchError("[site49] 缺少 .data 段")
    dlo, dhi = dat.raw_ptr, dat.raw_ptr + dat.raw_size

    def find_all(pat: bytes, lo: int, hi: int) -> list[int]:
        out, pos = [], lo
        while True:
            i = data.find(pat, pos, hi)
            if i < 0:
                return out
            out.append(i)
            pos = i + 1

    # ---- #49a 帧串(去重后)放进 halloween.paint ----
    paint_lo, paint_hi = funcs["halloweenPaint"]
    frames = [_breath_frame(*f) for f in SPINNER_BREATH]
    uniq = list(dict.fromkeys(frames))
    offs: dict[bytes, int] = {}
    body = b""
    for s in uniq:
        offs[s] = len(body)
        body += s
    blob = b"F49\x01" + body
    if len(blob) > paint_hi - paint_lo:
        raise PatchError(f"[site49] halloween.paint 只有 {paint_hi - paint_lo}B, 帧串要 {len(blob)}B")

    # ---- #49b logo 表: 从 halloween.init 里找两个 (ptr,14,14) 头, 表相邻 ----
    headers: set[tuple[int, int]] = set()
    for fo, ins in _disasm_at(data, *funcs["halloweenInit"]):
        if "rip" not in ins.op_str:
            continue
        m = re.search(r"\[rip \+ (0x[0-9a-f]+)\]", ins.op_str)
        if not m:
            continue
        tgt = IB + fo + ins.size + 0xA00 + int(m.group(1), 16)
        hf = pe_backend.rva_to_file_off(secs, tgt - IB)
        if hf is None:
            continue
        p, n, c = struct.unpack_from("<QQQ", data, hf)
        if n == 14 and c == 14:
            headers.add((hf, p))
    rows = sorted(headers, key=lambda x: x[1])
    if len(rows) != 2 or rows[0][1] + 16 * 14 != rows[1][1]:
        raise PatchError(f"[site49] halloween.init 里期望两张相邻的 14 行 logo 表, 实得 {rows}")
    table_rva = rows[0][1] - IB
    table_fo = pe_backend.rva_to_file_off(secs, table_rva)
    if table_fo is None:
        raise PatchError("[site49] logo 表不在任何段里")

    frame_ptrs = [va(paint_lo + 4 + offs[s]) for s in frames]
    table_patch = b"".join(struct.pack("<QQ", p, len(s)) for p, s in zip(frame_ptrs, frames))
    if len(table_patch) > 16 * 28:
        raise PatchError("[site49] 帧表超过 28 槽")

    # ---- #49c spinner 的 []string 头 ----
    run_fo = data.find(SPINNER_STOCK)
    if run_fo < 0:
        raise PatchError("[site49] 找不到 stock 的盲文 spinner 串")
    first_slot = struct.pack("<QQ", va(run_fo), 4)
    slot_hits = find_all(first_slot, dlo, dhi)
    if len(slot_hits) != 1:
        raise PatchError(f"[site49] braille 帧表首槽命中 {len(slot_hits)} 处")
    stock_table_fo = slot_hits[0]
    hdr_stock = struct.pack("<QQQ", va(stock_table_fo), 8, 8)
    hdr_patch = struct.pack("<QQQ", va(table_fo), len(frames), len(frames))
    hdr_fo = None
    for pat in (hdr_stock, hdr_patch):
        hits = find_all(pat, dlo, dhi)
        if len(hits) == 1:
            hdr_fo = hits[0]
            break
        if len(hits) > 1:
            raise PatchError(f"[site49] spinner 头命中 {len(hits)} 处")
    if hdr_fo is None:
        raise PatchError("[site49] 找不到 spinner 帧 slice 头(stock 或已补丁形态)")

    # ---- #49e 两张 5 色表: 原地等长替换 ----
    band_dark = "".join(GEMINI_BAND_DARK).encode()
    band_light = "".join(GEMINI_BAND_LIGHT).encode()
    bands: list[tuple[dict, int, bytes]] = []
    for tag, stock, new in (("dark", _BAND_DARK_STOCK, band_dark),
                            ("light", _BAND_LIGHT_STOCK, band_light)):
        hits = find_all(stock, 0, len(data)) + find_all(new, 0, len(data))
        hits = sorted(set(hits))
        if len(hits) != 1:
            raise PatchError(f"[site49] {tag} 色带表命中 {len(hits)} 处(期望 1)")
        bands.append(({"id": f"site49_band_{tag}", "domain": "palette-typography",
                       "note": f"万圣节 running-light 的 5 色表({tag} 底) -> Gemini 色带"},
                      hits[0], new))

    # ---- #49f 主题门: 直接塞万圣节的 (itab, &值) ----
    if "renderPendingLight" not in funcs or "halloweenInit0" not in funcs:
        raise PatchError("[site49] 缺少 renderPendingLight / halloween.init.0")
    rp_lo, rp_hi = funcs["renderPendingLight"]
    gate_stock = bytes.fromhex("4d85ff7422")          # test r15,r15; je stock
    gate_hits = find_all(gate_stock, rp_lo, rp_hi)
    if len(gate_hits) == 1:
        gate_fo = gate_hits[0]
    elif not gate_hits and data[rp_lo + 0x36E] == 0xE9:
        gate_fo = rp_lo + 0x36E
    else:
        raise PatchError(f"[site49] renderPendingLight 主题门命中 {len(gate_hits)} 处")

    itab_va = value_va = None
    for fo, ins in _disasm_at(data, *funcs["halloweenInit0"]):
        if ins.mnemonic != "lea" or "rip" not in ins.op_str:
            continue
        tgt = IB + fo + ins.size + 0xA00 + int(re.search(r"\[rip \+ (0x[0-9a-f]+)\]", ins.op_str).group(1), 16)
        if ins.op_str.startswith("rax"):
            itab_va = tgt
        elif ins.op_str.startswith("rbx"):
            value_va = tgt
    if itab_va is None or value_va is None:
        raise PatchError("[site49] halloween.init.0 里找不到 theme.Register 的 (itab, 值)")

    if data[gate_fo] == 0xE9:
        # 已补丁: 门里的 jmp 直接指出桩位置(填充已被桩占用, 不能再靠 INT3 找)
        stub_fo = gate_fo + 5 + struct.unpack_from("<i", data, gate_fo + 1)[0]
        if not rp_hi - 0x100 <= stub_fo < rp_hi:
            raise PatchError(f"[site49] 门里的桩位置越界: {hex(stub_fo)}")
    else:
        stub_fo = _find_fn_padding(data, rp_hi, 19)
    s_rva = rva(stub_fo)
    stub_patch = (b"\x4c\x8d\x3d" + struct.pack("<i", itab_va - IB - (s_rva + 7))   # lea r15,[rip+itab]
                  + b"\x48\x8d\x15" + struct.pack("<i", value_va - IB - (s_rva + 14))  # lea rdx,[rip+&值]
                  + b"\xe9" + struct.pack("<i", rva(gate_fo) + 5 - (s_rva + 19)))
    if data[gate_fo] == 0xE9 and bytes(data[stub_fo:stub_fo + 19]) != stub_patch:
        raise PatchError(f"[site49] 已补丁的桩字节与重算不一致@{hex(stub_fo)}")
    gate_patch = b"\xe9" + struct.pack("<i", s_rva - (rva(gate_fo) + 5))

    return [
        ({"id": "site49_breathe_frames", "domain": "palette-typography",
          "note": "24 帧真彩串(去重后)落进已停用的 halloween.paint, 只当只读数据"},
         paint_lo, blob),
        ({"id": "site49_logo_rows_to_frames", "domain": "palette-typography",
          "note": "万圣节的两张 14 行 logo 表(28 槽, 相邻) -> 呼吸星的 24 帧表"},
         table_fo, table_patch),
        ({"id": "site49_spinner_slice", "domain": "palette-typography",
          "note": "spinner 的 []string 头 -> 24 帧表(len=cap=24); 指针槽有 base reloc, 加载时会被搬"},
         hdr_fo, hdr_patch),
        bands[0], bands[1],
        ({"id": "site49_theme_gate", "domain": "palette-typography",
          "note": "renderPendingLight 的主题门 -> 直接塞万圣节主题, 永远走渐变路径"},
         gate_fo, gate_patch),
        ({"id": "site49_theme_gate_stub", "domain": "palette-typography",
          "note": "门桩: lea r15,[itab]; lea rdx,[&值]; jmp 实参搬移"},
         stub_fo, stub_patch),
    ]


GEMINI_ROSE = 0xCA6673
_TURN_STAGES, _STAGE_SECONDS, _LONG_TURN = 16, 12, 60
_EPOCH_MS = (1969 * 365 + 1969 // 4 - 1969 // 100 + 1969 // 400
             - (1884 * 365 + 1884 // 4 - 1884 // 100 + 1884 // 400)) * 86400 * 1000
_LEAF_SECTION = b".agi49h\x00"      # 补丁专用的只读可执行段(8 字节段名, 不在 pclntab 里)


def _turn_color(t: float) -> tuple[int, int, int]:
    """回合渐变在 t∈[0,1] 的颜色: 蓝 -> 中段紫 -> 尾段玫瑰(上游 _turn_color 的直译)。"""
    def rgb(h):
        return ((h >> 16) & 255, (h >> 8) & 255, h & 255)

    a, b, u = ((GEMINI_BLUE, GEMINI_PURPLE, t * 2) if t <= 0.5
               else (GEMINI_PURPLE, GEMINI_ROSE, t * 2 - 1))
    return tuple(round(x + (y - x) * u) for x, y in zip(rgb(a), rgb(b)))


def _site49_rgba() -> bytes:
    """16 个阶段的 color.RGBA 字节(预计算, 与上游 _gemini_fill 的 rgba 表同一组值)。"""
    return b"".join(bytes((*_turn_color(i / (_TURN_STAGES - 1)), 255)) for i in range(_TURN_STAGES))


def _align(v: int, n: int) -> int:
    return (v + n - 1) // n * n


def _ensure_leaf_section(data: bytes) -> tuple[int, int, list[tuple[dict, int, bytes]]]:
    """给补丁拿一块"不在任何 Go 函数里"的可执行区: 追加一个 .agi49h 段。

    input=PE 字节; output=(raw 偏移, RVA, 段头补丁列表);
    预期=幂等(已有同名段就复用, 段头补丁写的是同一个目标值 => 已补丁时是 no-op);
          PE 段表后面有 0x250 字节零余量(实测), 新段数据追加在文件末尾(0x200 对齐)。
    为什么不用现成空洞: google_i/malloc_h 已满, .text 填充块 <32B; 且这里的 PC 不在
    pclntab 里, Go 的异步抢占会直接跳过(不会拿错栈映射)。
    """
    e = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    opt = e + 24
    tab = opt + struct.unpack_from("<H", data, e + 20)[0]
    for i in range(nsec):
        h = tab + 40 * i
        if data[h:h + 8] == _LEAF_SECTION:
            vs, va, rs, rp = struct.unpack_from("<IIII", data, h + 8)
            # 已补丁: 段头三个站点照旧给出(值=当前值) => 站点集不变, 幂等
            return rp, va, [
                ({"id": "leaf_section_count", "domain": "loader",
                  "note": "段数 +1(.agi49h 补丁段)"}, e + 6, bytes(data[e + 6:e + 8])),
                ({"id": "leaf_section_image", "domain": "loader",
                  "note": "SizeOfImage 覆盖新段"}, opt + 56, bytes(data[opt + 56:opt + 60])),
                ({"id": "leaf_section_hdr", "domain": "loader",
                  "note": ".agi49h 段头(CNT_CODE|MEM_EXECUTE|MEM_READ)"}, h, bytes(data[h:h + 40])),
            ]
    max_end = 0
    for i in range(nsec):
        h = tab + 40 * i
        vs, va, rs, rp = struct.unpack_from("<IIII", data, h + 8)
        # 段在内存里占 ceil(max(vs,rs)/0x1000) 页; .reloc 的 rs(0x21d000) 比 vs(0x21cef4) 大,
        # 起头按 va+vs 算的话新段会落进 .reloc 已映射的最后一页(实测踩过: 重定位表被覆盖,
        # TUI 静默退出)。所以按 vs 取内存末尾, 再按 0x1000 向上对齐。
        max_end = max(max_end, va + vs)
    img = struct.unpack_from("<I", data, opt + 56)[0]
    new_va = _align(max(img, max_end), 0x1000)
    raw = _align(len(data), 0x200)
    size = 0x400              # 0x000 #49h 叶子(代码/rgba/epoch); 0x200 起留给 #56 的取词叶子
    hdr = bytearray(40)
    hdr[0:8] = _LEAF_SECTION
    struct.pack_into("<IIII", hdr, 8, size, new_va, size, raw)
    struct.pack_into("<I", hdr, 36, 0x60000020)
    new_img = max(img, _align(new_va + size, 0x1000))      # SizeOfImage 只许变大
    patches = [
        ({"id": "leaf_section_count", "domain": "loader",
          "note": "段数 +1(.agi49h 补丁段)"}, e + 6, struct.pack("<H", nsec + 1)),
        ({"id": "leaf_section_image", "domain": "loader",
          "note": "SizeOfImage 覆盖新段"}, opt + 56, struct.pack("<I", new_img)),
        ({"id": "leaf_section_hdr", "domain": "loader",
          "note": ".agi49h 段头(CNT_CODE|MEM_EXECUTE|MEM_READ)"},
         tab + 40 * nsec, bytes(hdr)),
    ]
    return raw, new_va, patches


def _resolve_site49h(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#49h: 色带下面的底色 = 本回合走到第几段(蓝->紫->玫瑰), 而不是 palette 的 DimFg。

    input=PE 字节 + 符号表; output=[(段头补丁…, .agi49h 负载, 重定向)];
    预期=(与上游同义)
        stage = min(max(0, (now_ms - turnStart_ms)) - 60s) / 12s, 最大 15;
        叶子把 &rgba[stage] 塞进 Style.set 的 data, type 用 color.RGBA 的类型描述符;
        回合起点从 model 取: runningLightAt <- RunningLight <- renderPendingLight <- pendingLineView
        四层 rbp 链, pendingLineView 把接收者 spill 在 rbp+0x10; 起点时间在 model+0x5cb28。
    """
    import re

    IB = _IMAGE_BASE
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    la_lo, la_hi = funcs["themeRunningLightAt"]

    # 1. Style.set 的 type 实参 = color.RGBA 的类型描述符; 从 lipgloss.Color 里静态拿
    #    (它 box 的正是 color.RGBA: size=4, ptrBytes=0, kind=struct)。
    rgbs: set[int] = set()
    for fo, ins in _disasm_at(data, *funcs["lipglossColor"]):
        if ins.mnemonic != "lea" or "rip" not in ins.op_str:
            continue
        m = re.search(r"\[rip \+ (0x[0-9a-f]+)\]", ins.op_str)
        tgt = IB + fo + ins.size + 0xA00 + int(m.group(1), 16)
        f = pe_backend.rva_to_file_off(secs, tgt - IB)
        if f is None:
            continue
        inter, typ = struct.unpack_from("<QQ", data, f)
        tf = pe_backend.rva_to_file_off(secs, typ - IB)
        if tf is None:
            continue
        size, ptrb = struct.unpack_from("<QQ", data, tf)
        kind = data[tf + 23]          # abi.Type: Size@0 PtrBytes@8 Hash@16 TFlag@20 Align@21 FieldAlign@22 Kind@23
        if size == 4 and ptrb == 0 and kind & 0x1F == 25:
            rgbs.add(typ)
    if len(rgbs) != 1:
        raise PatchError(f"[site49h] lipgloss.Color 里期望 1 个 color.RGBA 类型, 实得 {len(rgbs)}")
    rgba_type_va = rgbs.pop()

    # 2. stock 的 DimFg 块: mov rcx,[rsp+0xec8] ... mov rdi,[rsp+0xed0](整 28B)
    stock = bytes.fromhex("488b8c24c80e0000" + "0f1f00" + "4885c9" + "7404"
                          "488b4908" + "488bbc24d00e0000")
    hits = []
    pos = la_lo
    while True:
        i = data.find(stock, pos, la_hi)
        if i < 0:
            break
        hits.append(i)
        pos = i + 1
    if hits:
        block_fo = hits[0]
        if len(hits) != 1:
            raise PatchError(f"[site49h] DimFg 块命中 {len(hits)} 处")
    else:
        # 已补丁: 块位置固定, 且第一个字节是 jmp
        block_fo = la_lo + 0x475
        if data[block_fo] != 0xE9:
            raise PatchError("[site49h] 找不到 stock 的 DimFg 块, 也没有已补丁的 jmp")
    back_rva = rva(block_fo) + len(stock)

    raw_off, leaf_rva, hdr_sites = _ensure_leaf_section(data)
    rgba_off = 0x180
    rgba_rva = leaf_rva + rgba_off
    epoch_rva = rgba_rva + 64

    blk = _X64Block(leaf_rva)
    blk.lea(1, rgba_type_va - IB)                    # rcx = color.RGBA 类型描述符
    blk.raw(b"\x4c\x8b\x84\x24\xe8\x11\x00\x00")     # mov r8,[rsp+0x11e8] (now ms)
    blk.raw(b"\x48\x8b\x45\x00")                     # mov rax,[rbp]
    blk.raw(b"\x48\x8b\x00\x48\x8b\x00")             # mov rax,[rax] ×2
    blk.raw(b"\x48\x8b\x40\x10")                     # mov rax,[rax+0x10] -> pendingLineView 的 m
    blk.raw(b"\x48\x8b\x80\x28\xcb\x05\x00")         # mov rax,[rax+0x5cb28] (回合起点 wall)
    blk.raw(b"\x48\x85\xc0")                         # test rax,rax
    blk.jcc("ne", "have")
    blk.raw(b"\x31\xc0")                             # 没有回合 => stage 0
    blk.jmp("lum")
    blk.label("have")
    blk.raw(b"\x48\x8d\x14\x00")                     # lea rdx,[rax+rax]
    blk.raw(b"\x48\xc1\xea\x1f")                     # shr rdx,31  (wall>>30, 33 位)
    blk.raw(b"\x48\x69\xd2\xe8\x03\x00\x00")         # imul rdx,rdx,1000
    blk.lea(9, epoch_rva)
    blk.raw(b"\x4d\x03\x01")                         # add r8,[r9]  (now + epoch_ms)
    blk.raw(b"\x49\x29\xd0")                         # sub r8,rdx   ( - 起点 ms)
    blk.raw(b"\x49\x81\xe8\x60\xea\x00\x00")         # sub r8,60000 ( - 60s)
    blk.raw(b"\x41\xb9\xe0\x2e\x00\x00")             # mov r9d,12000
    blk.raw(b"\x45\x31\xd2")                         # xor r10d,r10d  (先清, 否则会冲掉下面的 test 标志)
    blk.raw(b"\x4d\x85\xc0")                         # test r8,r8
    blk.raw(b"\x4d\x0f\x48\xc2")                     # cmovs r8,r10  (max(0, ...))
    blk.raw(b"\x4c\x89\xc0")                         # mov rax,r8
    blk.raw(b"\x31\xd2")                             # xor edx,edx
    blk.raw(b"\x49\xf7\xf1")                         # div r9
    blk.raw(b"\x83\xf8\x0f")                         # cmp eax,15
    blk.jcc("be", "lum")
    blk.raw(b"\xb8\x0f\x00\x00\x00")                 # mov eax,15
    blk.label("lum")
    blk.lea(7, rgba_rva)                             # rdi = &rgba[stage]
    blk.raw(b"\x48\x8d\x3c\x87")                     # lea rdi,[rdi+rax*4]
    blk.jmp(back_rva)
    code = blk.build()

    payload = bytearray(0x200)
    payload[0:len(code)] = code
    payload[rgba_off:rgba_off + 64] = _site49_rgba()
    struct.pack_into("<Q", payload, epoch_rva - leaf_rva, _EPOCH_MS & ((1 << 64) - 1))

    redirect = (b"\xe9" + struct.pack("<i", leaf_rva - (rva(block_fo) + 5))
                + b"\x90" * (len(stock) - 5))
    return hdr_sites + [
        ({"id": "site49h_stage_color_leaf", "domain": "palette-typography",
          "note": "叶子: 回合已走秒数 -> stage -> &rgba[stage](color.RGBA 类型, 蓝->紫->玫瑰)"},
         raw_off, bytes(payload)),
        ({"id": "site49h_redirect", "domain": "palette-typography",
          "note": "runningLightAt 的 DimFg 基色块 -> 跳叶子(不再读 palette[+0x130])"},
         block_fo, redirect),
    ]


# Sites #56a-#56b: 待办行用"星象动词"命名本回合(`✦ Stargazing…  4s`), 而不是千篇一律的 Thinking /
# Running command —— 上面的对话已经说明了在做什么(流式思考、工具行)。动词按回合起点定(取 #50b 记录的
# 那份微秒), 所以旁边的时间在跳而词不动。告诉用户具体信息的状�态(重试倒计时、压缩、加载、等待)保留原文;
# activityCandidate 只看 kind: 生成/思考/跑工具(2..4)走动词, 其余照旧 AgentState.Label。
PENDING_VERBS = (
    "Stargazing", "Starhopping", "Constellating", "Twinkling", "Glimmering", "Scintillating",
    "Shimmering", "Gleaming", "Radiating", "Kindling", "Dawning", "Starweaving",
    "Eclipsing", "Transiting", "Culminating", "Precessing", "Gravitating", "Accreting",
    "Spiraling", "Drifting", "Wayfinding", "Charting", "Triangulating", "Luminescing",
)
_VERB_RECORD = 16        # 每条记录: [len][chars][0 填充] 定长 16, 便于 (µs % 24) * 16 直接寻址
_S56_MAGIC = b"S56\x01"


def _verb_records() -> bytes:
    """把 24 个动词打成定长记录。input=无; output=24*16B; 预期=每个词 1-15 个 ASCII 字节。"""
    out = b""
    for v in PENDING_VERBS:
        raw = v.encode()
        if not 0 < len(raw) < _VERB_RECORD or not raw.isascii():
            raise PatchError(f"[#56] 动词必须 1-15 个 ASCII 字节: {v!r}")
        out += (bytes([len(raw)]) + raw).ljust(_VERB_RECORD, b"\x00")
    return out


def _resolve_site56(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#56a-#56b: 动词表落 halloween.paint 尾部, 取词 leaf 落 .agi49h, 拦截 activityCandidate 的标签路径。

    input=PE 字节 + 符号表; output=[(动词表), (leaf), (重定向)];
    预期=stock 与已补丁二进制都能定位, 结构不符时报错。

    等价依据(上游):
      上游把 activityCandidate 的 `cmp x0,#4` 换成 `b cave`, cave 里 `sub x1,x0,#2; cmp x1,#2;
      b.hi label_entry` 只放行 kind 2..4, 再用回合起点的微秒 %24 取词。x64 的等价拦截点是标签路径
      的 `mov rbx,[rdx+0x5cad8]`(AssemblyState 指针)后紧跟 `call AgentState.Label`: 换成跳 leaf,
      leaf 自己判 kind, 不是 2..4 就重放那条 mov、再 `call AgentState.Label` 后 `leave; ret`
      (不能尾跳: 被调函数的 leave;ret 会把本帧里的垃圾当返回地址)。
      时间: x64 的 time.Time.wall 低 30 位是纳秒(macOS 是微秒), 所以先 %1000 得微秒再 %24。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = _IMAGE_BASE
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    va = lambda fo: IB + rva(fo)
    for sym in ("activityCandidate", "agentStateLabel", "halloweenPaint"):
        if sym not in funcs:
            raise PatchError(f"[#56] 缺少符号 {sym}")
    ac_lo, ac_hi = funcs["activityCandidate"]
    label_fo = funcs["agentStateLabel"][0]
    paint_lo, paint_hi = funcs["halloweenPaint"]

    verbs = _verb_records()
    verbs_fo = paint_lo + 0x800                       # #49a 的帧串只占 paint 头部 356B
    if verbs_fo + len(verbs) > paint_hi:
        raise PatchError(f"[#56] halloween.paint 尾部放不下动词表: {verbs_fo + len(verbs):#x} > {paint_hi:#x}")

    leaf_raw, leaf_va, _hdr = _ensure_leaf_section(data)   # 段头站点归 #49h, 这里只要地址
    blob_rva = leaf_va + 0x200                        # 0x000..0x200 是 #49h 的payload, 别碰
    entry_rva = blob_rva + len(_S56_MAGIC)
    if 0x200 + 0x80 > 0x400:
        raise PatchError("[#56] leaf 空间不足")

    anchor = bytes.fromhex("488b9ad8ca0500e8")        # mov rbx,[rdx+0x5cad8]; call ...
    hits = [k for k in range(ac_lo, ac_hi) if bytes(data[k : k + len(anchor)]) == anchor]
    if len(hits) == 1:
        redir_fo = hits[0]
        call_rel = struct.unpack_from("<i", data, redir_fo + 8)[0]
        if redir_fo + 12 + call_rel != label_fo:
            raise PatchError(f"[#56] 标签路径的 call 不是 AgentState.Label: {hex(redir_fo)}")
        patched = x64codec.jmp_rel32(va(redir_fo), IB + entry_rva) + b"\x90\x90"
    else:
        cands = [
            k for k in range(ac_lo, ac_hi)
            if data[k] == 0xE9
            and rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] == entry_rva
        ]
        if len(cands) != 1:
            raise PatchError(f"[#56] 标签路径锚点 {len(hits)} 处, 已补丁跳转 {len(cands)} 处(期望1)")
        redir_fo = cands[0]
        patched = bytes(data[redir_fo : redir_fo + 7])

    blk = _X64Block(entry_rva)
    blk.raw(b"\x8b\x44\x24\x50")                      # mov eax,[rsp+0x50]     (kind)
    blk.raw(b"\x83\xe8\x02")                          # sub eax,2
    blk.raw(b"\x83\xf8\x02")                          # cmp eax,2
    blk.jcc("a", "fallback")                          # ja fallback            (不在 2..4)
    blk.raw(b"\x8b\x82\x28\xcb\x05\x00")              # mov eax,[rdx+0x5cb28]  (time.Time.wall)
    blk.raw(b"\x25\xff\xff\xff\x3f")                  # and eax,0x3FFFFFFF     (纳秒)
    blk.raw(b"\x31\xd2")                              # xor edx,edx
    blk.raw(b"\xb9\xe8\x03\x00\x00")                  # mov ecx,1000
    blk.raw(b"\xf7\xf1")                              # div ecx                (eax = 微秒)
    blk.raw(b"\xb9\x18\x00\x00\x00")                  # mov ecx,24
    blk.raw(b"\x31\xd2")                              # xor edx,edx
    blk.raw(b"\xf7\xf1")                              # div ecx                (edx = 微秒 %24)
    blk.lea(0, rva(verbs_fo))                         # lea rax,[rip+动词表]
    blk.raw(b"\xc1\xe2\x04")                          # shl edx,4
    blk.raw(b"\x48\x01\xd0")                          # add rax,rdx
    blk.raw(b"\x0f\xb6\x18")                          # movzx ebx,byte [rax]   (长度)
    blk.raw(b"\x48\xff\xc0")                          # inc rax                (字符)
    blk.raw(b"\xc9\xc3")                              # leave; ret
    blk.label("fallback")
    blk.raw(b"\x48\x8b\x9a\xd8\xca\x05\x00")          # mov rbx,[rdx+0x5cad8]  (重放被吃掉的指令)
    # 必须 call 而不是 jmp: stock 的 `call AgentState.Label` 之后还有 leave; ret,
    # 尾跳会把本函数的帧留在栈上, 被调函数自己的 leave;ret 就把帧里的垃圾当返回地址(实测静默退出)。
    blk.call(rva(label_fo))                           # call AgentState.Label
    blk.raw(b"\xc9\xc3")                              # leave; ret
    code = blk.build()
    if len(code) > 0x400 - 0x200 - len(_S56_MAGIC):
        raise PatchError(f"[#56] leaf 有 {len(code)}B, 只有 {0x400 - 0x200 - len(_S56_MAGIC)}B")

    return [
        ({"id": "site56_verbs_table", "domain": "pending-line",
          "note": "24 个星象动词的定长记录(每词 16B)落已停用的 halloween.paint 尾部"},
         verbs_fo, verbs),
        ({"id": "site56_verb_leaf", "domain": "pending-line",
          "note": "leaf: kind 2..4 取 (回合起点微秒 %24) 号动词, 其余重放 stock 标签路径"},
         leaf_raw + 0x200, _S56_MAGIC + code),
        ({"id": "site56_verb_redirect", "domain": "pending-line",
          "note": "activityCandidate 标签路径 -> 跳 leaf(生成/思考/跑工具改用动词)"},
         redir_fo, patched),
    ]


# 注意: 待办行会被 renderPendingLight 逐字符重上色, 且它丢弃零宽字符(ESC), 内嵌灰度会被吃掉并
# 露出裸的 `[38;2;...m` 文本。所以旁注只放纯文本, 由行自身样式上色(内容与上游一致, 只是不再内嵌灰度)。
_S50_P1 = b" ("
_S50_P2 = b")"
_S50_RUN = " ⋅ running".encode()
_S50_THINK = " ⋅ thinking".encode()
_S50_DEEP = " ⋅ deep in thought".encode()


def _s50_store(reg: int, off: int) -> bytes:
    """mov qword [rbp+off], reg (off 为负 disp8)。input=寄存器号/偏移; output=机器码。"""
    if not -128 <= off < 0:
        raise PatchError(f"[#50] rbp 偏移 {off} 不是 disp8")
    rex = 0x48 | (0x04 if reg >= 8 else 0)
    return bytes([rex, 0x89, 0x45 | ((reg & 7) << 3), off & 0xFF])


def _s50_load(reg: int, off: int) -> bytes:
    """mov reg, qword [rbp+off]。input=寄存器号/偏移; output=机器码。"""
    if not -128 <= off < 0:
        raise PatchError(f"[#50] rbp 偏移 {off} 不是 disp8")
    rex = 0x48 | (0x04 if reg >= 8 else 0)
    return bytes([rex, 0x8B, 0x45 | ((reg & 7) << 3), off & 0xFF])


def _resolve_site50(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#50d-#50i: 待办行末尾的灰色旁注 ` (8s ⋅ thinking)`, 窄了逐级降档。

    input=PE 字节 + 符号表; output=[(旁注串), (elapsedSuffix leaf), (调用点), (fit 三处)];
    预期=stock 与已补丁二进制都能定位, 结构不符时报错。

    等价依据(上游 `_elapsed_detours` / `_resolve_elapsed_sites`):
      上游把已死掉的 compactingLabel 整个改写成 elapsedSuffix(m, pad), 由 pendingLineView 在算
      padding 的地方调用, 档位表按 `pad - 旁注宽 >= 1` 逐级回退。x64 的 padding 时机在 fit 之后,
      所以等价做法:
        1. compactingLabel 改写成 elapsedSuffix(m, termWidth, textLen, kind) -> 灰色旁注串;
           旁注宽 = 21 + 时长长 + 动词长 + 6, 超过 termWidth - textLen 就先丢动词、再丢整段。
           回合起点取 m+0x5cb28(#50b 让每个 busy 状态都盖这个时间戳), 时长走 time.Since +
           render.fmtDuration(与 stock 同一格式化), 所以 (1m 5s) 的写法由 agy 自己决定。
        2. pendingLineView 里被 #50j 关掉的 phase-timer 段(178B)改成调它并跳回原汇合点。
        3. fitPendingLabel 把 stock 的 text + " " + elapsed + "..." 换成 text + "…" + elapsed。
        4. compaction(kind 7) 不再跳过 elapsed, 共享同一份时间(标签已被 #50c 剥掉自带的 (12s))。
    """
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    for sym in ("pendingLineView", "fitPendingLabel", "compactingLabel", "timeSince",
                "fmtDuration", "concatstring2"):
        if sym not in funcs:
            raise PatchError(f"[#50] 缺少符号 {sym}")
    pv = funcs["pendingLineView"][0]
    fit = funcs["fitPendingLabel"][0]
    cl = funcs["compactingLabel"][0]
    since_fo = funcs["timeSince"][0]
    dur_fo = funcs["fmtDuration"][0]
    cat_fo = funcs["concatstring2"][0]
    morestack = funcs["morestackNoctxt"][0] if "morestackNoctxt" in funcs else 0x95C60

    ell = "…".encode()
    ro_lo = pe_backend.rva_to_file_off(secs, 0x46BA000) or 0
    ell_fo = data.find(ell, ro_lo, ro_lo + 0x80000)
    if ell_fo < 0:
        raise PatchError("[#50] .rdata 里找不到 …")
    ell_rva = rva(ell_fo)

    leaf_raw, leaf_va, _hdr = _ensure_leaf_section(data)
    p1_rva = leaf_va + 0x300
    p2_rva = p1_rva + len(_S50_P1)
    run_rva = p2_rva + len(_S50_P2)
    think_rva = run_rva + len(_S50_RUN)
    deep_rva = think_rva + len(_S50_THINK)
    strings = _S50_P1 + _S50_P2 + _S50_RUN + _S50_THINK + _S50_DEEP
    if p1_rva + len(strings) > leaf_va + 0x400:
        raise PatchError("[#50] .agi49h 0x300 起放不下旁注串")

    cl_rva = rva(cl)
    blk = _X64Block(cl_rva)
    blk.label("entry")
    blk.raw(bytes.fromhex("4c8d6424f0"))              # lea r12,[rsp-0x10]
    blk.raw(bytes.fromhex("4d3b6610"))                # cmp r12,[r14+0x10]
    blk.jcc("be", "grow")
    blk.raw(b"\x55")                                  # push rbp
    blk.raw(b"\x48\x89\xe5")                          # mov rbp,rsp
    blk.raw(b"\x48\x81\xec\x88\x00\x00\x00")          # sub rsp,0x88
    blk.raw(_s50_store(0, -0x08))                     # m
    blk.raw(_s50_store(3, -0x10))                     # termWidth
    blk.raw(_s50_store(1, -0x18))                     # textLen
    blk.raw(_s50_store(2, -0x20))                     # kind
    blk.raw(b"\x48\x85\xc0")                          # test rax,rax
    blk.jcc("e", "empty")
    blk.raw(bytes.fromhex("4c8b8828cb0500"))          # mov r9,[rax+0x5cb28]
    blk.raw(bytes.fromhex("4c8b9030cb0500"))          # mov r10,[rax+0x5cb30]
    blk.raw(bytes.fromhex("4c8b9838cb0500"))          # mov r11,[rax+0x5cb38]
    blk.raw(b"\x4d\x85\xc9")                          # test r9,r9
    blk.jcc("e", "empty")
    blk.raw(b"\x4c\x89\xc8")                          # mov rax,r9
    blk.raw(b"\x4c\x89\xd3")                          # mov rbx,r10
    blk.raw(b"\x4c\x89\xd9")                          # mov rcx,r11
    blk.call(rva(since_fo))                           # time.Since(start)
    blk.raw(b"\x48\xb9\x00\xca\x9a\x3b\x00\x00\x00\x00")   # mov rcx,1000000000
    blk.raw(b"\x31\xd2")                              # xor edx,edx
    blk.raw(b"\x48\xf7\xf1")                          # div rcx -> 秒
    blk.raw(_s50_store(0, -0x48))                     # secs
    blk.call(rva(dur_fo))                             # fmtDuration(secs)
    blk.raw(_s50_store(0, -0x28))                     # 时长 ptr
    blk.raw(_s50_store(3, -0x30))                     # 时长 len
    blk.raw(_s50_load(0, -0x20))                      # kind
    blk.raw(b"\x45\x31\xc0")                          # xor r8d,r8d
    blk.raw(b"\x45\x31\xc9")                          # xor r9d,r9d
    blk.raw(b"\x48\x83\xf8\x03")                      # cmp rax,3
    blk.jcc("e", "think")
    blk.raw(b"\x48\x83\xf8\x04")                      # cmp rax,4
    blk.jcc("e", "run")
    blk.jmp("haveverb")
    blk.label("think")
    blk.raw(_s50_load(0, -0x48))                      # secs
    blk.raw(b"\x48\x83\xf8\x3c")                      # cmp rax,60
    blk.jcc("b", "think_short")
    blk.lea(8, deep_rva)
    blk.raw(b"\x41\xb9" + struct.pack("<I", len(_S50_DEEP)))
    blk.jmp("haveverb")
    blk.label("think_short")
    blk.lea(8, think_rva)
    blk.raw(b"\x41\xb9" + struct.pack("<I", len(_S50_THINK)))
    blk.jmp("haveverb")
    blk.label("run")
    blk.lea(8, run_rva)
    blk.raw(b"\x41\xb9" + struct.pack("<I", len(_S50_RUN)))
    blk.label("haveverb")
    blk.raw(_s50_store(8, -0x50))
    blk.raw(_s50_store(9, -0x58))
    blk.raw(_s50_load(1, -0x30))                      # 时长长度
    blk.raw(_s50_load(0, -0x58))                      # 动词长度
    blk.raw(b"\x48\x01\xc8")                          # add rax,rcx
    blk.raw(b"\x48\x83\xc0" + bytes([len(_S50_P1) + len(_S50_P2)]))  # add rax, len(P1)+len(P2)
    blk.raw(_s50_load(2, -0x10))                      # termWidth
    blk.raw(_s50_load(1, -0x18))                      # textLen
    blk.raw(b"\x48\x29\xca")                          # sub rdx,rcx (可用列)
    blk.raw(b"\x48\x39\xd0")                          # cmp rax,rdx
    blk.jcc("be", "fits")
    blk.raw(b"\x48\xc7\x45\xb0\x00\x00\x00\x00")      # mov qword [rbp-0x50],0
    blk.raw(b"\x48\xc7\x45\xa8\x00\x00\x00\x00")      # mov qword [rbp-0x58],0
    blk.raw(_s50_load(0, -0x30))
    blk.raw(b"\x48\x83\xc0" + bytes([len(_S50_P1) + len(_S50_P2)]))  # + P1+P2
    blk.raw(b"\x48\x39\xd0")
    blk.jcc("a", "empty")
    blk.label("fits")
    blk.raw(b"\x31\xc0")                              # xor eax,eax
    blk.lea(3, p1_rva)
    blk.raw(b"\xb9" + struct.pack("<I", len(_S50_P1)))
    blk.raw(_s50_load(7, -0x28))
    blk.raw(_s50_load(6, -0x30))
    blk.call(rva(cat_fo))                             # concatstring2(P1, dur)
    blk.raw(b"\x48\x89\xd9")                          # mov rcx,rbx
    blk.raw(b"\x48\x89\xc3")                          # mov rbx,rax
    blk.raw(b"\x31\xc0")
    blk.raw(_s50_load(7, -0x50))
    blk.raw(_s50_load(6, -0x58))
    blk.call(rva(cat_fo))                             # + 动词
    blk.raw(b"\x48\x89\xd9")
    blk.raw(b"\x48\x89\xc3")
    blk.raw(b"\x31\xc0")
    blk.lea(7, p2_rva)
    blk.raw(b"\xbe" + struct.pack("<I", len(_S50_P2)))
    blk.call(rva(cat_fo))                             # + ")"
    blk.raw(b"\xc9\xc3")                              # leave; ret
    blk.label("empty")
    blk.raw(b"\x31\xc0")
    blk.raw(b"\x31\xdb")
    blk.raw(b"\xc9\xc3")
    blk.label("grow")
    blk.call(rva(morestack))
    blk.jmp("entry")
    leaf = blk.build()
    cl_len = funcs["compactingLabel"][1] - funcs["compactingLabel"][0]
    if len(leaf) > cl_len:
        raise PatchError(f"[#50] elapsedSuffix 有 {len(leaf)}B, compactingLabel 只有 {cl_len}B")

    # 旁注的落点: 两条 elapsed 路径(phase timer / 空)在 `mov [rsp+0xb8],rbx` 汇合, rbx/rax 就是
    # 要写进 elapsed 槽的串。在那里劫持, 两条路径都换成我们的旁注, 与上游 #50j 的"抑制 phase timer"
    # 同效, 且不必给 pendingLineView 多加任何调用点。
    pv_off, pv_len = 0x3AA, 0x10
    hook_rva = rva(pv + pv_off)
    stub_off = 0x350
    sb = _X64Block(leaf_va + stub_off)
    sb.raw(b"\x57\x52\x41\x50\x51")                    # push rdi; push rdx; push r8; push rcx (保持 16B 对齐)
    sb.raw(bytes.fromhex("488b8424c8010000"))          # mov rax,[rsp+0x1c8] (m; 4×push 后原 0x1a8 + 0x20)
    sb.raw(bytes.fromhex("488b9c24d0010000"))          # mov rbx,[rsp+0x1d0] (termWidth = 0x1b0 + 0x20)
    sb.raw(bytes.fromhex("488b8c24f0000000"))          # mov rcx,[rsp+0xf0]  (textLen  = 0xd0  + 0x20)
    sb.raw(b"\x48\x89\xfa")                            # mov rdx,rdi         (kind)
    sb.call(cl_rva)
    sb.raw(bytes.fromhex("4889842478010000"))          # mov [rsp+0x178],rax (elapsed ptr = 0x158 + 0x20)
    sb.raw(bytes.fromhex("48899c24d8000000"))          # mov [rsp+0xd8],rbx  (elapsed len = 0xb8  + 0x20)
    sb.raw(b"\x59\x41\x58\x5a\x5f")                    # pop rcx; pop r8; pop rdx; pop rdi
    sb.jmp(rva(pv + pv_off + pv_len))                  # 回跳两条 store 之后(nop)
    stub = sb.build()
    if leaf_va + stub_off + len(stub) > leaf_va + 0x400:
        raise PatchError("[#50] .agi49h 0x350 起放不下调用点桩")
    redirect = b"\xe9" + struct.pack("<i", (leaf_va + stub_off) - (hook_rva + 5)) + b"\x90" * (pv_len - 5)

    def lea_rip(reg: int, at_rva: int, target_rva: int) -> bytes:
        """lea reg,[rip+disp32]。input=寄存器/指令 RVA/目标 RVA; output=机器码。"""
        rex = 0x48 | (0x04 if reg >= 8 else 0)
        return bytes([rex, 0x8D, ((reg & 7) << 3) | 0x05]) + struct.pack("<i", target_rva - (at_rva + 7))

    fit_rva = rva(fit)
    sep = lea_rip(8, fit_rva + 0xA6, ell_rva) + b"\x41\xb9" + struct.pack("<I", len(ell))
    dots = lea_rip(7, fit_rva + 0xBC, ell_rva) + b"\xbe" + struct.pack("<I", 0)
    compaction = bytes(data[fit + 0x53 : fit + 0x5D])
    compaction_patched = compaction[:4] + b"\x90" * 6
    if compaction != compaction_patched and (compaction[4] != 0x0F or compaction[5] != 0x84):
        raise PatchError(f"[#50] fitPendingLabel 的 compaction 判断不在原位: {compaction.hex()}")

    return [
        ({"id": "site50_aside_strings", "domain": "pending-line",
          "note": "旁注的灰色括号与三种动词串落 .agi49h 0x300 起(供 elapsedSuffix 用)"},
         leaf_raw + 0x300, strings),
        ({"id": "site50_elapsed_leaf", "domain": "pending-line",
          "note": "compactingLabel 改写成 elapsedSuffix(m, termWidth, textLen, kind): 灰 (8s ⋅ thinking), 窄了先丢动词再丢整段"},
         cl, leaf.ljust(cl_len, b"\xcc")),
        ({"id": "site50_pv_aside_call", "domain": "pending-line",
          "note": "pendingLineView: elapsed 槽的汇合点(两条路径都经过)改成调 elapsedSuffix, 旁注进 fit 的 elapsed 槽"}, 
         pv + pv_off, redirect),
        ({"id": "site50_pv_aside_stub", "domain": "pending-line",
          "note": "#50 调用点桩(push/pop 保 rdi/rdx/r8, 写 elapsed ptr/len 后回跳 .agi49h 0x350)"},
         leaf_raw + stub_off, stub),
        ({"id": "site50_fit_ellipsis_sep", "domain": "pending-line",
          "note": "fitPendingLabel: 文本与旁注之间的分隔从空格改成 … (长 3), 行文变 text… (8s)"},
         fit + 0xA6, sep),
        ({"id": "site50_fit_drop_trailing_dots", "domain": "pending-line",
          "note": "fitPendingLabel: 旁注路径不再在末尾补 ... (已由分隔符的 … 承担)"},
         fit + 0xBC, dots),
        ({"id": "site50_fit_compaction_aside", "domain": "pending-line",
          "note": "fitPendingLabel: compaction(kind 7) 也吃旁注, 标签已被 #50c 剥掉自带的 (12s)"},
         fit + 0x53, compaction_patched),
    ]


def _resolve_site51(data: bytes, funcs: dict[str, tuple[int, int]],
                    cfg: dict) -> list[tuple[dict, int, bytes]]:
    """#51a-c: 没有下一步时, 若答案仍是空的, 就走"部分交付"那条路(把想了一半的步骤交出去)。

    input=PE 字节 + 符号表 + 站点 params; output=[(cave 桩, fo, 10B), (分支1, fo, 6B), (分支2, fo, 6B)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游 ARM64):
      `b.le exit` 与 `cbz x4, exit`(两处"没有下一步") 改成跳到同一个桩, 桩里
      `cbz x0, partial`(x0 = cutAtRuneBoundary 的结果, 0 = 还没有答案) 再 `b exit`。
      x64 里同两处是 `jle exit` / `je exit`, rax 就是 cut; 桩 = `test rax,rax;
      je partial; jmp exit`。call 一个都不新增, GC 栈映射不变。

    定位:
      cut 调用点之后的分支里, "目标相同的那两条"就是这两个出口(stock 指向 exit,
      已补丁后指向桩); stock 形态下它们之前那条跳到别处的分支 = partial。
    """
    from capstone.x86 import X86_OP_IMM

    for nm in ("dripFlush", "cutAtRuneBoundary"):
        if nm not in funcs:
            raise PatchError(f"[{cfg['id']}] 缺少符号 {nm}")
    secs = pe_backend.parse_pe_sections(data)
    fl0, fl1 = funcs["dripFlush"]

    cuts = _calls_to(data, fl0, fl1, funcs["cutAtRuneBoundary"][0])
    if len(cuts) != 1:
        raise PatchError(f"[{cfg['id']}] textDrip.flush 里 cutAtRuneBoundary 调用 {len(cuts)} 处(期望1)")
    cut_call = cuts[0]

    def target_of(ins) -> int | None:
        if not ins.operands or ins.operands[0].type != X86_OP_IMM:
            return None
        return pe_backend.rva_to_file_off(secs, ins.operands[0].imm - _IMAGE_BASE)

    window = _disasm_at(data, cut_call + 5, min(fl1, cut_call + 5 + 0x80))
    branches = [(fo, ins, target_of(ins)) for fo, ins in window
                if ins.mnemonic.startswith("j") and ins.operands
                and ins.operands[0].type == X86_OP_IMM]
    groups: dict[int, list[tuple[int, object]]] = {}
    for fo, ins, tgt in branches:
        if tgt is not None:
            groups.setdefault(tgt, []).append((fo, ins))
    pair = None
    for lst in groups.values():
        if len(lst) != 2:
            continue
        names = {ins.mnemonic for _, ins in lst}
        if names == {"jle", "je"} or names == {"jmp"}:      # stock: jle/je; 已补丁: 两条 jmp 到桩
            pair = sorted(lst)
            break
    if pair is None:
        raise PatchError(f"[{cfg['id']}] 找不到两条同目标的出口分支(jle/je)")
    for fo, ins in pair:
        if ins.mnemonic != "jmp" and ins.size != 6:      # stock 是 0f 8x rel32; 已补丁是 e9 rel32(5B)
            raise PatchError(f"[{cfg['id']}] 出口分支不是 6 字节的相对跳转@{hex(fo)}")

    if pair[0][1].mnemonic == "jmp":
        # 已补丁: 两条都变成 jmp 桩, 桩自身是权威(自描述)
        stub_fo = pe_backend.rva_to_file_off(secs, pair[0][1].operands[0].imm - _IMAGE_BASE)
        stub = _disasm_at(data, stub_fo, stub_fo + 0x20)
        if len(stub) < 3 or stub[0][1].mnemonic != "test" or stub[1][1].mnemonic != "je" \
                or stub[2][1].mnemonic != "jmp":
            raise PatchError(f"[{cfg['id']}] 桩形状不符@{hex(stub_fo)}")
        partial_fo = target_of(stub[1][1])
        exit_fo = target_of(stub[2][1])
    else:
        exit_fo = target_of(pair[0][1])
        partial_fo = None
        for fo, ins, tgt in branches:
            if fo < pair[0][0] and tgt != exit_fo and ins.mnemonic == "jl":
                partial_fo = tgt
                break
        if partial_fo is None:
            raise PatchError(f"[{cfg['id']}] 找不到『还有更多要滴』那条分支")
        stub_fo = _find_fn_padding(data, fl1, 14)
    if partial_fo is None or exit_fo is None:
        raise PatchError(f"[{cfg['id']}] partial/exit 目标不可解析")

    # 桩离 site 跨段(google_i/malloc_h 与 .text 的 raw↔va 差值不同) => 位移必须在 RVA 空间算。
    stub_rva = pe_backend.file_off_to_rva(secs, stub_fo)
    partial_rva = pe_backend.file_off_to_rva(secs, partial_fo)
    exit_rva = pe_backend.file_off_to_rva(secs, exit_fo)
    je_rel = partial_rva - (stub_rva + 9)
    jmp_rel = exit_rva - (stub_rva + 14)
    stub_patch = (b"\x48\x85\xc0"                       # test rax,rax (cut == 0 ?)
                  + b"\x0f\x84" + struct.pack("<i", je_rel)   # je partial
                  + b"\xe9" + struct.pack("<i", jmp_rel))     # jmp exit
    cur = bytes(data[stub_fo : stub_fo + len(stub_patch)])
    if cur != stub_patch and cur != b"\xcc" * len(stub_patch):
        raise PatchError(f"[{cfg['id']}] 桩位置被占用@{hex(stub_fo)}: {cur.hex()}")

    out = [({"id": f"{cfg['id']}_stub", "domain": cfg.get("domain", ""),
             "note": "桩: cut==0(还没有答案) => 走 partial 交付想了一半的步骤, 否则照旧返回"},
            stub_fo, stub_patch)]
    for idx, (fo, ins) in enumerate(pair, 1):
        site_rva = pe_backend.file_off_to_rva(secs, fo)
        out.append(({"id": f"{cfg['id']}_{idx}", "domain": cfg.get("domain", ""),
                     "note": f"没有下一步的原出口 -> 先问答案是否仍为空({ins.mnemonic} 换成 jmp 桩)"},
                    fo, x64codec.jmp_rel32(site_rva, stub_rva) + b"\x90"))
    return out


_S22_CHEVRON = b"\x1b[2m> \x1b[22m"   # 11B: 上游 Site #22 的暗淡 "> " 前缀
_S22_MARKER = b"\xe2\x81\xab"        # stock 首行前缀(不可见标记 U+206B, 3B)


def _resolve_site26(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#26/#27: 钉住的用户提示条 —— 首行也用同一枚暗淡 `> `, 且不再造 `───` 规则串。

    input=PE 字节 + 符号表; output=[(共享 chevron 串), (前缀长度), (前缀指针), (规则块)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游 #26: `mov x2,#0xb; ...; adr x1,chevron` 把 a0 从 stock 的 `> ` 换成共享
    chevron; #27: 清掉规则串与它的渲染结果并跳过构造):
      x64 的 render.StickyPrompt 同样先 `concatstring2(nil, prefix, text)`:
        SP+0x48 `mov ecx,2`  = 前缀长度(stock 是两字节 `> `)
        SP+0x55 `lea rbx,[rip+"> "]` = 前缀指针
      把长度换成 0xb、指针换成 #22 落在 google_i 空洞里的同一枚 chevron, 语义与上游同.
      规则串在 SP+0x82..0x9a(24B): `lea rax,─; mov ebx,3; mov rcx,width; call strings.Repeat`,
      换成把 (ptr,len) 直接置空, 跳过 Repeat(#30 已把返回 slice 截成 1 行, 规则行本就不显示)。
    """
    secs = pe_backend.parse_pe_sections(data)
    if "StickyPrompt" not in funcs:
        raise PatchError("#26 缺少符号 StickyPrompt")
    f0, f1 = funcs["StickyPrompt"]
    if f1 - f0 < 0x100:
        raise PatchError(f"#26 render.StickyPrompt 只有 {f1 - f0}B, 结构不符")

    google = next((s for s in secs if s.name == "google_i"), None)
    if google is None:
        raise PatchError("#26 缺少 google_i 段")
    cave_fo = google.raw_ptr + google.raw_size - 16
    if bytes(data[cave_fo : cave_fo + 11]) not in (_S22_CHEVRON, b"\xcc" * 11):
        raise PatchError(f"#26 共享 chevron 位置被占用@{hex(cave_fo)}")
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)

    # ---- 前缀: 长度 + 指针 ----
    len_at, lea_at = f0 + 0x48, f0 + 0x55
    len_cur = bytes(data[len_at : len_at + 5])
    lea_cur = bytes(data[lea_at : lea_at + 7])
    if lea_cur[:3] != b"\x48\x8d\x1d":
        raise PatchError(f"#26 前缀 lea 形态不符@{hex(lea_at)}: {lea_cur.hex()}")
    disp = struct.unpack_from("<i", lea_cur, 3)[0]
    tgt_rva = pe_backend.file_off_to_rva(secs, lea_at) + 7 + disp
    prefix_patched = tgt_rva == cave_rva
    if prefix_patched:
        if len_cur != b"\xb9\x0b\x00\x00\x00":
            raise PatchError(f"#26 已指向 chevron 但长度不是 0xb@{hex(len_at)}: {len_cur.hex()}")
    else:
        tgt_fo = pe_backend.rva_to_file_off(secs, tgt_rva)
        if len_cur != b"\xb9\x02\x00\x00\x00" or tgt_fo is None or bytes(data[tgt_fo : tgt_fo + 2]) != b"> ":
            raise PatchError(
                f"#26 前缀不符: len={len_cur.hex()} ptr={bytes(data[tgt_fo:tgt_fo+2]).hex() if tgt_fo else None}"
            )
    lea_rva = pe_backend.file_off_to_rva(secs, lea_at)
    new_lea = b"\x48\x8d\x1d" + struct.pack("<i", cave_rva - (lea_rva + 7))

    # ---- 规则串: 跳过 strings.Repeat, 直接置空 ----
    rule_at = f0 + 0x82
    rule_stock = bytes(data[rule_at : rule_at + 24])
    rule_empty = (
        b"\x31\xc0"                                          # xor eax,eax   (ptr = nil)
        + b"\x31\xdb"                                        # xor ebx,ebx   (len = 0)
        + bytes.fromhex("48898424c0020000")                  # mov [rsp+0x2c0],rax
        + bytes.fromhex("48899c24a0020000")                  # mov [rsp+0x2a0],rbx
        + b"\x90" * 4
    )
    if len(rule_empty) != 24:
        raise PatchError("#26 规则块长度不是 24B")
    if rule_stock != rule_empty and (
        rule_stock[:3] != b"\x48\x8d\x05" or rule_stock[0x0C:0x0F] != b"\x48\x8b\x8c"
    ):
        raise PatchError(f"#26 规则块形态不符@{hex(rule_at)}: {rule_stock.hex()}")

    return [
        ({"id": "site26_sticky_chevron_str", "domain": "tui-styles",
          "note": "#26 与 #22 共用的暗淡 `> ` 前缀串(11B, google_i 空洞尾部)"},
         cave_fo, _S22_CHEVRON),
        ({"id": "site26_sticky_prefix_len", "domain": "tui-styles",
          "note": "#26 render.StickyPrompt 前缀长度 2 -> 0xb(暗淡 chevron)"},
         len_at, b"\xb9\x0b\x00\x00\x00"),
        ({"id": "site26_sticky_prefix_ptr", "domain": "tui-styles",
          "note": "#26 render.StickyPrompt 前缀指针 stock `> ` -> 共享 chevron"},
         lea_at, new_lea),
        ({"id": "site27_sticky_skip_rule", "domain": "tui-styles",
          "note": "#27 render.StickyPrompt 跳过 ─── 规则串构造(strings.Repeat), 规则 ptr/len 直接置空"},
         rule_at, rule_empty),
    ]


def _resolve_site22(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#22: renderUserPrompt 首行前缀换成暗淡的 `> `。

    input=PE 字节 + 符号表; output=[(字符串站点, cave fo, 11B), (代码站点, lea fo, 12B)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游: adr x1,chevron; nop; mov x2,#0xb):
      x64 里首行前缀由 `lea rbx,[rip+U+206B](3B); mov ecx,3` 交给
      runtime.concatstring2 的 a0=(rbx,rcx)。把这两条 12B 改成
      `lea rbx,[rip+chevron]; mov ecx,0xb`, 前缀就从不可见标记变成
      `ESC[2m> ESC[22m`, 与上游字节完全同义(仍复用同一个 concat, 不新增调用)。
    """
    secs = pe_backend.parse_pe_sections(data)
    if "renderUserPrompt" not in funcs:
        raise PatchError("#22 缺少符号 renderUserPrompt")
    f0, f1 = funcs["renderUserPrompt"]

    hits = []
    pos = f0
    while pos < f1:
        k = data.find(b"\x48\x8d\x1d", pos, f1)          # lea rbx,[rip+disp32]
        if k < 0:
            break
        imm = data[k + 7 : k + 12]
        if imm[:1] == b"\xb9":                           # mov ecx, imm32
            disp = struct.unpack_from("<i", data, k + 3)[0]
            tgt_rva = pe_backend.file_off_to_rva(secs, k) + 7 + disp
            tgt_fo = pe_backend.rva_to_file_off(secs, tgt_rva)
            cur = bytes(data[tgt_fo : tgt_fo + 11]) if tgt_fo is not None else b""
            if (imm == b"\xb9\x03\x00\x00\x00" and cur[:3] == _S22_MARKER) or (
                imm == b"\xb9\x0b\x00\x00\x00" and cur == _S22_CHEVRON
            ):
                hits.append(k)
        pos = k + 1
    if len(hits) != 1:
        raise PatchError(f"#22 首行前缀命中 {len(hits)} 处(期望1): {[hex(h) for h in hits]}")
    lea_fo = hits[0]

    google = next((s for s in secs if s.name == "google_i"), None)
    if google is None:
        raise PatchError("#22 缺少 google_i 段")
    cave_fo = google.raw_ptr + google.raw_size - 16      # 空洞尾部, 避开 #34/#7b 的分配
    if bytes(data[cave_fo : cave_fo + 11]) not in (_S22_CHEVRON, b"\xcc" * 11):
        raise PatchError(f"#22 字符串位置被占用@{hex(cave_fo)}")

    lea_rva = pe_backend.file_off_to_rva(secs, lea_fo)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    disp = cave_rva - (lea_rva + 7)
    patched = b"\x48\x8d\x1d" + struct.pack("<i", disp) + b"\xb9\x0b\x00\x00\x00"

    return [
        ({"id": "render_user_prompt_chevron_22_str", "domain": "user-prompt",
          "note": "#22 暗淡 `> ` 前缀字符串(11B, 放在 google_i 空洞尾部)"},
         cave_fo, _S22_CHEVRON),
        ({"id": "render_user_prompt_chevron_22", "domain": "user-prompt",
          "note": "#22 render.renderUserPrompt -> 首行前缀从不可见标记 U+206B 换成暗淡 `ESC[2m> ESC[22m`(上游 adr chevron; nop; mov x2,#0xb 的 x64 等价)"},
         lea_fo, patched),
    ]


_S16_STUB_FO = 0xD5EFD8F        # malloc_h 空洞自由段首(49B 全 CC), 桩占 21B, 尾部留给 #14/#17
_S16_LEA = bytes.fromhex("488d8424e0150100")    # lea rax,[rsp+0x115e0](渲染串头, 8B)
_S16_STUB = (
    bytes.fromhex("48834c240820")       # or qword [rsp+8],0x20     props |= faint
    + bytes.fromhex("48834c244020")     # or qword [rsp+0x40],0x20  attrs |= faint
    + bytes.fromhex("488d8424e8150100") # lea rax,[rsp+0x115e8](call 占 8B, 原串头 +8)
    + b"\xc3"                            # ret
)


def _resolve_site16(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#16: 输入框 `>` chevron 用原生 Faint(\\x1b[2m> \\x1b[22m)。

    input=PE 字节 + 符号表; output=[(stub 站点, cave fo, 21B), (call 站点 ×3, lea fo, 13B)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游: resolveStyles 里 PromptChevron 样式构造时折入 props/attrs bit 0x20):
      x64 里 promptChevron 的三条渲染分支都先把 Style 拷到 [rsp](Style.Render 的接收者)
      再 `lea rax,[rsp+0x115e0](串头); call Render`。把三条分支的这条 8B lea 改成
      `call stub + 3×nop`: stub 进来后 [rsp]=返回地址 => 接收者在 [rsp+8](props@+0,
      attrs@+0x38), 给两者 OR 上 faint 位(0x20)再取串头 ret 回去, 与上游"样式本身带
      Faint"渲染出完全相同的 `\\x1b[2m> \\x1b[22m`(零宽/属性位一致, 不新增 Go 调用)。
    """
    secs = pe_backend.parse_pe_sections(data)
    extra = pe_backend.locate_symbols_pe(data, {"model.PromptModel.promptChevron"})
    if "model.PromptModel.promptChevron" not in extra:
        raise PatchError("#16 缺少符号 model.PromptModel.promptChevron")
    f0, f1 = extra["model.PromptModel.promptChevron"]

    stub_rva = pe_backend.file_off_to_rva(secs, _S16_STUB_FO)
    if stub_rva is None:
        raise PatchError("#16 stub 位置不在任何段内")

    # 三个分支各一条 lea(8B); 已补丁形态是 call(5B)+3×90, 目标固定为 stub。
    # 两种形态都要能定位(幂等): lea 直接 find; call 扫 e8 rel32 且目标是 stub_rva。
    call_sites: list[int] = []
    pos = f0
    while pos < f1:
        k = data.find(_S16_LEA, pos, f1)
        if k < 0:
            break
        call_sites.append(k)
        pos = k + 1
    pos = f0
    while pos < f1 - 5:
        k = data.find(b"\xe8", pos, f1)
        if k < 0:
            break
        rel = struct.unpack_from("<i", data, k + 1)[0]
        tgt_rva = pe_backend.file_off_to_rva(secs, k) + 5 + rel
        if tgt_rva == stub_rva:
            call_sites.append(k)
        pos = k + 1
    if len(call_sites) != 3:
        raise PatchError(f"#16 lea 命中 {len(call_sites)} 处(期望3): {[hex(h) for h in call_sites]}")
    patched = {}
    for k in call_sites:
        call_rva = pe_backend.file_off_to_rva(secs, k)
        rel = stub_rva - (call_rva + 5)
        patched[k] = b"\xe8" + struct.pack("<i", rel) + b"\x90" * 3

    cur_stub = bytes(data[_S16_STUB_FO : _S16_STUB_FO + len(_S16_STUB)])
    if cur_stub not in (_S16_STUB, b"\xcc" * len(_S16_STUB)):
        raise PatchError(f"#16 stub 位置被占用@{hex(_S16_STUB_FO)}: {cur_stub.hex()}")

    return [
        ({"id": "prompt_chevron_faint_stub_16", "domain": "tui-styles",
          "note": "#16 PromptChevron Faint 桩: props/attrs |= 0x20 + 取串头(21B, malloc_h 空洞)"},
         _S16_STUB_FO, _S16_STUB),
    ] + [
        ({"id": f"prompt_chevron_faint_call16_{i + 1}", "domain": "tui-styles",
          "note": "#16 promptChevron 渲染分支: lea 串头 -> call stub(接收者加 Faint)"},
         k, patched[k])
        for i, k in enumerate(call_sites)
    ]


_S14_STUB_FO = 0xD5EF9A9         # google_i 洞空段(0xd5ef9a9..0xd5ef9f0, 71B), 桩占 51B
_S14_STUB_RVA = 0xF8D01A9        # = _S14_STUB_FO - 0xd5ef800 + 0xf8d0000
_S14_STYLE_DISP = 0xB40          # stub 内参数 Style 基址 = [rsp+0xb38+8](call 后 rsp 下移 8)
_S14_STORE = bytes.fromhex("48899c24c80d0000")  # highlight+0x1d mov [rsp+0xdc8],rbx (8B)
# stub: 重放 store + 改参数 Style: props/attrs 清 fg|bg(0xC00) 置 reverse(0x08)
_S14_STUB = (
    bytes.fromhex("48899c24d00d0000")            # mov [rsp+0xdd0],rbx  (原指令, rsp 已下移 8)
    + bytes.fromhex("4881a424400b0000fff3ffff")  # and qword [rsp+0xb40],0xfffff3ff  props 清 fg|bg
    + bytes.fromhex("48838c24400b000008")        # or  qword [rsp+0xb40],0x08        props |= reverse
    + bytes.fromhex("4881a424780b0000fff3ffff")  # and qword [rsp+0xb78],0xfffff3ff  attrs 清 fg|bg
    + bytes.fromhex("48838c24780b000008")        # or  qword [rsp+0xb78],0x08        attrs |= reverse
    + b"\xc3"
)


def _resolve_site14(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#14: 选中行用原生 Reverse 替代硬编码 BG(4)+FG(15)。

    input=PE 字节 + 符号表; output=[(stub 站点, google_i 洞 fo, 51B), (redirect 站点, highlight+0x1d, 8B)];
    预期=stock 与已补丁二进制都能定位(幂等)。

    等价依据(上游: resolveStyles 把 Styles[+0x62e8] 选中样式改成 Reverse(true)+色 nil):
      x64 里该样式的唯一消费者 model.(*selectionState).highlight 在入口处把参数 Style
      (0x288B, 位于 rbp+0x10 => prologue 后 [rsp+0xb38]) 拷进行路径([rsp+0x5e0])和表格路径
      ([rsp](传给 highlightTable))。在两条拷贝发生前(入口 +0x1d, 原指令是 spill rbx)插一个
      call 桩, 桩里重放原 spill 并直接改参数 Style 的 props/attrs: 清 fg|bg 位(0xC00)后
      Render 不再发颜色码, 置 reverse 位(0x08)后渲染 \\x1b[7m..\\x1b[27m —— 与上游
      "样式本身是 Reverse+色 nil" 渲染结果一致。参数 Style 在调用者栈帧上, 清 iface 无需
      写屏障; 桩不调用任何 Go 函数, 无 GC safepoint 问题(同 #16 已验证模式)。

    ⚠ 桩必须落在 google_i/malloc_h 等 .text 之外的 R-X 洞: CALL 进 .text 尾洞(最后一个
      pclntab 函数之后)会让 GC/栈扫描把桩 PC 错归属到最后一个函数上, TUI 启动即静默退出
      (实测: 同样的桩在 .text 尾 0x46b8daf 必死, 在 google_i 0xf8d01a9 全绿)。
    """
    secs = pe_backend.parse_pe_sections(data)
    extra = pe_backend.locate_symbols_pe(data, {"model.(*selectionState).highlight"})
    if "model.(*selectionState).highlight" not in extra:
        raise PatchError("#14 缺少符号 model.(*selectionState).highlight")
    f0, _f1 = extra["model.(*selectionState).highlight"]

    stub_rva = pe_backend.file_off_to_rva(secs, _S14_STUB_FO)
    if stub_rva != _S14_STUB_RVA:
        raise PatchError(f"#14 stub rva 计算不符: {stub_rva} != {_S14_STUB_RVA}")
    cur_stub = bytes(data[_S14_STUB_FO : _S14_STUB_FO + len(_S14_STUB)])
    if cur_stub not in (_S14_STUB, b"\xcc" * len(_S14_STUB)):
        raise PatchError(f"#14 stub 位置被占用@{hex(_S14_STUB_FO)}: {cur_stub.hex()}")

    red_fo = f0 + 0x1D
    cur = bytes(data[red_fo : red_fo + 8])
    site_rva = pe_backend.file_off_to_rva(secs, red_fo)
    patched = b"\xe8" + struct.pack("<i", stub_rva - (site_rva + 5)) + b"\x90" * 3
    if cur != _S14_STORE and cur != patched:
        raise PatchError(f"#14 redirect 字节不符@{hex(red_fo)}: {cur.hex()}")
    return [
        ({"id": "selection_reverse_stub_14", "domain": "tui-styles",
          "note": "#14 选中行 Reverse 桩: 重放 rbx spill + 参数 Style props/attrs 清 fg|bg 置 reverse (51B, .text 尾洞)"},
         _S14_STUB_FO, _S14_STUB),
        ({"id": "selection_reverse_redirect_14", "domain": "tui-styles",
          "note": "#14 highlight 入口 spill 指令 -> call stub(参数 Style 在两路拷贝前被改)"},
         red_fo, patched),
    ]


def _resolve_site17(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#17: 行内 `code` 的 Code.Color 从 Accent(palette+0x20) 换成 Warm Amber(palette+0xD0)。

    input=PE 字节 + 符号表; output=[(stub 站点, .agi49h+0x390, 37B), (redirect 站点, glamourStyle+0x40, 10B)];
    预期=stock 与已补丁二进制都能定位(幂等)。

    等价依据(上游: glamourStyle 内 Code.Color 的 load 从 palette[+0x20] 改 palette[+0xD0]):
      x64 里 palette 经 finishStyles 以参数块传入 glamourStyle(args=palette 首址, rbp+0x10)。
      Code.Color 序列(Seq2, config+0x11f8) 从 [rsp+0x68]/[rsp+0x70](=args+0x20/+0x28, 即
      palette+0x20 的接口 {itab,data}) 取色, 经 ColorToStyle(接口按 rax=itab,rbx=data 传)。
      在 +0x40(cmp rbx,8; jg —— rax 此处已被 rep stosq 消费成死值)插一个 call 桩, 桩里重放
      cmp/jg 并把 args+0xD0(=palette+0xD0, Warm Amber 接口, 实测 data->{3,4,5}) 拷到
      args+0x20 —— 之后所有 scheme 分支汇入 Seq2 时读到的就是 Warm Amber。只改参数副本
      (调用者栈帧), 不动全局 palette, 影响范围与上游"改 glamourStyle 内 load"一致。
      参数块实测(运行时 dump): args+0x20={itab,data{12,13,14}}=Accent, args+0xD0={itab,
      data{3,4,5}}=Warm Amber, 与上游文档 palette[+0x20]=Color("12")/palette[+0xD0]=Color("3") 一致。
    """
    secs = pe_backend.parse_pe_sections(data)
    extra = pe_backend.locate_symbols_pe(data, {"render.glamourStyle"})
    if "render.glamourStyle" not in extra:
        raise PatchError("#17 缺少符号 render.glamourStyle")
    f0, f1 = extra["render.glamourStyle"]

    leaf_raw, leaf_va, _hdr = _ensure_leaf_section(data)
    stub_rva = leaf_va + 0x390
    if leaf_raw + 0x390 + 37 > leaf_raw + 0x400:
        raise PatchError("[#17] .agi49h 0x390 起放不下桩")
    cur_stub = bytes(data[leaf_raw + 0x390 : leaf_raw + 0x390 + 37])

    anchor = bytes.fromhex("4883fb080f8f")            # cmp rbx,8; jg rel32 (函数内唯一)
    hits = [k for k in range(f0, min(f1, f0 + 0x100)) if bytes(data[k : k + 6]) == anchor]
    hook_fo = f0 + 0x40
    jg_rva = None
    if not hits:
        # 已补丁形态: call rel32 -> .agi49h+0x390 + 5×90, 必须恰好落在 +0x40;
        # jg 目标从桩自身的 jg rel32 反推(hook 处已是 nop)。
        patched_probe = bytes(data[hook_fo : hook_fo + 10])
        red_rva0 = pe_backend.file_off_to_rva(secs, hook_fo)
        ok = False
        if len(patched_probe) == 10 and patched_probe[0] == 0xE8 and patched_probe[5:] == b"\x90" * 5:
            rel = struct.unpack_from("<i", patched_probe, 1)[0]
            ok = red_rva0 + 5 + rel == stub_rva
        if not ok:
            raise PatchError("#17 已补丁形态的 redirect 不在预期位置(glamourStyle+0x40)")
        if len(cur_stub) == 37 and cur_stub[4:6] == b"\x0f\x8f":
            jg_rva = stub_rva + 10 + struct.unpack_from("<i", cur_stub, 6)[0]
        else:
            raise PatchError("#17 已补丁形态的桩内容异常: .agi49h+0x390")
    else:
        if len(hits) != 1 or hits[0] != hook_fo:
            raise PatchError(f"#17 cmp rbx,8; jg 锚点异常: {[hex(h) for h in hits]}")
        jg_target = struct.unpack_from("<i", data, hook_fo + 6)[0]
        jg_rva = pe_backend.file_off_to_rva(secs, hook_fo) + 10 + jg_target

    # 桩: 重放 cmp rbx,8; jg <tokyo 分支>; 把 palette+0xD0 接口(itab,data)拷到 palette+0x20; ret
    #   rsp' = call 后 = (rbp-0x38)-8 => args(rbp+0x10) = rsp'+0x50
    blk = _X64Block(stub_rva)
    blk.raw(bytes.fromhex("4883fb08"))                            # cmp rbx,8 (重放)
    blk.raw(b"\x0f\x8f" + struct.pack("<i", jg_rva - (stub_rva + 10)))  # jg <tokyo 分支>
    blk.raw(bytes.fromhex("488b842420010000"))                    # mov rax,[rsp+0x120] (palette+0xD0 itab)
    blk.raw(bytes.fromhex("4889442470"))                          # mov [rsp+0x70],rax  (palette+0x20 itab)
    blk.raw(bytes.fromhex("488b842428010000"))                    # mov rax,[rsp+0x128] (palette+0xD8 data)
    blk.raw(bytes.fromhex("4889442478"))                          # mov [rsp+0x78],rax  (palette+0x20 data)
    blk.raw(b"\xc3")                                              # ret
    stub = blk.build()
    if len(stub) > 37:
        raise PatchError(f"[#17] 桩超长: {len(stub)}B")

    red_rva = pe_backend.file_off_to_rva(secs, hook_fo)
    patched = b"\xe8" + struct.pack("<i", stub_rva - (red_rva + 5)) + b"\x90" * 5
    cur = bytes(data[hook_fo : hook_fo + 10])
    if cur != bytes.fromhex("4883fb080f8fa6020000") and cur != patched:
        raise PatchError(f"#17 hook 字节不符@{hex(hook_fo)}: {cur.hex()}")
    if cur_stub not in (stub, b"\xcc" * 37, b"\x00" * 37, b""):
        raise PatchError(f"#17 stub 位置被占用@.agi49h+0x390: {cur_stub.hex()}")

    return [
        ({"id": "code_color_stub_17", "domain": "tui-styles",
          "note": "#17 Code.Color 桩: 重放 cmp/jg + 参数副本 palette+0x20 <- palette+0xD0 (37B, .agi49h+0x390)"},
         leaf_raw + 0x390, stub),
        ({"id": "code_color_redirect_17", "domain": "tui-styles",
          "note": "#17 glamourStyle+0x40 (cmp rbx,8; jg, rax 死点) -> call stub + 5nop"},
         hook_fo, patched),
    ]


_S24_MAGIC = b"S24\x01"
_S24_CODE = 37


def _resolve_site24(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#24: renderUserPrompt 的用户提示行改成整行铺满的背景条。

    input=PE 字节 + 符号表; output=[(cave 站点, fo, 37B), (重定向站点, lea fo, 8B)];
    预期=stock 与已补丁二进制都能定位(幂等), 结构不符时报错。

    等价依据(上游 72B: `mov x5,#0x2800; str x5,[x4]; str x2,[x4,#0x78]` + 清 rule 槽):
      x64 里这段风格是 0x288B 的 lipgloss.Style 拷贝, 放在 rsp(Type 元数据: props@+0,
      width@+0x78, size=0x288); 终端宽度在入口 rcx, 存于 [rsp+0x116b8]。把
      `lea rax,[rsp+0x348]`(8B) 换成 jmp 到 cave, cave 内写 props=0x2800、width=终端宽度,
      再复现那条 lea 跳回 `mov ebx,1`。rule 槽的清零由 #25(去横线)等价覆盖。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    if "renderUserPrompt" not in funcs:
        raise PatchError("#24 缺少符号 renderUserPrompt")
    f0, f1 = funcs["renderUserPrompt"]

    stock = bytes.fromhex("488d842448030000")      # lea rax,[rsp+0x348]
    hits, pos = [], f0
    while pos < f1:
        k = data.find(stock, pos, f1)
        if k < 0:
            break
        # 只认紧跟 `mov ebx,1; mov ecx,ebx; call Style.Render` 的那处(其余 4 处是同形 lea)
        if bytes(data[k + 8 : k + 15]) == b"\xbb\x01\x00\x00\x00\x89\xd9":
            hits.append(k)
        pos = k + 1
    magic_at = data.find(_S24_MAGIC)

    if magic_at >= 0:
        # 已补丁: cave 标记是权威来源 —— 从它的回跳目标反推站点(锚点已被 jmp 覆盖, 同形 lea 还有 4 处)
        cave_fo = magic_at - _S24_CODE
        if bytes(data[cave_fo : cave_fo + 4]) != bytes.fromhex("48c70424"):
            raise PatchError(f"#24 cave 头字节异常@{hex(cave_fo)}")
        rel = struct.unpack_from("<i", data, cave_fo + _S24_CODE - 5 + 1)[0]
        resume_rva = pe_backend.file_off_to_rva(secs, cave_fo + _S24_CODE) + rel
        resume_fo = pe_backend.rva_to_file_off(secs, resume_rva)
        if resume_fo is None:
            raise PatchError("#24 cave 回跳目标不可解析")
        site_fo = resume_fo - 8
    else:
        if not hits:
            raise PatchError("#24 锚点与 cave 标记同时缺失, 无法定位")
        site_fo = hits[0]                                # 第一处 = rule 风格(其余 4 处是同形 lea)
        cave_fo = 0xD5EF980

    cur = bytes(data[cave_fo : cave_fo + _S24_CODE])
    if cur not in (b"\xcc" * _S24_CODE, cur) or not (cur == b"\xcc" * _S24_CODE or cur[:4] == bytes.fromhex("48c70424")):
        raise PatchError(f"#24 cave 位置被占用@{hex(cave_fo)}")

    site_rva = pe_backend.file_off_to_rva(secs, site_fo)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    blk = _X64Block(cave_rva)
    blk.raw(bytes.fromhex("48c7042400280000"))     # mov qword [rsp], 0x2800 (props: 整宽背景)
    blk.raw(bytes.fromhex("488b8424b8160100"))     # mov rax, [rsp+0x116b8] (终端宽度)
    blk.raw(bytes.fromhex("4889842478000000"))     # mov [rsp+0x78], rax      (width)
    blk.raw(bytes.fromhex("488d842448030000"))     # lea rax, [rsp+0x348]    (复现)
    blk.jmp(site_rva + 8)                          # 回到 mov ebx,1
    cave = blk.build() + _S24_MAGIC
    if len(cave) != _S24_CODE + len(_S24_MAGIC):
        raise PatchError(f"#24 cave 长度 {len(cave)} != {_S24_CODE + len(_S24_MAGIC)}")

    redirect = x64codec.jmp_rel32(site_rva, cave_rva) + b"\x90" * 3

    return [
        ({"id": "render_user_prompt_fullwidth_24_cave", "domain": "user-prompt",
          "note": "#24 cave: Style.props=0x2800 + width=终端宽度, 复现 lea rax,[rsp+0x348] 后回跳"},
         cave_fo, cave),
        ({"id": "render_user_prompt_fullwidth_24", "domain": "user-prompt",
          "note": "#24 render.renderUserPrompt -> 用户提示整行背景条(上游 mov x5,#0x2800; str x5,[x4]; str x2,[x4,#0x78] 的 x64 等价)"},
         site_fo, redirect),
    ]


def resolve_sites(data: bytes, check_shapes: bool = True) -> list[tuple[dict, int, bytes]]:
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
                "quick.Highlight",
                "render.SharedStyles",
                "ansi.(*CodeBlockElement).Render",
                "render.HighlightCode",
                "render.newMarkdownInputs",
                "render.(*markdownCache).render",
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
        elif strategy == "site58_leaves":
            resolved.extend(_resolve_site58(data, funcs))
        elif strategy == "site54_fold":
            resolved.extend(_resolve_site54(data, funcs))
        elif strategy == "site53_cot_block":
            resolved.extend(_resolve_site53(data, funcs))
        elif strategy == "site_palette":
            resolved.extend(_resolve_site_palette(data, funcs))
        elif strategy == "keepalive_telemetry":
            resolved.extend(_resolve_keepalive(data, funcs))
        elif strategy == "keepalive_routing":
            resolved.extend(_resolve_keepalive_routing(data, funcs))
        elif strategy == "site7b_cave":
            resolved.extend(_resolve_site7b(data, funcs))
        elif strategy == "site22_chevron":
            resolved.extend(_resolve_site22(data, funcs))
        elif strategy == "site16_chevron_faint":
            resolved.extend(_resolve_site16(data, funcs))
        elif strategy == "site17_code_color":
            resolved.extend(_resolve_site17(data, funcs))
        elif strategy == "site14_selection_reverse":
            resolved.extend(_resolve_site14(data, funcs))
        elif strategy == "site24_fullwidth":
            resolved.extend(_resolve_site24(data, funcs))
        elif strategy == "site49k_blank_row":
            resolved.extend(_resolve_site49k(data, funcs, cfg))
        elif strategy == "site49_breathe":
            resolved.extend(_resolve_site49(data, funcs))
            resolved.extend(_resolve_site49h(data, funcs))
        elif strategy == "site56_verbs":
            resolved.extend(_resolve_site56(data, funcs))
        elif strategy == "site50_elapsed_aside":
            resolved.extend(_resolve_site50(data, funcs))
        elif strategy == "site26_sticky":
            resolved.extend(_resolve_site26(data, funcs))
        elif strategy == "site51_stub":
            resolved.extend(_resolve_site51(data, funcs, cfg))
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
    if check_shapes:
        unknown = unreviewed_shapes(data, resolved)
        if unknown:
            raise PatchError(
                f"这些站点的 stock 形状还没复核(win/{SHAPES_PATH.name} 里没有): {', '.join(unknown)}; "
                f"看过字节后跑 --accept-shapes 记录"
            )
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


def cmd_accept_shapes(path: pathlib.Path) -> int:
    """把当前(干净)二进制的 stock 形状指纹记录进 site_shapes_win.json。

    input=exe 路径; output=写入 win/site_shapes_win.json(已有指纹保留, 新的追加);
    预期=对应上游 --accept-shapes: 人工看过字节后才记录, 之后 --probe/--apply 用它对漂移。
    """
    backup = path.with_name(path.name + BACKUP_SUFFIX)
    source = backup if backup.exists() else path
    data = source.read_bytes()
    resolved = resolve_sites(data, check_shapes=False)
    shapes = site_shapes(data, resolved)
    known = json.loads(SHAPES_PATH.read_text(encoding="utf-8")) if SHAPES_PATH.exists() else {}
    added = 0
    for sid, shape in shapes.items():
        known.setdefault(sid, [])
        if shape not in known[sid]:
            known[sid].append(shape)
            added += 1
    SHAPES_PATH.write_text(
        json.dumps(known, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"已记录 {added} 个新形状(共 {len(shapes)} 个站点) -> {SHAPES_PATH}")
    return 0


def _pad_to_sections(data: bytearray) -> None:
    """把文件补齐到每个段的 raw_ptr+raw_size。

    input=已写入补丁的字节; output=原地补零; 
    预期=PE 加载器要求文件覆盖 SizeOfRawData: 追加段(#56 等)时最后一段声明的 rs 可能比实际写到的
    位置更长, 文件短了会直接报"不是有效的 Win32 应用程序"(踩过)。
    """
    e = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    opt = e + 24
    tab = opt + struct.unpack_from("<H", data, e + 20)[0]
    need = 0
    for i in range(nsec):
        h = tab + 40 * i
        rs, rp = struct.unpack_from("<II", data, h + 16)
        need = max(need, rp + rs)
    if len(data) < need:
        data += b"\x00" * (need - len(data))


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
        if off > len(data):
            data += b"\x00" * (off - len(data))   # 追加段: 负载在文件末尾, 先把文件补齐
        data[off : off + len(patch)] = patch
        print(f"  已补丁: {cfg['id']} @ {hex(off)} <- {patch.hex()}")
    _pad_to_sections(data)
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
    g.add_argument("--accept-shapes", action="store_true",
                   help="记录干净二进制的 stock 形状指纹(win/site_shapes_win.json)")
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
        if args.accept_shapes:
            return cmd_accept_shapes(path)
    except PatchError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
