from __future__ import annotations
import hashlib
import json
import pathlib
import re
import struct
import sys
import patch_agy
import pe_backend
import x64codec

_PKG = pathlib.Path(__file__).resolve().parent
_WIN = _PKG.parent
_REPO = _WIN.parent
_HERE = _WIN  # 兼容原文件常量引用
for _p in (str(_WIN), str(_REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

__all__ = [
    "_HERE",
    "_section_slot_fo",
    "_S16_STUB_DELTA",
    "_S14_STUB_DELTA",
    "_S24_DELTA",
    "_KGM_STUB_DELTA",
    "_KGM_STUB_LEN",
    "REPO",
    "SITES_PATH",
    "SHAPES_PATH",
    "DEFAULT_BINARY",
    "BACKUP_SUFFIX",
    "_IMAGE_BASE",
    "_CAVE_RESERVED",
    "PatchError",
    "load_sites",
    "encode_return_const",
    "verify_anchor",
    "MARK_KEYS",
    "CIRCLE_HEX",
    "GLYPH_HEX",
    "_REX_W",
    "stock_shape_x64",
    "site_shapes",
    "unreviewed_shapes",
    "_scan_rip_leas",
    "_find_text_tail_cave",
    "_GLYPH_BLOB",
    "_find_or_create_cave",
    "_infer_circle_rvas",
    "find_polarity_slot",
    "find_dead_data_slot",
    "_SITE34_ORIG8",
    "_SITE34_ANCHOR",
    "_SITE34_BACK",
    "_find_exec_cave",
    "_find_indexed_color_type",
    "_S53_BLOCK_STOCK",
    "find_dead_data_slot",
    "find_keepalive_data_slots",
    "_GO_WALL_TO_INTERNAL",
    "_GO_UNIX_TO_INTERNAL",
    "_KP_BODY_OFF",
    "_KP_BODY_LEN",
    "_KP_DONE_OFF",
    "_KP_CALL_OFF",
    "_HOOKS",
    "_PUSH_REG",
    "_POP_REG",
    "_BSL_HOOK_DELTA",
    "_BSL_HOOK_STOCK",
    "_BSL_FIELD_READ_DELTA",
    "_BSL_FIELD_READ_STOCK",
    "_ENV_NAME",
    "_FIELD_NAME",
    "_FIELD_TAG",
    "_X64Block",
    "_scan_rip_leas_any",
    "_go_name_record",
    "_go_struct_type",
    "_go_types_base",
    "_K2_HEAD",
    "_K2_STOCK",
    "_K2_MAGIC",
    "_K2_STUB_LEN",
"_K2_STUB_DELTA",
    "_K3_HEAD",
    "_K3_NOP_MAGIC",
    "_S49K_SEQ",
    "_S49K_MOV_LINE",
    "_S49K_LEA_OFF",
    "_calls_to",
    "_disasm_at",
    "_find_fn_padding",
    "SPINNER_BREATH",
    "SPINNER_STOCK",
    "GEMINI_BAND_DARK",
    "GEMINI_BAND_LIGHT",
    "_BAND_DARK_STOCK",
    "_BAND_LIGHT_STOCK",
    "_breath_frame",
    "GEMINI_ROSE",
    "_EPOCH_MS",
    "_LEAF_SECTION",
    "_turn_color",
    "_site49_rgba",
    "_align",
    "_ensure_leaf_section",
    "PENDING_VERBS",
    "_VERB_RECORD",
    "_S56_MAGIC",
    "_verb_records",
    "_S50_P1",
    "_S50_P2",
    "_S50_RUN",
    "_S50_THINK",
    "_S50_DEEP",
    "_s50_store",
    "_s50_load",
    "_S22_CHEVRON",
    "_S22_MARKER",
    "_S16_STUB_FO",
    "_S16_LEA",
    "_S16_STUB",
    "_S14_STUB_FO",
    "_S14_STUB_RVA",
    "_S14_STYLE_DISP",
    "_S14_STORE",
    "_S14_STUB",
    "_S24_MAGIC",
    "_S24_CODE",
]

REPO = _WIN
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


def verify_anchor(data: bytes, func_start: int, verify_head, site_id: str, skip: int = 0) -> None:
    """验证补丁区域之后的不变字节形状。input=数据/起点/期望字节(单个 hex 或 hex 列表)/跳过长度; output=无;
    预期=校验补丁未触及的区域(apply 前后都稳定), 漂移时报错而非盲打。
    skip=补丁字节数: return_const 覆盖函数开头, 故从 skip 之后取锚点。
    列表形态用于跨版本可接受的多个形状(如栈帧大小变化导致的 disp 字节差异)。
    """
    if not verify_head:
        return
    candidates = verify_head if isinstance(verify_head, list) else [verify_head]
    expected_list = [bytes.fromhex(h) for h in candidates if h]
    if not expected_list:
        return
    pos = func_start + skip
    actual = bytes(data[pos : pos + len(expected_list[0])])
    if actual not in expected_list:
        raise PatchError(
            f"[{site_id}] 锚点字节漂移(@+{skip}): 期望 {'|'.join(e.hex() for e in expected_list)}, "
            f"实际 {actual.hex()}; 请重新审 sites_win.json 的 verify_head"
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


_RIP_REF_RE = re.compile(rb"[\x48\x4c][\x89\x8a-\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
_DEAD_SLOT_CACHE: dict[int, tuple[bytes, tuple[int | None, int]]] = {}


def find_dead_data_slot(data: bytes) -> tuple[int | None, int]:
    """定位真正的死区字节: .data VirtualSize 之后、页对齐之前的零填充。
    input=PE 字节; output=(文件偏移或 None, VA)。
    预期=该字节不属于任何全局对象(无类型/无 GC 指针掩码)、无任何 rip-relative 引用、
         位于 .data 最后一个已提交页内且加载时为零 => 运行时可安全写入, 不改任何可观测语义。
    设计依据=macOS 用"死表 cap MSB"只因该表死后无引用; Windows 等价物需同样"无引用"。
    """
    cached = _DEAD_SLOT_CACHE.get(id(data))
    if cached is not None and cached[0] is data:
        return cached[1]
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
        for m in _RIP_REF_RE.finditer(data, lo, hi - 7):
            i = m.start()
            if data[i + 2] == 0x3D:  # lea rdi = #21 的活字节指针
                continue
            insn_va = IB + text.va + (i - text.raw_ptr)
            tgt = insn_va + 7 + struct.unpack_from("<i", data, i + 3)[0]
            if tgt == slot_va:
                raise PatchError(f"死区 {hex(slot_va)} 被指令 @{hex(insn_va)} 引用, 不可用")
    result = (pe_backend.rva_to_file_off(secs, slot_va - IB), slot_va)
    if len(_DEAD_SLOT_CACHE) >= 8:
        _DEAD_SLOT_CACHE.clear()
    _DEAD_SLOT_CACHE[id(data)] = (data, result)
    return result


def find_keepalive_data_slots(data: bytes) -> tuple[int, int]:
    """定位 keepalive 两个 uint64 写槽(g_hash, g_val)在当前二进制里的 RVA。

    input=PE 字节; output=(g_hash_rva, g_val_rva);
    预期=落在 .data VirtualSize 页尾零填充死区, 排在 #21/#34 的 1B 槽之后;
          页尾余量不足或段侵入由 find_dead_data_slot 校验, 版本升级无需改常量。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = 0x140000000
    data_sec = next((s for s in secs if s.name == ".data"), None)
    if data_sec is None:
        raise PatchError("找不到 .data 段")
    end = data_sec.va + data_sec.vsize
    page_end = ((end + 0xFFF) // 0x1000) * 0x1000
    if page_end - end < 0x20:
        raise PatchError(f".data 页尾余量不足 0x20B({page_end - end:#x}), keepalive 写槽不可用")
    _, slot_va = find_dead_data_slot(data)
    return slot_va - IB + 8, slot_va - IB + 16

# 在 SetTerminalBackground 的 `mov [rax+0x3f],sil; mov [rax+0x48],rdi` 处重定向到 cave:
# 复现这两条 mov, 再由 sil(1=dark/2=light) 算 237/254 写入 bg_byte(死表 cap MSB), 跳回 +0x160。
# 只用 rdx/rcx: 该点 rcx 到 +0x170 才重写、rdx 到 +0x174 call 前未读(已反汇编确认) => 不踩活寄存器、不碰 rsp/栈映射。
_SITE34_ORIG8 = bytes.fromhex("4088703f48897848")               # mov [rax+0x3f],sil; mov [rax+0x48],rdi
_SITE34_ANCHOR = bytes.fromhex("833d49607809007507")             # +0x160 cmp [rip+..],0; jne (v1.5.20 disp 漂移: 896f6b09->49607809)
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






_S53_BLOCK_STOCK = bytes.fromhex(
    "488b8c2480140100"      # mov rcx,[rsp+0x11480]   前缀长度
    "488d3dbbed5c01"        # lea rdi,[rip+sep]       分隔串(v1.5.20 sep_disp 漂移)
    "be01000000"            # mov esi,1
    "4989c0"                # mov r8,rax              正文指针
    "4989d9"                # mov r9,rbx              正文长度
    "31c0"                  # xor eax,eax             buf=nil
    "488b9c2448290200"      # mov rbx,[rsp+0x22948]   前缀指针
)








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

# 写槽由 find_keepalive_data_slots(data) 按当前 .data VirtualSize 页尾动态给出
# (1.5.31 起 .data 起点漂移, 写死 RVA 会落进只读 .rdata)。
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
    ("keepalive_ping_failed1", "keepAlivesPing", 0x195,
     "488b442468", 3, "488b442468", 0x19A, ""),
    ("keepalive_ping_exhausted", "keepAlivesPing", 0x616,
     "488b9424d0000000", 2, "488b9424d0000000", 0x61E, ""),
    ("keepalive_ping_failed2", "keepAlivesPing", 0x692,
     "c644243700", 3, "c644243700", 0x697, ""),
    ("keepalive_ping_failed3", "keepAlivesPing", 0x6D8,
     "c644243700", 3, "c644243700", 0x6DD, ""),
    ("keepalive_stop_hook", "keepAlivesStopLocked", 0x7A,
     "488b4c2440", 0, "488b4c2440", 0x7F, "rax,rbx"),
)
_PUSH_REG = {"rax": b"\x50", "rbx": b"\x53", "rcx": b"\x51", "rdx": b"\x52", "rsi": b"\x56", "rdi": b"\x57"}
_POP_REG = {"rax": b"\x58", "rbx": b"\x5b", "rcx": b"\x59", "rdx": b"\x5a", "rsi": b"\x5e", "rdi": b"\x5f"}
_BSL_HOOK_DELTA = 0x0F36     # BuildStatusLineData: 48 89 c8 c9 c3 (v1.5.30; 两路汇合到 mov rax,rcx)
_BSL_HOOK_STOCK = "4889c8c9c3"
# 尾部槽位(StatusLineData+0x148)在 stock 里唯一的指针式读取点, 见 keepalive_field_consumer_nil
_BSL_FIELD_READ_DELTA = 0x08C7
_BSL_FIELD_READ_STOCK = "488bb248010000"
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




# #2/#3a: keepalive 的两处路由。形状留在代码里, 定位走"函数内唯一序列 + 自描述 magic",
# 使 apply 前后(original / patched 两种形态)都能重新定位 -> 幂等。
_K2_HEAD = bytes.fromhex("4885c0")              # test rax,rax            (resolver 返回的 provider)
_K2_STOCK = bytes.fromhex("31c031c9")            # xor eax,eax; xor ecx,ecx; 后接 jmp(rel8 或 rel32) 跳过 keepAlivePings
_K2_MAGIC = b"K2\x01"
_K2_STUB_LEN = 17                                # 见下方装配
_K3_HEAD = bytes.fromhex("4084f60f85")          # test sil,sil; jne early_ret
_K3_NOP_MAGIC = b"K3\x01"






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
    size = 0x800              # 0x000 #49h 叶子(代码/rgba/epoch); 0x200 #56 取词叶子; 0x300 #50 串/桩; 0x390 #17 桩;
                              # 0x400 #47 color-scheme leaf; 0x480 #3a2 保活守卫桩; 0x500 #3a3 清理桩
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






_S22_CHEVRON = b"\x1b[2m> \x1b[22m"   # 11B: 上游 Site #22 的暗淡 "> " 前缀
_S22_MARKER = b"\xe2\x81\xab"        # stock 首行前缀(不可见标记 U+206B, 3B)






def _section_slot_fo(data: bytes, name: str, delta: int) -> int:
    """段内偏移 -> 文件偏移(版本无关)。input=PE 字节/段名/段内偏移; output=绝对 fo。
    预期=段 VA/RAW 随版本整体位移时, 桩随段搬家(RIP 相对 call 自动跟随), 不写死绝对 FO。"""
    secs = pe_backend.parse_pe_sections(data)
    s = next((x for x in secs if x.name == name), None)
    if s is None:
        raise PatchError(f"缺少段 {name}")
    return s.raw_ptr + delta


_S16_STUB_DELTA = 0x38F        # malloc_h 段内偏移(旧 FO 0xD5EFD8F - 段 raw 0xD5EFA00)
_S16_STUB_FO = 0xD5EFD8F        # v1.5.18 兼容常量; 新版请用 _section_slot_fo(data,"malloc_h",_S16_STUB_DELTA)
_S16_LEA = bytes.fromhex("488d8424e0150100")    # v1.5.18 形态; 新版按指令现读位移
_S16_STUB = (
    bytes.fromhex("48834c240820")       # or qword [rsp+8],0x20     props |= faint
    + bytes.fromhex("48834c244020")     # or qword [rsp+0x40],0x20  attrs |= faint
    + bytes.fromhex("488d8424e8150100") # v1.5.18 串头位移; 新版由 _s16_stub() 现算
    + b"\xc3"                            # ret
)


def _s16_stub(args_disp: int) -> bytes:
    """#16 桩: props/attrs 置 Faint 位后返回原串头, 位移按当前版本现算。

    input=args_disp(串头地址相对 call 之后的 rsp 位移 = stock lea 的 disp + 8);
    output=21B 机器码; 预期=渲染结果与 stock 相同, 只多 Faint 属性位。
    为什么必须现算: v1.5.18 是 [rsp+0x115e0], v1.5.30 变成 [rsp+0x11880];
    写死旧值会让桩返回野指针(粘图片时 promptChevron 走该分支 => nil deref 崩溃)。
    """
    return (
        bytes.fromhex("48834c240820")
        + bytes.fromhex("48834c244020")
        + b"\x48\x8d\x84\x24" + int(args_disp).to_bytes(4, "little", signed=True)
        + b"\xc3"
    )




_S14_STUB_DELTA = 0x1A9         # google_i 段内偏移(旧 FO 0xD5EF9A9 - 段 raw 0xD5EF800)
_S14_STUB_FO = 0xD5EF9A9         # v1.5.18 兼容常量; 新版请用 _section_slot_fo(data,"google_i",_S14_STUB_DELTA)
_S14_STUB_RVA = 0xF8D01A9        # v1.5.18 兼容常量; 新版请用 file_off_to_rva(动态 fo)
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






_S24_DELTA = 0x180           # google_i 段内偏移(旧 FO 0xD5EF980 - 段 raw 0xD5EF800), 段布局版本无关

# #3a2 / #3a3: 尾洞预算分层(上游 caves.py 同思路), 与 #46/#47 的 +0x10 分开
_KGM_STUB_DELTA = 0x480         # 占位模型守卫 stub(.agi49h 段内偏移; v1.5.21 尾洞不足)
_K2_STUB_DELTA = 0x600          # #2 nil-provider 直通桩(.agi49h 段内偏移; v1.5.30 Generate 尾洞不足)
_KGM_STUB_LEN = 52
_KSX_STUB_DELTA = 0x500         # stopLocked 未命中出口清理桩(.agi49h 段内偏移)
_KSX_STUB_LEN = 28
_S24_MAGIC = b"S24\x01"
_S24_CODE = 37






